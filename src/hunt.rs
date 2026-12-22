//! The `hunt` command: search for IOCs, and account for everything not searched.
//!
//! Each index is searched on its own, over a slice of time. A slice that times
//! out is cut in half and tried again. A slice that cannot be searched is
//! recorded as a gap, and an IOC is only "not found" if it has no gaps and at
//! least one index had a field that could hold it.

use crate::ioc::{self, Ioc, Kind};
use crate::plan::{self, Row, check_complete};
use crate::{Elastic, HttpError};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use futures::{StreamExt, TryStreamExt, stream};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Mutex;

/// IOCs checked by one search
const BATCH: usize = 250;
/// Events saved per IOC. Elasticsearch returns at most 10,000 per search.
const MAX_SAVED: u64 = 10_000;
/// Slices are not cut smaller than this
const MIN_SLICE_MS: i64 = 60_000;
const MAX_RENAMES: u32 = 3;
/// Gaps listed on screen. The results file always has all of them.
const GAPS_SHOWN: usize = 20;

pub struct Options {
    pub target: String,
    pub iocs: PathBuf,
    pub days: i64,
    pub out: Option<PathBuf>,
    pub parallel: usize,
    /// Seconds before a search is cut in half
    pub timeout: u64,
    /// Tiers the hunter must agree to search
    pub confirm: Vec<String>,
    pub search_message: bool,
    pub yes: bool,
    pub no: bool,
}

/// A span of time in milliseconds since 1970. `to` is not included.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Slice {
    from: i64,
    to: i64,
}

/// Something that was asked for but not searched
#[derive(Debug, Clone, PartialEq)]
struct Gap {
    index: String,
    /// The kinds of IOC affected
    kinds: Vec<Kind>,
    slice: Slice,
    reason: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Found {
    count: u64,
    first: i64,
    last: i64,
    saved: u64,
}

/// What one search slice returned for one IOC
struct Match {
    ioc: usize,
    count: u64,
    first: i64,
    last: i64,
    events: Vec<Value>,
}

/// Results so far, shared by the searches running side by side
struct Results<W> {
    found: Vec<Found>,
    gaps: Vec<Gap>,
    /// Kinds of IOC that at least one index had a field for
    searched: BTreeSet<Kind>,
    /// Indices with no field for some kinds of IOC
    no_fields: Vec<(String, Vec<Kind>)>,
    out: W,
    done: usize,
}

struct Hunt<'a, W> {
    elastic: &'a Elastic,
    target: &'a str,
    iocs: &'a [Ioc],
    search_message: bool,
    timeout: u64,
    parallel: usize,
    total: usize,
    results: Mutex<Results<W>>,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Found,
    NotFound,
    Unknown,
}

#[derive(Debug)]
struct SearchTimedOut;

impl std::fmt::Display for SearchTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the search timed out")
    }
}

impl std::error::Error for SearchTimedOut {}

pub async fn run(elastic: &Elastic, options: &Options) -> Result<()> {
    let text = std::fs::read_to_string(&options.iocs)
        .with_context(|| format!("could not read {}", options.iocs.display()))?;
    let iocs = ioc::parse_list(&text)?;

    let end = Utc::now();
    let start = end - TimeDelta::days(options.days);
    let plan = plan::fetch(elastic, &options.target, start, end).await?;
    println!(
        "Hunt for {} IOCs in {}, {} to {}\n",
        iocs.len(),
        options.target,
        plan::show(start),
        plan::show(end)
    );
    plan::print_totals(&plan);
    print_data_start(&plan.rows, start);
    // Cheap tiers first, so the hunter has results before the slow part starts
    let mut rows = plan.rows;
    rows.sort_by_key(Row::cost);
    let (heavy, light): (Vec<Row>, Vec<Row>) =
        rows.into_iter().partition(|row| options.confirm.iter().any(|tier| row.is_on(tier)));
    let search_heavy = confirm_tiers(&heavy, options)?;

    let path = options.out.clone().unwrap_or_else(|| {
        PathBuf::from(format!("lauger-hunt-{}.ndjson", end.format("%Y%m%dT%H%M%SZ")))
    });
    // create_new refuses to overwrite the results of an earlier hunt
    let file = File::create_new(&path)
        .with_context(|| format!("could not create {}", path.display()))?;

    let mut hunt = Hunt::new(elastic, options, &iocs, file);
    hunt.total = light.len() + if search_heavy { heavy.len() } else { 0 };
    hunt.search_all(light).await?;
    if search_heavy && !heavy.is_empty() {
        println!("\nRESULTS SO FAR, before searching {}:", options.confirm.join("/"));
        print(&iocs, &hunt.results.lock().expect("a search panicked"), false);
        hunt.search_all(heavy).await?;
    } else {
        hunt.skip(&heavy);
    }
    let (results, undated) = hunt.finish().await?;

    print(&iocs, &results, true);
    if !options.search_message {
        println!("\nRaw message text was not searched. Add --search-message to include it (very heavy).");
    }
    println!("\nMatching events and the full list of gaps: {}", path.display());
    let undated_ok = print_undated(&undated);
    ensure!(
        results.gaps.is_empty(),
        "{} gaps: some of the data asked for was not searched",
        results.gaps.len()
    );
    ensure!(
        iocs.iter().all(|ioc| results.searched.contains(&ioc.kind)),
        "nothing searched has a field for some of the IOCs"
    );
    ensure!(undated_ok, "events without an @timestamp were not checked");
    Ok(())
}

/// Retention may have deleted the start of the range. Say so, because a hunt
/// can't find anything there.
fn print_data_start(rows: &[Row], start: DateTime<Utc>) {
    match rows.iter().map(|row| row.first).min() {
        Some(first) if first - start > TimeDelta::days(1) => println!(
            "\nNO DATA before {}: the hunt cannot say anything about {} to then.",
            plan::show(first),
            plan::show(start)
        ),
        Some(_) => {}
        None => println!("\nNO DATA in this range: the hunt cannot say anything about it."),
    }
}

/// Some tiers are slow and heavy to search, so the hunter chooses. False means
/// leave them out.
fn confirm_tiers(heavy: &[Row], options: &Options) -> Result<bool> {
    if heavy.is_empty() {
        return Ok(true);
    }
    let bytes = heavy.iter().map(|row| row.bytes).sum();
    println!(
        "\nThis includes {} {} indices holding {}. Searching them can be slow and heavy.",
        heavy.len(),
        options.confirm.join("/"),
        plan::show_size(bytes)
    );
    if options.yes || options.no {
        return Ok(options.yes);
    }
    let stdin = std::io::stdin();
    ensure!(stdin.is_terminal(), "add --yes to search them, or --no to leave them out");
    print!("Search them too? If not, they are reported as not searched. [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    stdin.lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

impl<'a, W: Write> Hunt<'a, W> {
    fn new(elastic: &'a Elastic, options: &'a Options, iocs: &'a [Ioc], out: W) -> Self {
        let found = vec![Found::default(); iocs.len()];
        let results = Mutex::new(Results {
            found,
            gaps: Vec::new(),
            searched: BTreeSet::new(),
            no_fields: Vec::new(),
            out,
            done: 0,
        });
        Self {
            elastic,
            target: &options.target,
            iocs,
            search_message: options.search_message,
            timeout: options.timeout,
            parallel: options.parallel,
            total: 0,
            results,
        }
    }

    async fn search_all(&self, rows: Vec<Row>) -> Result<()> {
        stream::iter(rows)
            .map(|row| async move { self.search_index(&row).await })
            .buffer_unordered(self.parallel)
            .try_collect::<Vec<()>>()
            .await?;
        Ok(())
    }

    /// Record indices the hunter chose not to search.
    fn skip(&self, rows: &[Row]) {
        for row in rows {
            self.add_gap(&row.name, self.kinds(), whole(row), format!("left out ({} tier)", row.actual));
        }
    }

    fn kinds(&self) -> Vec<Kind> {
        let mut kinds: Vec<Kind> = self.iocs.iter().map(|ioc| ioc.kind).collect();
        kinds.dedup(); // the IOC list is sorted by kind
        kinds
    }

    /// Look for matches that have no @timestamp, then save the list of gaps.
    async fn finish(self) -> Result<(Results<W>, Result<u64>)> {
        let undated = self.count_undated().await;
        let mut results = self.results.into_inner().expect("a search panicked");
        for gap in &results.gaps {
            let record = json!({
                "type": "not_searched", "index": gap.index, "reason": gap.reason,
                "ioc_types": gap.kinds.iter().map(|kind| kind.name()).collect::<Vec<_>>(),
                "from": show(gap.slice.from), "to": show(gap.slice.to)
            });
            writeln!(results.out, "{record}")?;
        }
        for (index, kinds) in &results.no_fields {
            let kinds: Vec<_> = kinds.iter().map(|kind| kind.name()).collect();
            let record = json!({ "type": "no_fields", "index": index, "ioc_types": kinds });
            writeln!(results.out, "{record}")?;
        }
        results.out.flush()?;
        Ok((results, undated))
    }

    /// Search one index for every IOC. Problems become gaps; only a failure to
    /// save results stops the hunt.
    async fn search_index(&self, row: &Row) -> Result<()> {
        let whole = whole(row);
        let mut index = row.name.clone();

        let mut caps = self.field_caps(&index).await;
        if caps.as_ref().is_err_and(is_missing)
            && let Ok(name) = self.find_renamed(&index).await
        {
            index = name;
            caps = self.field_caps(&index).await;
        }
        let mut fields = BTreeMap::new();
        let mut absent = Vec::new();
        for kind in self.kinds() {
            let (usable, problem) = match &caps {
                Ok(caps) => usable_fields(caps, kind, self.search_message),
                Err(e) => (Vec::new(), Some(format!("could not read its fields: {e:#}"))),
            };
            if let Some(reason) = problem {
                self.add_gap(&index, vec![kind], whole, reason);
            } else if usable.is_empty() {
                absent.push(kind);
            }
            if !usable.is_empty() {
                fields.insert(kind, usable);
            }
        }

        {
            let mut results = self.results.lock().expect("a search panicked");
            results.searched.extend(fields.keys());
            if !absent.is_empty() {
                results.no_fields.push((index.clone(), absent));
            }
        }

        // Pair each IOC's position in the list with its query for this index
        let queries: Vec<(usize, Value)> = self
            .iocs
            .iter()
            .enumerate()
            .filter_map(|(i, ioc)| fields.get(&ioc.kind).map(|fields| (i, ioc.query(fields))))
            .collect();
        for batch in queries.chunks(BATCH) {
            self.search_batch(&mut index, whole, batch).await?;
        }

        let mut results = self.results.lock().expect("a search panicked");
        results.done += 1;
        eprintln!("[{}/{}] {index}", results.done, self.total);
        Ok(())
    }

    async fn search_batch(&self, index: &mut String, whole: Slice, batch: &[(usize, Value)]) -> Result<()> {
        let mut renames = 0;
        let mut queue = vec![whole];
        while let Some(slice) = queue.pop() {
            let error = match self.search_slice(index, slice, batch).await {
                Ok(matches) => {
                    self.save(matches)?;
                    continue;
                }
                Err(error) => error,
            };
            if is_timeout(&error)
                && let Some((older, newer)) = halve(slice)
            {
                eprintln!("{index}: timed out, cutting {} to {} in half", show(slice.from), show(slice.to));
                queue.push(newer);
                queue.push(older); // popped first
                continue;
            }
            if is_missing(&error)
                && renames < MAX_RENAMES
                && let Ok(name) = self.find_renamed(index).await
            {
                renames += 1;
                *index = name;
                queue.push(slice);
                continue;
            }
            let mut kinds: Vec<Kind> = batch.iter().map(|(i, _)| self.iocs[*i].kind).collect();
            kinds.dedup();
            self.add_gap(index, kinds, slice, format!("{error:#}"));
        }
        Ok(())
    }

    /// Search one slice of one index. All of it succeeds, or none of it counts.
    async fn search_slice(&self, index: &str, slice: Slice, batch: &[(usize, Value)]) -> Result<Vec<Match>> {
        let range = json!({ "range": { "@timestamp": {
            "gte": slice.from, "lt": slice.to, "format": "epoch_millis"
        }}});
        let any: Vec<&Value> = batch.iter().map(|(_, query)| query).collect();
        let filter = json!({ "bool": {
            "filter": [range, { "bool": { "should": any, "minimum_should_match": 1 } }]
        }});

        // Most slices have no hits, so ask the cheapest question first
        let reply = self
            .search(index, json!({ "size": 0, "track_total_hits": true, "query": filter }))
            .await?;
        let total = reply["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
        if total == 0 {
            return Ok(Vec::new());
        }

        // Something matched: find out which IOCs, and when
        let filters: Value =
            batch.iter().map(|(i, query)| (i.to_string(), query.clone())).collect();
        let reply = self
            .search(index, json!({
                "size": 0, "query": filter,
                "aggs": { "iocs": {
                    "filters": { "filters": filters },
                    "aggs": {
                        "first": { "min": { "field": "@timestamp" } },
                        "last":  { "max": { "field": "@timestamp" } }
                    }
                }}
            }))
            .await?;
        let buckets = &reply["aggregations"]["iocs"]["buckets"];
        let mut matches = Vec::new();
        for (i, query) in batch {
            let bucket = &buckets[i.to_string()];
            let count = bucket["doc_count"].as_u64().context("no count for an IOC")?;
            if count == 0 {
                continue;
            }
            let saved = self.results.lock().expect("a search panicked").found[*i].saved;
            let wanted = count.min(MAX_SAVED.saturating_sub(saved));
            matches.push(Match {
                ioc: *i,
                count,
                first: millis(&bucket["first"])?,
                last: millis(&bucket["last"])?,
                events: self.fetch_events(index, &range, query, wanted).await?,
            });
        }
        let counted: u64 = matches.iter().map(|found| found.count).sum();
        ensure!(counted >= total, "{total} events matched but only {counted} are accounted for");
        Ok(matches)
    }

    async fn fetch_events(&self, index: &str, range: &Value, query: &Value, wanted: u64) -> Result<Vec<Value>> {
        if wanted == 0 {
            return Ok(Vec::new());
        }
        let reply = self
            .search(index, json!({
                "size": wanted, "sort": [{ "@timestamp": "asc" }],
                "query": { "bool": { "filter": [range, query] } }
            }))
            .await?;
        let hits = reply["hits"]["hits"].as_array().context("no hits in search reply")?;
        ensure!(hits.len() as u64 >= wanted, "only {} of {wanted} events came back", hits.len());
        Ok(hits.clone())
    }

    /// Run a search and refuse the reply if any of the data was skipped.
    async fn search(&self, index: &str, mut body: Value) -> Result<Value> {
        body["timeout"] = json!(format!("{}s", self.timeout));
        let reply = self.elastic.search(index, &body).await?;
        if reply["timed_out"] == json!(true) {
            return Err(SearchTimedOut.into());
        }
        check_complete(&reply)?;
        Ok(reply)
    }

    fn save(&self, matches: Vec<Match>) -> Result<()> {
        let mut results = self.results.lock().expect("a search panicked");
        let Results { found, out, .. } = &mut *results;
        for new in matches {
            let ioc = &self.iocs[new.ioc];
            let found = &mut found[new.ioc];
            found.first = if found.count == 0 { new.first } else { found.first.min(new.first) };
            found.last = found.last.max(new.last);
            found.count += new.count;
            // Another search may have saved events since this one started
            let room = MAX_SAVED.saturating_sub(found.saved) as usize;
            for hit in new.events.iter().take(room) {
                let record = json!({
                    "type": "event", "ioc": ioc.value, "ioc_type": ioc.kind.name(),
                    "index": hit["_index"], "id": hit["_id"], "event": hit["_source"]
                });
                writeln!(out, "{record}").context("could not save results")?;
                found.saved += 1;
            }
        }
        Ok(())
    }

    fn add_gap(&self, index: &str, kinds: Vec<Kind>, slice: Slice, reason: String) {
        let gaps = &mut self.results.lock().expect("a search panicked").gaps;
        // Join neighbouring slices that failed for the same reason
        if let Some(last) = gaps.last_mut()
            && (last.index.as_str(), &last.kinds, &last.reason) == (index, &kinds, &reason)
            && last.slice.to == slice.from
        {
            last.slice.to = slice.to;
            return;
        }
        gaps.push(Gap { index: index.to_string(), kinds, slice, reason });
    }

    async fn field_caps(&self, index: &str) -> Result<Value> {
        let mut fields: Vec<&str> =
            self.iocs.iter().flat_map(|ioc| ioc.kind.fields()).copied().collect();
        fields.push("message");
        fields.sort();
        fields.dedup();
        self.elastic.get(&format!("{index}/_field_caps?fields={}", fields.join(","))).await
    }

    /// ILM adds a prefix when an index becomes cold or frozen. Find the index
    /// in the target that holds the same data under its new name.
    async fn find_renamed(&self, old: &str) -> Result<String> {
        let settings = self.elastic.get(&format!("{}/_settings?flat_settings=true", self.target)).await?;
        settings
            .as_object()
            .into_iter()
            .flat_map(|indices| indices.keys())
            .find(|name| name.as_str() != old && original_name(name) == original_name(old))
            .cloned()
            .with_context(|| format!("{old} is gone"))
    }

    /// Count matches that no date range can cover, because they have no date.
    async fn count_undated(&self) -> Result<u64> {
        let mut total = 0;
        for batch in self.iocs.chunks(BATCH) {
            let any: Vec<Value> = batch
                .iter()
                .map(|ioc| {
                    let mut fields = ioc.kind.fields().to_vec();
                    if self.search_message && ioc.kind != Kind::Cidr {
                        fields.push("message");
                    }
                    ioc.query(&fields)
                })
                .collect();
            let reply = self
                .search(self.target, json!({
                    "size": 0, "track_total_hits": true,
                    "query": { "bool": {
                        "must_not": { "exists": { "field": "@timestamp" } },
                        "filter": { "bool": { "should": any, "minimum_should_match": 1 } }
                    }}
                }))
                .await?;
            total += reply["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
        }
        Ok(total)
    }
}

/// Which of a kind's fields this index can search, and what is wrong if it
/// can't search all of the ones it has. Having none of them is not a problem.
fn usable_fields(caps: &Value, kind: Kind, search_message: bool) -> (Vec<&'static str>, Option<String>) {
    let mut wanted: Vec<(&str, &[&str])> = Vec::new();
    let kind_type = [kind.field_type()];
    for &field in kind.fields() {
        wanted.push((field, &kind_type));
    }
    // An IP range can't be looked up in free text
    if search_message && kind != Kind::Cidr {
        wanted.push(("message", &["text", "match_only_text"]));
    }

    let mut usable = Vec::new();
    let mut broken = Vec::new();
    for (field, types) in wanted {
        let Some(found) = caps["fields"][field].as_object() else {
            continue; // this index doesn't have the field
        };
        if found.iter().all(|(name, cap)| types.contains(&name.as_str()) && cap["searchable"] == json!(true)) {
            usable.push(field);
        } else {
            broken.push(field);
        }
    }
    let problem = (!broken.is_empty())
        .then(|| format!("cannot search {} (not searchable, or an unexpected type)", broken.join(", ")));
    (usable, problem)
}

/// The time this index covers. The plan's times are whole milliseconds, so
/// adding one keeps the last event.
fn whole(row: &Row) -> Slice {
    Slice { from: row.first.timestamp_millis(), to: row.last.timestamp_millis() + 1 }
}

fn halve(slice: Slice) -> Option<(Slice, Slice)> {
    let length = slice.to - slice.from;
    if length < 2 * MIN_SLICE_MS {
        return None;
    }
    let middle = slice.from + length / 2;
    Some((Slice { to: middle, ..slice }, Slice { from: middle, ..slice }))
}

fn original_name(index: &str) -> &str {
    let index = index.strip_prefix("partial-").unwrap_or(index);
    index.strip_prefix("restored-").unwrap_or(index)
}

fn is_timeout(error: &anyhow::Error) -> bool {
    error.is::<SearchTimedOut>()
        || error.downcast_ref::<reqwest::Error>().is_some_and(|e| e.is_timeout())
        || error.downcast_ref::<HttpError>().is_some_and(|e| e.status == 504)
}

fn is_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpError>().is_some_and(|e| e.status == 404)
}

/// min and max aggregations return milliseconds since 1970 as a float.
fn millis(agg: &Value) -> Result<i64> {
    Ok(agg["value"].as_f64().context("no @timestamp in search reply")? as i64)
}

fn show(millis: i64) -> String {
    DateTime::from_timestamp_millis(millis).map_or("?".into(), plan::show)
}

fn verdict<W>(ioc: &Ioc, found: &Found, results: &Results<W>) -> Verdict {
    if found.count > 0 {
        Verdict::Found
    } else if !results.searched.contains(&ioc.kind)
        || results.gaps.iter().any(|gap| gap.kinds.contains(&ioc.kind))
    {
        Verdict::Unknown
    } else {
        Verdict::NotFound
    }
}

fn print<W>(iocs: &[Ioc], results: &Results<W>, finished: bool) {
    println!("\n{:<10} {:>10}  {:<17}  {:<17}  IOC", "RESULT", "EVENTS", "FIRST SEEN", "LAST SEEN");
    for (ioc, found) in iocs.iter().zip(&results.found) {
        match verdict(ioc, found, results) {
            Verdict::Found => {
                let capped = if found.count > found.saved {
                    format!("  (capped: saved {} of {})", found.saved, found.count)
                } else {
                    String::new()
                };
                println!(
                    "{:<10} {:>10}  {:<17}  {:<17}  {}{capped}",
                    "FOUND", found.count, show(found.first), show(found.last), ioc.value
                );
            }
            _ if !finished => {
                println!("{:<10} {:>10}  {:<17}  {:<17}  {}", "none yet", 0, "", "", ioc.value)
            }
            Verdict::NotFound => println!("{:<10} {:>10}  {:<17}  {:<17}  {}", "not found", 0, "", "", ioc.value),
            Verdict::Unknown => println!("{:<10} {:>10}  {:<17}  {:<17}  {}", "UNKNOWN", "?", "", "", ioc.value),
        }
    }
    if !finished {
        return;
    }
    let mut without: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, kinds) in &results.no_fields {
        let labels: BTreeSet<&str> = kinds.iter().map(|kind| kind.label()).collect();
        for label in labels {
            *without.entry(label).or_default() += 1;
        }
    }
    println!();
    for (label, count) in without {
        println!("{count} of {} indices have no {label} fields.", results.done);
    }
    if results.gaps.is_empty() {
        println!("No searches failed or were skipped.");
        return;
    }
    println!("\nNOT SEARCHED (counts above may be too low)");
    for gap in results.gaps.iter().take(GAPS_SHOWN) {
        let kinds: Vec<&str> = gap.kinds.iter().map(|kind| kind.name()).collect();
        println!(
            "  {}, {} to {}, for {}: {}",
            gap.index, show(gap.slice.from), show(gap.slice.to), kinds.join("/"), gap.reason
        );
    }
    if results.gaps.len() > GAPS_SHOWN {
        println!("  ... and {} more, listed in the results file", results.gaps.len() - GAPS_SHOWN);
    }
}

/// Returns false if these events could not be checked.
fn print_undated(undated: &Result<u64>) -> bool {
    match undated {
        Ok(0) => {}
        Ok(count) => println!(
            "\nWARNING: {count} matching events have no @timestamp, so they are not in the results above."
        ),
        Err(error) => println!("\nWARNING: events without an @timestamp were not checked: {error:#}"),
    }
    undated.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const HOUR: i64 = 3_600_000;

    /// A stand-in for Elasticsearch: `answer` gets the path and body of each
    /// request, and returns a status and a reply.
    async fn fake<F>(answer: F) -> Elastic
    where
        F: Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    let (head, body_start, length) = loop {
                        let mut buffer = [0; 4096];
                        let n = socket.read(&mut buffer).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        data.extend_from_slice(&buffer[..n]);
                        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8(data[..end].to_vec()).unwrap();
                            let length = head
                                .lines()
                                .find_map(|line| line.to_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse().unwrap()))
                                .unwrap_or(0);
                            break (head, end + 4, length);
                        }
                    };
                    while data.len() < body_start + length {
                        let mut buffer = [0; 4096];
                        let n = socket.read(&mut buffer).await.unwrap();
                        data.extend_from_slice(&buffer[..n]);
                    }
                    let body = serde_json::from_slice(&data[body_start..]).unwrap_or(Value::Null);
                    let path = head.split(' ').nth(1).unwrap();
                    let (status, reply) = answer(path, &body);
                    let reply = reply.to_string();
                    let text = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    socket.write_all(text.as_bytes()).await.unwrap();
                });
            }
        });
        Elastic { client: reqwest::Client::new(), url, auth: "test".into() }
    }

    fn row(name: &str) -> Row {
        let time = |ms| DateTime::from_timestamp_millis(ms).unwrap();
        Row {
            name: name.into(),
            requested: "hot".into(),
            actual: "hot".into(),
            first: time(0),
            last: time(4 * HOUR - 1),
            events: 100,
            shards: 1,
            bytes: 1,
        }
    }

    fn ip_caps() -> Value {
        json!({ "fields": { "destination.ip": { "ip": { "searchable": true } } } })
    }

    /// One event at `at`, matching the first IOC
    fn search_reply(body: &Value, at: i64) -> Value {
        let range = &body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
        let inside = range["gte"].as_i64().is_some_and(|from| from <= at)
            && range["lt"].as_i64().is_some_and(|to| at < to);
        let count = u64::from(inside);
        let mut buckets = serde_json::Map::new();
        if let Some(filters) = body["aggs"]["iocs"]["filters"]["filters"].as_object() {
            for name in filters.keys() {
                let count = if name == "0" { count } else { 0 };
                buckets.insert(name.clone(), json!({
                    "doc_count": count, "first": { "value": at }, "last": { "value": at }
                }));
            }
        }
        let hits = if inside { vec![json!({ "_index": "i", "_id": "1", "_source": {} })] } else { vec![] };
        json!({
            "timed_out": false,
            "_shards": { "total": 1, "successful": 1, "failed": 0 },
            "hits": { "total": { "value": count }, "hits": hits },
            "aggregations": { "iocs": { "buckets": buckets } }
        })
    }

    async fn hunt(elastic: &Elastic, list: &str) -> (Vec<Verdict>, Results<Vec<u8>>, Result<u64>) {
        let iocs = ioc::parse_list(list).unwrap();
        let options = options();
        let hunt = Hunt::new(elastic, &options, &iocs, Vec::new());
        hunt.search_all(vec![row("day")]).await.unwrap();
        let (results, undated) = hunt.finish().await.unwrap();
        let verdicts =
            iocs.iter().zip(&results.found).map(|(ioc, found)| verdict(ioc, found, &results)).collect();
        (verdicts, results, undated)
    }

    fn options() -> Options {
        Options {
            target: "logs".into(),
            iocs: PathBuf::new(),
            days: 1,
            out: None,
            parallel: 2,
            timeout: 60,
            confirm: Vec::new(),
            search_message: false,
            yes: true,
            no: false,
        }
    }

    const TWO_IPS: &str = "198.51.100.1\n198.51.100.2";

    #[tokio::test]
    async fn finds_and_saves_events() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, HOUR) })
        })
        .await;
        let (verdicts, results, undated) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Found, Verdict::NotFound]);
        assert_eq!(results.found[0], Found { count: 1, first: HOUR, last: HOUR, saved: 1 });
        assert_eq!(String::from_utf8(results.out).unwrap().lines().count(), 1);
        assert_eq!(undated.unwrap(), 0);
    }

    #[tokio::test]
    async fn slow_slices_are_cut_until_they_finish() {
        let elastic = fake(|path, body| {
            if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, HOUR);
            let range = &body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
            if let (Some(from), Some(to)) = (range["gte"].as_i64(), range["lt"].as_i64()) {
                reply["timed_out"] = json!(to - from > HOUR);
            }
            (200, reply)
        })
        .await;
        let (verdicts, results, _) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Found, Verdict::NotFound]);
        assert_eq!(results.found[0].count, 1); // not counted again after a cut
        assert!(results.gaps.is_empty());
    }

    #[tokio::test]
    async fn data_that_never_finishes_is_unknown_not_missing() {
        let elastic = fake(|path, body| {
            if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, -1);
            // Only the second hour is stuck
            let range = &body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
            let stuck = range["gte"].as_i64().is_some_and(|from| from < 2 * HOUR)
                && range["lt"].as_i64().is_some_and(|to| to > HOUR);
            reply["timed_out"] = json!(stuck);
            (200, reply)
        })
        .await;
        let (verdicts, results, _) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Unknown, Verdict::Unknown]);
        assert_eq!(results.gaps.len(), 1); // neighbouring slices are joined
        assert_eq!(results.gaps[0].slice, Slice { from: HOUR, to: 2 * HOUR });
        assert!(String::from_utf8(results.out).unwrap().contains("not_searched"));
    }

    #[tokio::test]
    async fn failed_shards_are_unknown() {
        let elastic = fake(|path, body| {
            let mut reply = search_reply(body, -1);
            reply["_shards"] = json!({ "total": 2, "successful": 1, "failed": 1 });
            (200, if path.contains("_field_caps") { ip_caps() } else { reply })
        })
        .await;
        let (verdicts, _, undated) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Unknown, Verdict::Unknown]);
        assert!(undated.is_err());
    }

    #[tokio::test]
    async fn renamed_indices_are_followed() {
        let elastic = fake(|path, body| {
            if path.starts_with("/day/") {
                (404, json!({ "error": { "reason": "no such index [day]" } }))
            } else if path.contains("_settings") {
                (200, json!({ "partial-day": {} }))
            } else if path.contains("_field_caps") {
                (200, ip_caps())
            } else {
                (200, search_reply(body, HOUR))
            }
        })
        .await;
        let (verdicts, results, _) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Found, Verdict::NotFound]);
        assert!(results.gaps.is_empty());
    }

    #[tokio::test]
    async fn deleted_indices_are_unknown() {
        let elastic = fake(|path, body| {
            if path.starts_with("/day/") {
                (404, json!({ "error": { "reason": "no such index [day]" } }))
            } else if path.contains("_settings") {
                (200, json!({ "another-day": {} }))
            } else {
                (200, search_reply(body, -1))
            }
        })
        .await;
        let (verdicts, _, _) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Unknown, Verdict::Unknown]);
    }

    #[tokio::test]
    async fn a_kind_no_index_has_a_field_for_is_unknown() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, -1) })
        })
        .await;
        let (verdicts, _, _) = hunt(&elastic, "198.51.100.1\nbad.example").await;
        assert_eq!(verdicts, [Verdict::NotFound, Verdict::Unknown]);
    }

    #[tokio::test]
    async fn one_index_with_the_field_is_enough_for_not_found() {
        let elastic = fake(|path, body| {
            (200, if path.starts_with("/dns/_field_caps") {
                json!({ "fields": { "url.domain": { "keyword": { "searchable": true } } } })
            } else if path.contains("_field_caps") {
                ip_caps()
            } else {
                search_reply(body, -1)
            })
        })
        .await;
        let iocs = ioc::parse_list("bad.example").unwrap();
        let options = options();
        let hunt = Hunt::new(&elastic, &options, &iocs, Vec::new());
        hunt.search_all(vec![row("day"), row("dns")]).await.unwrap();
        let (results, _) = hunt.finish().await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results), Verdict::NotFound);
        assert_eq!(results.no_fields, [("day".to_string(), vec![Kind::Domain])]);
    }

    #[test]
    fn unusable_fields_are_reported() {
        let caps = json!({ "fields": {
            "source.ip": { "ip": { "searchable": true } },
            "destination.ip": { "keyword": { "searchable": true } },
            "url.domain": { "keyword": { "searchable": false } },
            "message": { "text": { "searchable": true } }
        }});
        let (usable, problem) = usable_fields(&caps, Kind::Ip, false);
        assert_eq!(usable, ["source.ip"]);
        assert!(problem.unwrap().contains("destination.ip"));
        assert!(usable_fields(&caps, Kind::Domain, false).0.is_empty());
        // Raw text is only searched when asked for, and never for IP ranges
        assert_eq!(usable_fields(&caps, Kind::Ip, true).0, ["source.ip", "message"]);
        assert_eq!(usable_fields(&caps, Kind::Cidr, true).0, ["source.ip"]);
    }

    #[test]
    fn halves_cover_the_whole_slice() {
        let (older, newer) = halve(Slice { from: 0, to: HOUR + 1 }).unwrap();
        assert_eq!((older.from, older.to, newer.to), (0, newer.from, HOUR + 1));
        assert!(halve(Slice { from: 0, to: MIN_SLICE_MS }).is_none());
    }

    #[test]
    fn chosen_tiers_need_a_yes() {
        let mut frozen = row("partial-day");
        frozen.actual = "frozen".into();
        assert!(frozen.is_on("frozen") && !frozen.is_on("hot"));
        assert!(frozen.cost() > row("day").cost());
        let yes = options();
        let no = Options { yes: false, no: true, ..options() };
        assert!(confirm_tiers(&[], &no).unwrap());
        assert!(confirm_tiers(&[frozen], &yes).unwrap());
        assert!(!confirm_tiers(&[row("partial-day")], &no).unwrap());
    }

    #[tokio::test]
    async fn tiers_left_out_are_unknown_but_the_rest_is_searched() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, HOUR) })
        })
        .await;
        let iocs = ioc::parse_list(TWO_IPS).unwrap();
        let options = options();
        let hunt = Hunt::new(&elastic, &options, &iocs, Vec::new());
        hunt.search_all(vec![row("day")]).await.unwrap();
        hunt.skip(&[row("partial-day")]);
        let (results, _) = hunt.finish().await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results), Verdict::Found);
        assert_eq!(verdict(&iocs[1], &results.found[1], &results), Verdict::Unknown);
    }
}
