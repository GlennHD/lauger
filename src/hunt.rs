//! The `hunt` command: search for IOCs, and account for everything not searched.
//!
//! Each index is searched on its own, over a slice of time. A slice that times
//! out is cut in half and tried again. If some shards fail, each shard is asked
//! on its own, so the ones that work still count. What fails is tried once more
//! at the end of the hunt. A slice that still cannot be searched is
//! recorded as a gap, and an IOC is only "no match" if it has no gaps and at
//! least one index had a field that could hold it. See GLOSSARY.md for the terms.

use crate::filter::Filter;
use crate::ioc::{self, Group, Ioc, Kind};
use crate::journal::{self, Found, Journal, Scope, Searched, iso};
use crate::plan::{self, Limits, Plan, Row};
use crate::search::{self, ShardsFailed, Slice, halve, is_timeout, millis};
use crate::{Elastic, HttpError};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use futures::{StreamExt, TryStreamExt, stream};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, IsTerminal, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

/// IOCs checked by one search
const BATCH: usize = 250;
/// Events saved per IOC. Elasticsearch returns at most 10,000 per search.
const MAX_SAVED: u64 = 10_000;
const MAX_RENAMES: u32 = 3;
/// Gaps listed on screen. The results file always has all of them.
const GAPS_SHOWN: usize = 20;
/// Gaps listed in a report for the web API
const GAPS_REPORTED: usize = 1_000;

pub struct Options {
    /// The results file of a hunt to carry on with. Otherwise, the next three
    /// are needed.
    pub resume: Option<PathBuf>,
    pub target: Option<String>,
    pub iocs: Option<PathBuf>,
    pub days: Option<i64>,
    pub out: Option<PathBuf>,
    pub limits: Limits,
    /// Tiers the hunter must agree to search
    pub confirm: Vec<String>,
    pub search_message: bool,
    pub yes: bool,
    pub no: bool,
}

/// Why something in scope was not searched
#[derive(Debug, Clone, Copy, PartialEq)]
enum Why {
    TimedOut,
    Failed,
    Excluded,
    NotSearchable,
}

impl Why {
    fn name(self) -> &'static str {
        match self {
            Why::TimedOut => "timed out",
            Why::Failed => "failed",
            Why::Excluded => "excluded",
            Why::NotSearchable => "not searchable",
        }
    }

    fn from(error: &anyhow::Error) -> Self {
        if is_timeout(error) { Why::TimedOut } else { Why::Failed }
    }
}

/// One search to do: a slice of time in one index, or in one of its shards
#[derive(Clone)]
struct Piece {
    index: String,
    /// How many shards the index has
    shards: usize,
    shard: Option<usize>,
    slice: Slice,
    /// Which group of IOCs this is
    batch_number: usize,
    /// Each IOC's position in the list, and its query for this index
    batch: Arc<Vec<(usize, Value)>>,
}

/// Something in scope that was not searched
#[derive(Debug, Clone, PartialEq)]
struct Gap {
    index: String,
    /// The kinds of IOC affected
    groups: Vec<Group>,
    slice: Slice,
    why: Why,
    detail: String,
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
pub struct Results<W> {
    found: Vec<Found>,
    gaps: Vec<Gap>,
    /// Groups of IOCs that at least one index had a field for
    searched: BTreeSet<Group>,
    /// Indices where the fields for some groups of IOCs are unmapped
    unmapped: Vec<(String, Vec<Group>)>,
    /// Work that failed, to try again at the end
    failed_rows: Vec<Row>,
    failed_pieces: Vec<Piece>,
    /// Events saved from searches that timed out. They are written last, so
    /// that a resumed hunt drops them and finds them again.
    late_events: String,
    /// When the data starts, if that is well after the start of the range
    no_data_before: Option<DateTime<Utc>>,
    out: W,
    /// Original names of the indices gone through so far
    done: BTreeSet<String>,
}

struct Hunt<'a, W> {
    elastic: &'a Elastic,
    target: &'a str,
    iocs: &'a [Ioc],
    filters: &'a [Filter],
    search_message: bool,
    earlier: Earlier,
    timeout: u64,
    parallel: usize,
    /// Indices to search, including those finished earlier
    total: usize,
    /// The tier of each index in the plan, by original name
    tiers: BTreeMap<String, String>,
    /// All the data this hunt has touched, by `source_name`
    sources: BTreeSet<String>,
    progress: Option<Progress>,
    results: Mutex<Results<W>>,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Match,
    NoMatch,
    /// No match so far, but not everything in scope was searched
    Partial,
}

impl Verdict {
    fn name(&self) -> &'static str {
        match self {
            Verdict::Match => "match",
            Verdict::NoMatch => "no match",
            Verdict::Partial => "partial",
        }
    }
}

/// A hunt that is planned and ready to search
pub struct Ready {
    pub scope: Scope,
    journal: Journal,
    pub plan: Plan,
}

/// What a finished hunt has to say
pub struct Finished {
    iocs: Vec<Ioc>,
    results: Results<File>,
    undated: Result<u64>,
    /// The same report as in the results file
    pub report: Value,
}

/// The latest report of a hunt that is still running, shared with the web API
pub type Progress = Arc<Mutex<Value>>;

/// Look up where the data in scope is now.
pub async fn prepare(elastic: &Elastic, scope: Scope, journal: Journal, limits: &Limits) -> Result<Ready> {
    check_added_fields(elastic, &scope).await?;
    let plan = plan::fetch(elastic, &scope.target, scope.start, scope.end, limits).await?;
    Ok(Ready { scope, journal, plan })
}

/// A mistyped field would match nothing, and look like "no match". So fields
/// the hunter added, and those in filters, must exist somewhere in the target.
async fn check_added_fields(elastic: &Elastic, scope: &Scope) -> Result<()> {
    let added: BTreeSet<&str> = scope
        .iocs
        .iter()
        .flat_map(|ioc| ioc.group.fields.iter().map(|field| (ioc.group.kind, field.as_str())))
        .filter(|(kind, field)| !kind.fields().contains(field))
        .map(|(_, field)| field)
        .chain(scope.filters.iter().map(|filter| filter.field.as_str()))
        .collect();
    for field in added {
        let caps = elastic.get(&format!("{}/_field_caps?fields={field}", scope.target)).await?;
        ensure!(caps["fields"][field].is_object(), "no index in the target has the field {field}. Start a new hunt without it");
    }
    Ok(())
}

impl Ready {
    /// Indices that still need searching. Cheap tiers come first, so the hunter
    /// has results before the slow part starts.
    pub fn left(&self) -> Vec<Row> {
        let done = &self.journal.done;
        let mut rows: Vec<Row> =
            self.plan.rows.iter().filter(|row| !done.contains_key(original_name(&row.name))).cloned().collect();
        rows.sort_by_key(Row::cost);
        rows
    }
}

/// What to do with each tier. The rest are searched first.
#[derive(Default)]
pub struct Tiers<'a> {
    pub exclude: &'a [String],
    pub last: &'a [String],
}

/// Search everything that is left, except for the excluded tiers. `before_last`
/// is called with the results so far, just before the last tiers.
pub async fn search(
    elastic: &Elastic,
    ready: Ready,
    path: &Path,
    limits: &Limits,
    tiers: Tiers<'_>,
    progress: Option<Progress>,
    before_last: impl Fn(&[Ioc], &Results<File>),
) -> Result<Finished> {
    let Tiers { exclude, last } = tiers;
    let rows = ready.left();
    let Ready { scope, journal, plan } = ready;
    let file = open_results(path, &scope, &journal)?;
    let (excluded, rows): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|row| is_on_any(row, exclude));
    let (last, first): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|row| is_on_any(row, last));

    // If the hunter excluded tiers, leave them alone in every later search too
    let mut check_undated: BTreeSet<String> = plan.rows.iter().map(|row| row.name.clone()).collect();
    for row in &excluded {
        check_undated.remove(&row.name);
    }
    check_undated.extend(
        plan.empty
            .iter()
            .filter(|index| !exclude.iter().any(|tier| index.is_on(tier)))
            .map(|index| index.name.clone()),
    );

    // Matches from indices that are gone by now still count
    let mut sources = journal_sources(&journal);
    sources.extend(plan.rows.iter().map(|row| source_name(&row.name)));
    sources.extend(plan.empty.iter().map(|index| source_name(&index.name)));
    let mut hunt = Hunt::new(elastic, limits, &scope, journal, file);
    hunt.sources = sources.clone();
    hunt.progress = progress;
    hunt.total = plan.rows.len() - excluded.len();
    hunt.tiers =
        plan.rows.iter().map(|row| (original_name(&row.name).to_string(), row.actual.clone())).collect();
    // Indices finished earlier may have been deleted since
    let tiers = &hunt.tiers;
    hunt.results.get_mut().expect("a search panicked").done.retain(|name| tiers.contains_key(name));
    hunt.results.get_mut().expect("a search panicked").no_data_before = no_data_before(&plan.rows, scope.start);
    hunt.exclude(&excluded);
    hunt.publish(&hunt.results.lock().expect("a search panicked"));
    hunt.search_all(first).await?;
    if !last.is_empty() {
        before_last(&scope.iocs, &hunt.results.lock().expect("a search panicked"));
        hunt.search_all(last).await?;
    }
    let (total, tiers) = (hunt.total, hunt.tiers.clone());
    let (results, undated) = hunt.finish(&check_undated).await?;
    let report = report(&scope.iocs, &results, total, &tiers, &sources, Some(&undated));
    Ok(Finished { iocs: scope.iocs, results, undated, report })
}

fn is_on_any(row: &Row, tiers: &[String]) -> bool {
    tiers.iter().any(|tier| row.is_on(tier))
}

/// Create the results file, or carry on with an earlier one.
fn open_results(path: &Path, scope: &Scope, journal: &Journal) -> Result<File> {
    if journal.length > 0 {
        let mut file = open(path)?;
        // Cut off unfinished work and the old report
        file.set_len(journal.length)?;
        file.seek(SeekFrom::End(0))?;
        return Ok(file);
    }
    // create_new refuses to overwrite the results of an earlier hunt
    let mut file =
        File::create_new(path).with_context(|| format!("could not create {}", path.display()))?;
    writeln!(file, "{}", scope.record())?;
    Ok(file)
}

/// Read the results file of an earlier hunt.
pub fn read_results(path: &Path) -> Result<(Scope, Journal)> {
    journal::read(BufReader::new(open(path)?))
        .with_context(|| format!("could not resume from {}", path.display()))
}

/// The report of a hunt that was cut off, from its results file. Which tiers
/// its indices are on is not known.
pub fn cut_off_report(scope: &Scope, journal: Journal) -> Value {
    let sources = journal_sources(&journal);
    let results = Results::new(scope, journal, std::io::sink()).0;
    report(&scope.iocs, &results, results.done.len(), &BTreeMap::new(), &sources, None)
}

fn journal_sources(journal: &Journal) -> BTreeSet<String> {
    journal.done.keys().chain(journal.searched.keys().map(|(index, _)| index)).map(|index| source_name(index)).collect()
}

/// The name that access to an index is granted by: its data stream, if it is
/// part of one. Those are named ".ds-<data stream>-<yyyy.MM.dd>-<number>".
fn source_name(index: &str) -> String {
    let index = original_name(index);
    let stream = || {
        let (rest, number) = index.strip_prefix(".ds-")?.rsplit_once('-')?;
        let (stream, date) = rest.rsplit_once('-')?;
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let is_date = date.len() == 10 && date.split('.').count() == 3 && date.split('.').all(is_number);
        (is_date && is_number(number) && !stream.is_empty()).then(|| stream.to_string())
    };
    stream().unwrap_or_else(|| index.to_string())
}

pub async fn run(elastic: &Elastic, options: &Options) -> Result<()> {
    let (scope, journal) = match &options.resume {
        Some(path) => read_results(path)?,
        None => new_hunt(options)?,
    };
    let ready = prepare(elastic, scope, journal, &options.limits).await?;
    let (scope, plan) = (&ready.scope, &ready.plan);
    println!(
        "Hunt for {} IOCs in {}, {} to {}\n",
        scope.iocs.len(),
        scope.target,
        plan::show(scope.start),
        plan::show(scope.end)
    );
    for filter in &scope.filters {
        println!("Only events where {filter}");
    }
    plan::print_totals(plan);
    print_data_start(&plan.rows, scope.start);
    let not_in_text = if scope.search_message { not_in_text(&scope.iocs) } else { None };
    if let Some(kinds) = &not_in_text {
        println!("\nRaw message text will not be searched for {kinds}: they can't be looked up in text.");
    }
    let left = ready.left();
    if options.resume.is_some() {
        let total = plan.rows.len();
        println!("\nResuming: {} of {total} indices are already done.", total - left.len());
    }
    let heavy: Vec<Row> = left.into_iter().filter(|row| is_on_any(row, &options.confirm)).collect();
    let search_heavy = confirm_tiers(&heavy, options)?;

    let path = options.resume.clone().or(options.out.clone()).unwrap_or_else(|| {
        PathBuf::from(format!("lauger-hunt-{}.ndjson", scope.end.format("%Y%m%dT%H%M%SZ")))
    });
    let search_message = scope.search_message;
    let tiers =
        Tiers { exclude: if search_heavy { &[] } else { &options.confirm }, last: &options.confirm };
    let Finished { iocs, results, undated, .. } =
        search(elastic, ready, &path, &options.limits, tiers, None, |iocs, results| {
            println!("\nRESULTS SO FAR, before searching {}:", options.confirm.join("/"));
            print(iocs, results, false);
        })
        .await?;

    print(&iocs, &results, true);
    if !search_message {
        println!("\nRaw message text was not searched. Add --search-message to include it (very heavy).");
    } else if let Some(kinds) = not_in_text {
        println!("  Raw message text was not searched for {kinds}.");
    }
    print_undated(&undated);
    println!("\nResults, matching events and gaps are saved in {}", path.display());
    if !results.gaps.is_empty() {
        println!("To search only what is missing: lauger hunt --resume \"{}\"", path.display());
    }
    match problem(&iocs, &results, &undated) {
        Some(problem) => bail!(problem),
        None => Ok(()),
    }
}

/// Why a finished hunt is not complete, if it isn't
fn problem<W>(iocs: &[Ioc], results: &Results<W>, undated: &Result<u64>) -> Option<String> {
    if !results.gaps.is_empty() {
        Some(format!("{} parts of the data in scope were not searched", results.gaps.len()))
    } else if !iocs.iter().all(|ioc| results.searched.contains(&ioc.group)) {
        Some("the fields for some of the IOCs are unmapped in every index searched".into())
    } else if undated.is_err() {
        Some("events without an @timestamp were not checked".into())
    } else {
        None
    }
}

/// Everything the web API says about a hunt's results (see API.md). `finished`
/// is None while the hunt is running.
fn report<W>(
    iocs: &[Ioc],
    results: &Results<W>,
    total: usize,
    tiers: &BTreeMap<String, String>,
    sources: &BTreeSet<String>,
    finished: Option<&Result<u64>>,
) -> Value {
    let problem = match finished {
        Some(undated) => problem(iocs, results, undated),
        None => Some("the hunt is not finished".into()),
    };
    let found: Vec<Value> = iocs
        .iter()
        .zip(&results.found)
        .map(|(ioc, found)| result_record(ioc, found, results, finished.is_some()))
        .collect();

    let mut excluded: BTreeSet<&str> = BTreeSet::new();
    let mut partial: BTreeSet<&str> = BTreeSet::new();
    for gap in &results.gaps {
        let group = if gap.why == Why::Excluded { &mut excluded } else { &mut partial };
        group.insert(original_name(&gap.index));
    }
    let waiting: BTreeSet<&str> = results
        .failed_pieces
        .iter()
        .map(|piece| original_name(&piece.index))
        .collect();
    let mut by_tier: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    for (index, tier) in tiers {
        let counts = by_tier.entry(tier).or_default();
        counts[0] += 1;
        if excluded.contains(index.as_str()) {
            counts[3] += 1;
        } else if partial.contains(index.as_str()) {
            counts[2] += 1;
        } else if results.done.contains(index) && !waiting.contains(index.as_str()) {
            counts[1] += 1;
        }
    }
    let tiers: Vec<Value> = by_tier
        .iter()
        .map(|(tier, [indices, searched, partial, excluded])| json!({
            "tier": tier, "indices": indices, "searched": searched, "partial": partial, "excluded": excluded
        }))
        .collect();
    let unmapped: Vec<Value> = unmapped_counts(results)
        .iter()
        .map(|(fields, indices)| json!({ "fields": fields, "indices": indices }))
        .collect();
    json!({
        "coverage": if problem.is_none() { "complete" } else { "partial" },
        "problem": problem,
        "progress": { "done": results.done.len(), "total": total },
        "results": found,
        "tiers": tiers,
        "no_data_before": results.no_data_before.map(|time| iso(time.timestamp_millis())),
        "not_searched": results.gaps.iter().take(GAPS_REPORTED).map(Gap::record).collect::<Vec<_>>(),
        "not_searched_count": results.gaps.len(),
        "unmapped": unmapped,
        // Who may see the results depends on these
        "sources": sources,
        "undated_events": finished.and_then(|undated| undated.as_ref().ok())
    })
}

fn result_record<W>(ioc: &Ioc, found: &Found, results: &Results<W>, finished: bool) -> Value {
    let verdict = verdict(ioc, found, results, finished);
    let covered = finished && covered(ioc, results);
    let mut record = json!({
        "ioc": ioc.value, "ioc_type": ioc.group.kind.name(),
        "fields": ioc.group.fields, "standard_fields": ioc.group.is_standard(), "comment": ioc.comment,
        "result": verdict.name(), "coverage": if covered { "complete" } else { "partial" },
        "events": found.count, "events_minimum": verdict == Verdict::Match && !covered,
        "events_saved": found.saved
    });
    if verdict == Verdict::Match {
        record["first_match"] = json!(iso(found.first));
        record["last_match"] = json!(iso(found.last));
    }
    record
}

/// How many indices have none of the fields for each group of IOCs
fn unmapped_counts<W>(results: &Results<W>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for (_, groups) in &results.unmapped {
        let labels: BTreeSet<String> = groups.iter().map(Group::label).collect();
        for label in labels {
            *counts.entry(label).or_default() += 1;
        }
    }
    counts
}

fn new_hunt(options: &Options) -> Result<(Scope, Journal)> {
    let path = options.iocs.as_ref().context("no IOC list given")?;
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let end = Utc::now();
    let scope = Scope {
        target: options.target.clone().context("no target given")?,
        start: end - TimeDelta::days(options.days.context("no time range given")?),
        end,
        iocs: ioc::parse_list(&text)?,
        filters: Vec::new(),
        search_message: options.search_message,
        owner: None,
    };
    let journal = Journal::new(&scope);
    Ok((scope, journal))
}

fn open(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.read(true).write(true).open(path).with_context(|| format!("could not open {}", path.display()))
}

/// The IOCs that a search of raw message text leaves out, such as "2 domains
/// with subdomains"
fn not_in_text(iocs: &[Ioc]) -> Option<String> {
    let count = |kind| iocs.iter().filter(|ioc| ioc.group.kind == kind).count();
    let s = |n| if n == 1 { "" } else { "s" };
    let (domains, ranges) = (count(Kind::Subdomains), count(Kind::Cidr));
    let mut parts = Vec::new();
    if domains > 0 {
        parts.push(format!("{domains} domain{} with subdomains", s(domains)));
    }
    if ranges > 0 {
        parts.push(format!("{ranges} IP range{}", s(ranges)));
    }
    (!parts.is_empty()).then(|| parts.join(" and "))
}

/// Retention may have deleted the start of the range. Say so, because a hunt
/// can't find anything there.
fn print_data_start(rows: &[Row], start: DateTime<Utc>) {
    if rows.is_empty() {
        println!("\nNO DATA in this range: the hunt cannot say anything about it.");
    } else if let Some(first) = no_data_before(rows, start) {
        println!(
            "\nNO DATA before {}: the hunt cannot say anything about {} to then.",
            plan::show(first),
            plan::show(start)
        );
    }
}

/// When the data starts, if that is well after the start of the range
pub fn no_data_before(rows: &[Row], start: DateTime<Utc>) -> Option<DateTime<Utc>> {
    rows.iter().map(|row| row.first).min().filter(|first| *first - start > TimeDelta::days(1))
}

/// Some tiers are slow and heavy to search, so the hunter chooses. False means
/// exclude them.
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
    ensure!(stdin.is_terminal(), "add --yes to search them, or --no to exclude them");
    print!("Search them too? If not, they are reported as excluded. [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    stdin.lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Work an earlier run finished in indices it did not
type Earlier = HashMap<(String, usize), Searched>;

impl<W> Results<W> {
    /// Start from what an earlier run found.
    fn new(scope: &Scope, journal: Journal, out: W) -> (Self, Earlier) {
        let Journal { done: finished, searched: earlier, found, .. } = journal;
        let mut searched = BTreeSet::new();
        let mut unmapped = Vec::new();
        let mut done = BTreeSet::new();
        for (index, absent) in finished {
            searched.extend(scope.iocs.iter().map(|ioc| &ioc.group).filter(|group| !absent.contains(group)).cloned());
            done.insert(index.clone());
            if !absent.is_empty() {
                unmapped.push((index, absent));
            }
        }
        let results = Self {
            found,
            gaps: Vec::new(),
            searched,
            unmapped,
            failed_rows: Vec::new(),
            failed_pieces: Vec::new(),
            late_events: String::new(),
            no_data_before: None,
            out,
            done,
        };
        (results, earlier)
    }
}

impl Gap {
    fn record(&self) -> Value {
        json!({
            "index": self.index, "reason": self.why.name(), "detail": self.detail,
            "ioc_types": type_names(&self.groups),
            "from": iso(self.slice.from), "to": iso(self.slice.to)
        })
    }
}

impl<'a, W: Write> Hunt<'a, W> {
    fn new(elastic: &'a Elastic, limits: &Limits, scope: &'a Scope, journal: Journal, out: W) -> Self {
        let (results, earlier) = Results::new(scope, journal, out);
        Self {
            elastic,
            target: &scope.target,
            iocs: &scope.iocs,
            filters: &scope.filters,
            search_message: scope.search_message,
            earlier,
            timeout: limits.timeout,
            parallel: limits.parallel,
            total: 0,
            tiers: BTreeMap::new(),
            sources: BTreeSet::new(),
            progress: None,
            results: Mutex::new(results),
        }
    }

    /// Share a report of the results so far.
    fn publish(&self, results: &Results<W>) {
        if let Some(progress) = &self.progress {
            let report = report(self.iocs, results, self.total, &self.tiers, &self.sources, None);
            *progress.lock().expect("a report panicked") = report;
        }
    }

    async fn search_all(&self, rows: Vec<Row>) -> Result<()> {
        stream::iter(rows)
            .map(|row| async move { self.search_index(&row, false).await })
            .buffer_unordered(self.parallel)
            .try_collect::<Vec<()>>()
            .await?;
        Ok(())
    }

    /// Give everything that failed one more try. What fails again is a gap.
    async fn retry_failed(&self) -> Result<()> {
        let (rows, pieces) = {
            let mut results = self.results.lock().expect("a search panicked");
            (std::mem::take(&mut results.failed_rows), std::mem::take(&mut results.failed_pieces))
        };
        if rows.is_empty() && pieces.is_empty() {
            return Ok(());
        }
        eprintln!("Trying again: {} indices and {} smaller pieces", rows.len(), pieces.len());
        self.elastic.down.store(false, Ordering::Relaxed);
        for row in rows {
            self.search_index(&row, true).await?;
        }
        for piece in pieces {
            self.search_pieces(vec![piece], true).await?;
        }
        Ok(())
    }

    /// Record indices the hunter chose not to search.
    fn exclude(&self, rows: &[Row]) {
        for row in rows {
            self.add_gap(&row.name, self.groups(), whole(row), Why::Excluded, format!("{} tier", row.actual));
        }
    }

    fn groups(&self) -> Vec<Group> {
        groups_of(self.iocs)
    }

    /// Look for matches that have no @timestamp, then save the list of gaps.
    async fn finish(self, check_undated: &BTreeSet<String>) -> Result<(Results<W>, Result<u64>)> {
        self.retry_failed().await?;
        let undated = self.count_undated(check_undated).await;
        let mut results = self.results.into_inner().expect("a search panicked");
        write!(results.out, "{}", results.late_events)?;
        for gap in &results.gaps {
            let mut record = gap.record();
            record["type"] = json!("not_searched");
            writeln!(results.out, "{record}")?;
        }
        for (index, groups) in &results.unmapped {
            let names: Vec<_> = groups.iter().map(Group::name).collect();
            let record = json!({ "type": "unmapped", "index": index, "ioc_types": names });
            writeln!(results.out, "{record}")?;
        }
        for (ioc, found) in self.iocs.iter().zip(&results.found) {
            let mut record = result_record(ioc, found, &results, true);
            record["type"] = json!("result");
            writeln!(results.out, "{record}")?;
        }
        let report = report(self.iocs, &results, self.total, &self.tiers, &self.sources, Some(&undated));
        writeln!(results.out, "{}", json!({ "type": "report", "report": report }))?;
        results.out.flush()?;
        Ok((results, undated))
    }

    /// Search one index for every IOC. Problems become gaps; only a failure to
    /// save results stops the hunt.
    async fn search_index(&self, row: &Row, last_try: bool) -> Result<()> {
        let whole = whole(row);
        let mut index = row.name.clone();

        let mut caps = self.field_caps(&index).await;
        if caps.as_ref().is_err_and(is_missing)
            && let Ok(name) = self.find_renamed(&index).await
        {
            index = name;
            caps = self.field_caps(&index).await;
        }
        if caps.is_err() && !last_try {
            self.results.lock().expect("a search panicked").failed_rows.push(row.clone());
            return Ok(());
        }
        let groups = self.groups();
        let mut fields = BTreeMap::new();
        let mut absent = Vec::new();
        let mut finished = true;
        for group in &groups {
            let (usable, problem) = match &caps {
                Ok(caps) => usable_fields(caps, group, self.search_message),
                Err(e) => (Vec::new(), Some((Why::from(e), format!("could not read its fields: {e:#}")))),
            };
            if let Some((why, detail)) = problem {
                self.add_gap(&index, vec![group.clone()], whole, why, detail);
                finished = false;
            } else if usable.is_empty() {
                absent.push(group.clone());
            }
            if !usable.is_empty() {
                fields.insert(group, usable);
            }
        }

        {
            let mut results = self.results.lock().expect("a search panicked");
            results.searched.extend(fields.keys().map(|&group| group.clone()));
            if !absent.is_empty() {
                results.unmapped.push((index.clone(), absent.clone()));
            }
        }

        let original = original_name(&index);
        let mut pieces = Vec::new();
        for (number, iocs) in self.iocs.chunks(BATCH).enumerate() {
            let earlier = self.earlier.get(&(original.to_string(), number));
            // Pair each IOC's position in the list with its query for this index.
            // Fields added since an earlier run only hold events newer than the hunt.
            let batch: Vec<(usize, Value)> = iocs
                .iter()
                .enumerate()
                .filter(|(_, ioc)| earlier.is_none_or(|earlier| earlier.groups.contains(&ioc.group)))
                .filter_map(|(i, ioc)| {
                    fields.get(&ioc.group).map(|fields| (number * BATCH + i, ioc.query(fields)))
                })
                .collect();
            if batch.is_empty() {
                continue;
            }
            let batch = Arc::new(batch);
            let parts = earlier.map_or(vec![(whole, None)], |earlier| earlier.remaining(whole, row.shards));
            pieces.extend(parts.into_iter().map(|(slice, shard)| Piece {
                index: index.clone(),
                shards: row.shards,
                shard,
                slice,
                batch_number: number,
                batch: batch.clone(),
            }));
        }
        finished &= self.search_pieces(pieces, last_try).await?;

        let mut results = self.results.lock().expect("a search panicked");
        if finished {
            let absent: Vec<_> = absent.iter().map(Group::name).collect();
            let record = json!({ "type": "index_done", "index": original, "unmapped": absent });
            writeln!(results.out, "{record}").context("could not save results")?;
        }
        results.done.insert(original.to_string());
        eprintln!("[{}/{}] {index}", results.done.len(), self.total);
        self.publish(&results);
        Ok(())
    }

    /// Work through pieces, cutting up the ones that fail. On the last try, what
    /// still fails is a gap. Before that, it is put aside for the last try.
    /// Returns true if everything was searched.
    async fn search_pieces(&self, pieces: Vec<Piece>, last_try: bool) -> Result<bool> {
        let mut finished = true;
        let mut renames = 0;
        let mut queue: Vec<(Piece, u32)> = pieces.into_iter().map(|piece| (piece, 0)).collect();
        while let Some((mut piece, tries)) = queue.pop() {
            let error = match self.search_piece(&piece).await {
                Ok(matches) => {
                    self.save(&piece, matches, true)?;
                    continue;
                }
                Err(error) => error,
            };
            let Piece { index, slice, .. } = &piece;
            let failed = error.downcast_ref::<ShardsFailed>();
            let shards_left = piece.shard.is_none() && piece.shards > 1;

            if is_timeout(&error)
                && let Some((older, newer)) = halve(*slice)
            {
                eprintln!("{index}: timed out, cutting {} to {} in half", show(slice.from), show(slice.to));
                queue.push((Piece { slice: newer, ..piece.clone() }, 0));
                queue.push((Piece { slice: older, ..piece }, 0)); // popped first
            } else if (is_timeout(&error) || failed.is_some()) && shards_left {
                // The reply doesn't reliably say which shards worked, so ask each one
                eprintln!("{index}: {error:#}, asking each shard");
                let shards = 0..piece.shards;
                queue.extend(shards.map(|n| (Piece { shard: Some(n), ..piece.clone() }, 0)));
            } else if failed.is_some_and(|failed| !failed.permanent)
                && self.elastic.wait(tries, &error).await
            {
                queue.push((piece, tries + 1));
            } else if is_missing(&error)
                && renames < MAX_RENAMES
                && let Ok(name) = self.find_renamed(index).await
            {
                renames += 1;
                piece.index = name;
                queue.push((piece, 0));
            } else if last_try {
                finished = false;
                if is_timeout(&error) {
                    self.salvage(&piece).await?;
                }
                let groups = groups_of(piece.batch.iter().map(|(i, _)| &self.iocs[*i]));
                let detail = match piece.shard {
                    Some(shard) => format!("shard {shard}: {error:#}"),
                    None => format!("{error:#}"),
                };
                self.add_gap(index, groups, *slice, Why::from(&error), detail);
            } else {
                finished = false;
                self.results.lock().expect("a search panicked").failed_pieces.push(piece);
            }
        }
        Ok(finished)
    }

    /// Search one piece. All of it succeeds, or none of it counts.
    async fn search_piece(&self, piece: &Piece) -> Result<Vec<Match>> {
        let Piece { slice, batch, .. } = piece;
        let range = in_scope(*slice, self.filters);
        let filter = any_ioc(&range, batch);

        // Most slices have no hits, so ask the cheapest question first
        let reply = self
            .search(&piece.index, piece.shard, json!({ "size": 0, "track_total_hits": true, "query": filter }))
            .await?;
        let total = reply["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
        if total == 0 {
            return Ok(Vec::new());
        }

        // Something matched: find out which IOCs, and when
        let reply = self.search(&piece.index, piece.shard, count_each(&filter, batch)).await?;
        let buckets = &reply["aggregations"]["iocs"]["buckets"];
        let mut matches = Vec::new();
        for (i, query) in batch.iter() {
            let bucket = &buckets[i.to_string()];
            let count = bucket["doc_count"].as_u64().context("no count for an IOC")?;
            if count == 0 {
                continue;
            }
            let wanted = count.min(self.room(*i));
            matches.push(Match {
                ioc: *i,
                count,
                first: millis(&bucket["first"])?,
                last: millis(&bucket["last"])?,
                events: self.fetch_events(piece, &range, query, wanted).await?,
            });
        }
        let counted: u64 = matches.iter().map(|found| found.count).sum();
        ensure!(counted >= total, "{total} events matched but only {counted} are accounted for");
        Ok(matches)
    }

    async fn fetch_events(&self, piece: &Piece, range: &[Value], query: &Value, wanted: u64) -> Result<Vec<Value>> {
        if wanted == 0 {
            return Ok(Vec::new());
        }
        let body = events_of(range, query, wanted);
        let reply = self.search(&piece.index, piece.shard, body).await?;
        let hits = reply["hits"]["hits"].as_array().context("no hits in search reply")?;
        ensure!(hits.len() as u64 >= wanted, "only {} of {wanted} events came back", hits.len());
        Ok(hits.clone())
    }

    async fn search(&self, index: &str, shard: Option<usize>, body: Value) -> Result<Value> {
        search::complete(self.elastic, index, shard, body, self.timeout).await
    }

    /// How many more events may be saved for this IOC
    fn room(&self, ioc: usize) -> u64 {
        MAX_SAVED.saturating_sub(self.results.lock().expect("a search panicked").found[ioc].saved)
    }

    /// A search that times out may still have seen matches. Save those, because
    /// a hunter wants to know. The piece stays a gap, so counts are minimums.
    async fn salvage(&self, piece: &Piece) -> Result<()> {
        let range = in_scope(piece.slice, self.filters);
        let mut body = count_each(&any_ioc(&range, &piece.batch), &piece.batch);
        body["timeout"] = json!(format!("{}s", self.timeout));
        let Ok(reply) = self.elastic.search(&piece.index, piece.shard, &body).await else {
            return Ok(());
        };
        let mut matches = Vec::new();
        for (i, query) in piece.batch.iter() {
            let bucket = &reply["aggregations"]["iocs"]["buckets"][i.to_string()];
            let (Some(count), Ok(first), Ok(last)) =
                (bucket["doc_count"].as_u64(), millis(&bucket["first"]), millis(&bucket["last"]))
            else {
                continue; // no matches seen for this IOC
            };
            let mut body = events_of(&range, query, count.min(self.room(*i)));
            body["timeout"] = json!(format!("{}s", self.timeout));
            let events = match self.elastic.search(&piece.index, piece.shard, &body).await {
                Ok(reply) => reply["hits"]["hits"].as_array().cloned().unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            matches.push(Match { ioc: *i, count, first, last, events });
        }
        self.save(piece, matches, false)
    }

    /// Add a piece's matches to the results. If the piece is finished, its
    /// events and the record that says so are written in one go.
    fn save(&self, piece: &Piece, matches: Vec<Match>, finished: bool) -> Result<()> {
        let mut results = self.results.lock().expect("a search panicked");
        let mut events = String::new();
        let mut summary = Vec::new();
        for new in matches {
            let ioc = &self.iocs[new.ioc];
            let found = &mut results.found[new.ioc];
            // Another search may have saved events since this one started
            let room = MAX_SAVED.saturating_sub(found.saved) as usize;
            let mut saved = 0;
            for hit in new.events.iter().take(room) {
                let record = json!({
                    "type": "event", "ioc": ioc.value, "ioc_type": ioc.group.kind.name(),
                    "index": hit["_index"], "id": hit["_id"], "event": hit["_source"]
                });
                events.push_str(&format!("{record}\n"));
                saved += 1;
            }
            found.add(&Found { count: new.count, first: new.first, last: new.last, saved });
            summary.push(json!({
                "ioc": new.ioc, "events": new.count, "events_saved": saved,
                "first_match": iso(new.first), "last_match": iso(new.last)
            }));
        }
        if !finished {
            results.late_events.push_str(&events);
            return Ok(());
        }
        let summary_is_empty = summary.is_empty();
        let groups = groups_of(piece.batch.iter().map(|(i, _)| &self.iocs[*i]));
        let record = json!({
            "type": "searched", "index": original_name(&piece.index), "batch": piece.batch_number,
            "ioc_types": groups.iter().map(Group::name).collect::<Vec<_>>(), "shard": piece.shard,
            "from": iso(piece.slice.from), "to": iso(piece.slice.to), "matches": summary
        });
        events.push_str(&format!("{record}\n"));
        results.out.write_all(events.as_bytes()).context("could not save results")?;
        if !summary_is_empty {
            self.publish(&results);
        }
        Ok(())
    }

    fn add_gap(&self, index: &str, groups: Vec<Group>, slice: Slice, why: Why, detail: String) {
        let gaps = &mut self.results.lock().expect("a search panicked").gaps;
        // Join neighbouring slices that failed for the same reason
        if let Some(last) = gaps.last_mut()
            && (last.index.as_str(), &last.groups, last.why, &last.detail) == (index, &groups, why, &detail)
            && last.slice.to == slice.from
        {
            last.slice.to = slice.to;
            return;
        }
        gaps.push(Gap { index: index.to_string(), groups, slice, why, detail });
    }

    async fn field_caps(&self, index: &str) -> Result<Value> {
        let mut fields: Vec<&str> =
            self.iocs.iter().flat_map(|ioc| &ioc.group.fields).map(String::as_str).collect();
        fields.push("message");
        fields.sort();
        fields.dedup();
        self.elastic.get(&format!("{index}/_field_caps?fields={}", fields.join(","))).await
    }

    /// ILM adds a prefix when an index becomes cold or frozen. Find the index
    /// in the target that holds the same data under its new name.
    async fn find_renamed(&self, old: &str) -> Result<String> {
        plan::list(self.elastic, self.target)
            .await?
            .keys()
            .find(|name| name.as_str() != old && original_name(name) == original_name(old))
            .cloned()
            .with_context(|| format!("{old} is gone"))
    }

    /// Count matches that no date range can cover, because they have no date.
    /// `planned` holds the names of the indices to check.
    async fn count_undated(&self, planned: &BTreeSet<String>) -> Result<u64> {
        // The hunt may have taken hours, so look up what the indices are called now
        let wanted: BTreeSet<&str> = planned.iter().map(|name| original_name(name)).collect();
        let listed = plan::list(self.elastic, self.target).await?;
        let names: Vec<String> =
            listed.keys().filter(|name| wanted.contains(original_name(name))).cloned().collect();
        let current: BTreeSet<&str> = names.iter().map(|name| original_name(name)).collect();
        ensure!(current == wanted, "{} indices are gone", wanted.difference(&current).count());

        let mut total = 0;
        for batch in self.iocs.chunks(BATCH) {
            let any: Vec<Value> = batch
                .iter()
                .map(|ioc| {
                    let mut fields: Vec<&str> = ioc.group.fields.iter().map(String::as_str).collect();
                    if self.search_message && ioc.group.kind.in_text() {
                        fields.push("message");
                    }
                    ioc.query(&fields)
                })
                .collect();
            let mut filter: Vec<Value> = self.filters.iter().map(Filter::query).collect();
            filter.push(json!({ "bool": { "should": any, "minimum_should_match": 1 } }));
            let body = json!({
                "size": 0, "track_total_hits": true,
                "query": { "bool": {
                    "must_not": { "exists": { "field": "@timestamp" } }, "filter": filter
                }}
            });
            let mut queue = search::groups(names.clone());
            while let Some(mut group) = queue.pop() {
                match self.search(&group.join(","), None, body.clone()).await {
                    Ok(reply) => {
                        total += reply["hits"]["total"]["value"]
                            .as_u64()
                            .context("no total in search reply")?;
                    }
                    Err(error) if is_timeout(&error) && group.len() > 1 => {
                        queue.push(group.split_off(group.len() / 2));
                        queue.push(group);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(total)
    }
}

fn range(slice: Slice) -> Value {
    json!({ "range": { "@timestamp": {
        "gte": slice.from, "lt": slice.to, "format": "epoch_millis"
    }}})
}

/// Events in this slice of time that pass the hunt's filters
fn in_scope(slice: Slice, filters: &[Filter]) -> Vec<Value> {
    std::iter::once(range(slice)).chain(filters.iter().map(Filter::query)).collect()
}

fn all_of(scope: &[Value], query: Value) -> Value {
    json!({ "bool": { "filter": ([scope, &[query]].concat()) } })
}

fn any_ioc(range: &[Value], batch: &[(usize, Value)]) -> Value {
    let any: Vec<&Value> = batch.iter().map(|(_, query)| query).collect();
    all_of(range, json!({ "bool": { "should": any, "minimum_should_match": 1 } }))
}

/// Everything a hunt looks for as a single search, to run in Kibana or to check
/// what lauger does. A hunt runs it in pieces, with the fields each index has.
pub fn whole_query(scope: &Scope) -> Value {
    let batch: Vec<(usize, Value)> = scope
        .iocs
        .iter()
        .map(|ioc| {
            let mut fields: Vec<&str> = ioc.group.fields.iter().map(String::as_str).collect();
            if scope.search_message && ioc.group.kind.in_text() {
                fields.push("message");
            }
            ioc.query(&fields)
        })
        .enumerate()
        .collect();
    let slice = Slice { from: scope.start.timestamp_millis(), to: scope.end.timestamp_millis() };
    json!({
        "size": 100, "track_total_hits": true, "sort": [{ "@timestamp": "desc" }],
        "query": any_ioc(&in_scope(slice, &scope.filters), &batch)
    })
}

/// Count each IOC's matches, with the first and last time.
fn count_each(filter: &Value, batch: &[(usize, Value)]) -> Value {
    let filters: Value = batch.iter().map(|(i, query)| (i.to_string(), query.clone())).collect();
    json!({
        "size": 0, "query": filter,
        "aggs": { "iocs": {
            "filters": { "filters": filters },
            "aggs": {
                "first": { "min": { "field": "@timestamp" } },
                "last":  { "max": { "field": "@timestamp" } }
            }
        }}
    })
}

fn events_of(range: &[Value], query: &Value, size: u64) -> Value {
    json!({
        "size": size, "sort": [{ "@timestamp": "asc" }],
        "query": all_of(range, query.clone())
    })
}

/// Which of a group's fields this index can search, and what is wrong if it
/// can't search all of the ones it has. Having none of them is not a problem.
fn usable_fields<'a>(caps: &Value, group: &'a Group, search_message: bool) -> (Vec<&'a str>, Option<(Why, String)>) {
    let kind = group.kind;
    let mut wanted: Vec<(&str, &[&str])> = Vec::new();
    let kind_type = [kind.field_type()];
    for field in &group.fields {
        wanted.push((field, &kind_type));
    }
    if search_message && kind.in_text() {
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
        .then(|| (Why::NotSearchable, format!("{} (not indexed, or an unexpected type)", broken.join(", "))));
    (usable, problem)
}

/// The time this index covers. The plan's times are whole milliseconds, so
/// adding one keeps the last event.
fn whole(row: &Row) -> Slice {
    Slice { from: row.first.timestamp_millis(), to: row.last.timestamp_millis() + 1 }
}

pub fn original_name(index: &str) -> &str {
    let index = index.strip_prefix("partial-").unwrap_or(index);
    index.strip_prefix("restored-").unwrap_or(index)
}

fn is_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpError>().is_some_and(|e| e.status == 404)
}

fn show(millis: i64) -> String {
    DateTime::from_timestamp_millis(millis).map_or("?".into(), plan::show)
}

fn groups_of<'a>(iocs: impl IntoIterator<Item = &'a Ioc>) -> Vec<Group> {
    let groups: BTreeSet<&Group> = iocs.into_iter().map(|ioc| &ioc.group).collect();
    groups.into_iter().cloned().collect()
}

fn type_names(groups: &[Group]) -> Vec<&'static str> {
    let mut names: Vec<_> = groups.iter().map(|group| group.kind.name()).collect();
    names.dedup(); // groups are sorted by kind
    names
}

/// Was everything in scope searched for this IOC?
fn covered<W>(ioc: &Ioc, results: &Results<W>) -> bool {
    results.searched.contains(&ioc.group)
        && !results.gaps.iter().any(|gap| gap.groups.contains(&ioc.group))
}

/// Until the hunt is finished, there is always more to search.
fn verdict<W>(ioc: &Ioc, found: &Found, results: &Results<W>, finished: bool) -> Verdict {
    if found.count > 0 {
        Verdict::Match
    } else if !finished || !covered(ioc, results) {
        Verdict::Partial
    } else {
        Verdict::NoMatch
    }
}

fn print<W>(iocs: &[Ioc], results: &Results<W>, finished: bool) {
    println!("\n{:<10} {:>10}  {:<17}  {:<17}  IOC", "RESULT", "EVENTS", "FIRST MATCH", "LAST MATCH");
    for (ioc, found) in iocs.iter().zip(&results.found) {
        let verdict = verdict(ioc, found, results, finished);
        let (first, last) = match verdict {
            Verdict::Match => (show(found.first), show(found.last)),
            _ => Default::default(),
        };
        let capped = if found.count > found.saved {
            format!("  (capped: saved {} of {})", found.saved, found.count)
        } else {
            String::new()
        };
        let mut count = found.count.to_string();
        if verdict == Verdict::Match && !covered(ioc, results) {
            count.push('+');
        }
        let fields =
            if ioc.group.is_standard() { String::new() } else { format!("  (only in {})", ioc.group.fields.join(", ")) };
        println!("{:<10} {count:>10}  {first:<17}  {last:<17}  {}{fields}{capped}", verdict.name(), ioc.value);
    }
    if !finished {
        return;
    }
    let covered = results.gaps.is_empty() && iocs.iter().all(|ioc| results.searched.contains(&ioc.group));
    println!("\nCoverage: {}", if covered { "complete" } else { "partial" });
    for (label, count) in unmapped_counts(results) {
        println!("  {label} fields are unmapped in {count} of {} indices.", results.done.len());
    }
    if results.gaps.is_empty() {
        return;
    }
    println!("\nNot searched (a count with a + is a minimum)");
    for gap in results.gaps.iter().take(GAPS_SHOWN) {
        let kinds = type_names(&gap.groups);
        println!(
            "  {}: {}, {} to {}, for {} ({})",
            gap.why.name(), gap.index, show(gap.slice.from), show(gap.slice.to), kinds.join("/"), gap.detail
        );
    }
    if results.gaps.len() > GAPS_SHOWN {
        println!("  ... and {} more, listed in the results file", results.gaps.len() - GAPS_SHOWN);
    }
}

fn print_undated(undated: &Result<u64>) {
    match undated {
        Ok(0) => {}
        Ok(count) => println!(
            "\nWARNING: {count} matching events have no @timestamp, so they are not in the results above."
        ),
        Err(error) => println!("\nWARNING: events without an @timestamp were not checked: {error:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::fake;
    use crate::ioc::Kind;

    const HOUR: i64 = 3_600_000;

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
        let scope = scope(&iocs);
        let hunt = Hunt::new(elastic, &options.limits, &scope, journal(&scope), Vec::new());
        hunt.search_all(vec![row("day")]).await.unwrap();
        let (results, undated) = hunt.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        let verdicts =
            iocs.iter().zip(&results.found).map(|(ioc, found)| verdict(ioc, found, &results, true)).collect();
        (verdicts, results, undated)
    }

    fn scope(iocs: &[Ioc]) -> Scope {
        Scope {
            target: "logs".into(),
            start: DateTime::from_timestamp_millis(0).unwrap(),
            end: DateTime::from_timestamp_millis(4 * HOUR).unwrap(),
            iocs: iocs.to_vec(),
            filters: Vec::new(),
            search_message: false,
            owner: None,
        }
    }

    fn journal(scope: &Scope) -> Journal {
        Journal::new(scope)
    }

    fn options() -> Options {
        Options {
            resume: None,
            target: None,
            iocs: None,
            days: None,
            out: None,
            limits: Limits { parallel: 2, timeout: 60 },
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
            (200, if path.contains("_settings") {
                json!({ "day": {} })
            } else if path.contains("_field_caps") {
                ip_caps()
            } else {
                search_reply(body, HOUR)
            })
        })
        .await;
        let (verdicts, results, undated) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Match, Verdict::NoMatch]);
        assert_eq!(results.found[0], Found { count: 1, first: HOUR, last: HOUR, saved: 1 });
        assert_eq!(String::from_utf8(results.out).unwrap().lines().count(), 6); // event, searched, index done, two results, report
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
        assert_eq!(verdicts, [Verdict::Match, Verdict::NoMatch]);
        assert_eq!(results.found[0].count, 1); // not counted again after a cut
        assert!(results.gaps.is_empty());
    }

    #[tokio::test]
    async fn data_that_never_finishes_is_partial_not_no_match() {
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
        assert_eq!(verdicts, [Verdict::Partial, Verdict::Partial]);
        assert_eq!(results.gaps.len(), 1); // neighbouring slices are joined
        assert_eq!(results.gaps[0].why, Why::TimedOut);
        assert_eq!(results.gaps[0].slice, Slice { from: HOUR, to: 2 * HOUR });
        assert!(String::from_utf8(results.out).unwrap().contains("not_searched"));
    }

    #[tokio::test]
    async fn failed_shards_are_partial() {
        let elastic = fake(|path, body| {
            if path.contains("_settings") {
                return (200, json!({ "day": {} }));
            }
            let mut reply = search_reply(body, -1);
            reply["_shards"] = json!({ "total": 2, "successful": 1, "failed": 1 });
            (200, if path.contains("_field_caps") { ip_caps() } else { reply })
        })
        .await;
        let (verdicts, _, undated) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Partial, Verdict::Partial]);
        assert!(undated.is_err());
    }

    /// Which shard a request is for
    fn shard(path: &str) -> Option<&str> {
        path.split_once("_shards:").map(|(_, shard)| shard)
    }

    async fn hunt_three_shards(elastic: &Elastic) -> (Vec<Ioc>, Results<Vec<u8>>) {
        let iocs = ioc::parse_list(TWO_IPS).unwrap();
        let options = options();
        let scope = scope(&iocs);
        let hunt = Hunt::new(elastic, &options.limits, &scope, journal(&scope), Vec::new());
        hunt.search_all(vec![Row { shards: 3, ..row("day") }]).await.unwrap();
        let (results, _) = hunt.finish(&BTreeSet::new()).await.unwrap();
        (iocs, results)
    }

    #[tokio::test]
    async fn matches_from_working_shards_are_kept() {
        // Shard 1 holds the match, and shard 2 never works
        let elastic = fake(|path, body| {
            if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, if shard(path) == Some("1") { HOUR } else { -1 });
            if matches!(shard(path), None | Some("2")) {
                reply["_shards"] = json!({ "total": 3, "successful": 2, "failed": 1 });
            }
            (200, reply)
        })
        .await;
        let (iocs, results) = hunt_three_shards(&elastic).await;
        assert_eq!(results.found[0].count, 1);
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::Match);
        assert!(!covered(&iocs[0], &results));
        assert_eq!(verdict(&iocs[1], &results.found[1], &results, true), Verdict::Partial);
        assert_eq!(results.gaps.len(), 1);
        assert!(results.gaps[0].detail.starts_with("shard 2"));
    }

    #[tokio::test]
    async fn shards_that_recover_leave_no_gap() {
        let calls = std::sync::atomic::AtomicU32::new(0);
        let elastic = fake(move |path, body| {
            if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, if shard(path) == Some("1") { HOUR } else { -1 });
            let broken = match shard(path) {
                None => true,
                // Longer than the waits last, so only the last try at the end works
                Some("1") => calls.fetch_add(1, Ordering::Relaxed) < 8,
                _ => false,
            };
            if broken {
                reply["_shards"] = json!({ "total": 3, "successful": 2, "failed": 1 });
            }
            (200, reply)
        })
        .await;
        let (iocs, results) = hunt_three_shards(&elastic).await;
        assert!(results.gaps.is_empty());
        assert_eq!(results.found[0].count, 1);
        assert_eq!(verdict(&iocs[1], &results.found[1], &results, true), Verdict::NoMatch);
    }

    #[tokio::test]
    async fn matches_seen_before_a_timeout_are_shown() {
        let elastic = fake(|path, body| {
            if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, HOUR);
            reply["timed_out"] = reply["hits"]["total"]["value"].as_u64().map(|n| n > 0).into();
            (200, reply)
        })
        .await;
        let iocs = ioc::parse_list(TWO_IPS).unwrap();
        let (verdicts, results, _) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Match, Verdict::Partial]);
        assert_eq!((results.found[0].count, results.found[0].saved), (1, 1));
        assert!(!covered(&iocs[0], &results));
        assert_eq!(results.gaps.len(), 1);
    }

    #[tokio::test]
    async fn a_resumed_hunt_searches_only_what_is_missing() {
        // The first run can't read shard 2. The second run can, and it sees the
        // index under its frozen name.
        let first = fake(|path, body| {
            if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, if shard(path) == Some("1") { HOUR } else { -1 });
            if matches!(shard(path), None | Some("2")) {
                reply["_shards"] = json!({ "total": 3, "successful": 2, "failed": 1 });
            }
            (200, reply)
        })
        .await;
        let (_, results) = hunt_three_shards(&first).await;
        let mut file = format!("{}\n", scope(&ioc::parse_list(TWO_IPS).unwrap()).record()).into_bytes();
        file.extend(&results.out);
        let (scope, journal) = journal::read(file.as_slice()).unwrap();
        file.truncate(journal.length as usize);

        let second = fake(|path, body| {
            let field_caps = path.contains("_field_caps");
            assert!(field_caps || shard(path) == Some("2"), "{path} was already searched");
            (200, if field_caps { ip_caps() } else { search_reply(body, 2 * HOUR) })
        })
        .await;
        let options = options();
        let hunt = Hunt::new(&second, &options.limits, &scope, journal, file);
        hunt.search_all(vec![Row { shards: 3, ..row("partial-day") }]).await.unwrap();
        let (results, _) = hunt.finish(&BTreeSet::new()).await.unwrap();
        assert!(results.gaps.is_empty());
        assert_eq!(results.found[0], Found { count: 2, first: HOUR, last: 2 * HOUR, saved: 2 });
        let (_, journal) = journal::read(results.out.as_slice()).unwrap();
        assert!(journal.done.contains_key("day"));
        assert_eq!(String::from_utf8(results.out).unwrap().matches("\"type\":\"event\"").count(), 2);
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
        assert_eq!(verdicts, [Verdict::Match, Verdict::NoMatch]);
        assert!(results.gaps.is_empty());
    }

    #[tokio::test]
    async fn deleted_indices_are_partial() {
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
        let (verdicts, _, undated) = hunt(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Partial, Verdict::Partial]);
        assert!(undated.is_err());
    }

    #[test]
    fn iocs_left_out_of_message_text_are_named() {
        let left_out = |list| not_in_text(&ioc::parse_list(list).unwrap());
        assert_eq!(left_out("198.51.100.1\nbad.example,domain+exact"), None);
        assert_eq!(
            left_out("bad.example\nworse.example\n198.51.100.0/24").unwrap(),
            "2 domains with subdomains and 1 IP range"
        );
    }

    #[tokio::test]
    async fn a_kind_no_index_has_a_field_for_is_partial() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, -1) })
        })
        .await;
        let (verdicts, _, _) = hunt(&elastic, "198.51.100.1\nbad.example").await;
        assert_eq!(verdicts, [Verdict::NoMatch, Verdict::Partial]);
    }

    #[tokio::test]
    async fn one_index_with_the_field_is_enough_for_no_match() {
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
        let scope = scope(&iocs);
        let hunt = Hunt::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        hunt.search_all(vec![row("day"), row("dns")]).await.unwrap();
        let (results, _) = hunt.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::NoMatch);
        assert_eq!(results.unmapped, [("day".to_string(), vec![Group::standard(Kind::Subdomains)])]);
    }

    #[tokio::test]
    async fn narrowed_fields_are_covered_on_their_own() {
        // Only destination.ip is mapped, so the second IOC was never searched for
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, -1) })
        })
        .await;
        let mut iocs = ioc::parse_list(TWO_IPS).unwrap();
        iocs[1].group.fields = vec!["source.ip".into()];
        let options = options();
        let scope = scope(&iocs);
        let hunt = Hunt::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        hunt.search_all(vec![row("day")]).await.unwrap();
        let (results, _) = hunt.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::NoMatch);
        assert_eq!(verdict(&iocs[1], &results.found[1], &results, true), Verdict::Partial);
    }

    #[test]
    fn filters_are_in_every_search() {
        let filter = Filter { field: "host.name".into(), operator: crate::filter::Operator::Exists, values: Vec::new() };
        let mut scope = scope(&ioc::parse_list(TWO_IPS).unwrap());
        scope.filters = vec![filter.clone()];
        let slice = Slice { from: 0, to: 1 };
        let used = in_scope(slice, &scope.filters);
        for query in [any_ioc(&used, &[]), events_of(&used, &json!({}), 1)["query"].clone(), whole_query(&scope)["query"].clone()] {
            assert_eq!(query["bool"]["filter"][1], filter.query());
        }
    }

    #[tokio::test]
    async fn added_fields_must_exist() {
        let elastic = fake(|_, _| (200, ip_caps())).await;
        let mut iocs = ioc::parse_list(TWO_IPS).unwrap();
        for (field, exists) in [("destination.ip", true), ("custom.ip", false)] {
            iocs[0].group.fields = vec![field.into()];
            assert_eq!(check_added_fields(&elastic, &scope(&iocs)).await.is_ok(), exists);
        }
    }

    #[test]
    fn unusable_fields_are_reported() {
        let caps = json!({ "fields": {
            "source.ip": { "ip": { "searchable": true } },
            "destination.ip": { "keyword": { "searchable": true } },
            "url.domain": { "keyword": { "searchable": false } },
            "message": { "text": { "searchable": true } }
        }});
        let ip = Group::standard(Kind::Ip);
        let (usable, problem) = usable_fields(&caps, &ip, false);
        assert_eq!(usable, ["source.ip"]);
        assert!(problem.unwrap().1.contains("destination.ip"));
        assert!(usable_fields(&caps, &Group::standard(Kind::Domain), false).0.is_empty());
        // Raw text is only searched when asked for, and never for IP ranges
        assert_eq!(usable_fields(&caps, &Group::standard(Kind::Ip), true).0, ["source.ip", "message"]);
        assert_eq!(usable_fields(&caps, &Group::standard(Kind::Cidr), true).0, ["source.ip"]);
        assert!(usable_fields(&caps, &Group::standard(Kind::Subdomains), true).0.is_empty());
    }

    #[test]
    fn backing_indices_go_by_their_data_stream() {
        for (index, source) in [
            (".ds-logs-a.b-default-2026.07.01-000001", "logs-a.b-default"),
            ("partial-.ds-logs-a-2026.07.01-000001", "logs-a"),
            ("restored-web-2026.07.01", "web-2026.07.01"),
            (".ds-logs-a-000001", ".ds-logs-a-000001"),
            ("web-2026.07.01-000001", "web-2026.07.01-000001"),
        ] {
            assert_eq!(source_name(index), source);
        }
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
    async fn excluded_tiers_are_partial_but_the_rest_is_searched() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, HOUR) })
        })
        .await;
        let iocs = ioc::parse_list(TWO_IPS).unwrap();
        let options = options();
        let scope = scope(&iocs);
        let hunt = Hunt::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        hunt.search_all(vec![row("day")]).await.unwrap();
        hunt.exclude(&[row("partial-day")]);
        let (results, _) = hunt.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::Match);
        assert_eq!(verdict(&iocs[1], &results.found[1], &results, true), Verdict::Partial);
    }
}
