//! The `search` command: search for IOCs, and account for everything not searched.
//!
//! Each index is searched on its own, over a slice of time. A slice that times
//! out is cut in half and tried again, and later slices on the same tier start
//! at the size that worked. If some shards fail, each shard is asked on its own,
//! so the ones that work still count. What fails is tried once more at the end
//! of the search. A slice that still cannot be searched is
//! recorded as a gap, and an IOC is only "no match" if it has no gaps and at
//! least one index had a field that could hold it. See GLOSSARY.md for the terms.

use crate::filter::{Filter, Operator};
use crate::ioc::{self, Group, Ioc, Kind};
use crate::journal::{self, Found, Journal, Scope, Searched, iso};
use crate::metrics::{Size, Work};
use crate::plan::{self, Limits, Plan, Row};
use crate::request::{self, ShardsFailed, Slice, halve, is_timeout, millis};
use crate::{Elastic, HttpError};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use futures::{StreamExt, TryStreamExt, stream};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, IsTerminal, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// IOCs checked by one search
const BATCH: usize = 250;
/// Events saved per IOC. Elasticsearch returns at most 10,000 per search.
const MAX_SAVED: u64 = 10_000;
const MAX_RENAMES: u32 = 3;
/// Elasticsearch takes patterns of up to 1,000 characters. This leaves room for
/// the start and end.
const MAX_PATTERN: usize = 980;
/// Domains with subdomains to count in one search
const FEW: usize = 2;
/// Bytes of events that one search piece may hold in memory
const MAX_EVENT_BYTES: usize = 32 * 1024 * 1024;
/// Events fetched first, to see how large they are
const SAMPLE: u64 = 200;
/// Gaps listed on screen. The results file always has all of them.
const GAPS_SHOWN: usize = 20;
/// Gaps listed in a report for the web API
const GAPS_REPORTED: usize = 200;
/// Sharing a report may take one part in this many of the time
const PUBLISH_SHARE: u32 = 20;
/// A report made this quickly is always shared
const QUICK: Duration = Duration::from_millis(3);

pub struct Options {
    /// The results file of a search to carry on with. Otherwise, the next three
    /// are needed.
    pub resume: Option<PathBuf>,
    pub target: Option<String>,
    pub iocs: Option<PathBuf>,
    pub days: Option<i64>,
    pub out: Option<PathBuf>,
    pub limits: Limits,
    /// Tiers the analyst must agree to search
    pub confirm: Vec<String>,
    pub search_message: bool,
    pub yes: bool,
    pub no: bool,
}

/// Why something in scope was not searched
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Ord, Eq)]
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
    tier: Arc<str>,
    /// Events per millisecond, on average
    density: f64,
    /// Which group of IOCs this is
    batch_number: usize,
    /// Each IOC's position in the list, and its query for this index
    batch: Arc<Vec<(usize, Value)>>,
}

impl Piece {
    fn events(&self) -> f64 {
        self.density * (self.slice.to - self.slice.from) as f64
    }
}

/// The matching events are too large to hold in memory at once
#[derive(Debug)]
struct TooLarge;

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the matching events are too large")
    }
}

impl std::error::Error for TooLarge {}

/// A search reply with events. They stay as text, which takes far less memory.
#[derive(Deserialize)]
struct EventsReply {
    timed_out: Value,
    _shards: Value,
    hits: Hits,
}

#[derive(Deserialize)]
struct Hits {
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
struct Hit {
    _index: String,
    _id: String,
    _source: Option<Box<RawValue>>,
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
    /// Lines for the results file
    events: Vec<String>,
}

/// Matching events without an @timestamp, by IOC
type Undated = BTreeMap<(Group, String), u64>;

/// Results so far, shared by the requests running side by side
pub struct Results<W> {
    found: Vec<Found>,
    gaps: Vec<Gap>,
    /// Groups of IOCs that at least one index had a field for
    searched: BTreeSet<Group>,
    /// Does the search have filters? Their fields can be unmapped too.
    filtered: bool,
    /// Indices where the fields for some groups of IOCs, or for a filter, are unmapped
    unmapped: Vec<(String, Vec<Group>)>,
    /// For the metrics
    work: Work,
    /// Work that failed, to try again at the end
    failed_rows: Vec<Row>,
    failed_pieces: Vec<Piece>,
    /// Events saved from requests that timed out. They are written last, so
    /// that a resumed search drops them and finds them again.
    late_events: String,
    /// Matching events without an @timestamp, by IOC. None if not checked.
    undated: Option<Undated>,
    /// When the data starts, if that is well after the start of the range
    no_data_before: Option<DateTime<Utc>>,
    out: W,
    /// Original names of the indices gone through so far
    done: BTreeSet<String>,
}

struct Search<'a, W> {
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
    /// Tiers the analyst chose not to search
    excluded: Vec<String>,
    /// How many events one search can cover before it times out, by tier
    manageable: Mutex<HashMap<Arc<str>, f64>>,
    /// All the data this search has touched, by `source_name`
    sources: BTreeSet<String>,
    progress: Option<Progress>,
    /// When the last report was shared, and how long that took
    published: Mutex<Option<(Instant, Duration)>>,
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

/// A search that is planned and ready to search
pub struct Ready {
    pub scope: Scope,
    journal: Journal,
    pub plan: Plan,
}

/// What a finished search has to say
pub struct Finished {
    iocs: Vec<Ioc>,
    results: Results<File>,
    undated: Result<u64>,
    /// The same report as in the results file
    pub report: Value,
}

/// The latest report of a search that is still running, shared with the web API
pub type Progress = Arc<Mutex<Value>>;

/// Look up where the data in scope is now.
pub async fn prepare(elastic: &Elastic, scope: Scope, journal: Journal, limits: &Limits) -> Result<Ready> {
    check_added_fields(elastic, &scope).await?;
    let plan = plan::fetch(elastic, &scope.target, scope.start, scope.end, limits).await?;
    Ok(Ready { scope, journal, plan })
}

/// A mistyped field would match nothing, and look like "no match". So fields
/// the analyst added, and those in filters, must exist somewhere in the target.
async fn check_added_fields(elastic: &Elastic, scope: &Scope) -> Result<()> {
    let added: BTreeSet<&str> = scope
        .iocs
        .iter()
        .flat_map(|ioc| ioc.group.fields.iter().map(|field| (ioc.group.kind, field.as_str())))
        .filter(|(kind, field)| !kind.is_ours(field))
        .map(|(_, field)| field)
        .chain(scope.filters.iter().map(|filter| filter.field.as_str()))
        .collect();
    let targets = plan::split_target(&scope.target);
    for field in added {
        let mut exists = false;
        for target in &targets {
            let caps = elastic.get(&format!("{target}/_field_caps?fields={field}")).await?;
            exists |= caps["fields"][field].is_object();
        }
        ensure!(exists, "no index in the target has the field {field}. Start a new search without it");
    }
    Ok(())
}

impl Ready {
    /// Indices that still need searching. Cheap tiers come first, so the analyst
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
    let Ready { scope, mut journal, plan } = ready;
    let mut file = open_results(path, &scope, &journal)?;
    let gone = save_plan(&mut file, &scope, &journal, &plan)?;
    for row in &plan.rows {
        journal.work.plan(original_name(&row.name), Size::of(row));
    }
    let (excluded, rows): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|row| is_on_any(row, exclude));
    let (last, first): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|row| is_on_any(row, last));

    // If the analyst excluded tiers, leave them alone in every later search too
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
    sources.extend(plan.failed.iter().map(|index| source_name(&index.name)));
    let mut search = Search::new(elastic, limits, &scope, journal, file);
    search.sources = sources.clone();
    search.progress = progress;
    search.excluded = exclude.to_vec();
    search.total = plan.rows.len() - excluded.len();
    search.tiers =
        plan.rows.iter().map(|row| (original_name(&row.name).to_string(), row.actual.clone())).collect();
    // Indices finished earlier may have been deleted since
    let tiers = &search.tiers;
    search.results.get_mut().expect("a search panicked").done.retain(|name| tiers.contains_key(name));
    search.results.get_mut().expect("a search panicked").no_data_before = no_data_before(&plan.rows, scope.start);
    search.exclude(&excluded);
    let groups = groups_of(&scope.iocs);
    let scope_slice = Slice { from: scope.start.timestamp_millis(), to: scope.end.timestamp_millis() + 1 };
    for index in &plan.failed {
        let why = if index.timed_out { Why::TimedOut } else { Why::Failed };
        search.add_gap(&index.name, groups.clone(), scope_slice, why, index.reason.clone());
    }
    for (index, slice) in gone {
        search.add_gap(&index, groups.clone(), slice, Why::Failed, "deleted before it was searched".into());
    }
    search.publish(&search.results.lock().expect("a search panicked"), true);
    search.search_all(first).await?;
    if !last.is_empty() {
        before_last(&scope.iocs, &search.results.lock().expect("a search panicked"));
        search.search_all(last).await?;
    }
    let (total, tiers) = (search.total, search.tiers.clone());
    let (results, undated) = search.finish(&check_undated).await?;
    let report = report(&scope.iocs, &results, total, &tiers, &sources, Some(&undated));
    Ok(Finished { iocs: scope.iocs, results, undated, report })
}

fn is_on_any(row: &Row, tiers: &[String]) -> bool {
    tiers.iter().any(|tier| row.is_on(tier))
}

/// Write down which indices are in scope. Returns those that an earlier run
/// still had to search, but that are not there any more.
fn save_plan(file: &mut File, scope: &Scope, journal: &Journal, plan: &Plan) -> Result<BTreeMap<String, Slice>> {
    let scope_slice = Slice { from: scope.start.timestamp_millis(), to: scope.end.timestamp_millis() + 1 };
    let mut now: BTreeMap<&str, Slice> =
        plan.rows.iter().map(|row| (original_name(&row.name), whole(row))).collect();
    now.extend(plan.failed.iter().map(|index| (original_name(&index.name), scope_slice)));
    let sizes: BTreeMap<&str, Size> =
        plan.rows.iter().map(|row| (original_name(&row.name), Size::of(row))).collect();
    let indices: Vec<Value> = now
        .iter()
        .map(|(index, slice)| {
            let mut record = json!({ "index": index, "from": iso(slice.from), "to": iso(slice.to) });
            if let Some(Size { tier, events, bytes }) = sizes.get(index) {
                record["tier"] = json!(tier);
                record["events"] = json!(events);
                record["bytes"] = json!(bytes);
            }
            record
        })
        .collect();
    writeln!(file, "{}", json!({ "type": "plan", "indices": indices }))?;

    let empty: BTreeSet<&str> = plan.empty.iter().map(|index| original_name(&index.name)).collect();
    let mut gone = journal.planned.clone();
    gone.retain(|index, _| {
        let index = index.as_str();
        !now.contains_key(index) && !empty.contains(index) && !journal.done.contains_key(index)
    });
    Ok(gone)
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
    create_results(path, scope)
}

/// Create the results file of a new search, which so far says only what was asked for.
pub fn create_results(path: &Path, scope: &Scope) -> Result<File> {
    // create_new refuses to overwrite the results of an earlier search
    let mut file =
        File::create_new(path).with_context(|| format!("could not create {}", path.display()))?;
    if let Err(error) = writeln!(file, "{}", scope.record()) {
        // Half a record would be in the way of the next try
        let _ = std::fs::remove_file(path);
        return Err(error).with_context(|| format!("could not write {}", path.display()));
    }
    Ok(file)
}

/// Read the results file of an earlier search.
pub fn read_results(path: &Path) -> Result<(Scope, Journal)> {
    journal::read(BufReader::new(open(path)?))
        .with_context(|| format!("could not resume from {}", path.display()))
}

/// The report of a search that was cut off, from its results file. Which tiers
/// its indices are on is not known, and "total" counts any that were excluded.
/// Null if it never got as far as searching.
pub fn cut_off_report(scope: &Scope, journal: Journal) -> Value {
    if journal.planned.is_empty() && journal.done.is_empty() && journal.searched.is_empty() {
        return Value::Null;
    }
    let sources = journal_sources(&journal);
    // Files from before plans were saved don't say how much there was to search
    let total = (!journal.planned.is_empty())
        .then(|| journal.planned.keys().chain(journal.done.keys()).collect::<BTreeSet<_>>().len());
    let results = Results::new(scope, journal, std::io::sink()).0;
    let mut report = report(&scope.iocs, &results, 0, &BTreeMap::new(), &sources, None);
    report["progress"]["total"] = json!(total);
    report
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
        None => new_search(options)?,
    };
    let ready = prepare(elastic, scope, journal, &options.limits).await?;
    let (scope, plan) = (&ready.scope, &ready.plan);
    println!(
        "Search for {} IOCs in {}, {} to {}\n",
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
        PathBuf::from(format!("lauger-search-{}.ndjson", scope.end.format("%Y%m%dT%H%M%SZ")))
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
        println!("To search only what is missing: lauger search --resume \"{}\"", path.display());
    }
    match problem(&iocs, &results, &undated) {
        Some(problem) => bail!(problem),
        None => Ok(()),
    }
}

/// Why a finished search is not complete, if it isn't
fn problem<W>(iocs: &[Ioc], results: &Results<W>, undated: &Result<u64>) -> Option<String> {
    if !results.gaps.is_empty() {
        Some(format!("{} parts of the data in scope were not searched", results.gaps.len()))
    } else if !iocs.iter().all(|ioc| results.searched.contains(&ioc.group)) {
        Some("the fields for some of the IOCs, or for a filter, are unmapped in every index searched".into())
    } else {
        match undated {
            Ok(0) => None,
            Ok(1) => Some("1 matching event has no @timestamp and is not in the results".into()),
            Ok(count) => Some(format!("{count} matching events have no @timestamp and are not in the results")),
            Err(_) => Some("events without an @timestamp were not checked".into()),
        }
    }
}

/// Everything the web API says about a search's results (see API.md). `finished`
/// is None while the search is running.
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
        None => Some("the search is not finished".into()),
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
    let searched: BTreeSet<&str> = (results.done.iter().map(String::as_str))
        .filter(|index| ![&excluded, &partial, &waiting].iter().any(|others| others.contains(index)))
        .collect();
    let groups = groups_of(iocs);
    let nothing_to_search: BTreeSet<&str> = (results.unmapped.iter())
        .filter(|(_, absent)| groups.iter().all(|group| absent.contains(group)))
        .map(|(index, _)| original_name(index))
        .collect();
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
        "not_searched": results.sorted_gaps().take(GAPS_REPORTED).map(Gap::record).collect::<Vec<_>>(),
        "not_searched_count": results.gaps.len(),
        "unmapped": unmapped,
        "work": results.work.record(&searched, &nothing_to_search),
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
    if finished && !covered {
        record["reasons"] = json!(reasons(ioc, results));
    }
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

fn new_search(options: &Options) -> Result<(Scope, Journal)> {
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

/// Retention may have deleted the start of the range. Say so, because a search
/// can't find anything there.
fn print_data_start(rows: &[Row], start: DateTime<Utc>) {
    if rows.is_empty() {
        println!("\nNO DATA in this range: the search cannot say anything about it.");
    } else if let Some(first) = no_data_before(rows, start) {
        println!(
            "\nNO DATA before {}: the search cannot say anything about {} to then.",
            plan::show(first),
            plan::show(start)
        );
    }
}

/// When the data starts, if that is well after the start of the range
pub fn no_data_before(rows: &[Row], start: DateTime<Utc>) -> Option<DateTime<Utc>> {
    rows.iter().map(|row| row.first).min().filter(|first| *first - start > TimeDelta::days(1))
}

/// Some tiers are slow and heavy to search, so the analyst chooses. False means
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
        let Journal { done: finished, searched: earlier, found, work, .. } = journal;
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
            filtered: !scope.filters.is_empty(),
            unmapped,
            work,
            failed_rows: Vec::new(),
            failed_pieces: Vec::new(),
            late_events: String::new(),
            undated: Some(BTreeMap::new()),
            no_data_before: None,
            out,
            done,
        };
        (results, earlier)
    }

    /// Everything not searched. What the analyst chose to exclude comes last, so
    /// that it can't hide the problems.
    fn sorted_gaps(&self) -> impl Iterator<Item = &Gap> {
        let excluded = |gap: &&Gap| gap.why == Why::Excluded;
        self.gaps.iter().filter(move |gap| !excluded(gap)).chain(self.gaps.iter().filter(excluded))
    }

    /// Join neighbouring slices that failed for the same reason.
    fn join_gaps(&mut self) {
        self.gaps.sort_by(|a, b| {
            let key = |gap: &Gap| (gap.why == Why::Excluded, gap.why);
            key(a)
                .cmp(&key(b))
                .then_with(|| (&a.index, &a.groups, &a.detail).cmp(&(&b.index, &b.groups, &b.detail)))
                .then(a.slice.from.cmp(&b.slice.from))
        });
        self.gaps.dedup_by(|next, gap| {
            let same = (&gap.index, &gap.groups, gap.why, &gap.detail) == (&next.index, &next.groups, next.why, &next.detail)
                && next.slice.from <= gap.slice.to;
            if same {
                gap.slice.to = gap.slice.to.max(next.slice.to);
            }
            same
        });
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

impl<'a, W: Write> Search<'a, W> {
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
            excluded: Vec::new(),
            manageable: Mutex::default(),
            sources: BTreeSet::new(),
            progress: None,
            published: Mutex::default(),
            results: Mutex::new(results),
        }
    }

    /// Share a report of the results so far. A large search has a large report, so
    /// unless it `must` be shared now, this limits how much time goes into it.
    fn publish(&self, results: &Results<W>, must: bool) {
        let Some(progress) = &self.progress else {
            return;
        };
        let mut published = self.published.lock().expect("a report panicked");
        if !must && published.is_some_and(|(when, took)| took > QUICK && when.elapsed() < took * PUBLISH_SHARE) {
            return;
        }
        let start = Instant::now();
        let report = report(self.iocs, results, self.total, &self.tiers, &self.sources, None);
        *progress.lock().expect("a report panicked") = report;
        *published = Some((Instant::now(), start.elapsed()));
    }

    async fn search_all(&self, rows: Vec<Row>) -> Result<()> {
        // Look up the fields of many indices at once, just before they are needed
        let mut rows = rows.into_iter();
        let groups: Vec<Vec<Row>> = request::groups(rows.as_slice().iter().map(|row| row.name.clone()))
            .iter()
            .map(|names| rows.by_ref().take(names.len()).collect())
            .collect();
        stream::iter(groups)
            .map(|rows| self.with_fields(rows))
            .buffered(1)
            .flat_map(stream::iter)
            .map(|(row, caps)| async move { self.search_index(&row, caps, false).await })
            .buffer_unordered(self.parallel)
            .try_collect::<Vec<()>>()
            .await?;
        Ok(())
    }

    /// Pair indices with their fields. Any that are missing from the reply are
    /// looked up again on their own.
    async fn with_fields(&self, rows: Vec<Row>) -> Vec<(Row, Option<Value>)> {
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        let mut caps = match self.field_caps(&names.join(",")).await {
            Ok(reply) if rows.len() > 1 => split_caps(&reply),
            _ => HashMap::new(),
        };
        rows.into_iter()
            .map(|row| {
                let caps = caps.remove(&row.name);
                (row, caps)
            })
            .collect()
    }

    /// Give everything that failed one more try. What fails again is a gap.
    async fn retry_failed(&self) -> Result<()> {
        let (rows, mut pieces) = {
            let mut results = self.results.lock().expect("a search panicked");
            (std::mem::take(&mut results.failed_rows), std::mem::take(&mut results.failed_pieces))
        };
        if rows.is_empty() && pieces.is_empty() {
            return Ok(());
        }
        eprintln!("Trying again: {} indices and {} smaller pieces", rows.len(), pieces.len());
        self.elastic.wait_until_up().await;
        // Pieces of one index go together, oldest last because that one is tried first
        pieces.sort_by(|a, b| (&a.index, a.shard, b.slice.from).cmp(&(&b.index, b.shard, a.slice.from)));
        let pieces: Vec<Vec<Piece>> =
            pieces.chunk_by(|a, b| a.index == b.index).map(|pieces| pieces.to_vec()).collect();
        stream::iter(rows)
            .map(|row| async move { self.search_index(&row, None, true).await })
            .buffer_unordered(self.parallel)
            .try_collect::<Vec<()>>()
            .await?;
        stream::iter(pieces)
            .map(|pieces| async move { self.search_pieces(pieces, true).await })
            .buffer_unordered(self.parallel)
            .try_collect::<Vec<bool>>()
            .await?;
        Ok(())
    }

    /// Record indices the analyst chose not to search.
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
        results.join_gaps();
        results.undated = undated.as_ref().ok().cloned();
        let undated = undated.map(|undated| undated.values().sum());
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
    /// save results stops the search.
    async fn search_index(&self, row: &Row, caps: Option<Value>, last_try: bool) -> Result<()> {
        let whole = whole(row);
        let (mut index, mut shards) = (row.name.clone(), row.shards);

        let mut caps = match caps {
            Some(caps) => Ok(caps),
            None => self.field_caps(&index).await,
        };
        if caps.as_ref().is_err_and(may_have_moved)
            && let Ok(moved) = self.find_renamed(&index).await
        {
            (index, shards) = moved;
            caps = self.field_caps(&index).await;
        }
        // An old name can be an alias for what the index is called now
        if let Ok(caps) = &caps
            && let Some([name]) = caps["indices"].as_array().map(Vec::as_slice)
            && let Some(name) = name.as_str()
            && original_name(name) == original_name(&index)
        {
            index = name.to_string();
        }
        if let Some(tier) = self.moved_to_excluded(&index) {
            self.add_gap(&index, groups_of(self.iocs), whole, Why::Excluded, format!("moved to the {tier} tier"));
            self.finish_index(&index);
            return Ok(());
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
                Ok(caps) => match blocked_by_filter(caps, self.filters) {
                    Some(problem) => (Vec::new(), problem),
                    None => usable_fields(caps, group, self.search_message),
                },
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
        let tier: Arc<str> = row.actual.as_str().into();
        let density = row.events as f64 / (whole.to - whole.from) as f64;
        let mut pieces = Vec::new();
        for (number, iocs) in self.iocs.chunks(BATCH).enumerate() {
            let earlier = self.earlier.get(&(original.to_string(), number));
            // Pair each IOC's position in the list with its query for this index.
            // Fields added since an earlier run only hold events newer than the search.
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
            let parts = earlier.map_or(vec![(whole, None)], |earlier| earlier.remaining(whole, shards));
            pieces.extend(parts.into_iter().map(|(slice, shard)| Piece {
                index: index.clone(),
                shards,
                shard,
                slice,
                tier: tier.clone(),
                density,
                batch_number: number,
                batch: batch.clone(),
            }));
        }
        finished &= self.search_pieces(pieces, last_try).await?;

        if finished {
            let absent: Vec<_> = absent.iter().map(Group::name).collect();
            let record = json!({ "type": "index_done", "index": original, "unmapped": absent });
            let mut results = self.results.lock().expect("a search panicked");
            writeln!(results.out, "{record}").context("could not save results")?;
        }
        self.finish_index(&index);
        Ok(())
    }

    /// Count an index as gone through.
    fn finish_index(&self, index: &str) {
        let mut results = self.results.lock().expect("a search panicked");
        results.done.insert(original_name(index).to_string());
        eprintln!("[{}/{}] {index}", results.done.len(), self.total);
        self.publish(&results, false);
    }

    /// ILM may move an index to a tier that the analyst said no to. Its new name
    /// shows it.
    fn moved_to_excluded(&self, index: &str) -> Option<&str> {
        let tier = if index.starts_with("partial-") {
            "frozen"
        } else if index.starts_with("restored-") {
            "cold"
        } else {
            return None;
        };
        self.excluded.iter().map(String::as_str).find(|excluded| *excluded == tier)
    }

    /// Is this piece larger than what lately worked on its tier?
    fn is_unmanageable(&self, piece: &Piece) -> bool {
        let manageable = self.manageable.lock().expect("a search panicked");
        manageable.get(&piece.tier).is_some_and(|most| piece.events() > *most)
    }

    /// Is it so large that one no larger has timed out? `learn` then allows half.
    fn is_as_large_as_a_timeout(&self, piece: &Piece) -> bool {
        let manageable = self.manageable.lock().expect("a search panicked");
        manageable.get(&piece.tier).is_some_and(|most| piece.events() >= *most * 2.0)
    }

    /// Note that a piece was too much for one search.
    fn save_cut(&self, piece: &Piece, timed_out: bool) -> Result<()> {
        let (index, Slice { from, to }) = (original_name(&piece.index), piece.slice);
        let record =
            json!({ "type": "cut", "index": index, "from": iso(from), "to": iso(to), "timed_out": timed_out });
        let mut results = self.results.lock().expect("a search panicked");
        results.work.cut(index, from, to, timed_out);
        writeln!(results.out, "{record}").context("could not save results")
    }

    fn learn(&self, piece: &Piece, timed_out: bool, took: Duration) {
        let mut manageable = self.manageable.lock().expect("a search panicked");
        let events = piece.events();
        if timed_out {
            let most = manageable.entry(piece.tier.clone()).or_insert(f64::MAX);
            *most = most.min(events / 2.0);
        } else if took < Duration::from_secs(self.timeout) / 4
            && let Some(most) = manageable.get_mut(&piece.tier)
            && events > *most / 4.0
        {
            *most *= 2.0; // plenty of time left, so try larger ones
        }
    }

    /// Work through pieces, cutting up the ones that fail. On the last try, what
    /// still fails is a gap. Before that, it is put aside for the last try.
    /// Returns true if everything was searched.
    async fn search_pieces(&self, pieces: Vec<Piece>, last_try: bool) -> Result<bool> {
        let mut finished = true;
        let mut renames = 0;
        // Where even the smallest slice timed out: in all shards (None) or in one.
        // Until something works again, larger slices there are not cut up, because
        // that could take days.
        let mut stuck: Option<Option<usize>> = None;
        let mut queue: Vec<(Piece, u32)> = pieces.into_iter().map(|piece| (piece, 0)).collect();
        while let Some((mut piece, tries)) = queue.pop() {
            let halves = |piece: Piece| {
                halve(piece.slice).map(|(older, newer)| {
                    [(Piece { slice: newer, ..piece.clone() }, 0), (Piece { slice: older, ..piece }, 0)] // the last goes first
                })
            };
            if stuck.is_none()
                && self.is_unmanageable(&piece)
                && let Some(halves) = halves(piece.clone())
            {
                if self.is_as_large_as_a_timeout(&piece) {
                    self.save_cut(&piece, false)?;
                }
                queue.extend(halves);
                continue;
            }
            let error = match self.search_piece(&piece).await {
                Ok((matches, took)) => {
                    self.learn(&piece, false, took);
                    if piece.shard.is_none() || stuck == Some(piece.shard) {
                        stuck = None;
                    }
                    self.save(&piece, matches, true)?;
                    continue;
                }
                Err(error) => error,
            };
            let Piece { index, slice, .. } = &piece;
            let timed_out = is_timeout(&error);
            let failed = error.downcast_ref::<ShardsFailed>();
            let shards_left = piece.shard.is_none() && piece.shards > 1;
            let is_stuck = stuck.is_some_and(|shard| shard == piece.shard || shards_left);

            if ((timed_out && !is_stuck) || error.is::<TooLarge>())
                && let Some(halves) = halves(piece.clone())
            {
                eprintln!("{index}: {error:#}, cutting {} to {} in half", show(slice.from), show(slice.to));
                if timed_out {
                    self.learn(&piece, true, Duration::ZERO);
                    self.save_cut(&piece, true)?;
                }
                queue.extend(halves);
            } else if (timed_out || failed.is_some()) && shards_left {
                // The reply doesn't reliably say which shards worked, so ask each one
                eprintln!("{index}: {error:#}, asking each shard");
                let shards = 0..piece.shards;
                queue.extend(shards.map(|n| (Piece { shard: Some(n), ..piece.clone() }, 0)));
            } else if failed.is_some_and(|failed| !failed.permanent)
                && self.elastic.wait(tries, &error).await
            {
                queue.push((piece, tries + 1));
            } else if may_have_moved(&error)
                && renames < MAX_RENAMES
                && let Ok((name, shards)) = self.find_renamed(index).await
                // The number of one shard means nothing if there are fewer now
                && (piece.shard.is_none() || shards == piece.shards)
            {
                if let Some(tier) = self.moved_to_excluded(&name) {
                    finished = false;
                    self.add_gap(&name, self.groups_in(&piece), *slice, Why::Excluded, format!("moved to the {tier} tier"));
                    continue;
                }
                renames += 1;
                (piece.index, piece.shards) = (name, shards);
                queue.push((piece, 0));
            } else {
                finished = false;
                if timed_out {
                    stuck = Some(piece.shard);
                }
                if !last_try {
                    self.results.lock().expect("a search panicked").failed_pieces.push(piece);
                    continue;
                }
                if timed_out {
                    self.salvage(&piece).await?;
                }
                let detail = match piece.shard {
                    Some(shard) => format!("shard {shard}: {error:#}"),
                    None => format!("{error:#}"),
                };
                self.add_gap(index, self.groups_in(&piece), *slice, Why::from(&error), detail);
            }
        }
        Ok(finished)
    }

    fn groups_in(&self, piece: &Piece) -> Vec<Group> {
        groups_of(piece.batch.iter().map(|(i, _)| &self.iocs[*i]))
    }

    /// Search one piece. All of it succeeds, or none of it counts.
    async fn search_piece(&self, piece: &Piece) -> Result<(Vec<Match>, Duration)> {
        let Piece { slice, batch, .. } = piece;
        let range = in_scope(*slice, self.filters);
        let filter = any_ioc(&range, batch);

        // Most slices have no hits, so ask the cheapest question first
        let reply = self
            .search(&piece.index, piece.shard, json!({ "size": 0, "track_total_hits": true, "query": filter }))
            .await?;
        let total = reply["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
        let took = Duration::from_millis(reply["took"].as_u64().unwrap_or_default());
        if total == 0 {
            return Ok((Vec::new(), took));
        }

        // Something matched: find out which IOCs, and when
        let mut buckets = Map::new();
        for part in self.narrow(piece, &range).await? {
            let mut reply = self.search(&piece.index, piece.shard, count_each(&any_ioc(&range, &part), &part)).await?;
            let Value::Object(part) = reply["aggregations"]["iocs"]["buckets"].take() else {
                bail!("no counts in search reply");
            };
            buckets.extend(part);
        }
        let mut matches = Vec::new();
        let mut bytes = 0;
        for (i, query) in batch.iter() {
            let Some(bucket) = buckets.get(&i.to_string()) else {
                continue; // ruled out while narrowing down
            };
            let count = bucket["doc_count"].as_u64().context("no count for an IOC")?;
            if count == 0 {
                continue;
            }
            let wanted = count.min(self.room(*i));
            let events = self.fetch_events(piece, *i, &range, query, wanted, &mut bytes).await?;
            matches.push(Match {
                ioc: *i,
                count,
                first: millis(&bucket["first"])?,
                last: millis(&bucket["last"])?,
                events,
            });
        }
        let counted: u64 = matches.iter().map(|found| found.count).sum();
        ensure!(counted >= total, "{total} events matched but only {counted} are accounted for");
        Ok((matches, took))
    }

    /// Something in this piece matched. Counting each IOC on its own is slow for
    /// domains with subdomains (see `any_of`), so first rule out most of them by
    /// halving the list. Returns the IOCs that are left, in small groups.
    async fn narrow(&self, piece: &Piece, range: &[Value]) -> Result<Vec<Vec<(usize, Value)>>> {
        let (heavy, light): (Vec<_>, Vec<_>) = piece.batch.iter().cloned().partition(|(_, query)| is_heavy(query));
        let mut groups = Vec::new();
        if !light.is_empty() {
            groups.push(light);
        }
        let mut queue = if heavy.is_empty() { Vec::new() } else { vec![heavy] };
        while let Some(mut part) = queue.pop() {
            // Without light ones, the whole list is already known to match
            if part.len() < piece.batch.len() {
                let body = json!({ "size": 0, "track_total_hits": true, "query": any_ioc(range, &part) });
                let reply = self.search(&piece.index, piece.shard, body).await?;
                if reply["hits"]["total"]["value"].as_u64().context("no total in search reply")? == 0 {
                    continue;
                }
            }
            if part.len() > FEW {
                queue.push(part.split_off(part.len() / 2));
                queue.push(part);
            } else {
                groups.push(part);
            }
        }
        Ok(groups)
    }

    /// Fetch events to save, as lines for the results file. `bytes` counts what
    /// this piece already holds. If it gets too much, the piece must be cut, or
    /// if it is as small as it gets, only some of the events are saved.
    async fn fetch_events(
        &self,
        piece: &Piece,
        ioc: usize,
        range: &[Value],
        query: &Value,
        wanted: u64,
        bytes: &mut usize,
    ) -> Result<Vec<String>> {
        if wanted == 0 {
            return Ok(Vec::new());
        }
        let mut lines = self.fetch(piece, ioc, events_of(range, query, wanted.min(SAMPLE))).await?;
        ensure!(lines.len() as u64 >= wanted.min(SAMPLE), "only {} of {wanted} events came back", lines.len());
        let size = |lines: &[String]| lines.iter().map(String::len).sum::<usize>();
        if wanted > SAMPLE {
            let each = size(&lines) / lines.len() + 1;
            let mut fits = wanted;
            if *bytes + each * wanted as usize > MAX_EVENT_BYTES {
                if halve(piece.slice).is_some() {
                    return Err(TooLarge.into());
                }
                fits = (MAX_EVENT_BYTES.saturating_sub(*bytes) / each) as u64;
            }
            if fits > SAMPLE {
                lines = self.fetch(piece, ioc, events_of(range, query, fits)).await?;
                ensure!(lines.len() as u64 >= fits, "only {} of {fits} events came back", lines.len());
            }
        }
        *bytes += size(&lines);
        Ok(lines)
    }

    async fn fetch(&self, piece: &Piece, ioc: usize, mut body: Value) -> Result<Vec<String>> {
        body["timeout"] = json!(format!("{}s", self.timeout));
        let reply: EventsReply = self.elastic.search(&piece.index, piece.shard, &body).await?;
        request::check_complete(&json!({ "timed_out": reply.timed_out, "_shards": reply._shards }))?;
        self.lines(ioc, reply)
    }

    fn lines(&self, ioc: usize, reply: EventsReply) -> Result<Vec<String>> {
        let ioc = &self.iocs[ioc];
        let line = |hit: Hit| {
            // Reading each event and writing it again keeps it on one line
            let event: Value = hit._source.map_or(Ok(Value::Null), |event| serde_json::from_str(event.get()))?;
            Ok(json!({
                "type": "event", "ioc": ioc.value, "ioc_type": ioc.group.kind.name(),
                "index": hit._index, "id": hit._id, "event": event
            })
            .to_string())
        };
        reply.hits.hits.into_iter().map(line).collect()
    }

    async fn search(&self, index: &str, shard: Option<usize>, body: Value) -> Result<Value> {
        request::complete(self.elastic, index, shard, body, self.timeout).await
    }

    /// How many more events may be saved for this IOC
    fn room(&self, ioc: usize) -> u64 {
        MAX_SAVED.saturating_sub(self.results.lock().expect("a search panicked").found[ioc].saved)
    }

    /// A search that times out may still have seen matches. Save those, because
    /// an analyst wants to know. The piece stays a gap, so counts are minimums.
    async fn salvage(&self, piece: &Piece) -> Result<()> {
        let range = in_scope(piece.slice, self.filters);
        let mut body = count_each(&any_ioc(&range, &piece.batch), &piece.batch);
        body["timeout"] = json!(format!("{}s", self.timeout));
        let Ok(reply) = self.elastic.search::<Value>(&piece.index, piece.shard, &body).await else {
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
            let mut body = events_of(&range, query, count.min(self.room(*i)).min(SAMPLE));
            body["timeout"] = json!(format!("{}s", self.timeout));
            let events = match self.elastic.search(&piece.index, piece.shard, &body).await {
                Ok(reply) => self.lines(*i, reply)?,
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
            let found = &mut results.found[new.ioc];
            // Another search may have saved events since this one started
            let room = MAX_SAVED.saturating_sub(found.saved) as usize;
            let mut saved = 0;
            for line in new.events.into_iter().take(room) {
                events.push_str(&line);
                events.push('\n');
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
            "ioc_types": groups.iter().map(Group::name).collect::<Vec<_>>(), "shard": piece.shard, "shards": piece.shards,
            "from": iso(piece.slice.from), "to": iso(piece.slice.to), "matches": summary
        });
        events.push_str(&format!("{record}\n"));
        results.out.write_all(events.as_bytes()).context("could not save results")?;
        if !summary_is_empty {
            self.publish(&results, true);
        }
        Ok(())
    }

    fn add_gap(&self, index: &str, groups: Vec<Group>, slice: Slice, why: Why, detail: String) {
        let gaps = &mut self.results.lock().expect("a search panicked").gaps;
        gaps.push(Gap { index: index.to_string(), groups, slice, why, detail });
    }

    async fn field_caps(&self, index: &str) -> Result<Value> {
        let mut fields: Vec<&str> =
            self.iocs.iter().flat_map(|ioc| &ioc.group.fields).map(String::as_str).collect();
        fields.push("message");
        fields.extend(self.filters.iter().map(|filter| filter.field.as_str()));
        fields.sort();
        fields.dedup();
        let path = format!("{index}/_field_caps?include_unmapped=true&fields={}", fields.join(","));
        let caps = self.elastic.get(&path).await?;
        // A partial reply looks just like one where the fields are unmapped
        let failed = caps["failed_indices"].as_u64().unwrap_or_default();
        let count = caps["indices"].as_array().map_or(0, Vec::len);
        let single = !index.contains(',');
        ensure!(!single || (failed == 0 && count == 1), "its fields could not be read");
        Ok(caps)
    }

    /// ILM adds a prefix when an index becomes cold or frozen. Find the index
    /// in the target that holds the same data under its new name.
    async fn find_renamed(&self, old: &str) -> Result<(String, usize)> {
        let listed = plan::list(self.elastic, self.target).await?;
        let (name, index) = listed
            .iter()
            .find(|(name, _)| name.as_str() != old && original_name(name) == original_name(old))
            .with_context(|| format!("{old} is gone"))?;
        Ok((name.clone(), index.shards))
    }

    /// Count matches that no date range can cover, because they have no date.
    /// `planned` holds the names of the indices to check. Data streams refuse
    /// events without a date, so their indices need no check. That saves a search
    /// of every index in most large clusters.
    async fn count_undated(&self, planned: &BTreeSet<String>) -> Result<Undated> {
        let mut wanted: BTreeSet<&str> =
            planned.iter().map(|name| original_name(name)).filter(|name| !name.starts_with(".ds-")).collect();
        let mut counts = BTreeMap::new();
        for _ in 0..=MAX_RENAMES {
            if wanted.is_empty() {
                return Ok(counts);
            }
            // The search may have taken hours, so look up what the indices are called now
            let listed = plan::list(self.elastic, self.target).await?;
            let names: Vec<String> = listed
                .keys()
                .filter(|name| wanted.contains(original_name(name)) && self.moved_to_excluded(name).is_none())
                .cloned()
                .collect();
            let current: BTreeSet<&str> = names.iter().map(|name| original_name(name)).collect();
            ensure!(current == wanted, "{} indices are gone", wanted.difference(&current).count());

            let checks = stream::iter(request::groups(names.clone()))
                .map(|group| self.count_undated_in(group))
                .buffer_unordered(self.parallel)
                .try_collect::<Vec<_>>()
                .await?;
            let mut moved = BTreeSet::new();
            for (found, missing) in checks {
                for (ioc, count) in found {
                    *counts.entry(ioc).or_default() += count;
                }
                moved.extend(missing);
            }
            wanted.retain(|name| moved.iter().any(|moved: &String| original_name(moved) == *name));
        }
        bail!("{} indices kept moving", wanted.len())
    }

    /// Returns the counts for some indices, and which of them have moved.
    async fn count_undated_in(&self, group: Vec<String>) -> Result<(Undated, Vec<String>)> {
        let batches: Vec<Vec<(usize, Value)>> = (0..self.iocs.len())
            .map(|i| {
                let ioc = &self.iocs[i];
                let mut fields: Vec<&str> = ioc.group.fields.iter().map(String::as_str).collect();
                if self.search_message && ioc.group.kind.in_text() {
                    fields.push("message");
                }
                (i, ioc.query(&fields))
            })
            .collect::<Vec<_>>()
            .chunks(BATCH)
            .map(<[_]>::to_vec)
            .collect();
        let (mut counts, mut moved) = (BTreeMap::new(), Vec::new());
        let mut queue = vec![(group, 0)];
        'groups: while let Some((mut group, tries)) = queue.pop() {
            let mut found: Undated = BTreeMap::new();
            for batch in &batches {
                let mut scope: Vec<Value> = self.filters.iter().map(Filter::query).collect();
                scope.push(any_of(batch));
                let filter = json!({ "bool": {
                    "must_not": { "exists": { "field": "@timestamp" } }, "filter": scope
                }});
                match self.count_each(&group.join(","), filter, batch).await {
                    Ok(counted) => found.extend(counted),
                    Err(error) if group.len() > 1 => {
                        eprintln!("{error:#}, checking fewer indices at once");
                        queue.push((group.split_off(group.len() / 2), 0));
                        queue.push((group, 0));
                        continue 'groups;
                    }
                    Err(error) if is_missing(&error) => {
                        moved.append(&mut group);
                        continue 'groups;
                    }
                    Err(error) if error.is::<ShardsFailed>() && self.elastic.wait(tries, &error).await => {
                        queue.push((group, tries + 1));
                        continue 'groups;
                    }
                    Err(error) => return Err(error.context(group.remove(0))),
                }
            }
            for (ioc, count) in found {
                *counts.entry(ioc).or_default() += count;
            }
        }
        Ok((counts, moved))
    }

    /// How many events match the filter, for each IOC that has any
    async fn count_each(&self, target: &str, filter: Value, batch: &[(usize, Value)]) -> Result<Undated> {
        let body = json!({ "size": 0, "track_total_hits": true, "query": filter });
        let reply = self.search(target, None, body).await?;
        if reply["hits"]["total"]["value"].as_u64().context("no total in search reply")? == 0 {
            return Ok(Undated::new());
        }
        let reply = self.search(target, None, count_each(&filter, batch)).await?;
        let mut counts = Undated::new();
        for (i, _) in batch {
            let count = reply["aggregations"]["iocs"]["buckets"][i.to_string()]["doc_count"].as_u64();
            let count = count.context("no count for an IOC")?;
            if count > 0 {
                counts.insert(undated_key(&self.iocs[*i]), count);
            }
        }
        Ok(counts)
    }
}

fn range(slice: Slice) -> Value {
    json!({ "range": { "@timestamp": {
        "gte": slice.from, "lt": slice.to, "format": "epoch_millis"
    }}})
}

/// Events with any of these IOCs. For a wildcard such as "*.bad.example",
/// Elasticsearch goes through every distinct value in the index, however short
/// the slice of time is. So the wildcards on a field are put together in one
/// pattern, which goes through the values once instead of once per domain.
fn any_of(batch: &[(usize, Value)]) -> Value {
    let mut any = Vec::new();
    let mut names: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for clause in batch.iter().filter_map(|(_, query)| query["bool"]["should"].as_array()).flatten() {
        match wildcard(clause) {
            // Domains only hold letters, digits, "-", "_" and dots
            Some((field, name)) => names.entry(field).or_default().push(name.replace('.', "\\.")),
            None => any.push(clause.clone()),
        }
    }
    for (field, names) in names {
        let mut patterns: Vec<String> = Vec::new();
        for name in names {
            match patterns.last_mut() {
                Some(pattern) if pattern.len() + name.len() < MAX_PATTERN => *pattern += &format!("|{name}"),
                _ => patterns.push(name),
            }
        }
        any.extend(patterns.iter().map(|pattern| {
            json!({ "regexp": { field: { "value": format!(".*\\.({pattern})"), "case_insensitive": true } } })
        }));
    }
    json!({ "bool": { "should": any, "minimum_should_match": 1 } })
}

/// The field and domain of a clause that looks for subdomains
fn wildcard(clause: &Value) -> Option<(&str, &str)> {
    let (field, options) = clause["wildcard"].as_object()?.iter().next()?;
    Some((field, options["value"].as_str()?.strip_prefix("*.")?))
}

fn is_heavy(query: &Value) -> bool {
    query["bool"]["should"].as_array().is_some_and(|any| any.iter().any(|clause| wildcard(clause).is_some()))
}

/// Events in this slice of time that pass the search's filters
fn in_scope(slice: Slice, filters: &[Filter]) -> Vec<Value> {
    std::iter::once(range(slice)).chain(filters.iter().map(Filter::query)).collect()
}

fn all_of(scope: &[Value], query: Value) -> Value {
    json!({ "bool": { "filter": ([scope, &[query]].concat()) } })
}

fn any_ioc(range: &[Value], batch: &[(usize, Value)]) -> Value {
    all_of(range, any_of(batch))
}

/// Everything a search looks for as a single search, to run in Kibana or to check
/// what lauger does. A search runs it in pieces, with the fields each index has.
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

/// Split a reply about many indices into one for each, as if it had been asked
/// for on its own. An index that is not clear from the reply is left out.
fn split_caps(reply: &Value) -> HashMap<String, Value> {
    let list = |names: &Value| -> Option<BTreeSet<String>> {
        names.as_array().map(|names| names.iter().filter_map(|name| name.as_str().map(String::from)).collect())
    };
    let mut split: HashMap<String, Value> = list(&reply["indices"])
        .unwrap_or_default()
        .into_iter()
        .map(|name| {
            let caps = json!({ "indices": [&name], "fields": {} });
            (name, caps)
        })
        .collect();
    let Some(fields) = reply["fields"].as_object() else {
        return HashMap::new();
    };
    for (field, types) in fields {
        let types = types.as_object().into_iter().flatten();
        for (kind, cap) in types {
            // Without a list, this is true of every index
            let (with, unsearchable) = (list(&cap["indices"]), list(&cap["non_searchable_indices"]));
            for (name, caps) in &mut split {
                if kind != "unmapped" && with.as_ref().is_none_or(|with| with.contains(name)) {
                    let searchable = match &unsearchable {
                        Some(names) => !names.contains(name),
                        None => cap["searchable"] == json!(true),
                    };
                    caps["fields"][field][kind] = json!({ "searchable": searchable });
                }
            }
        }
    }
    split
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

/// Can a filter keep this index from being searched properly? If a field that
/// events must have is unmapped, none of them can pass, so there is nothing to
/// search. If the field is mapped but not searchable, the filter can't be trusted.
fn blocked_by_filter(caps: &Value, filters: &[Filter]) -> Option<Option<(Why, String)>> {
    let mut unmapped = false;
    for filter in filters {
        match caps["fields"][&filter.field].as_object() {
            Some(types) if types.values().any(|cap| cap["searchable"] != json!(true)) => {
                return Some(Some((Why::NotSearchable, format!("{} (in a filter, not indexed)", filter.field))));
            }
            Some(_) => {}
            None => unmapped |= matches!(filter.operator, Operator::Is | Operator::Exists),
        }
    }
    unmapped.then_some(None)
}

/// The time this index covers. The plan's times are whole milliseconds, so
/// adding one keeps the last event.
fn whole(row: &Row) -> Slice {
    Slice { from: row.first.timestamp_millis(), to: row.last.timestamp_millis() + 1 }
}

/// What an index was called before ILM moved it. ILM adds a prefix when it
/// makes an index cold or frozen, and when it shrinks one ("shrink-x1y2-").
pub fn original_name(index: &str) -> &str {
    let index = index.strip_prefix("partial-").unwrap_or(index);
    let index = index.strip_prefix("restored-").unwrap_or(index);
    match index.strip_prefix("shrink-").and_then(|rest| rest.split_at_checked(4)) {
        Some((_, rest)) if rest.starts_with('-') => &rest[1..],
        _ => index,
    }
}

fn is_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpError>().is_some_and(|e| e.status == 404)
}

/// Once ILM renames an index of a data stream, its old name is no longer part of
/// the stream. An analyst who can only read the stream is then told that the old
/// name is forbidden, not that it is missing.
fn may_have_moved(error: &anyhow::Error) -> bool {
    is_missing(error) || error.downcast_ref::<HttpError>().is_some_and(|e| e.status == 403)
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

fn undated_key(ioc: &Ioc) -> (Group, String) {
    (ioc.group.clone(), ioc.value.clone())
}

/// Was everything in scope searched for this IOC?
fn covered<W>(ioc: &Ioc, results: &Results<W>) -> bool {
    results.searched.contains(&ioc.group)
        && !results.gaps.iter().any(|gap| gap.groups.contains(&ioc.group))
        && results.undated.as_ref().is_some_and(|undated| !undated.contains_key(&undated_key(ioc)))
}

/// Why not everything was searched for this IOC. The opposite of `covered`.
fn reasons<W>(ioc: &Ioc, results: &Results<W>) -> BTreeSet<&'static str> {
    let gaps = results.gaps.iter().filter(|gap| gap.groups.contains(&ioc.group));
    let mut reasons: BTreeSet<_> = gaps.map(|gap| gap.why.name()).collect();
    if reasons.is_empty() && !results.searched.contains(&ioc.group) {
        reasons.insert("unmapped");
    }
    match &results.undated {
        None => drop(reasons.insert("not checked")),
        Some(undated) if undated.contains_key(&undated_key(ioc)) => drop(reasons.insert("no @timestamp")),
        Some(_) => {}
    }
    reasons
}

/// Until the search is finished, there is always more to search.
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
    let covered = results.gaps.is_empty() && iocs.iter().all(|ioc| covered(ioc, results));
    println!("\nCoverage: {}", if covered { "complete" } else { "partial" });
    for (label, count) in unmapped_counts(results) {
        let filter = if results.filtered { ", or a field that the filters need," } else { "" };
        println!("  {label} fields{filter} are unmapped in {count} of {} indices.", results.done.len());
    }
    if results.gaps.is_empty() {
        return;
    }
    println!("\nNot searched (a count with a + is a minimum)");
    let (excluded, problems): (Vec<&Gap>, Vec<&Gap>) =
        results.gaps.iter().partition(|gap| gap.why == Why::Excluded);
    for gap in problems.iter().take(GAPS_SHOWN) {
        let kinds = type_names(&gap.groups);
        println!(
            "  {}: {}, {} to {}, for {} ({})",
            gap.why.name(), gap.index, show(gap.slice.from), show(gap.slice.to), kinds.join("/"), gap.detail
        );
    }
    if problems.len() > GAPS_SHOWN {
        println!("  ... and {} more, listed in the results file", problems.len() - GAPS_SHOWN);
    }
    let mut reasons: BTreeMap<&str, (usize, Slice)> = BTreeMap::new();
    for gap in excluded {
        let (count, slice) = reasons.entry(&gap.detail).or_insert((0, gap.slice));
        *count += 1;
        *slice = Slice { from: slice.from.min(gap.slice.from), to: slice.to.max(gap.slice.to) };
    }
    for (reason, (count, slice)) in reasons {
        println!("  excluded: {count} indices, {} to {} ({reason})", show(slice.from), show(slice.to));
    }
}

fn print_undated(undated: &Result<u64>) {
    match undated {
        Ok(0) => {}
        Ok(1) => println!("\nWARNING: 1 matching event has no @timestamp, so it is not in the results above."),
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
    use std::sync::atomic::Ordering;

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
            docs: None,
        }
    }

    fn ip_caps() -> Value {
        json!({ "indices": ["day"], "fields": { "destination.ip": { "ip": { "searchable": true } } } })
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

    async fn search(elastic: &Elastic, list: &str) -> (Vec<Verdict>, Results<Vec<u8>>, Result<u64>) {
        let iocs = ioc::parse_list(list).unwrap();
        let options = options();
        let scope = scope(&iocs);
        let search = Search::new(elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day")]).await.unwrap();
        let (results, undated) = search.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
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
            limits: Limits { parallel: 2, frozen: 1, timeout: 60 },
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
                json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
            } else if path.contains("_field_caps") {
                ip_caps()
            } else {
                search_reply(body, HOUR)
            })
        })
        .await;
        let (verdicts, results, undated) = search(&elastic, TWO_IPS).await;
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
            } else if path.contains("_settings") {
                return (200, json!({ "day": { "settings": { "index.number_of_shards": "1" } } }));
            }
            let mut reply = search_reply(body, HOUR);
            let range = &body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
            if let (Some(from), Some(to)) = (range["gte"].as_i64(), range["lt"].as_i64()) {
                reply["timed_out"] = json!(to - from > HOUR);
            }
            (200, reply)
        })
        .await;
        let (verdicts, results, _) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Match, Verdict::NoMatch]);
        assert_eq!(results.found[0].count, 1); // not counted again after a cut
        assert!(results.work.record(&BTreeSet::new(), &BTreeSet::new())["queries_avoided"].as_u64() > Some(0));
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
        let (verdicts, results, _) = search(&elastic, TWO_IPS).await;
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
                return (200, json!({ "day": { "settings": { "index.number_of_shards": "1" } } }));
            }
            let mut reply = search_reply(body, -1);
            reply["_shards"] = json!({ "total": 2, "successful": 1, "failed": 1 });
            (200, if path.contains("_field_caps") { ip_caps() } else { reply })
        })
        .await;
        let (verdicts, _, undated) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Partial, Verdict::Partial]);
        assert!(undated.is_err());
    }

    /// Which shard a request is for
    fn shard(path: &str) -> Option<&str> {
        path.split_once("_shards:").map(|(_, shard)| shard)
    }

    async fn search_three_shards(elastic: &Elastic) -> (Vec<Ioc>, Results<Vec<u8>>) {
        let iocs = ioc::parse_list(TWO_IPS).unwrap();
        let options = options();
        let scope = scope(&iocs);
        let search = Search::new(elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![Row { shards: 3, ..row("day") }]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::new()).await.unwrap();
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
        let (iocs, results) = search_three_shards(&elastic).await;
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
                Some("1") => calls.fetch_add(1, Ordering::Relaxed) < 5,
                _ => false,
            };
            if broken {
                reply["_shards"] = json!({ "total": 3, "successful": 2, "failed": 1 });
            }
            (200, reply)
        })
        .await;
        let (iocs, results) = search_three_shards(&elastic).await;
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
        let (verdicts, results, _) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Match, Verdict::Partial]);
        assert_eq!((results.found[0].count, results.found[0].saved), (1, 1));
        assert!(!covered(&iocs[0], &results));
        assert_eq!(results.gaps.len(), 1);
    }

    #[tokio::test]
    async fn a_resumed_search_searches_only_what_is_missing() {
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
        let (_, results) = search_three_shards(&first).await;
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
        let search = Search::new(&second, &options.limits, &scope, journal, file);
        search.search_all(vec![Row { shards: 3, ..row("partial-day") }]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::new()).await.unwrap();
        assert!(results.gaps.is_empty());
        assert_eq!(results.found[0], Found { count: 2, first: HOUR, last: 2 * HOUR, saved: 2 });
        let (_, journal) = journal::read(results.out.as_slice()).unwrap();
        assert!(journal.done.contains_key("day"));
        assert_eq!(String::from_utf8(results.out).unwrap().matches("\"type\":\"event\"").count(), 2);
    }

    #[tokio::test]
    async fn renamed_indices_are_followed() {
        // 403 is what an analyst gets who can only read the data stream
        for (status, on_search) in [(404, false), (403, false), (403, true)] {
            let elastic = fake(move |path, body| {
                let caps = path.contains("_field_caps");
                if path.starts_with("/day/") && caps != on_search {
                    (status, json!({ "error": { "reason": "no such index [day]" } }))
                } else if path.contains("_settings") {
                    (200, json!({ "partial-day": { "settings": { "index.number_of_shards": "1" } } }))
                } else if caps {
                    (200, ip_caps())
                } else {
                    (200, search_reply(body, HOUR))
                }
            })
            .await;
            let (verdicts, results, _) = search(&elastic, TWO_IPS).await;
            assert_eq!(verdicts, [Verdict::Match, Verdict::NoMatch], "{status}");
            assert!(results.gaps.is_empty());
        }
    }

    #[tokio::test]
    async fn deleted_indices_are_partial() {
        let elastic = fake(|path, body| {
            if path.starts_with("/day/") {
                (404, json!({ "error": { "reason": "no such index [day]" } }))
            } else if path.contains("_settings") {
                (200, json!({ "another-day": { "settings": { "index.number_of_shards": "1" } } }))
            } else {
                (200, search_reply(body, -1))
            }
        })
        .await;
        let (verdicts, _, undated) = search(&elastic, TWO_IPS).await;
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
            (200, if path.contains("_settings") {
                json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
            } else if path.contains("_field_caps") {
                ip_caps()
            } else {
                search_reply(body, -1)
            })
        })
        .await;
        let (verdicts, _, _) = search(&elastic, "198.51.100.1\nbad.example").await;
        assert_eq!(verdicts, [Verdict::NoMatch, Verdict::Partial]);
    }

    #[tokio::test]
    async fn one_index_with_the_field_is_enough_for_no_match() {
        let elastic = fake(|path, body| {
            (200, if path.starts_with("/dns/_field_caps") {
                json!({ "indices": ["dns"], "fields": { "url.domain": { "keyword": { "searchable": true } } } })
            } else if path.contains("_field_caps") {
                ip_caps()
            } else if path.contains("_settings") {
                json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
            } else {
                search_reply(body, -1)
            })
        })
        .await;
        let iocs = ioc::parse_list("bad.example").unwrap();
        let options = options();
        let scope = scope(&iocs);
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day"), row("dns")]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::NoMatch);
        assert_eq!(results.unmapped, [("day".to_string(), vec![Group::standard(Kind::Subdomains)])]);
    }

    #[tokio::test]
    async fn narrowed_fields_are_covered_on_their_own() {
        // Only destination.ip is mapped, so the second IOC was never searched for
        let elastic = fake(|path, body| {
            (200, if path.contains("_settings") {
                json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
            } else if path.contains("_field_caps") { ip_caps() } else { search_reply(body, -1) })
        })
        .await;
        let mut iocs = ioc::parse_list(TWO_IPS).unwrap();
        iocs[1].group.fields = vec!["source.ip".into()];
        let options = options();
        let scope = scope(&iocs);
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day")]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::NoMatch);
        assert_eq!(verdict(&iocs[1], &results.found[1], &results, true), Verdict::Partial);
    }

    #[test]
    fn filter_fields_must_be_searchable() {
        let blocked = |caps: Value, operator| {
            let filter = Filter { field: "host.name".into(), operator, values: vec!["web".into()] };
            blocked_by_filter(&json!({ "fields": caps }), &[filter]).map(|result| result.is_some())
        };
        let mapped = |searchable: bool| json!({ "host.name": { "keyword": { "searchable": searchable } } });
        assert_eq!(blocked(mapped(true), Operator::Is), None);
        assert_eq!(blocked(mapped(false), Operator::IsNot), Some(true));
        assert_eq!(blocked(json!({}), Operator::Is), Some(false));
        assert_eq!(blocked(json!({}), Operator::NotExists), None);
    }

    #[tokio::test]
    async fn a_filter_no_index_can_apply_is_not_no_match() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_settings") {
                json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
            } else if path.contains("_field_caps") {
                ip_caps()
            } else {
                search_reply(body, -1)
            })
        })
        .await;
        let mut scope = scope(&ioc::parse_list(TWO_IPS).unwrap());
        scope.filters = vec![Filter { field: "host.name".into(), operator: Operator::Exists, values: Vec::new() }];
        let options = options();
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day")]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&scope.iocs[0], &results.found[0], &results, true), Verdict::Partial);
    }

    #[test]
    fn subdomains_are_searched_together() {
        let iocs: Vec<Ioc> = (0..100).flat_map(|n| ioc::parse_list(&format!("bad{n}.example")).unwrap()).collect();
        let fields = ["url.domain", "source.domain"];
        let batch: Vec<_> = iocs.iter().map(|ioc| ioc.query(&fields)).enumerate().collect();
        let query = any_of(&batch);
        let any = query["bool"]["should"].as_array().unwrap();
        for field in fields {
            let patterns: Vec<&str> = any.iter().filter_map(|clause| clause["regexp"][field]["value"].as_str()).collect();
            assert_eq!(patterns.len(), 2);
            assert!(patterns.iter().all(|pattern| pattern.len() <= 1_000));
            let names: Vec<&str> = patterns
                .iter()
                .flat_map(|pattern| pattern.strip_prefix(".*\\.(").unwrap().strip_suffix(')').unwrap().split('|'))
                .collect();
            assert_eq!(names, (0..100).map(|n| format!("bad{n}\\.example")).collect::<Vec<_>>());
            // The domains themselves are still looked up one by one
            assert_eq!(any.iter().filter(|clause| clause["term"][field].is_object()).count(), 100);
        }
        assert!(!query.to_string().contains("wildcard"));
    }

    #[tokio::test]
    async fn few_domains_are_counted_at_once() {
        // bad33.example has a subdomain in the data
        let elastic = fake(|path, body| {
            if path.contains("_field_caps") {
                return (200, json!({ "indices": ["day"], "fields": { "url.domain": { "keyword": { "searchable": true } } } }));
            }
            let text = body["query"].to_string();
            let hit = u32::from(text.contains("bad33\\\\.example") || text.contains("*.bad33.example"));
            let mut reply = json!({
                "timed_out": false, "took": 1, "_shards": { "total": 1, "successful": 1, "failed": 0 },
                "hits": { "total": { "value": hit }, "hits": [{ "_index": "day", "_id": "1", "_source": {} }] }
            });
            if let Some(filters) = body["aggs"]["iocs"]["filters"]["filters"].as_object() {
                assert!(filters.len() <= FEW, "{} domains at once", filters.len());
                let buckets: Value = filters.iter().map(|(i, query)| {
                    let count = u32::from(query.to_string().contains("bad33"));
                    (i.clone(), json!({ "doc_count": count, "first": { "value": 5 }, "last": { "value": 5 } }))
                }).collect();
                reply["aggregations"]["iocs"]["buckets"] = buckets;
            }
            (200, reply)
        })
        .await;
        let list: String = (0..100).map(|n| format!("bad{n}.example\n")).collect();
        let scope = scope(&ioc::parse_list(&list).unwrap());
        let options = options();
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day")]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::new()).await.unwrap();
        for (ioc, found) in scope.iocs.iter().zip(&results.found) {
            assert_eq!(found.count, u64::from(ioc.value == "*.bad33.example"), "{}", ioc.value);
        }
        assert!(results.gaps.is_empty());
    }

    #[test]
    fn filters_are_in_every_search() {
        let filter = Filter { field: "host.name".into(), operator: Operator::Exists, values: Vec::new() };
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
        // An exact domain from an older search has fields that are not standard now
        iocs[0].group = Group::from_name("domain").unwrap();
        assert!(check_added_fields(&elastic, &scope(&iocs[..1])).await.is_ok());
    }

    #[tokio::test]
    async fn matches_without_a_time_are_not_no_match() {
        let elastic = fake(|path, body| {
            if path.contains("_settings") {
                return (200, json!({ "day": { "settings": { "index.number_of_shards": "1" } } }));
            } else if path.contains("_field_caps") {
                return (200, ip_caps());
            }
            let mut reply = search_reply(body, -1);
            if !body["query"]["bool"]["must_not"].is_null() {
                reply["hits"]["total"]["value"] = json!(3);
                reply["aggregations"]["iocs"]["buckets"]["1"]["doc_count"] = json!(3);
            }
            (200, reply)
        })
        .await;
        let (verdicts, _, undated) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::NoMatch, Verdict::Partial]);
        assert_eq!(undated.unwrap(), 3);
    }

    #[tokio::test]
    async fn fields_that_could_not_be_read_are_not_unmapped() {
        let elastic = fake(|path, body| {
            (200, if path.contains("_field_caps") {
                json!({ "indices": [], "fields": {}, "failed_indices": 1 })
            } else {
                search_reply(body, -1)
            })
        })
        .await;
        let (verdicts, results, _) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Partial, Verdict::Partial]);
        assert_eq!(results.gaps[0].why, Why::Failed);
    }

    #[test]
    fn fields_of_many_indices_are_split() {
        let split = split_caps(&json!({
            "indices": ["a", "b", "c"],
            "fields": {
                "source.ip": { "ip": { "searchable": true } },
                "url.domain": {
                    "keyword": { "searchable": false, "indices": ["a", "b"], "non_searchable_indices": ["b"] },
                    "unmapped": { "searchable": false, "indices": ["c"] }
                }
            }
        }));
        let (ip, domain) = (Group::standard(Kind::Ip), Group::standard(Kind::Domain));
        let usable = |name: &str| usable_fields(&split[name], &domain, false);
        assert_eq!(usable("a"), (vec!["url.domain"], None));
        assert!(usable("b").1.is_some());
        assert_eq!(usable("c"), (vec![], None));
        assert_eq!(usable_fields(&split["c"], &ip, false).0, ["source.ip"]);
    }

    #[test]
    fn original_names_lose_what_ilm_added() {
        for name in ["logs-1", "partial-logs-1", "restored-logs-1", "shrink-x1y2-logs-1", "partial-shrink-x1y2-logs-1"] {
            assert_eq!(original_name(name), "logs-1");
        }
        assert_eq!(original_name("shrink-wrap"), "shrink-wrap");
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
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day")]).await.unwrap();
        search.exclude(&[row("partial-day")]);
        let (results, _) = search.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::Match);
        assert_eq!(verdict(&iocs[1], &results.found[1], &results, true), Verdict::Partial);
    }
}
