//! The `search` command: search for IOCs, and account for everything not searched.
//!
//! Each index is searched on its own, over a slice of time. A slice that times
//! out is cut in half and tried again, and later slices on the same tier start
//! at the size that worked. If some shards fail, each shard is asked on its own,
//! so the ones that work still count. What fails is tried once more at the end
//! of the search. A slice that still cannot be searched is
//! recorded as a gap, and an IOC is only "no match" if it has no gaps and at
//! least one index had a field that could hold it. See GLOSSARY.md for the terms.

use crate::auth::{self, Data};
use crate::fields::{self, AUTOMATIC, Blocked, CLASSES, Class, Field, How, Lookup, Rules, Survey, Usable};
use crate::filter::Filter;
use crate::ioc::{self, BELOW, DOT, Group, Ioc, Kind};
use crate::journal::{self, Found, Journal, OnlyFor, Scope, Searched, iso};
use crate::metrics::{Size, Work};
use crate::nodes::{self, Copies, Shards};
use crate::pace::Pace;
use crate::plan::{self, Limits, Plan, Row};
use crate::quiet::Quiet;
use crate::remote;
use crate::request::{self, ShardsFailed, Slice, halve, is_timeout, millis, range};
use crate::reuse::{self, Mark, Reuse, SEARCHES_LIKE, missed_by};
use crate::templates::{self, Chosen};
use crate::time::{Time, last_days};
use crate::unseen;
use crate::{Elastic, HttpError, is_too_heavy, store};
use anyhow::{Context, Result, bail, ensure};
use futures::{StreamExt, TryStreamExt, stream};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fs::File;
use std::io::{BufRead, BufReader, IsTerminal, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
/// Elasticsearch needs up to 0.4 MB of memory for each pattern, on each shard. An
/// index with many domain fields needs one for each domain and field.
const MOST_PATTERNS: usize = 2_000;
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
/// The least time between two reports. The page asks every 1.5 seconds. With 40 searches
/// running, a report for each reply from Elasticsearch took all of the server's time.
const PUBLISH_EVERY: Duration = Duration::from_secs(1);
/// The reason if no data was chosen for this type of IOC
pub const NOT_CHOSEN: &str = "not chosen";
/// How often to look for results that were not shared yet
const LATE: Duration = Duration::from_millis(250);

pub struct Options {
    /// The results file of a search to carry on with. Otherwise, the next three
    /// are needed.
    pub resume: Option<PathBuf>,
    /// The results file of a search to do again, without what has not changed since
    pub again: Option<PathBuf>,
    pub target: Option<String>,
    /// More data and fields, from these
    pub templates: Vec<templates::Content>,
    pub iocs: Option<PathBuf>,
    pub days: Option<i64>,
    pub out: Option<PathBuf>,
    pub limits: Limits,
    /// Tiers the analyst must agree to search
    pub confirm: Vec<String>,
    pub search_message: bool,
    pub rules: Rules,
    pub yes: bool,
    pub no: bool,
}

/// Why something in scope was not searched
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Ord, Eq)]
pub enum Why {
    TimedOut,
    Failed,
    Excluded,
    NotSearchable,
    /// A role hides some of its events or fields, so nobody knows what is in them
    Limited,
}

impl Why {
    pub fn name(self) -> &'static str {
        match self {
            Why::TimedOut => "timed out",
            Why::Failed => "failed",
            Why::Excluded => "excluded",
            Why::NotSearchable => "not searchable",
            Why::Limited => "limited by a role",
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

/// How large a piece one tier can manage, going by what lately worked or timed out.
///
/// Smaller pieces are not always faster: to find domains with their subdomains,
/// Elasticsearch reads every distinct name, however short the slice. So larger ones are
/// tried now and then even if small ones are slow, but less often each time that fails.
struct Manageable {
    /// In events
    most: f64,
    slow_in_a_row: u32,
    /// Try larger pieces after this many slow ones
    patience: u32,
    trying_larger: bool,
}

const PATIENCE: u32 = 4;

impl Default for Manageable {
    fn default() -> Self {
        Self { most: f64::MAX, slow_in_a_row: 0, patience: PATIENCE, trying_larger: false }
    }
}

impl Manageable {
    fn timed_out(&mut self, events: f64) {
        self.most = self.most.min(events / 2.0);
        self.slow_in_a_row = 0;
        if self.trying_larger {
            self.patience = self.patience.saturating_mul(2);
            self.trying_larger = false;
        }
    }

    fn worked(&mut self, events: f64, plenty_of_time_left: bool) {
        if events <= self.most / 4.0 {
            return; // says nothing about larger ones
        }
        if self.trying_larger && events > self.most / 2.0 {
            self.patience = PATIENCE;
            self.trying_larger = false;
        }
        self.slow_in_a_row += 1;
        if plenty_of_time_left || self.slow_in_a_row >= self.patience {
            self.most *= 2.0;
            self.slow_in_a_row = 0;
            self.trying_larger = true;
        }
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
    /// The fields that matched (see `with_names`)
    #[serde(default)]
    matched_queries: BTreeSet<String>,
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
    /// The shards that did not answer. Empty if the index failed before that.
    shards: Range<usize>,
    /// The nodes that hold the shard, if there is only one
    nodes: Vec<String>,
}

/// What one search slice returned for one IOC
struct Match {
    ioc: usize,
    count: u64,
    first: i64,
    last: i64,
    events: Vec<Event>,
}

/// A matching event to save
struct Event {
    /// For the results file
    line: String,
    fields: BTreeSet<String>,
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
    /// See `Scope::not_chosen`
    not_chosen: BTreeSet<Class>,
    only: OnlyFor,
    /// Indices where the fields for some groups of IOCs, or for a filter, are unmapped
    unmapped: Vec<(String, Vec<Group>)>,
    /// See `Journal`
    like: u32,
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
    no_data_before: Option<Time>,
    /// Holes in the data itself
    quiet: Option<Quiet>,
    /// What the shards said. Empty until the search is finished.
    shards: Shards,
    out: W,
    /// Original names of the indices gone through so far
    done: BTreeSet<String>,
    /// Matching events in each index, by original name and the place of the IOC
    matches: BTreeMap<String, BTreeMap<usize, u64>>,
    /// Indices with results from an earlier search, and which one searched them
    reused: BTreeMap<String, String>,
    /// How this search compares with the one it follows
    reuse: Option<Reuse>,
    /// When events of earlier runs, or of an earlier search, expired
    removed_at: Option<i64>,
}

struct Search<'a, W> {
    elastic: &'a Elastic,
    target: &'a str,
    iocs: &'a [Ioc],
    filters: &'a [Filter],
    lookup: Lookup,
    /// The fields found while planning, as JSON
    survey: Value,
    earlier: Earlier,
    timeout: u64,
    parallel: usize,
    /// Indices to search, including those finished earlier
    total: usize,
    /// The tier of each index in the plan, by original name
    tiers: BTreeMap<String, String>,
    /// How many shards each index in the plan has and where, by original name
    shards: BTreeMap<String, (usize, Copies)>,
    /// Tiers the analyst chose not to search
    excluded: Vec<String>,
    /// How many events one search can cover before it times out, by tier
    manageable: Mutex<HashMap<Arc<str>, Manageable>>,
    /// How many patterns to use in one search
    most_patterns: AtomicUsize,
    only: OnlyFor,
    /// All the data this search has touched, by `source_name`
    data: Data,
    progress: Option<Progress>,
    /// When the last report was shared, and how long that took
    published: Mutex<Option<(Instant, Duration)>>,
    pace: Mutex<Pace>,
    /// The latest results were not shared, because it was too soon
    unshared: AtomicBool,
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
    pub survey: Survey,
    /// For each index, to see later whether it has changed
    marks: BTreeMap<String, Mark>,
    /// See `Data`
    unconfirmed: BTreeSet<String>,
    /// See `Journal::limited`
    limited: BTreeSet<String>,
    only: OnlyFor,
    /// What comes from an earlier search
    pub reuse: Option<Reuse>,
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

/// Look up where the data in scope is now. `earlier` is the results file of the search
/// that this one follows, or why that can't be used.
pub async fn prepare(
    elastic: &Elastic,
    scope: Scope,
    journal: Journal,
    limits: &Limits,
    earlier: Option<Result<PathBuf>>,
) -> Result<Ready> {
    ensure!(!journal.is_outdated(&scope), OUTDATED);
    // Later on, the results file knows what was there
    if journal.planned.is_empty() {
        plan::check_patterns(elastic, &scope.target, limits).await?;
    }
    let plan = plan::fetch(elastic, &scope.target, scope.start, scope.end, limits).await?;
    let only = only_for(elastic, &scope, &plan, &journal).await?;
    // Neighbours by name are often from one source, with the same fields. That
    // keeps the replies small.
    let mut names: Vec<String> = plan.rows.iter().map(|row| row.name.clone()).collect();
    names.sort_by(|a, b| original_name(a).cmp(&original_name(b)));
    let survey = fields::survey(elastic, &scope, &only, names, limits.parallel, source_name).await;
    let access = reuse::access(elastic).await;
    let mark = |row: &Row| {
        let mut fields = survey.fingerprints.get(&row.name)?.clone();
        if let Some(only) = only.get(&*original_name(&row.name)) {
            fields += &format!(" {only:?}");
        }
        let mark = Mark::new(row.version.as_ref()?, &fields, access.as_ref()?);
        Some((original_name(&row.name).to_string(), mark))
    };
    // What was searched with less access is not searched again when this one is resumed
    let mut limited = journal.limited.clone();
    let indices = plan.rows.iter().map(|row| &row.name).chain(plan.empty.iter().map(|index| &index.name));
    let (elsewhere, here): (Vec<&String>, Vec<&String>) = indices.partition(|name| remote::is_remote(name));
    limited.extend(auth::limited(elastic, &scope.target, here.into_iter().map(String::as_str)).await?);
    let elsewhere = elsewhere.into_iter().cloned().collect();
    let hidden = remote::hidden(elastic, elsewhere, &Lookup::new(&scope).names, limits.parallel).await;
    limited.extend(hidden.iter().map(|name| original_name(name).into_owned()));
    let marks: BTreeMap<String, Mark> = plan.rows.iter().filter_map(mark).collect();
    let reuse = match (&scope.earlier, earlier) {
        (Some(name), Some(path)) => {
            let (name, scope) = (name.clone(), scope.clone());
            // Files can be large, so read them where waiting is allowed
            let earlier = tokio::task::spawn_blocking(move || reuse::Earlier::read(&path?, &name, &scope)).await?;
            Some(Reuse::new(earlier, &plan, &marks, &limited, &journal))
        }
        _ => None,
    };
    // Without an owner, nobody's access can change
    let mut unconfirmed = BTreeSet::new();
    if scope.owner.is_some() {
        let now = plan_sources(&plan);
        // Of indices that are gone by now, the last answer counts
        unconfirmed.extend(journal.unconfirmed.difference(&now).cloned());
        unconfirmed.extend(auth::unconfirmed(elastic, now).await);
    }
    Ok(Ready { scope, journal, plan, survey, marks, unconfirmed, limited, only, reuse })
}

/// Which indices are not in scope for every type of IOC, including those from earlier runs.
/// An index stays in scope for the same types when a search is resumed, because the results
/// file says of it as a whole that it is done.
async fn only_for(elastic: &Elastic, scope: &Scope, plan: &Plan, journal: &Journal) -> Result<OnlyFor> {
    let mut all = journal.only.clone();
    if scope.targets.is_empty() {
        return Ok(all);
    }
    let mut found = OnlyFor::new();
    for (class, target) in &scope.targets {
        for name in plan::list(elastic, target).await?.keys() {
            found.entry(original_name(name).into()).or_default().insert(*class);
        }
    }
    // An index that was there before and after these lists was there during all of them.
    // Another one could be missing from only some, so search it for everything.
    let after = plan::list(elastic, &scope.target).await?;
    let after: BTreeSet<Cow<str>> = after.keys().map(|name| original_name(name)).collect();
    for name in plan_names(plan).map(original_name).filter(|name| !journal.planned.contains_key(&**name)) {
        let classes = found.remove(&*name).filter(|_| after.contains(&name));
        let classes = classes.unwrap_or_else(|| scope.targets.keys().copied().collect());
        if classes.len() < CLASSES.len() {
            all.insert(name.into(), classes);
        }
    }
    Ok(all)
}

/// Those of the groups that an index is in scope for
fn groups_for(groups: &[Group], only: &OnlyFor, index: &str) -> Vec<Group> {
    let only = only.get(&*original_name(index));
    let is_in_scope = |group: &&Group| only.is_none_or(|classes| classes.contains(&Class::of(group.kind)));
    groups.iter().filter(is_in_scope).cloned().collect()
}

impl Ready {
    /// Indices that still need searching. Cheap tiers come first, so the analyst
    /// has results before the slow part starts.
    pub fn left(&self) -> Vec<Row> {
        let done = &self.journal.done;
        let reused = |name: &str| self.reuse.as_ref().is_some_and(|reuse| reuse.indices.contains(name));
        let left = |row: &&Row| !done.contains_key(&*original_name(&row.name)) && !reused(&original_name(&row.name));
        let mut rows: Vec<Row> = self.plan.rows.iter().filter(left).cloned().collect();
        rows.sort_by_key(Row::cost);
        rows
    }

    /// Nothing is in range and nothing was searched before, so there is nothing to say.
    pub fn is_empty(&self) -> bool {
        self.plan.rows.is_empty() && self.plan.failed.is_empty() && self.journal.planned.is_empty()
    }

    /// How this search compares with the earlier one, for the web API. Null if there is none.
    pub fn reuse_record(&self) -> Value {
        self.reuse.as_ref().map_or(Value::Null, |reuse| reuse.record(&self.journal.reused))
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
    let Ready { scope, mut journal, plan, survey, marks, unconfirmed, limited, only, mut reuse } = ready;
    let mut file = open_results(path, &scope, &journal)?;
    let gone = save_plan(&mut file, &scope, &journal, &plan, &marks, &unconfirmed, &limited, &only)?;
    journal.only = only.clone();
    for row in &plan.rows {
        journal.work.plan(&original_name(&row.name), Size::of(row));
    }
    if let Some(copy) = reuse.take() {
        (file, journal, reuse) = tokio::task::spawn_blocking(move || {
            copy.copy(&mut file, &mut journal)?;
            anyhow::Ok((file, journal, Some(copy)))
        })
        .await??;
    }
    let (excluded, rows): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|row| is_on_any(row, exclude));
    let (last, first): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|row| is_on_any(row, last));

    // If the analyst excluded tiers, leave them alone in every later search too
    let mut check_undated: BTreeSet<String> = plan.rows.iter().map(|row| row.name.clone()).collect();
    for row in &excluded {
        check_undated.remove(&row.name);
    }
    check_undated.extend(
        plan.empty.iter().filter(|index| !exclude.iter().any(|tier| index.is_on(tier))).map(|index| index.name.clone()),
    );
    if let Some(reuse) = &reuse {
        check_undated.retain(|name| reuse.check_undated(name, &journal));
    }

    // Matches from indices that are gone by now still count
    let mut names = journal_sources(&journal);
    names.extend(plan_sources(&plan));
    let data = Data { names, unconfirmed };
    let mut search = Search::new(elastic, limits, &scope, journal, file);
    search.data = data.clone();
    search.survey = survey.record();
    search.progress = progress;
    search.excluded = exclude.to_vec();
    search.total = plan.rows.len() - excluded.len();
    let pace = search.pace.get_mut().expect("a search panicked");
    first.iter().chain(&last).for_each(|row| pace.plan(&row.actual, row.events));
    search.tiers = plan.rows.iter().map(|row| (original_name(&row.name).to_string(), row.actual.clone())).collect();
    let known = plan.rows.iter().map(|row| (&row.name, (row.shards, row.copies.clone())));
    let failed = plan.failed.iter().filter_map(|index| Some((&index.name, (index.shards?, Copies::new()))));
    search.shards = known.chain(failed).map(|(name, shards)| (original_name(name).to_string(), shards)).collect();
    // Indices finished earlier may have been deleted since
    let tiers = &search.tiers;
    search.results.get_mut().expect("a search panicked").done.retain(|name| tiers.contains_key(name));
    search.results.get_mut().expect("a search panicked").no_data_before = no_data_before(&plan.rows, scope.start);
    search.results.get_mut().expect("a search panicked").quiet = Some(Quiet::find(&plan, scope.start, scope.end));
    search.results.get_mut().expect("a search panicked").reuse = reuse;
    search.exclude(&excluded);
    let all_groups = groups_of(&scope.iocs);
    let groups = |index: &str| groups_for(&all_groups, &only, index);
    let scope_slice = Slice { from: scope.start.millis(), to: scope.end.millis() + 1 };
    for index in &plan.failed {
        let why = if index.timed_out { Why::TimedOut } else { Why::Failed };
        search.add_gap(&index.name, groups(&index.name), scope_slice, why, index.reason.clone());
    }
    for (index, slice) in limited_slices(&plan, &limited, scope_slice) {
        search.add_gap(index, groups(index), slice, Why::Limited, "a role hides some of its events or fields".into());
    }
    for (index, slice) in gone {
        search.add_gap(&index, groups(&index), slice, Why::Failed, "deleted before it was searched".into());
    }
    search.publish(&search.results.lock().expect("a search panicked"), true);
    search.search_all(first).await?;
    if !last.is_empty() {
        before_last(&scope.iocs, &search.results.lock().expect("a search panicked"));
        search.search_all(last).await?;
    }
    let (total, tiers, survey) = (search.total, search.tiers.clone(), search.survey.clone());
    let (results, undated) = search.finish(&check_undated).await?;
    let report = report(&scope.iocs, &results, total, &tiers, &data, &survey, Some(&undated));
    Ok(Finished { iocs: scope.iocs, results, undated, report })
}

/// Where a role hides something. Indices that seem empty only count if nothing else
/// of the same data stream does, because most really have no events in the range.
fn limited_slices<'a>(plan: &'a Plan, limited: &BTreeSet<String>, all: Slice) -> Vec<(&'a str, Slice)> {
    let is_limited = |name: &str| limited.contains(&*original_name(name));
    let rows = plan.rows.iter().filter(|row| is_limited(&row.name));
    let mut slices: Vec<(&str, Slice)> = rows.map(|row| (row.name.as_str(), whole(row))).collect();
    let known: BTreeSet<String> = slices.iter().map(|(name, _)| source_name(name)).collect();
    let empty = plan.empty.iter().map(|index| index.name.as_str());
    slices.extend(empty.filter(|name| is_limited(name) && !known.contains(&source_name(name))).map(|name| (name, all)));
    slices
}

/// Count the shards that this search asked, and add their nodes to the gaps. `planned` has how
/// many each index has and where, by original name.
async fn count_shards<W>(
    elastic: &Elastic,
    planned: &BTreeMap<String, (usize, Copies)>,
    results: &mut Results<W>,
) -> Shards {
    // An earlier search asked these
    let mut left_out: BTreeSet<Cow<str>> = results.reused.keys().map(|index| index.as_str().into()).collect();
    let mut failed: BTreeMap<Cow<str>, Vec<Range<usize>>> = BTreeMap::new();
    let mut names = BTreeMap::new();
    for gap in &results.gaps {
        let index = original_name(&gap.index);
        match gap.why {
            Why::TimedOut | Why::Failed => {
                if let Some((shards, _)) = planned.get(&*index).filter(|_| !remote::is_remote(&gap.index)) {
                    names.insert(gap.index.clone(), *shards);
                }
                failed.entry(index).or_default().push(gap.shards.clone());
            }
            Why::Excluded => drop(left_out.insert(index)),
            // These answered
            Why::NotSearchable | Why::Limited => {}
        }
    }
    // The search may have taken hours, and shards move
    let now: BTreeMap<String, Copies> = (nodes::look_up(elastic, &names).await.into_iter())
        .map(|(name, copies)| (original_name(&name).into_owned(), copies))
        .collect();
    let mut all = Shards::default();
    for (index, ranges) in &failed {
        if ranges.iter().any(Range::is_empty) {
            let nowhere = Copies::new();
            let planned = planned.get(&**index).map_or(&nowhere, |(_, copies)| copies);
            all.add_whole(now.get(&**index).unwrap_or(planned), planned);
        }
    }
    for (index, (shards, copies)) in planned {
        let failed = failed.get(index.as_str()).map_or(&[][..], |ranges| ranges);
        let is_left_out = left_out.contains(index.as_str()) || !results.done.contains(index);
        if failed.iter().any(Range::is_empty) || (failed.is_empty() && is_left_out) {
            continue;
        }
        let failed = failed.iter().flat_map(Range::clone).collect();
        all.add(*shards, now.get(index).unwrap_or(copies), copies, &failed);
    }
    for gap in results.gaps.iter_mut().filter(|gap| gap.shards.len() == 1) {
        let index = original_name(&gap.index);
        if let Some((_, copies)) = planned.get(&*index) {
            let shard = gap.shards.start;
            let now = now.get(&*index).unwrap_or(copies).get(&shard).map_or(&[][..], Vec::as_slice);
            gap.nodes = nodes::last_known(shard, now, copies).to_vec();
        }
    }
    all
}

fn is_on_any(row: &Row, tiers: &[String]) -> bool {
    tiers.iter().any(|tier| row.is_on(tier))
}

/// Write down which indices are in scope. Returns those that an earlier run
/// still had to search, but that are not there any more.
#[allow(clippy::too_many_arguments)]
fn save_plan(
    file: &mut File,
    scope: &Scope,
    journal: &Journal,
    plan: &Plan,
    marks: &BTreeMap<String, Mark>,
    unconfirmed: &BTreeSet<String>,
    limited: &BTreeSet<String>,
    only: &OnlyFor,
) -> Result<BTreeMap<String, Slice>> {
    let scope_slice = Slice { from: scope.start.millis(), to: scope.end.millis() + 1 };
    let mut now: BTreeMap<Cow<str>, Slice> =
        plan.rows.iter().map(|row| (original_name(&row.name), whole(row))).collect();
    now.extend(plan.failed.iter().map(|index| (original_name(&index.name), scope_slice)));
    let sizes: BTreeMap<Cow<str>, Size> =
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
            if let Some(mark) = marks.get(&**index) {
                record["mark"] = json!(mark);
            }
            if let Some(classes) = only.get(&**index) {
                record["only_for"] = json!(classes);
            }
            record
        })
        .collect();
    writeln!(
        file,
        "{}",
        json!({
            "type": "plan", "time": iso(Time::now().millis()), "searches_like": SEARCHES_LIKE,
            "unconfirmed": unconfirmed, "limited": limited, "indices": indices
        })
    )?;

    let empty: BTreeSet<Cow<str>> = plan.empty.iter().map(|index| original_name(&index.name)).collect();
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
    let mut file = store::create_new(path).with_context(|| format!("could not create {}", path.display()))?;
    writeln!(file, "{}", scope.record())?;
    Ok(file)
}

/// Read the results file of an earlier search.
pub fn read_results(path: &Path) -> Result<(Scope, Journal)> {
    journal::read(BufReader::new(open(path)?)).with_context(|| format!("could not resume from {}", path.display()))
}

/// The report of a search that was cut off, from its results file. Which tiers
/// its indices are on is not known, and "total" counts any that were excluded.
/// Null if it never got as far as searching.
pub fn cut_off_report(scope: &Scope, journal: Journal) -> Value {
    if journal.planned.is_empty() && journal.done.is_empty() && journal.searched.is_empty() {
        return Value::Null;
    }
    let data = Data { names: journal_sources(&journal), unconfirmed: journal.unconfirmed.clone() };
    // Files from before plans were saved don't say how much there was to search
    let total = (!journal.planned.is_empty())
        .then(|| journal.planned.keys().chain(journal.done.keys()).collect::<BTreeSet<_>>().len());
    let results = Results::new(scope, journal, std::io::sink()).0;
    let mut report = report(&scope.iocs, &results, 0, &BTreeMap::new(), &data, &Value::Null, None);
    report["progress"]["total"] = json!(total);
    report
}

/// Why a search from an older lauger can't be carried on with
pub const OUTDATED: &str = "an older version of lauger ran this search, and it missed some ways in which these IOCs \
                            can be logged. So search for them again, instead of carrying on with this";

/// In the report of an older lauger, take back what it can't know: that there is no match
/// for IOCs that this one finds in more ways.
pub fn mark_outdated(report: &mut Value) {
    let missed = missed_by(report["searches_like"].as_u64().map_or(1, |like| like as u32));
    let mut outdated = false;
    for result in report.get_mut("results").and_then(Value::as_array_mut).into_iter().flatten() {
        if !missed.iter().any(|kind| result["ioc_type"] == kind.name()) {
            continue;
        }
        outdated = true;
        if result["result"] == "match" {
            result["events_minimum"] = json!(true);
        } else {
            result["result"] = json!("partial");
        }
        result["coverage"] = json!("partial");
        let mut reasons = result["reasons"].as_array().cloned().unwrap_or_default();
        reasons.push(json!("older version"));
        result["reasons"] = json!(reasons);
    }
    if outdated {
        report["outdated"] = json!(true);
        report["coverage"] = json!("partial");
        if report["problem"].is_null() {
            report["problem"] = json!(OUTDATED);
        }
    }
}

/// Note which tiers the analyst left out, where that is all that is missing. An analyst's own
/// choice is no fault, so it must be told apart from the other reasons for "partial".
///
/// Each result gets `left_out` if everything else was searched for it, and the report
/// if that is true of every result. Types of IOC that no data was chosen for, such as
/// "hashes", are such a choice too, and also in the report's list.
pub fn mark_left_out(report: &mut Value) {
    let tiers = report["tiers"].as_array().cloned().unwrap_or_default();
    let count = |tier: &Value, field: &str| tier[field].as_u64().unwrap_or(0);
    let left_out: Vec<&str> =
        tiers.iter().filter(|tier| count(tier, "excluded") > 0).filter_map(|tier| tier["tier"].as_str()).collect();
    let searched: u64 = tiers.iter().map(|tier| count(tier, "searched") + count(tier, "partial")).sum();
    let undated = report["undated_events"] != 0;
    let classes = report["not_chosen"].as_array().into_iter().flatten();
    let not_chosen: Vec<&str> =
        classes.filter_map(|class| Class::from_name(class.as_str()?)).map(|class| class.plural()).collect();
    let Some(results) = report.get_mut("results").and_then(Value::as_array_mut) else { return };
    let mut only_that = !(left_out.is_empty() && not_chosen.is_empty()) && !undated;
    for result in results.iter_mut().filter(|result| result["coverage"] != "complete") {
        if result["reasons"] == json!([NOT_CHOSEN]) {
            continue; // a choice too, and the report says it for the whole type
        }
        // If none of the searched data has the fields, nothing was searched for this IOC
        let without = result["indices_without_fields"].as_u64().unwrap_or(0);
        if !left_out.is_empty() && result["reasons"] == json!([Why::Excluded.name()]) && without < searched {
            result["left_out"] = json!(left_out);
        } else {
            only_that = false;
        }
    }
    if only_that && report["coverage"] != "complete" {
        report["left_out"] = json!([left_out, not_chosen].concat());
    }
}

/// The tiers that a search looked at, from its report, fastest first. Of a tier that was left
/// out by choice, earlier runs may have searched a part, and that must not look like all of it.
pub fn tiers_searched(report: &Value) -> Vec<String> {
    let with = |fields: &[&str]| -> Vec<&str> {
        let tiers = report["tiers"].as_array().into_iter().flatten();
        let any = |tier: &&Value| fields.iter().any(|field| tier[*field].as_u64().unwrap_or(0) > 0);
        tiers.filter(any).filter_map(|tier| tier["tier"].as_str()).collect()
    };
    let searched: BTreeSet<&str> = with(&["searched", "partial"]).iter().flat_map(|tier| tier.split('+')).collect();
    let left_out: Vec<&str> = with(&["excluded"]).into_iter().map(coldest).collect();
    in_order(searched.into_iter().filter(|tier| !left_out.contains(tier)).map(String::from).collect())
}

/// Of several tiers, such as "cold+frozen", the one that decides whether it is left out
pub fn coldest(tier: &str) -> &str {
    tier.rsplit('+').next().unwrap_or(tier)
}

pub fn in_order(mut tiers: Vec<String>) -> Vec<String> {
    let known = ["hot", "warm", "cold", "frozen"];
    tiers.sort_by_key(|tier| known.iter().position(|name| name == tier).unwrap_or(known.len()));
    tiers
}

fn journal_sources(journal: &Journal) -> BTreeSet<String> {
    // Events are saved before the record that says their index was searched. If lauger
    // was cut off in between, only the plan says where they came from.
    let searched = journal.searched.keys().map(|(index, _)| index);
    journal.planned.keys().chain(journal.done.keys()).chain(searched).map(|index| source_name(index)).collect()
}

fn plan_names(plan: &Plan) -> impl Iterator<Item = &str> {
    let rows = plan.rows.iter().map(|row| row.name.as_str());
    let others = plan.empty.iter().map(|index| index.name.as_str());
    rows.chain(others).chain(plan.failed.iter().map(|index| index.name.as_str()))
}

fn plan_sources(plan: &Plan) -> BTreeSet<String> {
    plan_names(plan).map(source_name).collect()
}

/// The name that access to an index is granted by: its data stream, if it is
/// part of one. Those are named ".ds-<data stream>-<yyyy.MM.dd>-<number>".
pub fn source_name(index: &str) -> String {
    let (cluster, index) = remote::split(index);
    let index = local_name(index);
    let stream = || {
        let (rest, number) = index.strip_prefix(".ds-")?.rsplit_once('-')?;
        let (stream, date) = rest.rsplit_once('-')?;
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let is_date = date.len() == 10 && date.split('.').count() == 3 && date.split('.').all(is_number);
        (is_date && is_number(number) && !stream.is_empty()).then(|| stream.to_string())
    };
    format!("{cluster}{}", stream().unwrap_or_else(|| index.to_string()))
}

pub async fn run(elastic: &Elastic, options: &Options) -> Result<()> {
    let (scope, journal) = match (&options.resume, &options.again) {
        (Some(path), _) => read_results(path)?,
        (_, Some(path)) => search_again(path)?,
        _ => new_search(options)?,
    };
    let earlier = scope.earlier.clone().map(PathBuf::from);
    let ready = prepare(elastic, scope, journal, &options.limits, earlier.map(Ok)).await?;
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
    Quiet::find(plan, scope.start, scope.end).print();
    ready.survey.print();
    let not_chosen = scope.not_chosen();
    if !not_chosen.is_empty() {
        println!("\nNO DATA CHOSEN for {}: they will not be searched.", Scope::not_chosen_text(&not_chosen));
    }
    let not_in_text = if scope.search_message { not_in_text(&scope.iocs) } else { None };
    if let Some(kinds) = &not_in_text {
        println!("\nRaw message text will not be searched for {kinds}: they can't be looked up in text.");
    }
    let left = ready.left();
    if let (Some(reuse), Some(name)) = (&ready.reuse, &scope.earlier) {
        reuse.print(name, &ready.journal);
    }
    if options.resume.is_some() {
        let total = plan.rows.len();
        println!("\nResuming: {} of {total} indices are already done.", total - left.len());
    }
    let heavy: Vec<Row> = left.into_iter().filter(|row| is_on_any(row, &options.confirm)).collect();
    let search_heavy = confirm_tiers(&heavy, options)?;

    let path = options
        .resume
        .clone()
        .or(options.out.clone())
        .unwrap_or_else(|| PathBuf::from(format!("lauger-search-{}.ndjson", scope.end.format("%Y%m%dT%H%M%SZ"))));
    let search_message = scope.search_message;
    let tiers = Tiers { exclude: if search_heavy { &[] } else { &options.confirm }, last: &options.confirm };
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
    } else if !iocs.iter().all(|ioc| results.searched.contains(&ioc.group) || results.is_not_chosen(&ioc.group)) {
        Some("no index searched has a field for some of the IOCs, or for a filter".into())
    } else {
        match undated {
            Ok(0) if !results.not_chosen.is_empty() => {
                Some(format!("no data was chosen for {}", Scope::not_chosen_text(&results.not_chosen)))
            }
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
    data: &Data,
    survey: &Value,
    finished: Option<&Result<u64>>,
) -> Value {
    let without = without_fields(results);
    let problem = match finished {
        Some(undated) => problem(iocs, results, undated),
        None => Some("the search is not finished".into()),
    };
    let mut found: Vec<Value> = iocs
        .iter()
        .zip(&results.found)
        .map(|(ioc, found)| result_record(ioc, found, results, &without, finished.is_some()))
        .collect();
    if let (Some(_), Some(new)) = (finished, new_events(results)) {
        found.iter_mut().zip(new).for_each(|(record, new)| record["new_events"] = json!(new));
    }

    let earlier = results.reuse.as_ref().map(|reuse| {
        let mut record = reuse.record(&results.reused);
        // An index never has more than were found in it so far, so this can only grow
        record["new_matches"] = json!(new_events(results).map(|new| new.iter().filter(|&&events| events > 0).count()));
        record
    });

    let mut excluded: BTreeSet<Cow<str>> = BTreeSet::new();
    let mut partial: BTreeSet<Cow<str>> = BTreeSet::new();
    for gap in &results.gaps {
        let group = if gap.why == Why::Excluded { &mut excluded } else { &mut partial };
        group.insert(original_name(&gap.index));
    }
    let waiting: BTreeSet<Cow<str>> = results.failed_pieces.iter().map(|piece| original_name(&piece.index)).collect();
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
        .filter(|index| ![&excluded, &partial, &waiting].iter().any(|others| others.contains(*index)))
        .collect();
    let groups = groups_of(iocs);
    let nothing_to_search: BTreeSet<Cow<str>> = (results.unmapped.iter())
        .filter(|(index, absent)| groups_for(&groups, &results.only, index).iter().all(|group| absent.contains(group)))
        .map(|(index, _)| original_name(index))
        .collect();
    let tiers: Vec<Value> = by_tier
        .iter()
        .map(|(tier, [indices, searched, partial, excluded])| {
            json!({
                "tier": tier, "indices": indices, "searched": searched, "partial": partial, "excluded": excluded
            })
        })
        .collect();
    let unmapped: Vec<Value> = unmapped_counts(results)
        .iter()
        .map(|(fields, indices)| json!({ "fields": fields, "indices": indices }))
        .collect();
    let mut report = json!({
        "coverage": if problem.is_none() { "complete" } else { "partial" },
        "problem": problem,
        "progress": { "done": results.done.len(), "total": total },
        "results": found,
        "tiers": tiers,
        "not_chosen": results.not_chosen,
        "no_data_before": results.no_data_before.map(|time| iso(time.millis())),
        "quiet": results.quiet.as_ref().map(Quiet::record),
        "shards": results.shards.record(),
        "not_searched": results.sorted_gaps().take(GAPS_REPORTED).map(Gap::record).collect::<Vec<_>>(),
        "not_searched_count": results.gaps.len(),
        "unmapped": unmapped,
        "fields": survey,
        "earlier": earlier,
        "work": results.work.record(&searched, &nothing_to_search.iter().map(|index| &**index).collect()),
        "searches_like": results.like,
        // Who may see the results depends on these
        "sources": data.names,
        "unconfirmed_sources": data.unconfirmed,
        "events_removed_at": results.removed_at.map(iso),
        "undated_events": finished.and_then(|undated| undated.as_ref().ok())
    });
    if finished.is_some() {
        mark_left_out(&mut report);
    }
    report
}

fn result_record<W>(
    ioc: &Ioc,
    found: &Found,
    results: &Results<W>,
    without: &BTreeMap<Group, usize>,
    finished: bool,
) -> Value {
    let verdict = verdict(ioc, found, results, finished);
    let covered = finished && covered(ioc, results);
    let mut record = json!({
        "ioc": ioc.value, "ioc_type": ioc.group.kind.name(),
        "fields": ioc.group.fields, "automatic_fields": ioc.group.is_automatic(), "comment": ioc.comment,
        "matched_fields": found.fields, "indices_without_fields": without.get(&ioc.group).unwrap_or(&0),
        "result": verdict.name(), "coverage": if covered { "complete" } else { "partial" },
        "events": found.count, "events_minimum": verdict == Verdict::Match && !covered,
        "events_saved": found.saved, "events_removed": found.removed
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

/// Matching events of each IOC that the earlier search didn't have, if there was one
fn new_events<W>(results: &Results<W>) -> Option<Vec<u64>> {
    results.reuse.as_ref()?.new_events(&results.matches, results.found.len())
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

fn without_fields<W>(results: &Results<W>) -> BTreeMap<Group, usize> {
    let mut counts = BTreeMap::new();
    for group in results.unmapped.iter().flat_map(|(_, groups)| groups) {
        match counts.get_mut(group) {
            Some(count) => *count += 1,
            None => drop(counts.insert(group.clone(), 1)),
        }
    }
    counts
}

fn new_search(options: &Options) -> Result<(Scope, Journal)> {
    let path = options.iocs.as_ref().context("no IOC list given")?;
    let text = std::fs::read_to_string(path).with_context(|| format!("could not read {}", path.display()))?;
    let (start, end) = last_days(options.days.context("no time range given")?, Time::now());
    let iocs = ioc::parse_list(&text)?;
    let templates: Vec<&templates::Content> = options.templates.iter().collect();
    let Chosen { target, targets, rules } = templates::combine(
        &templates,
        options.target.as_deref().unwrap_or_default(),
        &options.rules,
        &classes_of(&iocs),
    )?;
    let scope = Scope {
        target,
        targets,
        start,
        end,
        iocs,
        rules,
        filters: Vec::new(),
        search_message: options.search_message,
        earlier: None,
        owner: None,
    };
    let journal = Journal::new(&scope);
    Ok((scope, journal))
}

/// The same search as in an earlier results file, up to now
fn search_again(path: &Path) -> Result<(Scope, Journal)> {
    let (earlier, _) = read_results(path)?;
    let path = path.canonicalize()?;
    let name = path.to_str().context("the path of the results file has characters that can't be saved")?;
    let scope = earlier.follow(name, Time::now());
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
fn print_data_start(rows: &[Row], start: Time) {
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
pub fn no_data_before(rows: &[Row], start: Time) -> Option<Time> {
    rows.iter().map(|row| row.first).min().filter(|first| *first > start.plus_days(1))
}

/// Some tiers are slow and heavy to search, so the analyst chooses. False means
/// exclude them.
fn confirm_tiers(heavy: &[Row], options: &Options) -> Result<bool> {
    if heavy.is_empty() {
        return Ok(true);
    }
    let bytes = heavy.iter().filter_map(|row| row.bytes).sum();
    let unknown = heavy.iter().filter(|row| row.bytes.is_none()).count();
    println!(
        "\nThis includes {} {} indices holding {}. Searching them can be slow and heavy.",
        heavy.len(),
        options.confirm.join("/"),
        plan::show_sizes(bytes, unknown)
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
        let Journal { done: finished, searched: earlier, found, work, matches, reused, like, removed_at, only, .. } =
            journal;
        let groups = groups_of(&scope.iocs);
        let mut searched = BTreeSet::new();
        let mut unmapped = Vec::new();
        let mut done = BTreeSet::new();
        for (index, absent) in finished {
            searched.extend(groups_for(&groups, &only, &index).into_iter().filter(|group| !absent.contains(group)));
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
            not_chosen: scope.not_chosen(),
            only,
            unmapped,
            like: like.unwrap_or(SEARCHES_LIKE).min(SEARCHES_LIKE),
            work,
            failed_rows: Vec::new(),
            failed_pieces: Vec::new(),
            late_events: String::new(),
            undated: Some(BTreeMap::new()),
            no_data_before: None,
            quiet: None,
            shards: Shards::default(),
            out,
            done,
            matches,
            reused,
            reuse: None,
            removed_at,
        };
        (results, earlier)
    }

    fn is_not_chosen(&self, group: &Group) -> bool {
        self.not_chosen.contains(&Class::of(group.kind))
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
            let same = (&gap.index, &gap.groups, gap.why, &gap.detail)
                == (&next.index, &next.groups, next.why, &next.detail)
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
        let mut record = json!({
            "index": self.index, "reason": self.why.name(), "detail": self.detail,
            "ioc_types": type_names(&self.groups),
            "from": iso(self.slice.from), "to": iso(self.slice.to)
        });
        if !self.nodes.is_empty() {
            record["nodes"] = json!(self.nodes);
        }
        record
    }
}

impl<'a, W: Write> Search<'a, W> {
    fn new(elastic: &'a Elastic, limits: &Limits, scope: &'a Scope, journal: Journal, out: W) -> Self {
        let only = journal.only.clone();
        let (results, earlier) = Results::new(scope, journal, out);
        Self {
            elastic,
            target: &scope.target,
            iocs: &scope.iocs,
            filters: &scope.filters,
            lookup: Lookup::new(scope),
            survey: Value::Null,
            earlier,
            timeout: limits.timeout,
            parallel: limits.parallel,
            total: 0,
            tiers: BTreeMap::new(),
            shards: BTreeMap::new(),
            excluded: Vec::new(),
            manageable: Mutex::default(),
            most_patterns: AtomicUsize::new(MOST_PATTERNS),
            only,
            data: Data::default(),
            progress: None,
            published: Mutex::default(),
            pace: Mutex::default(),
            unshared: AtomicBool::new(false),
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
        if !must && published.is_some_and(|(when, took)| when.elapsed() < PUBLISH_EVERY.max(took * PUBLISH_SHARE)) {
            self.unshared.store(true, Ordering::Relaxed);
            return;
        }
        self.unshared.store(false, Ordering::Relaxed);
        let start = Instant::now();
        let mut report = report(self.iocs, results, self.total, &self.tiers, &self.data, &self.survey, None);
        if let Some(ends) = self.pace.lock().expect("a search panicked").record(self.parallel) {
            report["progress"]["ends"] = ends;
        }
        *progress.lock().expect("a report panicked") = report;
        *published = Some((Instant::now(), start.elapsed()));
    }

    /// Share what `publish` held back, because the next results can take hours. It
    /// never returns, so that the search decides when to end.
    async fn publish_late(&self) -> Infallible {
        loop {
            tokio::time::sleep(LATE).await;
            if self.unshared.load(Ordering::Relaxed) {
                self.publish(&self.results.lock().expect("a search panicked"), false);
            }
        }
    }

    async fn search_all(&self, rows: Vec<Row>) -> Result<()> {
        tokio::select! {
            done = self.search_rows(rows) => done,
            never = self.publish_late() => match never {},
        }
    }

    async fn search_rows(&self, rows: Vec<Row>) -> Result<()> {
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
            .map(|(row, caps)| async move {
                let start = Instant::now();
                self.search_index(&row, caps, false).await?;
                self.pace.lock().expect("a search panicked").searched(&row.actual, row.events, start.elapsed());
                self.unshared.store(true, Ordering::Relaxed);
                anyhow::Ok(())
            })
            .buffer_unordered(self.parallel)
            .try_collect::<Vec<()>>()
            .await?;
        Ok(())
    }

    /// Pair indices with their fields. Any that are missing from the reply are
    /// looked up again on their own.
    async fn with_fields(&self, rows: Vec<Row>) -> Vec<(Row, Option<Value>)> {
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        let mut caps = match rows.len() {
            0 | 1 => HashMap::new(),
            _ => self.lookup.fetch(self.elastic, &names.join(",")).await.unwrap_or_default(),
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
            self.add_gap(&row.name, self.groups(&row.name), whole(row), Why::Excluded, format!("{} tier", row.actual));
        }
    }

    /// The groups of IOCs that this index is in scope for
    fn groups(&self, index: &str) -> Vec<Group> {
        groups_for(&groups_of(self.iocs), &self.only, index)
    }

    /// Look for matches that have no @timestamp, then save the list of gaps.
    async fn finish(self, check_undated: &BTreeSet<String>) -> Result<(Results<W>, Result<u64>)> {
        self.retry_failed().await?;
        let undated = self.count_undated(check_undated).await;
        let mut results = self.results.into_inner().expect("a search panicked");
        results.join_gaps();
        results.shards = count_shards(self.elastic, &self.shards, &mut results).await;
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
        let without = without_fields(&results);
        for (ioc, found) in self.iocs.iter().zip(&results.found) {
            let mut record = result_record(ioc, found, &results, &without, true);
            record["type"] = json!("result");
            writeln!(results.out, "{record}")?;
        }
        let report = report(self.iocs, &results, self.total, &self.tiers, &self.data, &self.survey, Some(&undated));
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
            Some(caps) => Ok((index.clone(), caps)),
            None => self.lookup.fetch_one(self.elastic, &index).await,
        };
        if caps.as_ref().is_err_and(may_have_moved)
            && let Ok(moved) = self.find_renamed(&index).await
        {
            (index, shards) = moved;
            caps = self.lookup.fetch_one(self.elastic, &index).await;
        }
        // An old name can be an alias for what the index is called now
        if let Ok((name, _)) = &caps
            && original_name(name) == original_name(&index)
        {
            index = name.clone();
        }
        if let Some(tier) = self.moved_to_excluded(&index) {
            self.add_gap(&index, self.groups(&index), whole, Why::Excluded, format!("moved to the {tier} tier"));
            self.finish_index(&index);
            return Ok(());
        }
        if caps.is_err() && !last_try {
            self.results.lock().expect("a search panicked").failed_rows.push(row.clone());
            return Ok(());
        }
        let groups = self.groups(&index);
        let unseen = match &caps {
            Ok((index, caps)) if self.lookup.blocked(caps).is_none() => {
                let used = groups.iter().flat_map(|group| self.lookup.usable(caps, group).fields).collect();
                unseen::find(self.elastic, index, caps, &used, whole, self.timeout).await
            }
            _ => Ok(Vec::new()),
        };
        if unseen.is_err() && !last_try {
            self.results.lock().expect("a search panicked").failed_rows.push(row.clone());
            return Ok(());
        }
        let mut fields = BTreeMap::new();
        let mut absent = Vec::new();
        let mut covered = Vec::new();
        let mut finished = true;
        for group in &groups {
            let (usable, problem) = match &caps {
                Ok((_, caps)) => match self.lookup.blocked(caps) {
                    Some(Blocked::Unmapped) => (Usable::default(), None),
                    Some(Blocked::Problem(problem)) => (Usable::default(), Some((Why::NotSearchable, problem))),
                    None => {
                        let usable = self.lookup.usable(caps, group);
                        let problem = match &unseen {
                            Ok(unseen) => {
                                let wants = |name: &str, kind: &str| self.lookup.wants(group, name, kind);
                                let more =
                                    unseen.iter().filter_map(|one| one.problem(group.kind, &usable.fields, wants));
                                let all: Vec<String> = usable.problem.iter().cloned().chain(more).collect();
                                (!all.is_empty()).then(|| (Why::NotSearchable, all.join("; ")))
                            }
                            Err(e) => {
                                Some((Why::from(e), format!("could not check for values that are not indexed: {e:#}")))
                            }
                        };
                        (usable, problem)
                    }
                },
                Err(e) => (Usable::default(), Some((Why::from(e), format!("could not read its fields: {e:#}")))),
            };
            if let Some((why, detail)) = problem {
                self.add_gap(&index, vec![group.clone()], whole, why, detail);
                finished = false;
            } else if !usable.is_covered(group) {
                absent.push(group.clone());
            }
            if usable.is_covered(group) {
                covered.push(group.clone());
            }
            if !usable.fields.is_empty() {
                fields.insert(group, usable.fields);
            }
        }

        {
            let mut results = self.results.lock().expect("a search panicked");
            results.searched.extend(covered);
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
                .filter_map(|(i, ioc)| Some((number * BATCH + i, ioc.query(fields.get(&ioc.group)?)?)))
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
        if self.progress.is_none() {
            // On a server, millions of these would fill its log
            eprintln!("[{}/{}] {index}", results.done.len(), self.total);
        }
        self.publish(&results, false);
    }

    /// ILM may move an index to a tier that the analyst said no to. Its new name
    /// shows it.
    fn moved_to_excluded(&self, index: &str) -> Option<&str> {
        let index = remote::split(index).1;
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
        manageable.get(&piece.tier).is_some_and(|lately| piece.events() > lately.most)
    }

    /// Is it so large that one no larger has timed out? `learn` then allows half.
    fn is_as_large_as_a_timeout(&self, piece: &Piece) -> bool {
        let manageable = self.manageable.lock().expect("a search panicked");
        manageable.get(&piece.tier).is_some_and(|lately| piece.events() >= lately.most * 2.0)
    }

    /// Note that a piece was too much for one search.
    fn save_cut(&self, piece: &Piece, timed_out: bool) -> Result<()> {
        let (index, Slice { from, to }) = (original_name(&piece.index), piece.slice);
        let record = json!({ "type": "cut", "index": index, "from": iso(from), "to": iso(to), "timed_out": timed_out });
        let mut results = self.results.lock().expect("a search panicked");
        results.work.cut(&index, from, to, timed_out);
        writeln!(results.out, "{record}").context("could not save results")
    }

    fn learn(&self, piece: &Piece, timed_out: bool, took: Duration) {
        let mut manageable = self.manageable.lock().expect("a search panicked");
        if timed_out {
            manageable.entry(piece.tier.clone()).or_default().timed_out(piece.events());
        } else if let Some(lately) = manageable.get_mut(&piece.tier) {
            lately.worked(piece.events(), took < Duration::from_secs(self.timeout) / 4);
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
            } else if (failed.is_some_and(|failed| !failed.permanent) || is_too_heavy(&error))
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
                    self.add_gap(
                        &name,
                        self.groups_in(&piece),
                        *slice,
                        Why::Excluded,
                        format!("moved to the {tier} tier"),
                    );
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
                let shards = piece.shard.map_or(0..piece.shards, |shard| shard..shard + 1);
                self.add_shard_gap(index, shards, self.groups_in(&piece), *slice, Why::from(&error), detail);
            }
        }
        Ok(finished)
    }

    fn groups_in(&self, piece: &Piece) -> Vec<Group> {
        groups_of(piece.batch.iter().map(|(i, _)| &self.iocs[*i]))
    }

    /// Search one piece. All of it succeeds, or none of it counts. If looking for
    /// all the IOCs at once is too much, look for some of them at a time.
    async fn search_piece(&self, piece: &Piece) -> Result<(Vec<Match>, Duration)> {
        let (mut matches, mut took, mut bytes) = (Vec::new(), Duration::ZERO, 0);
        let mut queue = vec![piece.clone()];
        while let Some(part) = queue.pop() {
            let halves = || {
                let (first, second) = part.batch.split_at(part.batch.len() / 2);
                [second, first].map(|batch| Piece { batch: Arc::new(batch.to_vec()), ..part.clone() })
            };
            let can_split = part.batch.len() > 1;
            if can_split && self.is_too_much(&part.batch) {
                queue.extend(halves());
                continue;
            }
            match self.search_part(&part, &mut bytes).await {
                Ok((found, time)) => {
                    matches.extend(found);
                    took += time;
                }
                Err(error) if can_split && is_too_heavy(&error) => {
                    self.use_fewer_than(&part.batch);
                    queue.extend(halves());
                }
                Err(error) => return Err(error),
            }
        }
        Ok((matches, took))
    }

    /// Would looking for all of these at once take too much memory?
    fn is_too_much(&self, batch: &[(usize, Value)]) -> bool {
        patterns(batch) > self.most_patterns.load(Ordering::Relaxed)
    }

    /// It did, so remember that for the searches after this one.
    fn use_fewer_than(&self, batch: &[(usize, Value)]) {
        if patterns(batch) > 1 {
            self.most_patterns.fetch_min(patterns(batch) / 2, Ordering::Relaxed);
        }
    }

    async fn search_part(&self, piece: &Piece, bytes: &mut usize) -> Result<(Vec<Match>, Duration)> {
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
        for (i, query) in batch.iter() {
            let Some(bucket) = buckets.get(&i.to_string()) else {
                continue; // ruled out while narrowing down
            };
            let count = bucket["doc_count"].as_u64().context("no count for an IOC")?;
            if count == 0 {
                continue;
            }
            let wanted = count.min(self.room(*i));
            let events = self.fetch_events(piece, *i, &range, query, wanted, bytes).await?;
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
    ) -> Result<Vec<Event>> {
        if wanted == 0 {
            return Ok(Vec::new());
        }
        let mut lines = self.fetch(piece, ioc, events_of(range, query, wanted.min(SAMPLE))).await?;
        ensure!(lines.len() as u64 >= wanted.min(SAMPLE), "only {} of {wanted} events came back", lines.len());
        let size = |lines: &[Event]| lines.iter().map(|event| event.line.len()).sum::<usize>();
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

    async fn fetch(&self, piece: &Piece, ioc: usize, mut body: Value) -> Result<Vec<Event>> {
        body["timeout"] = json!(format!("{}s", self.timeout));
        let reply: EventsReply = self.elastic.search(&piece.index, piece.shard, &body).await?;
        request::check_complete(&json!({ "timed_out": reply.timed_out, "_shards": reply._shards }))?;
        self.lines(ioc, reply)
    }

    fn lines(&self, ioc: usize, reply: EventsReply) -> Result<Vec<Event>> {
        let ioc = &self.iocs[ioc];
        let line = |hit: Hit| {
            // Reading each event and writing it again keeps it on one line
            let event: Value = hit._source.map_or(Ok(Value::Null), |event| serde_json::from_str(event.get()))?;
            let line = json!({
                "type": "event", "ioc": ioc.value, "ioc_type": ioc.group.kind.name(),
                "fields": hit.matched_queries, "index": hit._index, "id": hit._id, "event": event
            })
            .to_string();
            Ok(Event { line, fields: hit.matched_queries })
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
            let mut fields: BTreeMap<String, u64> = BTreeMap::new();
            for event in new.events.into_iter().take(room) {
                events.push_str(&event.line);
                events.push('\n');
                saved += 1;
                event.fields.into_iter().for_each(|field| *fields.entry(field).or_default() += 1);
            }
            summary.push(json!({
                "ioc": new.ioc, "events": new.count, "events_saved": saved, "fields": fields,
                "first_match": iso(new.first), "last_match": iso(new.last)
            }));
            found.add(&Found { count: new.count, first: new.first, last: new.last, saved, removed: 0, fields });
            let index = results.matches.entry(original_name(&piece.index).into()).or_default();
            *index.entry(new.ioc).or_default() += new.count;
        }
        if !finished {
            results.late_events.push_str(&events);
            return Ok(());
        }
        let found_some = !summary.is_empty();
        let groups = groups_of(piece.batch.iter().map(|(i, _)| &self.iocs[*i]));
        let record = json!({
            "type": "searched", "index": original_name(&piece.index), "batch": piece.batch_number,
            "ioc_types": groups.iter().map(Group::name).collect::<Vec<_>>(), "shard": piece.shard, "shards": piece.shards,
            "from": iso(piece.slice.from), "to": iso(piece.slice.to), "matches": summary
        });
        events.push_str(&format!("{record}\n"));
        results.out.write_all(events.as_bytes()).context("could not save results")?;
        if found_some {
            self.publish(&results, false);
        }
        Ok(())
    }

    fn add_gap(&self, index: &str, groups: Vec<Group>, slice: Slice, why: Why, detail: String) {
        self.add_shard_gap(index, 0..0, groups, slice, why, detail);
    }

    fn add_shard_gap(
        &self,
        index: &str,
        shards: Range<usize>,
        groups: Vec<Group>,
        slice: Slice,
        why: Why,
        detail: String,
    ) {
        let gaps = &mut self.results.lock().expect("a search panicked").gaps;
        gaps.push(Gap { index: index.to_string(), groups, slice, why, detail, shards, nodes: Vec::new() });
    }

    /// ILM adds a prefix when an index becomes cold or frozen. Find the index
    /// in the target that holds the same data under its new name.
    async fn find_renamed(&self, old: &str) -> Result<(String, usize)> {
        let listed = plan::list(self.elastic, self.target).await?;
        let (name, index) = listed
            .iter()
            .find(|(name, _)| name.as_str() != old && original_name(name) == original_name(old))
            .with_context(|| format!("{old} is gone"))?;
        let shards = if remote::is_remote(name) { remote::shards(self.elastic, name).await? } else { index.shards };
        Ok((name.clone(), shards))
    }

    /// Count matches that no date range can cover, because they have no date.
    /// `planned` holds the names of the indices to check. Data streams refuse
    /// events without a date, so their indices need no check. That saves a search
    /// of every index in most large clusters.
    async fn count_undated(&self, planned: &BTreeSet<String>) -> Result<Undated> {
        let mut wanted: BTreeSet<Cow<str>> = planned
            .iter()
            .map(|name| original_name(name))
            .filter(|name| !remote::split(name).1.starts_with(".ds-"))
            .collect();
        let mut counts = BTreeMap::new();
        for _ in 0..=MAX_RENAMES {
            if wanted.is_empty() {
                return Ok(counts);
            }
            // The search may have taken hours, so look up what the indices are called now
            let listed = plan::list(self.elastic, self.target).await?;
            let names: Vec<String> = listed
                .keys()
                .filter(|name| wanted.contains(&original_name(name)) && self.moved_to_excluded(name).is_none())
                .cloned()
                .collect();
            let current: BTreeSet<Cow<str>> = names.iter().map(|name| original_name(name)).collect();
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
        let (mut counts, mut moved) = (BTreeMap::new(), Vec::new());
        let mut queue = vec![(group, 0)];
        while let Some((mut group, tries)) = queue.pop() {
            match self.count_undated_once(&group).await {
                Ok(found) => {
                    for (ioc, count) in found {
                        *counts.entry(ioc).or_default() += count;
                    }
                }
                Err(error) if group.len() > 1 => {
                    eprintln!("{error:#}, checking fewer indices at once");
                    queue.push((group.split_off(group.len() / 2), 0));
                    queue.push((group, 0));
                }
                Err(error) if is_missing(&error) => moved.append(&mut group),
                Err(error)
                    if (error.is::<ShardsFailed>() || is_too_heavy(&error))
                        && self.elastic.wait(tries, &error).await =>
                {
                    queue.push((group, tries + 1));
                }
                Err(error) => return Err(error.context(group.remove(0))),
            }
        }
        Ok((counts, moved))
    }

    /// Indices with the same fields are searched together.
    async fn count_undated_once(&self, names: &[String]) -> Result<Undated> {
        let mut caps = if let [name] = names {
            let (_, caps) = self.lookup.fetch_one(self.elastic, name).await?;
            HashMap::from([(name.clone(), caps)])
        } else {
            self.lookup.fetch(self.elastic, &names.join(",")).await?
        };
        let groups = groups_of(self.iocs);
        let mut alike: BTreeMap<Vec<Vec<Field>>, Vec<&str>> = BTreeMap::new();
        for name in names {
            let caps = caps.remove(name).with_context(|| format!("could not read the fields of {name}"))?;
            if self.lookup.blocked(&caps) == Some(Blocked::Unmapped) {
                continue; // nothing in it can pass the filters
            }
            let in_scope = self.groups(name);
            let usable = |group: &Group| match in_scope.contains(group) {
                true => self.lookup.usable(&caps, group).fields,
                false => Vec::new(),
            };
            let fields = groups.iter().map(usable).collect();
            alike.entry(fields).or_default().push(name);
        }

        let mut counts = Undated::new();
        for (fields, names) in alike {
            let fields: BTreeMap<&Group, Vec<Field>> = groups.iter().zip(fields).collect();
            let queries: Vec<(usize, Value)> = self
                .iocs
                .iter()
                .enumerate()
                .filter_map(|(i, ioc)| Some((i, ioc.query(&fields[&ioc.group])?)))
                .collect();
            let mut queue: Vec<&[(usize, Value)]> = queries.chunks(BATCH).collect();
            while let Some(batch) = queue.pop() {
                let (first, second) = batch.split_at(batch.len() / 2);
                if batch.len() > 1 && self.is_too_much(batch) {
                    queue.extend([first, second]);
                    continue;
                }
                let mut scope: Vec<Value> = self.filters.iter().map(Filter::query).collect();
                scope.push(any_of(batch));
                let filter = json!({ "bool": {
                    "must_not": { "exists": { "field": "@timestamp" } }, "filter": scope
                }});
                let found = match self.count_each(&names.join(","), filter, batch).await {
                    Err(error) if batch.len() > 1 && is_too_heavy(&error) => {
                        self.use_fewer_than(batch);
                        queue.extend([first, second]);
                        continue;
                    }
                    found => found?,
                };
                for (ioc, count) in found {
                    *counts.entry(ioc).or_default() += count;
                }
            }
        }
        Ok(counts)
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

/// What patterns must share to be put together: path, field, how they start and end,
/// and whether Elasticsearch must ignore case
type Shape<'a> = (Option<&'a str>, &'a str, &'a str, &'a str, bool);

/// Events with any of these IOCs. With many IOCs and many fields, one clause for
/// each pair could be more than Elasticsearch accepts, so those on the same field
/// are put together. It also saves time: for a domain and what is below it,
/// Elasticsearch goes through every distinct value in the index, however short
/// the slice of time is. One pattern does that once instead of once per domain.
fn any_of(batch: &[(usize, Value)]) -> Value {
    let mut any = Vec::new();
    let mut exact: BTreeMap<(Option<&str>, &str), BTreeSet<&str>> = BTreeMap::new();
    let mut patterns: BTreeMap<Shape, Vec<String>> = BTreeMap::new();
    for clause in batch.iter().filter_map(|(_, query)| query["bool"]["should"].as_array()).flatten() {
        let (path, inner) = unwrap_nested(clause);
        if let Some((field, pattern, any_case)) = regexp(clause) {
            let (start, pattern) = pattern.strip_prefix(BELOW).map_or(("", pattern), |rest| (BELOW, rest));
            let (end, pattern) = pattern.strip_suffix(DOT).map_or(("", pattern), |rest| (DOT, rest));
            patterns.entry((path, field, start, end, any_case)).or_default().push(pattern.into());
        } else if let Some((field, term)) = inner["term"].as_object().and_then(|term| term.iter().next()) {
            match (term.as_str(), term["value"].as_str()) {
                (Some(value), _) => drop(exact.entry((path, field)).or_default().insert(value)),
                (_, Some(value)) => patterns.entry((path, field, "", "", true)).or_default().push(ioc::escape(value)),
                _ => any.push(clause.clone()),
            }
        } else {
            any.push(clause.clone());
        }
    }
    let mut add = |path: Option<&str>, query: Value| {
        any.push(match path {
            Some(path) => json!({ "nested": { "path": path, "query": query, "ignore_unmapped": true } }),
            None => query,
        });
    };
    for ((path, field), values) in exact {
        add(path, json!({ "terms": { field: values } }));
    }
    for ((path, field, start, end, any_case), names) in patterns {
        let mut joined: Vec<String> = Vec::new();
        for name in names {
            match joined.last_mut() {
                Some(pattern) if pattern.len() + name.len() < MAX_PATTERN => *pattern += &format!("|{name}"),
                _ => joined.push(name),
            }
        }
        for pattern in joined {
            let mut options = json!({ "value": format!("{start}({pattern}){end}") });
            if any_case {
                options["case_insensitive"] = json!(true);
            }
            add(path, json!({ "regexp": { field: options } }));
        }
    }
    json!({ "bool": { "should": any, "minimum_should_match": 1 } })
}

/// The path of a clause that looks inside nested objects, and what it looks for
fn unwrap_nested(clause: &Value) -> (Option<&str>, &Value) {
    match clause["nested"]["path"].as_str() {
        Some(path) => (Some(path), &clause["nested"]["query"]),
        None => (None, clause),
    }
}

/// The field and pattern of a clause that has one, and whether it ignores case
fn regexp(clause: &Value) -> Option<(&str, &str, bool)> {
    let (field, options) = unwrap_nested(clause).1["regexp"].as_object()?.iter().next()?;
    Some((field, options["value"].as_str()?, options["case_insensitive"] == json!(true)))
}

/// The same query, but Elasticsearch says for each event which fields matched. Each
/// name is used once, because only the last clause with a name would count.
fn with_names(query: &Value) -> Value {
    let mut fields: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for clause in clauses(query) {
        let kind = unwrap_nested(clause).1.as_object().and_then(|kind| kind.values().next());
        let field = kind.and_then(|options| options.as_object()?.keys().next());
        fields.entry(field.map_or("", String::as_str)).or_default().push(clause);
    }
    let named: Vec<Value> =
        fields.iter().map(|(field, clauses)| json!({ "bool": { "should": clauses, "_name": field } })).collect();
    json!({ "bool": { "should": named, "minimum_should_match": 1 } })
}

/// Does Elasticsearch have to go through many values for this? For a single domain without
/// what is below it, it can go straight to the few values that match.
fn is_heavy(query: &Value) -> bool {
    clauses(query).filter_map(regexp).any(|(_, pattern, any_case)| pattern.starts_with(BELOW) || !any_case)
}

/// How many clauses `any_of` turns into patterns
fn patterns(batch: &[(usize, Value)]) -> usize {
    let any_case = |clause: &Value| {
        unwrap_nested(clause).1["term"].as_object().is_some_and(|term| term.values().any(Value::is_object))
    };
    let is_pattern = |clause: &&Value| regexp(clause).is_some() || any_case(clause);
    batch.iter().flat_map(|(_, query)| clauses(query)).filter(is_pattern).count()
}

fn clauses(query: &Value) -> impl Iterator<Item = &Value> {
    query["bool"]["should"].as_array().into_iter().flatten()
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

/// The fields that were searched for these IOCs, all indices together. `survey` is the record
/// of the fields found, or null before that.
pub fn fields_of(scope: &Scope, survey: &Value, group: &Group) -> Vec<Field> {
    let mut fields = fields::from_record(survey, group);
    if fields.is_empty() {
        let how = if matches!(group.kind, Kind::Ip | Kind::Cidr) { How::Ip } else { How::Keyword };
        let mut names: BTreeSet<&str> = group.fields.iter().map(String::as_str).collect();
        if names.remove(AUTOMATIC) {
            names.extend(group.kind.fields());
        }
        let names = names.into_iter().filter(|name| !name.contains('*'));
        fields = names.map(|name| Field { name: name.into(), how, nested: None }).collect();
    }
    if scope.search_message && group.kind.in_text() {
        fields.push(Field { name: "message".into(), how: How::Text, nested: None });
    }
    fields
}

/// Everything a search looks for as a single search, to run in Kibana or to check
/// what lauger does. A search runs it in pieces, with the fields each index has.
pub fn whole_query(scope: &Scope, survey: &Value) -> Value {
    let mut known: BTreeMap<&Group, Vec<Field>> = BTreeMap::new();
    let batch: Vec<(usize, Value)> = scope
        .iocs
        .iter()
        .enumerate()
        .filter_map(|(i, ioc)| {
            let group = &ioc.group;
            let fields = known.entry(group).or_insert_with(|| fields_of(scope, survey, group));
            Some((i, ioc.query(fields)?))
        })
        .collect();
    let slice = Slice { from: scope.start.millis(), to: scope.end.millis() };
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
        "query": all_of(range, with_names(query))
    })
}

/// The time this index covers. The plan's times are whole milliseconds, so
/// adding one keeps the last event.
fn whole(row: &Row) -> Slice {
    Slice { from: row.first.millis(), to: row.last.millis() + 1 }
}

/// What an index was called before ILM moved it. ILM adds a prefix when it
/// makes an index cold or frozen, and when it shrinks one ("shrink-x1y2-").
/// Without what ILM adds to the name, on this cluster or another
pub fn original_name(index: &str) -> Cow<'_, str> {
    match remote::split(index) {
        ("", name) => local_name(name).into(),
        (_, name) if local_name(name) == name => index.into(),
        (cluster, name) => format!("{cluster}{}", local_name(name)).into(),
    }
}

fn local_name(index: &str) -> &str {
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
    Time::from_millis(millis).map_or("?".into(), plan::show)
}

fn groups_of<'a>(iocs: impl IntoIterator<Item = &'a Ioc>) -> Vec<Group> {
    let groups: BTreeSet<&Group> = iocs.into_iter().map(|ioc| &ioc.group).collect();
    groups.into_iter().cloned().collect()
}

pub fn classes_of(iocs: &[Ioc]) -> BTreeSet<Class> {
    iocs.iter().map(|ioc| Class::of(ioc.group.kind)).collect()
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
    !results.is_not_chosen(&ioc.group)
        && results.searched.contains(&ioc.group)
        && !results.gaps.iter().any(|gap| gap.groups.contains(&ioc.group))
        && results.undated.as_ref().is_some_and(|undated| !undated.contains_key(&undated_key(ioc)))
}

/// Why not everything was searched for this IOC. The opposite of `covered`.
fn reasons<W>(ioc: &Ioc, results: &Results<W>) -> BTreeSet<&'static str> {
    if results.is_not_chosen(&ioc.group) {
        return BTreeSet::from([NOT_CHOSEN]);
    }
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
        let mut capped = String::new();
        if found.count > found.saved + found.removed {
            capped = format!("  (capped: saved {} of {})", found.saved + found.removed, found.count);
        }
        if found.removed > 0 {
            capped += &format!("  ({} saved events have expired and were removed)", found.removed);
        }
        let mut count = found.count.to_string();
        if verdict == Verdict::Match && !covered(ioc, results) {
            count.push('+');
        }
        let mut fields = String::new();
        if !found.fields.is_empty() {
            fields = format!("  in {}", found.fields.keys().cloned().collect::<Vec<_>>().join(", "));
        } else if !ioc.group.is_automatic() {
            fields = format!("  (only looked in {})", ioc.group.fields.join(", "));
        }
        println!("{:<10} {count:>10}  {first:<17}  {last:<17}  {}{fields}{capped}", verdict.name(), ioc.value);
    }
    if !finished {
        return;
    }
    if let Some(new) = new_events(results) {
        println!("\nNot in the earlier search");
        for (ioc, new) in iocs.iter().zip(&new).filter(|(_, new)| **new > 0) {
            println!("  {}: {new} matching events", ioc.value);
        }
        if new.iter().all(|new| *new == 0) {
            println!("  No matching events{}.", if results.gaps.is_empty() { "" } else { " so far" });
        }
    }
    let covered = results.gaps.is_empty() && iocs.iter().all(|ioc| covered(ioc, results));
    println!("\nCoverage: {}", if covered { "complete" } else { "partial" });
    for (label, count) in unmapped_counts(results) {
        let filter = if results.filtered { ", or lack a field that the filters need," } else { "," };
        println!(
            "  {count} of {} indices have no {label} fields{filter} so \"no match\" says nothing about them.",
            results.done.len()
        );
    }
    if !results.not_chosen.is_empty() {
        println!(
            "  No data was chosen for {}, so they were not searched.",
            Scope::not_chosen_text(&results.not_chosen)
        );
    }
    results.shards.print();
    if results.gaps.is_empty() {
        return;
    }
    println!("\nNot searched (a count with a + is a minimum)");
    let (excluded, problems): (Vec<&Gap>, Vec<&Gap>) = results.gaps.iter().partition(|gap| gap.why == Why::Excluded);
    for gap in problems.iter().take(GAPS_SHOWN) {
        let kinds = type_names(&gap.groups);
        let nodes = if gap.nodes.is_empty() { String::new() } else { format!(", on {}", gap.nodes.join(" and ")) };
        println!(
            "  {}: {}{nodes}, {} to {}, for {} ({})",
            gap.why.name(),
            gap.index,
            show(gap.slice.from),
            show(gap.slice.to),
            kinds.join("/"),
            gap.detail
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
        Ok(count) => {
            println!("\nWARNING: {count} matching events have no @timestamp, so they are not in the results above.")
        }
        Err(error) => println!("\nWARNING: events without an @timestamp were not checked: {error:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::fake;
    use crate::filter::Operator;
    use std::sync::atomic::Ordering;

    const HOUR: i64 = 3_600_000;

    /// How many requests it takes to search a million events, if pieces up to `limit`
    /// work but are always slow, after one of 100 events was the first to work
    fn slow_requests(limit: f64) -> (u32, u32) {
        let mut lately = Manageable::default();
        lately.timed_out(200.0);
        let (mut left, mut worked, mut timed_out) = (1e6, 0, 0);
        while left > 0.0 {
            let events = lately.most;
            if events > limit {
                lately.timed_out(events);
                timed_out += 1;
            } else {
                lately.worked(events, false);
                left -= events;
                worked += 1;
            }
        }
        (worked, timed_out)
    }

    #[test]
    fn slow_pieces_do_not_stay_small() {
        // Where the size makes no difference, this used to take 10,000 requests
        let (worked, timed_out) = slow_requests(f64::MAX);
        assert!(worked < 60 && timed_out == 0, "{worked}, {timed_out}");
        // Where it does, few requests are wasted on larger ones
        let (worked, timed_out) = slow_requests(100.0);
        assert!(worked == 10_000 && timed_out < 15, "{worked}, {timed_out}");
    }

    fn row(name: &str) -> Row {
        let time = |ms| Time::from_millis(ms).unwrap();
        Row {
            name: name.into(),
            requested: "hot".into(),
            actual: "hot".into(),
            first: time(0),
            last: time(4 * HOUR - 1),
            events: 100,
            shards: 1,
            copies: Copies::new(),
            bytes: Some(1),
            docs: None,
            version: None,
        }
    }

    fn ip_caps() -> Value {
        json!({ "indices": ["day"], "fields": { "destination.ip": { "ip": { "searchable": true } } } })
    }

    /// One event at `at`, matching the first IOC
    fn search_reply(body: &Value, at: i64) -> Value {
        let range = &body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
        let inside =
            range["gte"].as_i64().is_some_and(|from| from <= at) && range["lt"].as_i64().is_some_and(|to| at < to);
        let count = u64::from(inside);
        let mut buckets = serde_json::Map::new();
        if let Some(filters) = body["aggs"]["iocs"]["filters"]["filters"].as_object() {
            for name in filters.keys() {
                let count = if name == "0" { count } else { 0 };
                buckets.insert(
                    name.clone(),
                    json!({
                        "doc_count": count, "first": { "value": at }, "last": { "value": at }
                    }),
                );
            }
        }
        let hits = if inside {
            vec![json!({ "_index": "i", "_id": "1", "_source": {}, "matched_queries": ["destination.ip"] })]
        } else {
            vec![]
        };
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
            targets: Default::default(),
            start: Time::from_millis(0).unwrap(),
            end: Time::from_millis(4 * HOUR).unwrap(),
            iocs: iocs.to_vec(),
            rules: Rules::default(),
            filters: Vec::new(),
            search_message: false,
            earlier: None,
            owner: None,
        }
    }

    fn journal(scope: &Scope) -> Journal {
        Journal::new(scope)
    }

    fn options() -> Options {
        Options {
            templates: Vec::new(),
            resume: None,
            again: None,
            target: None,
            iocs: None,
            days: None,
            out: None,
            limits: Limits { parallel: 2, frozen: 1, timeout: 60 },
            confirm: Vec::new(),
            search_message: false,
            rules: Rules::default(),
            yes: true,
            no: false,
        }
    }

    const TWO_IPS: &str = "198.51.100.1\n198.51.100.2";

    #[tokio::test]
    async fn finds_and_saves_events() {
        let elastic = fake(|path, body| {
            (
                200,
                if path.contains("_settings") {
                    json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
                } else if path.contains("_field_caps") {
                    ip_caps()
                } else {
                    search_reply(body, HOUR)
                },
            )
        })
        .await;
        let (verdicts, results, undated) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Match, Verdict::NoMatch]);
        assert_eq!(
            results.found[0],
            Found {
                count: 1,
                first: HOUR,
                last: HOUR,
                saved: 1,
                removed: 0,
                fields: BTreeMap::from([("destination.ip".into(), 1)])
            }
        );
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
        let mut search = Search::new(elastic, &options.limits, &scope, journal(&scope), Vec::new());
        let nodes = ["hot-1", "hot-1", "hot-2"];
        let copies = nodes.iter().map(|node| vec![node.to_string()]).enumerate().collect();
        search.shards = BTreeMap::from([("day".into(), (3, copies))]);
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
        assert_eq!(results.gaps[0].record()["nodes"], json!(["hot-2"]));
        let shards = results.shards.record();
        assert_eq!(shards["summary"], "1 of 3 shards timed out or failed. It was on hot-2.");
        assert_eq!(
            shards["nodes"],
            json!([{ "node": "hot-2", "shards": 1, "failed": 1 }, { "node": "hot-1", "shards": 2, "failed": 0 }])
        );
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
        assert_eq!(results.shards.record()["summary"], "All 3 shards answered.");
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
            let field_caps = path.contains("_field_caps") || path.contains("_mapping");
            assert!(field_caps || shard(path) == Some("2"), "{path} was already searched");
            (200, if field_caps { ip_caps() } else { search_reply(body, 2 * HOUR) })
        })
        .await;
        let options = options();
        let search = Search::new(&second, &options.limits, &scope, journal, file);
        search.search_all(vec![Row { shards: 3, ..row("partial-day") }]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::new()).await.unwrap();
        assert!(results.gaps.is_empty());
        assert_eq!(
            results.found[0],
            Found {
                count: 2,
                first: HOUR,
                last: 2 * HOUR,
                saved: 2,
                removed: 0,
                fields: results.found[0].fields.clone()
            }
        );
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
            (
                200,
                if path.contains("_settings") {
                    json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
                } else if path.contains("_field_caps") {
                    ip_caps()
                } else {
                    search_reply(body, -1)
                },
            )
        })
        .await;
        let (verdicts, _, _) = search(&elastic, "198.51.100.1\nbad.example").await;
        assert_eq!(verdicts, [Verdict::NoMatch, Verdict::Partial]);
    }

    #[tokio::test]
    async fn one_index_with_the_field_is_enough_for_no_match() {
        let elastic = fake(|path, body| {
            (
                200,
                if path.starts_with("/dns/_field_caps") {
                    json!({ "indices": ["dns"], "fields": { "url.domain": { "keyword": { "searchable": true } } } })
                } else if path.contains("_field_caps") {
                    ip_caps()
                } else if path.contains("_settings") {
                    json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
                } else {
                    search_reply(body, -1)
                },
            )
        })
        .await;
        let iocs = ioc::parse_list("bad.example").unwrap();
        let options = options();
        let scope = scope(&iocs);
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.search_all(vec![row("day"), row("dns")]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::from(["day".to_string()])).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::NoMatch);
        assert_eq!(results.unmapped, [("day".to_string(), vec![Group::automatic(Kind::Subdomains)])]);
    }

    #[tokio::test]
    async fn narrowed_fields_are_covered_on_their_own() {
        // Only destination.ip is mapped, so the second IOC was never searched for
        let elastic = fake(|path, body| {
            (
                200,
                if path.contains("_settings") {
                    json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
                } else if path.contains("_field_caps") {
                    ip_caps()
                } else {
                    search_reply(body, -1)
                },
            )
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

    #[tokio::test]
    async fn a_filter_no_index_can_apply_is_not_no_match() {
        let elastic = fake(|path, body| {
            (
                200,
                if path.contains("_settings") {
                    json!({ "day": { "settings": { "index.number_of_shards": "1" } } })
                } else if path.contains("_field_caps") {
                    ip_caps()
                } else {
                    search_reply(body, -1)
                },
            )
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
    fn iocs_in_one_field_are_searched_together() {
        let iocs: Vec<Ioc> = (0..100).flat_map(|n| ioc::parse_list(&format!("bad{n}.example")).unwrap()).collect();
        let names = ["url.domain", "source.domain"];
        let fields = names.map(|name| Field { name: name.into(), how: How::Keyword, nested: None });
        let batch: Vec<_> = iocs.iter().map(|ioc| ioc.query(&fields).unwrap()).enumerate().collect();
        let query = any_of(&batch);
        let any = query["bool"]["should"].as_array().unwrap();
        for field in names {
            let patterns: Vec<&str> =
                any.iter().filter_map(|clause| clause["regexp"][field]["value"].as_str()).collect();
            assert_eq!(patterns.len(), 2);
            assert!(patterns.iter().all(|pattern| pattern.len() <= 1_000));
            let names: Vec<&str> = patterns
                .iter()
                .map(|pattern| pattern.strip_prefix("(.*\\.)?(").unwrap().strip_suffix(")\\.?").unwrap())
                .flat_map(|names| names.split('|'))
                .collect();
            assert_eq!(names, (0..100).map(|n| format!("bad{n}\\.example")).collect::<Vec<_>>());
        }
        assert_eq!(any.len(), 4);

        // Nested fields keep their path, or they would never match
        let peer = Field { name: "net.ip".into(), how: How::Ip, nested: Some("net".into()) };
        let ips = ioc::parse_list(TWO_IPS).unwrap();
        let batch: Vec<_> = ips.iter().map(|ioc| ioc.query(std::slice::from_ref(&peer)).unwrap()).enumerate().collect();
        let any = any_of(&batch);
        assert_eq!(any["bool"]["should"][0]["nested"]["path"], "net");
        assert_eq!(any["bool"]["should"][0]["nested"]["query"]["terms"]["net.ip"].as_array().unwrap().len(), 2);
        assert_eq!(with_names(&batch[0].1)["bool"]["should"][0]["bool"]["_name"], "net.ip");
    }

    #[test]
    fn each_field_is_named_once() {
        // An IPv6 address is looked up in three spellings. With the same name on all of
        // them, Elasticsearch would only report the last.
        let fields = ["source.address", "client.address"].map(|name| Field {
            name: name.into(),
            how: How::Keyword,
            nested: None,
        });
        let query = ioc::parse_list("2001:db8::1").unwrap()[0].query(&fields).unwrap();
        assert_eq!(clauses(&query).count(), 6);
        let named = with_names(&query);
        let names: Vec<_> = clauses(&named).map(|clause| clause["bool"]["_name"].as_str().unwrap()).collect();
        assert_eq!(names, ["client.address", "source.address"]);
        assert!(clauses(&named).all(|clause| clause["bool"]["should"].as_array().unwrap().len() == 3));
    }

    #[tokio::test]
    async fn few_domains_are_counted_at_once() {
        // bad33.example has a subdomain in the data
        let elastic = fake(|path, body| {
            if path.contains("_field_caps") {
                return (
                    200,
                    json!({ "indices": ["day"], "fields": { "url.domain": { "keyword": { "searchable": true } } } }),
                );
            }
            let text = body["query"].to_string();
            let hit = u32::from(text.contains("bad33\\\\.example"));
            let mut reply = json!({
                "timed_out": false, "took": 1, "_shards": { "total": 1, "successful": 1, "failed": 0 },
                "hits": { "total": { "value": hit }, "hits": [{ "_index": "day", "_id": "1", "_source": {} }] }
            });
            if let Some(filters) = body["aggs"]["iocs"]["filters"]["filters"].as_object() {
                assert!(filters.len() <= FEW, "{} domains at once", filters.len());
                let buckets: Value = filters
                    .iter()
                    .map(|(i, query)| {
                        let count = u32::from(query.to_string().contains("bad33"));
                        (i.clone(), json!({ "doc_count": count, "first": { "value": 5 }, "last": { "value": 5 } }))
                    })
                    .collect();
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
        for query in [
            any_ioc(&used, &[]),
            events_of(&used, &json!({}), 1)["query"].clone(),
            whole_query(&scope, &Value::Null)["query"].clone(),
        ] {
            assert_eq!(query["bool"]["filter"][1], filter.query());
        }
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
            (
                200,
                if path.contains("_field_caps") {
                    json!({ "indices": [], "fields": {}, "failed_indices": 1 })
                } else {
                    search_reply(body, -1)
                },
            )
        })
        .await;
        let (verdicts, results, _) = search(&elastic, TWO_IPS).await;
        assert_eq!(verdicts, [Verdict::Partial, Verdict::Partial]);
        assert_eq!(results.gaps[0].why, Why::Failed);
    }

    #[test]
    fn original_names_lose_what_ilm_added() {
        for name in ["logs-1", "partial-logs-1", "restored-logs-1", "shrink-x1y2-logs-1", "partial-shrink-x1y2-logs-1"]
        {
            assert_eq!(original_name(name), "logs-1");
        }
        assert_eq!(original_name("shrink-wrap"), "shrink-wrap");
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
    async fn results_that_came_too_soon_are_shared_later() {
        let elastic = fake(|_, _| (500, Value::Null)).await;
        let options = options();
        let scope = scope(&ioc::parse_list(TWO_IPS).unwrap());
        let mut search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        let progress = Progress::default();
        search.progress = Some(progress.clone());
        // The last report was quick to make, but only just shared
        *search.published.lock().unwrap() = Some((Instant::now(), Duration::ZERO));
        search.publish(&search.results.lock().unwrap(), false);
        assert!(progress.lock().unwrap().is_null());

        let shared = async {
            while progress.lock().unwrap().is_null() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            () = shared => {}
            never = search.publish_late() => match never {},
            () = tokio::time::sleep(Duration::from_secs(20)) => panic!("never shared"),
        }
    }

    #[tokio::test]
    async fn a_running_search_says_when_it_ends() {
        let elastic =
            fake(|path, body| (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, HOUR) }))
                .await;
        let options = options();
        let scope = scope(&ioc::parse_list(TWO_IPS).unwrap());
        let mut search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        let progress = Progress::default();
        search.progress = Some(progress.clone());
        // Two on hot are not searched here, and one on frozen
        (0..5).for_each(|_| search.pace.get_mut().unwrap().plan("hot", 100));
        search.pace.get_mut().unwrap().plan("frozen", 100);
        search.search_all(vec![row("day"), row("day"), row("day")]).await.unwrap();
        search.publish(&search.results.lock().unwrap(), true);
        let ends = progress.lock().unwrap()["progress"]["ends"].clone();
        assert_eq!(ends["without"], json!(["frozen"]));
        assert!(Time::parse(ends["time"].as_str().unwrap()).is_ok(), "{ends}");
    }

    #[tokio::test]
    async fn excluded_tiers_are_partial_but_the_rest_is_searched() {
        let elastic =
            fake(|path, body| (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, HOUR) }))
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

    #[tokio::test]
    async fn searches_that_need_too_much_memory_look_for_fewer_iocs() {
        let elastic = fake(|path, body| {
            if path.contains("_settings") {
                return (200, json!({ "day": { "settings": { "index.number_of_shards": "1" } } }));
            }
            if path.contains("_field_caps") {
                return (200, json!({ "indices": ["day"], "fields": { "url.domain": { "keyword": { "searchable": true } } } }));
            }
            let pattern = body["query"].to_string();
            if pattern.matches("evil").count() > 6 {
                let cause = json!([{ "reason": "[parent] Data too large" }]);
                return (429, json!({ "error": { "type": "search_phase_execution_exception", "reason": "all shards failed", "root_cause": cause } }));
            }
            (200, search_reply(body, -1))
        })
        .await;
        let list: String = (0..20).map(|n| format!("d{n}.evil.example\n")).collect();
        let (verdicts, results, undated) = search(&elastic, &list).await;
        assert_eq!(undated.unwrap(), 0);
        assert!(results.gaps.is_empty(), "{:?}", results.gaps.iter().map(|gap| &gap.detail).collect::<Vec<_>>());
        assert!(verdicts.iter().all(|verdict| *verdict == Verdict::NoMatch), "{verdicts:?}");
    }

    #[test]
    fn patterns_for_runtime_fields_are_joined_without_the_any_case_option() {
        let fields = [Field { name: "query_name".into(), how: How::Runtime, nested: None }];
        let iocs = ioc::parse_list("a.example\nb.example").unwrap();
        let batch: Vec<_> = iocs.iter().enumerate().map(|(i, ioc)| (i, ioc.query(&fields).unwrap())).collect();
        let query = any_of(&batch);
        let any = query["bool"]["should"].as_array().unwrap();
        assert_eq!(any.len(), 1);
        let options = &any[0]["regexp"]["query_name"];
        assert!(
            options["case_insensitive"].is_null()
                && options["value"].as_str().unwrap().ends_with("|[bB]\\.[eE][xX][aA][mM][pP][lL][eE])\\.?")
        );
        assert!(is_heavy(&batch[0].1) && patterns(&batch) == 2);
    }

    #[test]
    fn errors_say_what_was_wrong_with_the_search() {
        let error = HttpError::new(
            400,
            &json!({ "error": {
            "type": "search_phase_execution_exception", "reason": "all shards failed", "root_cause": [{ "reason": "bad pattern" }]
        } }),
        );
        assert_eq!(error.reason, "all shards failed: bad pattern");
    }

    #[tokio::test]
    async fn a_role_that_hides_events_makes_a_search_partial() {
        let limited = Arc::new(Mutex::new(true));
        let asked = limited.clone();
        let elastic = fake(move |path, body| {
            if path.contains("_privileges") {
                let query = if *asked.lock().unwrap() { json!(["{}"]) } else { json!([]) };
                return (200, json!({ "indices": [{ "names": ["da*"], "query": query }] }));
            }
            (200, if path.contains("_field_caps") { ip_caps() } else { search_reply(body, -1) })
        })
        .await;
        let iocs = ioc::parse_list("198.51.100.1").unwrap();
        let scope = scope(&iocs);
        let names = auth::limited(&elastic, "all", ["day", "other"].into_iter()).await.unwrap();
        assert_eq!(names, BTreeSet::from(["day".to_string()]));
        *limited.lock().unwrap() = false;
        assert!(auth::limited(&elastic, "day", ["day"].into_iter()).await.unwrap().is_empty());

        let empty = |name: &str| plan::Empty::new(name);
        let empty = vec![empty(".ds-a-2026.01.01-000001"), empty(".ds-a-2026.01.01-000002"), empty("b")];
        let rows = vec![row(".ds-a-2026.01.01-000003"), row("day")];
        let plan = Plan { rows, empty, failed: Vec::new() };
        let all: BTreeSet<String> = plan
            .rows
            .iter()
            .map(|row| row.name.clone())
            .chain(plan.empty.iter().map(|index| index.name.clone()))
            .collect();
        let slices = limited_slices(&plan, &all, Slice { from: 0, to: HOUR });
        assert_eq!(slices.iter().map(|(name, _)| *name).collect::<Vec<_>>(), [".ds-a-2026.01.01-000003", "day", "b"]);

        let options = options();
        let search = Search::new(&elastic, &options.limits, &scope, journal(&scope), Vec::new());
        search.add_gap("day", search.groups("day"), Slice { from: 0, to: HOUR }, Why::Limited, "a role".into());
        search.search_all(vec![row("day")]).await.unwrap();
        let (results, _) = search.finish(&BTreeSet::new()).await.unwrap();
        assert_eq!(verdict(&iocs[0], &results.found[0], &results, true), Verdict::Partial);
        assert_eq!(reasons(&iocs[0], &results), BTreeSet::from(["limited by a role"]));
    }
}
