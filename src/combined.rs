//! What several searches covered together, for the report of an investigation.
//!
//! The combined scope is all the data that any of the searches had in scope. "No
//! match" for an IOC means that all of it was searched for that IOC, by one search or
//! by several that fit together. If they covered all of it up to some time and only newer
//! events are missing, it is "no match until" that time. Everything else is partial, and
//! says why.
//!
//! This is worked out from the results files alone, through `history::indices`. When
//! in doubt it claims less: two searches only add up to complete if their files prove
//! it for each index.

use crate::affected::all_saved;
use crate::api::{self, State};
use crate::auth::{Analyst, Data};
use crate::fields::{AUTOMATIC, CLASSES, Class};
use crate::filter::Filter;
use crate::history::{self, Looked, Status};
use crate::ioc::{Group, Kind};
use crate::journal::{Scope, iso};
use crate::metrics;
use crate::search::{self, NOT_CHOSEN, source_name};
use crate::time::Time;
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// Events can arrive this long after their `@timestamp`. Closer than this to when a
/// search was made, it only counts for the time in which it saw events.
const LATE: i64 = 3 * 24 * 60 * 60 * 1000;
/// Files are kept in memory up to about this many indices and IOCs in total
const MAX_KEPT: usize = 400_000;
/// A file that is being written is read again after this long
const FRESH: Duration = Duration::from_secs(30);

/// What a results file confirms
pub struct Evidence {
    pub scope: Scope,
    /// As the file says, so a running search is "stopped"
    pub state: State,
    /// In milliseconds since 1970, if the name of the file says it
    created: Option<i64>,
    /// The data it touched, which decides who may see the results
    pub data: Data,
    /// For each IOC. Empty if nothing was searched.
    results: Vec<Value>,
    groups: Vec<Group>,
    indices: Option<BTreeMap<String, Looked>>,
    /// The tiers it looked at
    tiers: Vec<String>,
    no_data_before: Option<String>,
    /// Saved events that have expired, and when
    removed: (u64, Option<String>),
}

impl Evidence {
    pub fn read(id: &str, path: &Path) -> Result<Self> {
        let (scope, state, _, mut report) = api::read_end(path)?;
        let groups = history::groups(&scope);
        let finished = matches!(state, State::Partial | State::Complete);
        let indices = history::indices(BufReader::new(File::open(path)?), &groups, finished)?;
        let results = match report["results"].take() {
            Value::Array(results) if results.len() == scope.iocs.len() => results,
            _ => Vec::new(),
        };
        let removed = results.iter().filter_map(|result| result["events_removed"].as_u64()).sum();
        let removed = (removed, report["events_removed_at"].as_str().map(String::from));
        Ok(Self {
            state,
            created: metrics::created(id).map(Time::millis),
            data: Data::of(&report),
            tiers: search::tiers_searched(&report),
            results,
            groups,
            indices,
            no_data_before: report["no_data_before"].as_str().map(String::from),
            removed,
            scope,
        })
    }

    pub fn can_read(&self, analyst: &Analyst) -> bool {
        analyst.can_read(&self.scope.owner, &self.data)
    }

    /// Whether every matching event is still in its file
    pub fn has_all_events(&self) -> bool {
        self.removed.0 == 0 && all_saved(&self.results)
    }

    fn has_results(&self) -> bool {
        self.indices.is_some() || !self.results.is_empty()
    }

    fn weight(&self) -> usize {
        self.indices.as_ref().map_or(0, BTreeMap::len) + self.scope.iocs.len()
    }

    fn range(&self) -> (i64, i64) {
        (self.scope.start.millis(), self.scope.end.millis() + 1)
    }

    /// The fields this search looked in for a group, as far as the analyst chose them
    fn fields<'a>(&'a self, group: &'a Group) -> BTreeSet<&'a str> {
        let mut fields: BTreeSet<&str> = group.fields.iter().map(String::as_str).collect();
        if fields.contains(AUTOMATIC) {
            fields.extend(self.scope.rules.of(Class::of(group.kind)).add.iter().map(String::as_str));
        }
        if self.scope.search_message && group.kind.in_text() {
            fields.insert("message");
        }
        fields
    }

    fn left_out(&self, class: Class) -> BTreeSet<&str> {
        self.scope.rules.of(class).leave_out.iter().map(String::as_str).collect()
    }
}

/// Files that were read before
#[derive(Default)]
pub struct Cache(Mutex<HashMap<String, Kept>>);

struct Kept {
    /// Size and time of change
    stat: (u64, SystemTime),
    read: Instant,
    evidence: Arc<Evidence>,
}

impl Cache {
    /// The search was deleted.
    pub fn forget(&self, id: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
    }

    pub fn read(&self, id: &str, path: &Path, running: bool) -> Result<Arc<Evidence>> {
        let file = path.metadata()?;
        let stat = (file.len(), file.modified()?);
        let kept = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = kept().get(id)
            && (known.stat == stat || running && known.read.elapsed() < FRESH)
        {
            return Ok(known.evidence.clone());
        }
        let evidence = Arc::new(Evidence::read(id, path)?);
        let mut kept = kept();
        kept.insert(id.into(), Kept { stat, read: Instant::now(), evidence: evidence.clone() });
        let mut weight: usize = kept.values().map(|kept| kept.evidence.weight()).sum();
        while weight > MAX_KEPT && kept.len() > 1 {
            let oldest = kept.iter().filter(|(name, _)| *name != id).min_by_key(|(_, kept)| kept.read);
            let oldest = oldest.map(|(name, _)| name.clone()).expect("more than one");
            weight -= kept.remove(&oldest).map_or(0, |kept| kept.evidence.weight());
        }
        Ok(evidence)
    }
}

/// How a search takes part. Any but `Counted` means that nobody can say what is
/// missing, so nothing is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Counted,
    /// Planning or searching
    Running,
    /// It was never started, or stopped before it searched anything
    NothingSearched,
    /// The analyst can't read its data. Nothing about what it found may show.
    Hidden,
    /// The results file is gone or damaged
    Lost,
}

impl Part {
    pub fn name(self) -> &'static str {
        match self {
            Part::Counted => "counted",
            Part::Running => "running",
            Part::NothingSearched => "nothing searched",
            Part::Hidden => "hidden",
            Part::Lost => "lost",
        }
    }
}

pub struct Input {
    pub id: String,
    pub part: Part,
    /// None if it is lost
    pub evidence: Option<Arc<Evidence>>,
}

impl Input {
    /// `state` is the live one, if the search is in memory.
    pub fn new(id: String, evidence: Option<Arc<Evidence>>, state: Option<State>, analyst: &Analyst) -> Self {
        let part = match &evidence {
            None => Part::Lost,
            Some(evidence) if evidence.has_results() && !evidence.can_read(analyst) => Part::Hidden,
            Some(_) if state.is_some_and(State::is_active) => Part::Running,
            Some(evidence) if evidence.indices.is_none() => Part::NothingSearched,
            Some(_) => Part::Counted,
        };
        Self { id, part, evidence }
    }

    /// Only what this analyst may see the results of
    fn readable(&self, analyst: &Analyst) -> Option<&Evidence> {
        self.evidence.as_deref().filter(|evidence| self.part != Part::Hidden && evidence.can_read(analyst))
    }
}

/// Time in one index that a search had in scope. `to` is not included.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Piece {
    pub from: i64,
    pub to: i64,
    /// These are the times of its first and last event. Otherwise it could not be
    /// looked up, and this is the whole range of the search.
    exact: bool,
    /// When the search was made
    created: Option<i64>,
    /// The types of IOC that the search had it in scope for
    classes: [bool; CLASSES.len()],
}

impl Piece {
    pub fn is_for(&self, class: Class) -> bool {
        self.classes[class as usize]
    }
}

/// Part of the scope that was not searched for some IOCs
#[derive(Debug, Clone, PartialEq)]
pub struct Gap {
    /// A data stream, or a standalone index with `*` for its number or date
    pub data: String,
    pub reason: &'static str,
    pub indices: u64,
    pub from: i64,
    pub to: i64,
}

/// What became of the whole scope, for IOCs that the same searches looked for
#[derive(Debug, Default)]
struct Outcome {
    total: u64,
    searched: u64,
    unmapped: u64,
    partial: u64,
    missed: u64,
    gaps: Vec<Gap>,
    /// Everything before this was searched, though not everything after it
    until: Option<i64>,
    /// Some data was not checked for events without a time
    unchecked: bool,
}

/// One IOC, over all of the searches
#[derive(Debug)]
pub struct Row {
    pub kind: Kind,
    pub ioc: String,
    pub result: &'static str,
    pub complete: bool,
    /// Tiers that analysts left out by choice, if nothing else is missing
    pub left_out: BTreeSet<String>,
    /// The tiers that were searched for it, without those
    tiers: BTreeSet<String>,
    /// Without a match: everything before this was searched
    pub until: Option<i64>,
    pub events: u64,
    pub events_minimum: bool,
    first_match: Option<String>,
    last_match: Option<String>,
    matched_fields: BTreeSet<String>,
    fields: BTreeSet<String>,
    comments: Vec<String>,
    /// Which searches asked for it, by place, and what each found. None if hidden.
    searches: Vec<(usize, Option<String>)>,
    reasons: BTreeSet<String>,
    outcome: usize,
}

pub struct Combined {
    /// Every index in scope, by original name
    pub scope: BTreeMap<String, Vec<Piece>>,
    pub rows: Vec<Row>,
    outcomes: Vec<Outcome>,
    pub filters: Vec<Filter>,
    /// Fields that every search left out
    left_out: BTreeSet<String>,
    no_data_before: Option<String>,
    /// Whether saved events of some searches have expired, and when that last happened.
    /// Counts don't change with that.
    removed_at: Option<String>,
    parts: Vec<(String, Part)>,
    /// The searches whose results are in here. This goes in the audit log.
    pub shown: Vec<String>,
}

/// Join slices of time that touch or overlap.
fn join(mut slices: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
    slices.retain(|(from, to)| from < to);
    slices.sort();
    let mut joined: Vec<(i64, i64)> = Vec::new();
    for (from, to) in slices {
        match joined.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => joined.push((from, to)),
        }
    }
    joined
}

fn holds(joined: &[(i64, i64)], from: i64, to: i64) -> bool {
    joined.iter().any(|slice| slice.0 <= from && to <= slice.1)
}

/// One search that asked for an IOC
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Look {
    input: usize,
    group: usize,
    /// Why it can't stand for the combined scope, such as "filters"
    narrower: Option<&'static str>,
    /// Whether it checked for events without a time
    checked: bool,
    kind: Kind,
}

/// What some searches make of one index
struct Judged {
    status: Status,
    /// Whether one of them checked it for events without a time
    checked: bool,
    /// Why it is not all covered
    reason: &'static str,
    /// Whether it has the fields, and one of them searched it, at least in part
    searched: bool,
    /// Everything in it before this is covered. The end of time if all of it is, and
    /// None if that can't be said.
    until: Option<i64>,
}

/// Until when these slices cover a piece without a break
fn covered_until(piece: &Piece, seen: &[(i64, i64)], settled: &[(i64, i64)]) -> Option<i64> {
    let (_, end) = *settled.iter().rfind(|slice| slice.0 <= piece.from)?;
    let first_event_missed = piece.exact && piece.from < end && !holds(seen, piece.from, piece.from + 1);
    // If it should have been covered to the end but was not, somebody had less access
    (!first_event_missed && end < piece.to).then_some(end)
}

fn judge(name: &str, pieces: &[Piece], looks: &[Look], inputs: &[Option<&Evidence>]) -> Judged {
    let mut seen = Vec::new(); // where a search saw events, and searched them
    let mut settled = Vec::new(); // where no more events were expected
    let mut ranges = Vec::new();
    let mut not_searchable = false;
    let (mut any_searched, mut checked, mut asked, mut partly, mut narrower) = (false, false, false, false, None);
    for look in looks {
        let evidence = inputs[look.input].expect("only searches that count");
        let Some(looked) = evidence.indices.as_ref().and_then(|indices| indices.get(name)) else { continue };
        let status = looked.groups[look.group];
        if status == Status::Outside {
            continue; // the same as if this search had not known of it
        }
        asked = true;
        partly |= status == Status::Partial;
        // Another search of the same fields can't find those values either, even if it
        // didn't notice them
        not_searchable |= look.narrower.is_none() && looked.not_searchable.contains(&look.kind);
        if !matches!(status, Status::Searched | Status::Unmapped) {
            continue;
        }
        if look.narrower.is_some() {
            narrower = narrower.or(look.narrower);
            continue;
        }
        any_searched |= status == Status::Searched;
        checked |= status == Status::Searched && look.checked;
        let (start, end) = evidence.range();
        if let Some(created) = evidence.created {
            settled.push((start, end.min(created - LATE)));
            ranges.push((created, (start, end)));
        }
        seen.extend(looked.slice.map(|slice| (slice.from, slice.to)));
    }
    let anything = !seen.is_empty() || !ranges.is_empty();
    settled.extend(&seen);
    let (seen, settled) = (join(seen), join(settled));
    let until = |piece: &Piece| {
        if piece.exact {
            // There is an event at both ends. A search that didn't see it had less access,
            // or came too early.
            let covered = holds(&settled, piece.from, piece.to)
                && holds(&seen, piece.from, piece.from + 1)
                && holds(&seen, piece.to - 1, piece.to);
            if covered { Some(i64::MAX) } else { covered_until(piece, &seen, &settled) }
        } else {
            // Whoever could look it up later knows better what was in it
            let later = ranges.iter().filter(|(created, _)| piece.created.is_some_and(|piece| piece <= *created));
            let settled = join(settled.iter().copied().chain(later.map(|(_, range)| *range)).collect());
            let covered = holds(&settled, piece.from, piece.to);
            if covered { Some(i64::MAX) } else { covered_until(piece, &seen, &settled) }
        }
    };
    let judged = |status, reason, until| Judged { status, checked, reason, searched: any_searched, until };
    let missed = if partly { Status::Partial } else { Status::Missed };
    if not_searchable {
        return judged(if anything { Status::Partial } else { missed }, "not searchable", None);
    }
    if anything {
        // None is less than any time
        let until = pieces.iter().map(until).min().flatten();
        if until == Some(i64::MAX) {
            return judged(if any_searched { Status::Searched } else { Status::Unmapped }, "", until);
        }
        return judged(Status::Partial, narrower.unwrap_or("other times"), until);
    }
    match narrower {
        Some(why) => judged(Status::Missed, why, None),
        None if asked => judged(missed, "not searched", None),
        // None of them knew of it, so it can be new
        None => judged(Status::Missed, "not asked", pieces.iter().map(|piece| piece.from).min()),
    }
}

/// What to call the data that an index belongs to
pub fn data_name(index: &str) -> String {
    let source = source_name(index);
    if source == index { api::pattern(index) } else { source }
}

fn outcome(
    scope: &BTreeMap<String, Vec<Piece>>,
    class: Class,
    looks: &[Look],
    inputs: &[Option<&Evidence>],
) -> Outcome {
    let mut all = Outcome::default();
    let mut gaps: BTreeMap<(String, &'static str), (u64, i64, i64)> = BTreeMap::new();
    let mut until = Some(i64::MAX);
    let mut first_searched = i64::MAX;
    for (name, pieces) in scope {
        // Data that was only chosen for other types of IOC is not missing for these
        let pieces: Vec<Piece> = pieces.iter().filter(|piece| piece.is_for(class)).copied().collect();
        if pieces.is_empty() {
            continue;
        }
        let pieces = &pieces;
        let judged = judge(name, pieces, looks, inputs);
        let Judged { status, checked, reason, .. } = judged;
        until = until.min(judged.until.filter(|_| checked || !judged.searched));
        if judged.searched {
            first_searched = pieces.iter().map(|piece| piece.from).fold(first_searched, i64::min);
        }
        all.total += 1;
        match status {
            Status::Searched => all.searched += 1,
            Status::Unmapped => all.unmapped += 1,
            Status::Partial => all.partial += 1,
            Status::Missed | Status::Outside => all.missed += 1,
        }
        all.unchecked |= status == Status::Searched && !checked;
        if matches!(status, Status::Partial | Status::Missed) {
            let gap = gaps.entry((data_name(name), reason)).or_insert((0, i64::MAX, i64::MIN));
            gap.0 += 1;
            for piece in pieces {
                (gap.1, gap.2) = (gap.1.min(piece.from), gap.2.max(piece.to));
            }
        }
    }
    let gap = |((data, reason), (indices, from, to))| Gap { data, reason, indices, from, to };
    all.gaps = gaps.into_iter().map(gap).collect();
    all.until = until.and_then(|until| {
        // Only if one of the searches came this far. Otherwise it left something out, and
        // "until" would hide that behind an early time.
        let evidence = || looks.iter().filter(|look| look.narrower.is_none()).filter_map(|look| inputs[look.input]);
        let end = |evidence: &Evidence| evidence.range().1;
        let settled = |evidence: &Evidence| evidence.created.map_or(i64::MAX, |made| made - LATE).min(end(evidence));
        let until = until.min(evidence().map(end).max()?);
        (until >= evidence().map(settled).min()? && until > first_searched && !all.gaps.is_empty()).then_some(until)
    });
    if let Some(until) = all.until {
        all.gaps.iter_mut().for_each(|gap| gap.from = gap.from.max(until));
    }
    all
}

/// Put these searches together, as far as this analyst may see them.
pub fn combine(inputs: &[Input], analyst: &Analyst) -> Combined {
    let readable: Vec<Option<&Evidence>> = inputs.iter().map(|input| input.readable(analyst)).collect();
    let counted = || readable.iter().flatten().filter(|evidence| evidence.indices.is_some());

    let mut scope: BTreeMap<String, Vec<Piece>> = BTreeMap::new();
    for evidence in counted() {
        for (name, looked) in evidence.indices.iter().flatten() {
            let (from, to) = looked.slice.map_or(evidence.range(), |slice| (slice.from, slice.to));
            let exact = looked.slice.is_some() && looked.exact;
            let classes = CLASSES.map(|class| looked.only.as_ref().is_none_or(|only| only.contains(&class)));
            let piece = Piece { from, to, exact, created: evidence.created, classes };
            scope.entry(name.clone()).or_default().push(piece);
        }
    }
    // A condition or field only narrows the combined scope if every search has it
    let mut filters: Vec<Filter> = counted().next().map(|first| first.scope.filters.clone()).unwrap_or_default();
    filters.retain(|filter| counted().all(|evidence| evidence.scope.filters.contains(filter)));
    let left_out = |class: Class| {
        let all = counted().map(|evidence| evidence.left_out(class));
        all.reduce(|all, one| all.intersection(&one).copied().collect()).unwrap_or_default()
    };

    // Everyone may know what was asked for, even in a search whose results are hidden
    let mut asked: HashMap<(Kind, &str), usize> = HashMap::new();
    let mut order: Vec<(Kind, &str)> = Vec::new();
    let mut places: Vec<Vec<(usize, usize)>> = Vec::new(); // of each IOC: search, and place in its list
    for (n, input) in inputs.iter().enumerate() {
        for (i, ioc) in input.evidence.iter().flat_map(|evidence| evidence.scope.iocs.iter().enumerate()) {
            let key = (ioc.group.kind, ioc.value.as_str());
            let row = *asked.entry(key).or_insert_with(|| {
                order.push(key);
                places.push(Vec::new());
                order.len() - 1
            });
            places[row].push((n, i));
        }
    }

    let mut known: HashMap<(Kind, Vec<Look>), usize> = HashMap::new();
    let mut outcomes = Vec::new();
    let mut rows = Vec::new();
    for ((kind, value), places) in order.into_iter().zip(places) {
        let all = |n: usize| inputs[n].evidence.as_deref().expect("it has this IOC");
        let ioc = |(n, i): (usize, usize)| &all(n).scope.iocs[i];
        let fields: BTreeSet<&str> = places.iter().flat_map(|place| all(place.0).fields(&ioc(*place).group)).collect();
        let common = left_out(Class::of(kind));
        let mut looks = Vec::new();
        let mut row = Row {
            kind,
            ioc: value.into(),
            result: "partial",
            complete: false,
            left_out: BTreeSet::new(),
            tiers: BTreeSet::new(),
            until: None,
            events: 0,
            events_minimum: false,
            first_match: None,
            last_match: None,
            matched_fields: BTreeSet::new(),
            fields: fields.iter().map(|field| field.to_string()).collect(),
            comments: Vec::new(),
            searches: Vec::new(),
            reasons: BTreeSet::new(),
            outcome: 0,
        };
        let mut matched = 0;
        let mut own_reasons = BTreeSet::new();
        let mut only_by_choice = true; // what each search missed
        for &(n, i) in &places {
            let comment = &ioc((n, i)).comment;
            if !comment.is_empty() && !row.comments.contains(comment) {
                row.comments.push(comment.clone());
            }
            let Some(evidence) = readable[n] else {
                row.searches.push((n, None));
                continue;
            };
            let result = evidence.results.get(i).unwrap_or(&Value::Null);
            row.searches.push((n, result["result"].as_str().map(String::from)));
            let reasons =
                result["reasons"].as_array().map(|all| all.iter().filter_map(Value::as_str).collect::<BTreeSet<_>>());
            if result["result"] == "match" {
                matched += 1;
                row.events = row.events.max(result["events"].as_u64().unwrap_or(0));
                let time = |field: &str| result[field].as_str().map(String::from);
                row.first_match = row.first_match.take().into_iter().chain(time("first_match")).min();
                row.last_match = row.last_match.take().max(time("last_match"));
                row.matched_fields
                    .extend(result["matched_fields"].as_object().into_iter().flat_map(|all| all.keys().cloned()));
            }
            // A search without data for this type of IOC says nothing about the tiers
            if evidence.indices.is_some() && result["reasons"] != json!([NOT_CHOSEN]) {
                let left_out = result["left_out"].as_array();
                only_by_choice &= result["coverage"] == "complete" || left_out.is_some();
                row.left_out.extend(left_out.into_iter().flatten().filter_map(Value::as_str).map(String::from));
                row.tiers.extend(evidence.tiers.iter().cloned());
                let group = &ioc((n, i)).group;
                let narrower = if !evidence.scope.filters.iter().all(|filter| filters.contains(filter)) {
                    Some("filters")
                } else if !fields.is_subset(&evidence.fields(group))
                    || !evidence.left_out(Class::of(kind)).is_subset(&common)
                {
                    Some("fields")
                } else {
                    None
                };
                let finished = matches!(evidence.state, State::Partial | State::Complete);
                let checked = match &reasons {
                    Some(reasons) => finished && !reasons.contains("not checked"),
                    None => finished && result["coverage"] == "complete",
                };
                let group = evidence.groups.binary_search(group).expect("every IOC has its group");
                looks.push(Look { input: n, group, narrower, checked, kind });
            }
            own_reasons.extend(reasons.into_iter().flatten().map(String::from));
        }
        row.outcome = *known.entry((kind, looks)).or_insert_with_key(|(_, looks)| {
            outcomes.push(outcome(&scope, Class::of(kind), looks, &readable));
            outcomes.len() - 1
        });

        let outcome = &outcomes[row.outcome];
        let reasons = &mut row.reasons;
        reasons.extend(inputs.iter().filter(|input| input.part != Part::Counted).map(|input| input.part.name().into()));
        reasons.extend(outcome.gaps.iter().map(|gap| gap.reason.into()));
        if reasons.contains("not searched") {
            // The searches say more exactly why
            let why = ["timed out", "failed", "not searchable", "excluded", "limited by a role", "older version"];
            reasons.extend(own_reasons.iter().filter(|reason| why.contains(&reason.as_str())).cloned());
        }
        if own_reasons.contains("no @timestamp") {
            reasons.insert("no @timestamp".into());
        }
        if outcome.unchecked {
            reasons.insert("not checked".into());
        }
        if outcome.searched == 0 && reasons.is_empty() {
            let not_chosen = outcome.total == 0 && own_reasons.contains(NOT_CHOSEN);
            let why = if not_chosen {
                NOT_CHOSEN
            } else if outcome.total == 0 {
                "no data"
            } else {
                "unmapped"
            };
            reasons.insert(why.into());
        }
        row.complete = reasons.is_empty();
        // Another search may have covered some of a tier, but nobody knows whether all of it
        for tier in &row.left_out {
            row.tiers.remove(search::coldest(tier));
        }
        let by_choice = |reason: &String| ["excluded", "not searched"].contains(&reason.as_str());
        if row.complete || !only_by_choice || outcome.searched == 0 || !reasons.iter().all(by_choice) {
            row.left_out.clear();
        }
        let only_newer_is_missing = matched == 0
            && inputs.iter().all(|input| input.part == Part::Counted)
            && !own_reasons.contains("no @timestamp");
        row.until = outcome.until.filter(|_| only_newer_is_missing);
        row.result = if matched > 0 {
            "match"
        } else if row.complete {
            "no match"
        } else if row.until.is_some() {
            "no match until"
        } else {
            "partial"
        };
        // Searches that overlap found some events twice, so their counts can't be added
        row.events_minimum = matched > 0 && !(row.complete && matched == 1);
        rows.push(row);
    }

    let left_out = [Class::Ip, Class::Domain, Class::Hash].into_iter().flat_map(left_out).map(String::from).collect();
    // Before this, at least one of the searches found no data at all
    let no_data_before = counted().filter_map(|evidence| evidence.no_data_before.clone()).max();
    let shown = inputs.iter().zip(&readable).filter(|(_, evidence)| evidence.is_some_and(Evidence::has_results));
    let shown = shown.map(|(input, _)| input.id.clone()).collect();
    let parts = inputs.iter().map(|input| (input.id.clone(), input.part)).collect();
    let removed = counted().filter(|evidence| evidence.removed.0 > 0);
    let removed_at = removed.filter_map(|evidence| evidence.removed.1.clone()).max();
    Combined { scope, rows, outcomes, filters, left_out, no_data_before, removed_at, parts, shown }
}

impl Combined {
    pub fn is_complete(&self) -> bool {
        !self.rows.is_empty() && self.rows.iter().all(|row| row.complete)
    }

    pub fn row(&self, kind: Kind, ioc: &str) -> Option<&Row> {
        self.rows.iter().find(|row| row.kind == kind && row.ioc == ioc)
    }

    /// See "Investigations" in API.md
    pub fn record(&self) -> Value {
        // Many IOCs share the same gaps, so these are written once
        let mut gaps: Vec<Vec<Value>> = Vec::new();
        let mut places = Vec::new(); // of the gaps of each outcome
        for outcome in &self.outcomes {
            let own = outcome.gaps.iter().map(Gap::record).collect();
            places.push(gaps.iter().position(|known| *known == own).unwrap_or(gaps.len()));
            if places.last() == Some(&gaps.len()) {
                gaps.push(own);
            }
        }
        let rows: Vec<Value> = self.rows.iter().map(|row| self.row_record(row, places[row.outcome])).collect();
        let count = |result: &str| self.rows.iter().filter(|row| row.result == result).count();
        let pieces = || self.scope.values().flatten();
        json!({
            "coverage": if self.is_complete() { "complete" } else { "partial" },
            "matches": count("match"), "no_matches": count("no match"),
            "no_matches_until": count("no match until"), "partial": count("partial"),
            "hidden_searches": self.parts.iter().filter(|(_, part)| *part == Part::Hidden).count(),
            "indices": self.scope.len(),
            "from": pieces().map(|piece| piece.from).min().map(iso), "to": pieces().map(|piece| piece.to - 1).max().map(iso),
            "no_data_before": self.no_data_before, "events_removed_at": self.removed_at,
            "filters": self.filters, "left_out": self.left_out,
            "searches": self.parts.iter().map(|(id, part)| json!({ "id": id, "part": part.name() })).collect::<Vec<_>>(),
            "results": rows, "gaps": gaps
        })
    }

    fn row_record(&self, row: &Row, gaps: usize) -> Value {
        let Outcome { total, searched, unmapped, partial, missed, .. } = self.outcomes[row.outcome];
        let searches = row.searches.iter().map(|(n, result)| json!({ "id": self.parts[*n].0, "result": result }));
        json!({
            "ioc": row.ioc, "ioc_type": row.kind.name(), "comment": row.comments.join("; "),
            "result": row.result, "until": row.until.map(|until| iso(until - 1)),
            "coverage": if row.complete { "complete" } else { "partial" }, "reasons": row.reasons,
            "left_out": Some(&row.left_out).filter(|tiers| !tiers.is_empty()),
            "tiers": search::in_order(row.tiers.iter().cloned().collect()),
            "events": row.events, "events_minimum": row.events_minimum,
            "first_match": row.first_match, "last_match": row.last_match, "matched_fields": row.matched_fields,
            "fields": row.fields, "automatic_fields": row.fields.len() == 1 && row.fields.contains(AUTOMATIC),
            "indices": {
                "total": total, "searched": searched, "partial": partial, "unmapped": unmapped, "not_searched": missed
            },
            "searches": searches.collect::<Vec<_>>(), "gaps": gaps
        })
    }
}

impl Gap {
    fn record(&self) -> Value {
        json!({ "data": self.data, "reason": self.reason, "indices": self.indices, "from": iso(self.from), "to": iso(self.to - 1) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Operator;
    use crate::ioc;
    use crate::request::Slice;

    const DAY: i64 = 86_400_000;
    const ALL: &[&str] = &[];

    fn analyst() -> Analyst {
        let queue = crate::queue::Queue::start(1, 1);
        let elastic =
            crate::Elastic::new(reqwest::Client::new(), "http://127.0.0.1:1", String::new(), Duration::ZERO, queue);
        Analyst::new(None, None, false, elastic)
    }

    /// A finished search of some days, made long after them. Each index has the days in
    /// which it had events, and whether it was searched, for every IOC.
    fn search(iocs: &str, days: (i64, i64), indices: &[(&str, (i64, i64), Status)], matched: &[&str]) -> Evidence {
        let time = |day: i64| Time::from_millis(day * DAY).unwrap();
        let scope = Scope {
            target: "logs-*".into(),
            targets: Default::default(),
            start: time(days.0),
            end: time(days.1),
            iocs: ioc::parse_list(iocs).unwrap(),
            rules: Default::default(),
            filters: Vec::new(),
            search_message: false,
            earlier: None,
            owner: None,
        };
        let groups = history::groups(&scope);
        let complete = indices.iter().all(|(_, _, status)| matches!(status, Status::Searched | Status::Unmapped));
        let results = scope.iocs.iter().map(|ioc| {
            let found = matched.contains(&ioc.value.as_str());
            let result = if found { "match" } else if complete { "no match" } else { "partial" };
            let (coverage, reasons) = if complete { ("complete", Value::Null) } else { ("partial", json!(["excluded"])) };
            json!({
                "ioc": ioc.value, "result": result, "coverage": coverage, "reasons": reasons, "events": u64::from(found) * 4,
                "left_out": (!complete).then_some(["frozen"]), "first_match": found.then_some("1970-01-05"), "last_match": found.then_some("1970-01-06")
            })
        });
        let indices = indices.iter().map(|(name, (from, to), status)| {
            let slice = Some(Slice { from: from * DAY, to: to * DAY });
            (
                name.to_string(),
                Looked {
                    slice,
                    exact: true,
                    groups: vec![*status; groups.len()],
                    not_searchable: BTreeSet::new(),
                    only: None,
                },
            )
        });
        Evidence {
            state: if complete { State::Complete } else { State::Partial },
            created: Some(days.1 * DAY + 100 * DAY),
            data: Data { names: BTreeSet::from(["logs".into()]), ..Data::default() },
            results: results.collect(),
            indices: Some(indices.collect()),
            tiers: vec!["hot".into(), "warm".into()],
            groups,
            no_data_before: None,
            removed: (0, None),
            scope,
        }
    }

    fn together(searches: Vec<Evidence>) -> Combined {
        let inputs = searches.into_iter().enumerate().map(|(n, evidence)| Input {
            id: n.to_string(),
            part: Part::Counted,
            evidence: Some(Arc::new(evidence)),
        });
        combine(&inputs.collect::<Vec<_>>(), &analyst())
    }

    /// The result and reasons for one IOC
    fn say(searches: Vec<Evidence>, ioc: &str) -> (&'static str, Vec<String>) {
        let combined = together(searches);
        let row = combined.rows.iter().find(|row| row.ioc == ioc).unwrap();
        (row.result, row.reasons.iter().cloned().collect())
    }

    fn partial(reasons: &[&str]) -> (&'static str, Vec<String>) {
        ("partial", reasons.iter().map(|reason| reason.to_string()).collect())
    }

    fn until(reasons: &[&str]) -> (&'static str, Vec<String>) {
        ("no match until", partial(reasons).1)
    }

    const NOTHING: (&str, Vec<String>) = ("no match", Vec::new());
    const A: &str = "198.51.100.1";
    const B: &str = "198.51.100.2";
    use Status::{Missed, Searched, Unmapped};

    #[tokio::test]
    async fn an_ioc_is_only_clean_where_somebody_looked_for_it() {
        let web = || search(A, (0, 10), &[("web", (1, 9), Searched)], ALL);
        assert_eq!(say(vec![web()], A), NOTHING);
        // The other search says that there is more data, where nobody looked for A
        let dns = |iocs: &str| search(iocs, (0, 10), &[("dns", (1, 9), Searched)], ALL);
        assert_eq!(say(vec![web(), dns(B)], A), partial(&["not asked"]));
        assert_eq!(say(vec![web(), dns(B)], B), partial(&["not asked"]));
        assert_eq!(say(vec![web(), dns(A)], A), NOTHING);
        // What one search missed, another can cover
        let missed = || search(A, (0, 10), &[("web", (1, 9), Searched), ("dns", (1, 9), Missed)], ALL);
        assert_eq!(say(vec![missed()], A), partial(&["excluded", "not searched"]));
        assert_eq!(say(vec![missed(), dns(A)], A), NOTHING);
    }

    #[tokio::test]
    async fn a_choice_is_told_apart_from_other_gaps() {
        let said = |searches| {
            let record = together(searches).record()["results"][0].clone();
            (record["result"].clone(), record["left_out"].clone(), record["tiers"].clone())
        };
        let missed = || search(A, (0, 10), &[("web", (1, 9), Searched), ("old", (1, 9), Missed)], ALL);
        let (partial, frozen, both) = (json!("partial"), json!(["frozen"]), json!(["hot", "warm"]));
        assert_eq!(said(vec![missed()]), (partial.clone(), frozen.clone(), both.clone()));
        let other = |iocs, name| search(iocs, (0, 10), &[(name, (1, 9), Searched)], ALL);
        // Covered by another search
        assert_eq!(said(vec![missed(), other(A, "old")]).1, Value::Null);
        // One that saw some of the frozen data, but not this
        let mut some = other(A, "dns");
        some.tiers.push("frozen".into());
        assert_eq!(said(vec![missed(), some]), (partial, frozen, both));
        // Anything else that is missing
        assert_eq!(said(vec![missed(), other(B, "dns")]).1, Value::Null);
        let mut failed = missed();
        failed.results[0]["left_out"] = Value::Null;
        assert_eq!(said(vec![failed]).1, Value::Null);
        assert_eq!(said(vec![search(A, (0, 10), &[("old", (1, 9), Missed)], ALL)]).1, Value::Null);
        // The same for a match
        let found = search(A, (0, 10), &[("web", (1, 9), Searched), ("old", (1, 9), Missed)], &[A]);
        assert_eq!(said(vec![found]), (json!("match"), json!(["frozen"]), json!(["hot", "warm"])));
    }

    #[tokio::test]
    async fn ranges_that_meet_add_up_and_others_do_not() {
        let part = |days, seen| search(A, days, &[("web", seen, Searched)], ALL);
        let whole = || search(B, (0, 20), &[("web", (1, 19), Searched)], ALL);
        // There were no events between day 8 and 11
        assert_eq!(say(vec![part((0, 10), (1, 8)), part((10, 20), (11, 19)), whole()], A), NOTHING);
        assert_eq!(say(vec![part((0, 9), (1, 8)), part((10, 20), (11, 19)), whole()], A), until(&["other times"]));
        assert_eq!(say(vec![part((0, 10), (1, 8)), whole()], A), until(&["other times"]));
        // Events were there on day 1 and 19, so whoever saw only some of them had less
        // access, or came too early
        assert_eq!(say(vec![part((0, 20), (2, 19)), whole()], A), partial(&["other times"]));
        assert_eq!(say(vec![part((0, 20), (1, 18)), whole()], A), partial(&["other times"]));
    }

    #[tokio::test]
    async fn events_that_may_have_come_later_are_not_covered() {
        // Both searches ended when they were made. The first saw nothing on day 9, but
        // events of that day can have come since.
        let new = |iocs: &str, days: (i64, i64), seen| {
            let evidence = search(iocs, days, &[("web", seen, Searched)], ALL);
            Evidence { created: Some(days.1 * DAY), ..evidence }
        };
        let whole = || new(B, (0, 20), (1, 19));
        assert_eq!(say(vec![new(A, (0, 10), (1, 9)), new(A, (10, 20), (10, 19)), whole()], A), until(&["other times"]));
        // It is known until when, if nothing is missing before that
        let combined = together(vec![new(A, (0, 10), (1, 9)), whole()]);
        assert_eq!((combined.rows[0].result, combined.rows[0].until), ("no match until", Some(9 * DAY)));
        let record = combined.record();
        assert_eq!(record["no_matches_until"], json!(1));
        assert_eq!(record["gaps"][0][0]["from"], json!(iso(9 * DAY)), "what was covered is no gap");
        // Overlapping them solves it
        assert_eq!(say(vec![new(A, (0, 10), (1, 9)), new(A, (7, 20), (7, 19)), whole()], A), NOTHING);
        // Without the time it was made, only what it saw counts
        let mut unknown = new(A, (7, 20), (12, 19));
        unknown.created = None;
        assert_eq!(say(vec![new(A, (0, 10), (1, 9)), unknown, whole()], A), until(&["other times"]));
    }

    #[tokio::test]
    async fn until_only_leaves_out_what_is_newer() {
        // Each search ended when it was made
        let new = |iocs: &str, days: (i64, i64), indices: &[_]| Evidence {
            created: Some(days.1 * DAY),
            ..search(iocs, days, indices, ALL)
        };
        let limit = |searches| {
            let row = &together(searches).rows[0];
            assert_eq!(row.until.is_some(), row.result == "no match until");
            row.until.map(|until| until / DAY)
        };
        let first = |indices: &[_]| new(A, (0, 10), indices);
        let later = |indices: &[_]| new(B, (0, 11), indices);
        let web = ("web", (1, 10), Searched);
        assert_eq!(limit(vec![first(&[web]), later(&[("web", (1, 11), Searched)])]), Some(10));
        // Whatever stopped before is no limit, and a new index is only newer
        let old = ("old", (1, 3), Searched);
        assert_eq!(limit(vec![first(&[web, old]), later(&[web, old, ("new", (10, 11), Searched)])]), Some(10));
        // Seldom events: those of the last days can come late
        let seldom = |to| ("seldom", (1, to), Searched);
        assert_eq!(limit(vec![first(&[web, seldom(2)]), later(&[web, seldom(11)])]), Some(7));
        // Older data that the first search did not know
        assert_eq!(limit(vec![first(&[web]), later(&[web, seldom(3)])]), None);
        assert_eq!(limit(vec![first(&[("web", (2, 10), Searched)]), later(&[("web", (1, 11), Searched)])]), None);
        // It failed, or nothing had the fields
        assert_eq!(
            limit(vec![first(&[web, ("dns", (9, 10), Missed)]), later(&[web, ("dns", (9, 11), Searched)])]),
            None
        );
        assert_eq!(limit(vec![first(&[("web", (1, 10), Unmapped)]), later(&[("web", (1, 11), Unmapped)])]), None);
        // It never says more than its own range, whatever later searches looked at
        let day = new(B, (12, 14), &[("web", (13, 14), Searched)]);
        assert_eq!(limit(vec![first(&[web]), day]), Some(10));
        // A match stays a match, and somebody has to look at the rest
        let found = Evidence { created: Some(10 * DAY), ..search(A, (0, 10), &[web], &[A]) };
        assert_eq!(limit(vec![found, later(&[("web", (1, 11), Searched)])]), None);
        // Events without a time were not checked
        let mut unchecked = first(&[web]);
        unchecked.results[0]["reasons"] = json!(["not checked"]);
        assert_eq!(limit(vec![unchecked, later(&[("web", (1, 11), Searched)])]), None);
        // Nobody knows what a hidden or running search would add
        for part in [Part::Hidden, Part::Running, Part::Lost] {
            let evidence = |evidence| Some(Arc::new(evidence));
            let inputs = [
                Input { id: "1".into(), part: Part::Counted, evidence: evidence(first(&[web])) },
                Input { id: "2".into(), part: Part::Counted, evidence: evidence(later(&[("web", (1, 11), Searched)])) },
                Input { id: "3".into(), part, evidence: None },
            ];
            assert_eq!(combine(&inputs, &analyst()).rows[0].result, "partial");
        }
    }

    #[tokio::test]
    async fn an_index_that_could_not_be_looked_up_can_be_covered_later() {
        let failed = |made: i64| {
            let mut failed = search(B, (0, 10), &[("web", (0, 10), Missed)], ALL);
            failed.indices.as_mut().unwrap().get_mut("web").unwrap().exact = false;
            Evidence { created: Some(made * DAY), ..failed }
        };
        let good = || Evidence { created: Some(11 * DAY), ..search(A, (0, 10), &[("web", (1, 9), Searched)], ALL) };
        // `to` of a search is included, so its range is a little longer
        assert_eq!(say(vec![failed(10), good()], A), NOTHING);
        assert_eq!(say(vec![failed(12), good()], A), until(&["other times"]));
        assert_eq!(say(vec![failed(10), good()], B), partial(&["excluded", "not searched"]));
    }

    #[tokio::test]
    async fn narrower_searches_do_not_stand_for_wider_ones() {
        let web = |iocs: &str| search(iocs, (0, 10), &[("web", (1, 9), Searched)], ALL);
        let filter = |name: &str| Filter { field: name.into(), operator: Operator::Exists, values: Vec::new() };
        let filtered = |iocs: &str, name: &str| {
            let mut evidence = web(iocs);
            evidence.scope.filters.push(filter(name));
            evidence
        };
        assert_eq!(say(vec![filtered(A, "x"), web(B)], A), partial(&["filters"]));
        assert_eq!(say(vec![filtered(A, "x"), filtered(B, "y")], A), partial(&["filters"]));
        assert_eq!(say(vec![filtered(A, "x"), web(A)], A), NOTHING);
        // If every search has the filter, it is part of the scope, which the report says
        let same = together(vec![filtered(A, "x"), filtered(B, "x")]);
        assert_eq!((same.rows[0].result, &same.filters[..]), ("no match", &[filter("x")][..]));

        let with = |change: fn(&mut Evidence)| {
            let mut evidence = web(A);
            change(&mut evidence);
            evidence
        };
        let left_out = || with(|evidence| evidence.scope.rules.ip.leave_out.push("nat.*".into()));
        assert_eq!(say(vec![left_out(), web(B)], A), partial(&["fields"]));
        let same = together(vec![left_out(), left_out()]);
        assert_eq!((same.rows[0].result, same.record()["left_out"].clone()), ("no match", json!(["nat.*"])));
        // Somebody knew of another field for A, but looked only in part of the data
        let more = || {
            let mut evidence = search(A, (0, 5), &[("web", (1, 4), Searched)], ALL);
            evidence.scope.rules.ip.add.push("station".into());
            evidence
        };
        assert_eq!(say(vec![more(), web(A)], A), until(&["fields"]));
        assert_eq!(say(vec![more(), web(&format!("{A}\n{B}"))], B).0, "no match");
        let message = with(|evidence| evidence.scope.search_message = true);
        assert_eq!(say(vec![message, web(A)], A), NOTHING);
    }

    #[tokio::test]
    async fn data_without_the_fields_is_not_a_search() {
        let searched = |status| search(A, (0, 10), &[("web", (1, 9), Searched), ("mail", (1, 9), status)], ALL);
        assert_eq!(say(vec![searched(Unmapped)], A), NOTHING);
        assert_eq!(say(vec![search(A, (0, 10), &[("mail", (1, 9), Unmapped)], ALL)], A), partial(&["unmapped"]));
        assert_eq!(say(vec![search(A, (0, 10), &[], ALL)], A), partial(&["no data"]));
    }

    #[tokio::test]
    async fn what_no_search_can_find_is_never_ruled_out() {
        let good = || search(A, (0, 10), &[("web", (1, 9), Searched)], ALL);
        let mut noticed = search(A, (0, 10), &[("web", (1, 9), Status::Partial)], ALL);
        noticed.indices.as_mut().unwrap().get_mut("web").unwrap().not_searchable.insert(Kind::Ip);
        assert_eq!(say(vec![noticed, good()], A), partial(&["not searchable"]));
        let timed_out = search(A, (0, 10), &[("web", (1, 9), Status::Partial)], ALL);
        assert_eq!(say(vec![timed_out, good()], A), NOTHING);
    }

    #[tokio::test]
    async fn events_without_a_time_are_not_forgotten() {
        let with = |reasons: Value| {
            let mut evidence = search(A, (0, 10), &[("web", (1, 9), Searched)], ALL);
            evidence.state = State::Partial;
            (evidence.results[0]["result"], evidence.results[0]["coverage"]) = (json!("partial"), json!("partial"));
            evidence.results[0]["reasons"] = reasons;
            evidence
        };
        let good = || search(A, (0, 10), &[("web", (1, 9), Searched)], ALL);
        assert_eq!(say(vec![with(json!(["not checked"]))], A), partial(&["not checked"]));
        assert_eq!(say(vec![with(Value::Null)], A), partial(&["not checked"]), "an older file");
        assert_eq!(say(vec![with(json!(["not checked"])), good()], A), NOTHING);
        assert_eq!(say(vec![with(json!(["no @timestamp"])), good()], A), partial(&["no @timestamp"]));
    }

    #[tokio::test]
    async fn events_in_two_searches_are_not_added_up() {
        let found = || search(A, (0, 10), &[("web", (1, 9), Searched)], &[A]);
        let count = |searches| {
            let combined = together(searches);
            (combined.rows[0].result, combined.rows[0].events, combined.rows[0].events_minimum)
        };
        assert_eq!(count(vec![found()]), ("match", 4, false));
        assert_eq!(count(vec![found(), found()]), ("match", 4, true));
        let more = search(B, (0, 10), &[("dns", (1, 9), Searched)], ALL);
        assert_eq!(count(vec![found(), more]), ("match", 4, true));
    }

    #[tokio::test]
    async fn hidden_searches_show_nothing_and_leave_nothing_complete() {
        let bob = |mut evidence: Evidence| {
            evidence.scope.owner = Some("native1/bob".into());
            Some(Arc::new(evidence))
        };
        let own = || Some(Arc::new(search(A, (0, 10), &[("web", (1, 9), Searched)], ALL)));
        let see = |others: Option<Arc<Evidence>>| {
            let inputs =
                [Input::new("1".into(), own(), None, &analyst()), Input::new("2".into(), others, None, &analyst())];
            assert_eq!(inputs[1].part, Part::Hidden);
            let combined = combine(&inputs, &analyst());
            assert_eq!(combined.shown, ["1"]);
            combined.record()
        };
        let quiet = see(bob(search(&format!("{A}\n{B}"), (0, 10), &[("secret", (1, 9), Searched)], ALL)));
        let found = see(bob(search(&format!("{A}\n{B}"), (0, 9), &[("hr", (1, 9), Missed)], &[A, B])));
        assert_eq!(quiet, found, "what a hidden search found or covered shows");
        assert_eq!(
            (&quiet["hidden_searches"], &quiet["coverage"], &quiet["no_matches"]),
            (&json!(1), &json!("partial"), &json!(0))
        );
        assert_eq!(quiet["results"][0]["reasons"], json!(["hidden"]));

        // The same goes for others that nobody can judge yet
        for (evidence, state, part) in [
            (own(), Some(State::Searching), Part::Running),
            (None, None, Part::Lost),
            (None, Some(State::Ready), Part::Lost),
        ] {
            let inputs =
                [Input::new("1".into(), own(), None, &analyst()), Input::new("2".into(), evidence, state, &analyst())];
            assert_eq!(inputs[1].part, part);
            assert_eq!(combine(&inputs, &analyst()).rows[0].result, "partial");
        }
    }
}
