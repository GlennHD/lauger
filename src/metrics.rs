//! What lauger has done for the team: how much was searched and found, and how
//! many smaller queries nobody had to run by hand.
//!
//! Each search keeps a record of its own work in its results file. The totals
//! are added up from the index of those files (`src/history.rs`), without searching.
//! Whatever an older file doesn't say is left out, never guessed.

use crate::api::{Reply, bad};
use crate::plan::Row;
use crate::search::NOT_CHOSEN;
use crate::time::Time;
use jiff::ToSpan;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// What one search has done, over all of its runs. Work that is done again after
/// resuming counts once, because everything here goes by index and time.
#[derive(Debug, Clone, Default)]
pub struct Work {
    sizes: BTreeMap<String, Size>,
    /// Indices that were finished, by original name
    done: BTreeSet<String>,
    /// Indices whose results come from an earlier search, which already counted them
    reused: BTreeSet<String>,
    /// Slices of time that were too much for one search of an index, and whether
    /// that is because they timed out. If not, one no larger just had.
    cuts: BTreeMap<(String, i64, i64), bool>,
}

/// How much of an index is in the time range
#[derive(Debug, Clone, PartialEq)]
pub struct Size {
    pub tier: String,
    pub events: u64,
    pub bytes: Option<u64>,
}

impl Size {
    pub fn of(row: &Row) -> Self {
        Self { tier: row.actual.clone(), events: row.events, bytes: row.bytes_in_range() }
    }
}

impl Work {
    pub fn plan(&mut self, index: &str, size: Size) {
        // Keep what was true when the index was searched
        if !self.done.contains(index) || !self.sizes.contains_key(index) {
            self.sizes.insert(index.into(), size);
        }
    }

    pub fn finish(&mut self, index: &str) {
        self.done.insert(index.into());
    }

    pub fn reuse(&mut self, index: &str) {
        self.reused.insert(index.into());
    }

    pub fn cut(&mut self, index: &str, from: i64, to: i64, timed_out: bool) {
        *self.cuts.entry((index.into(), from, to)).or_default() |= timed_out;
    }

    /// The "work" part of a report. `searched` says which other indices were
    /// searched completely, and `unmapped` which had nothing to search. Null if
    /// the file is too old to say how large the indices are.
    pub fn record(&self, searched: &BTreeSet<&str>, unmapped: &BTreeSet<&str>) -> Value {
        let done: BTreeSet<&str> = self.done.iter().map(String::as_str).chain(searched.iter().copied()).collect();
        if self.sizes.is_empty() && !done.is_empty() {
            return Value::Null;
        }
        let sums = |reused: bool| -> Vec<Value> {
            let mut tiers: BTreeMap<&str, Sum> = BTreeMap::new();
            let wanted = done.difference(unmapped).filter(|index| self.reused.contains(**index) == reused);
            for size in wanted.filter_map(|index| self.sizes.get(*index)) {
                tiers.entry(&size.tier).or_default().add(1, size.events, size.bytes.unwrap_or(0));
            }
            tiers.iter().map(|(tier, sum)| sum.record(tier)).collect()
        };
        json!({
            "tiers": sums(false), "reused": sums(true),
            "timeouts": self.cuts.values().filter(|timed_out| **timed_out).count(),
            "queries_avoided": least_cuts(self.cuts.keys().map(|(_, from, to)| (*from, *to)))
        })
    }
}

/// The fewest places to cut the time range so that no query covers a whole slice
/// that was too much. Each cut is one more query to run by hand. Slices that
/// overlap, such as those of many indices on one day, can share a cut, so this
/// is the most slices that don't overlap.
fn least_cuts(slices: impl Iterator<Item = (i64, i64)>) -> u64 {
    let mut slices: Vec<(i64, i64)> = slices.map(|(from, to)| (to, from)).collect();
    slices.sort_unstable();
    let (mut count, mut end) = (0, i64::MIN);
    for (to, from) in slices {
        if from >= end {
            count += 1;
            end = to;
        }
    }
    count
}

#[derive(Default)]
struct Sum {
    indices: u64,
    events: u64,
    bytes: u64,
}

impl Sum {
    fn add(&mut self, indices: u64, events: u64, bytes: u64) {
        self.indices += indices;
        self.events += events;
        self.bytes += bytes;
    }

    fn record(&self, tier: &str) -> Value {
        json!({ "tier": tier, "indices": self.indices, "events": self.events, "bytes": self.bytes })
    }
}

/// Which IOCs a search has checked, in order. One that is partial counts if some data
/// was searched that has fields for it.
pub fn checked(report: &Value) -> Vec<bool> {
    let number = |value: &Value| value.as_u64().unwrap_or(0);
    let tiers = [&report["work"]["tiers"], &report["tiers"]].into_iter().filter_map(Value::as_array).flatten();
    // An older report counts searched indices by tier. A new one has both.
    let searched_any = tiers.into_iter().any(|tier| number(&tier["searched"]) > 0 || number(&tier["events"]) > 0);
    let results = report["results"].as_array().into_iter().flatten();
    results
        .map(|result| {
            let nowhere = |reason: &Value| reason == "unmapped" || reason == NOT_CHOSEN;
            let nowhere = result["reasons"].as_array().is_some_and(|reasons| reasons.iter().any(nowhere));
            result["result"] != "partial" || (searched_any && !nowhere)
        })
        .collect()
}

/// A search that has ended, or an earlier run of one that is running again
pub struct Past<'a> {
    pub created: Option<Date>,
    pub owner: Option<&'a str>,
    pub filtered: bool,
    /// The "work" part of its report. Null in older files.
    pub work: &'a Value,
    /// How many IOCs it checked, how many of them matched, and in how many events
    pub iocs: u64,
    pub matches: u64,
    pub events: u64,
    /// May whoever asks see its results?
    pub can_read: bool,
}

/// Names of results files hold the time the search was made, such as
/// "20261222T031500123Z".
pub fn created(id: &str) -> Option<Time> {
    let is_time = |text: &&[u8]| {
        text.iter().enumerate().all(|(i, byte)| if i == 8 { *byte == b'T' } else { byte.is_ascii_digit() })
    };
    let time = id.as_bytes().windows(15).find(is_time)?;
    let part = |range: std::ops::Range<usize>| std::str::from_utf8(&time[range]).unwrap_or_default();
    let [year, month, day] = [part(0..4), part(4..6), part(6..8)];
    let [hour, minute, second] = [part(9..11), part(11..13), part(13..15)];
    Time::parse(&format!("{year}-{month}-{day}T{hour}:{minute}:{second}Z")).ok()
}

/// What a page of metrics is asked for
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Period {
    /// How many days back. Without it, all of them.
    days: Option<u32>,
}

impl Period {
    pub fn days(self) -> Reply<Option<u32>> {
        if self.days.is_some_and(|days| !(1..=36_500).contains(&days)) {
            return Err(bad("days must be from 1 to 36500"));
        }
        Ok(self.days)
    }
}

/// One bar in the charts, or what one analyst did. It never says what was found, because
/// everyone sees it.
#[derive(Default, Serialize)]
pub struct Step {
    pub searches: u64,
    pub events: u64,
    pub iocs: u64,
    pub queries_avoided: u64,
}

impl Step {
    fn add(&mut self, other: &Step) {
        self.searches += other.searches;
        self.events += other.events;
        self.iocs += other.iocs;
        self.queries_avoided += other.queries_avoided;
    }
}

/// How wide the bars are, for days from the first to the last
pub fn unit(first: Date, last: Date) -> &'static str {
    match (last - first).get_days() {
        ..=31 => "day",
        32..=370 => "week",
        _ => "month",
    }
}

/// The first day of the bar that a day is in
pub fn bar_of(unit: &str, day: Date) -> Date {
    match unit {
        "day" => day,
        "week" => day.saturating_sub(i64::from(day.weekday().to_monday_zero_offset()).days()),
        _ => day.first_of_month(),
    }
}

/// Every bar, so that those where nothing happened are there too
pub fn bars(unit: &str, first: Date, last: Date) -> Vec<Date> {
    let next = |day: &Date| {
        Some(match unit {
            "day" => day.saturating_add(1.day()),
            "week" => day.saturating_add(7.days()),
            _ => day.saturating_add(1.month()),
        })
    };
    std::iter::successors(Some(bar_of(unit, first)), next).take_while(|day| *day <= last).collect()
}

pub struct Totals {
    today: Date,
    first: Option<Date>,
    searches: u64,
    /// What each of them did
    analysts: BTreeMap<String, Step>,
    iocs: u64,
    tiers: BTreeMap<String, Sum>,
    timeouts: u64,
    queries: u64,
    /// Searches that don't say how much they covered
    too_old: u64,
    filtered: u64,
    undated: u64,
    matching_events: u64,
    matching_searches: u64,
    hidden: u64,
    days: BTreeMap<Date, Step>,
}

/// IOCs that several searches had in common count once here
#[derive(Default)]
pub struct Different {
    pub iocs: u64,
    pub matched: u64,
}

impl Totals {
    /// For the last so many days, or for all time
    pub fn new(today: Date, days: Option<u32>) -> Self {
        Self {
            today,
            first: days.map(|days| today.saturating_sub((i64::from(days.max(1)) - 1).days())),
            searches: 0,
            analysts: BTreeMap::new(),
            iocs: 0,
            tiers: BTreeMap::new(),
            timeouts: 0,
            queries: 0,
            too_old: 0,
            filtered: 0,
            undated: 0,
            matching_events: 0,
            matching_searches: 0,
            hidden: 0,
            days: BTreeMap::new(),
        }
    }

    /// The first day that counts, if not all do
    pub fn first(&self) -> Option<Date> {
        self.first
    }

    pub fn add(&mut self, past: Past) {
        let Past { created, owner, filtered, work, iocs, matches, events, can_read } = past;
        // Too long ago
        if self.first.is_some_and(|first| created.is_none_or(|created| created < first)) {
            return;
        }
        let number = |value: &Value| value.as_u64().unwrap_or(0);
        let list = |value: &'_ Value| value.as_array().cloned().unwrap_or_default();
        let mut step = Step { searches: 1, iocs, ..Default::default() };

        if work.is_null() {
            self.too_old += 1;
        } else {
            self.timeouts += number(&work["timeouts"]);
            step.queries_avoided = number(&work["queries_avoided"]);
            // How many events passed a filter is not known
            self.filtered += u64::from(filtered);
            for tier in list(&work["tiers"]).iter().filter(|_| !filtered) {
                let events = number(&tier["events"]);
                step.events += events;
                let name = tier["tier"].as_str().unwrap_or_default().to_string();
                self.tiers.entry(name).or_default().add(number(&tier["indices"]), events, number(&tier["bytes"]));
            }
        }

        if can_read {
            self.matching_searches += u64::from(matches > 0);
            self.matching_events += events;
        }
        self.hidden += u64::from(!can_read);

        if let Some(owner) = owner {
            self.analysts.entry(owner.into()).or_default().add(&step);
        }
        self.searches += 1;
        self.iocs += step.iocs;
        self.queries += step.queries_avoided;
        let Some(created) = created else {
            self.undated += 1;
            return;
        };
        self.days.entry(created).or_default().add(&step);
    }

    /// What each analyst did, by owner
    pub fn by_analyst(self) -> BTreeMap<String, Step> {
        self.analysts
    }

    pub fn record(mut self, setting: &Setting, different: &Different) -> Value {
        let mut all = Sum::default();
        for sum in self.tiers.values() {
            all.add(sum.indices, sum.events, sum.bytes);
        }
        let (unit, steps) = self.steps();
        json!({
            "searches": self.searches,
            "analysts": self.analysts.len(),
            "searched": {
                "iocs": self.iocs, "different_iocs": different.iocs,
                "events": all.events, "bytes": all.bytes, "indices": all.indices,
                "tiers": self.tiers.iter().map(|(tier, sum)| sum.record(tier)).collect::<Vec<_>>()
            },
            "found": {
                "iocs": different.matched, "events": self.matching_events, "searches": self.matching_searches,
                "hidden_searches": self.hidden
            },
            "saved": {
                "timeouts": self.timeouts, "queries": self.queries,
                "minutes": self.queries * u64::from(setting.minutes_per_query), "setting": setting
            },
            "left_out": { "too_old": self.too_old, "filtered": self.filtered, "undated": self.undated },
            "unit": unit,
            "steps": steps
        })
    }

    /// The bars for the charts, with empty ones where nothing happened
    fn steps(&mut self) -> (&'static str, Vec<Value>) {
        let Some(first) = self.first.or(self.days.keys().next().copied()) else {
            return ("day", Vec::new());
        };
        let unit = unit(first, self.today);
        let mut steps: BTreeMap<Date, Step> =
            bars(unit, first, self.today).into_iter().map(|bar| (bar, Step::default())).collect();
        for (day, step) in std::mem::take(&mut self.days) {
            steps.entry(bar_of(unit, day)).or_default().add(&step);
        }
        let record = |(from, step): (Date, Step)| {
            let mut record = json!(step);
            record["from"] = json!(from.to_string());
            record
        };
        (unit, steps.into_iter().map(record).collect())
    }
}

/// The setting's name in the database
pub const SETTING: &str = "metrics";

/// How long one query by hand takes. The team can change it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    pub minutes_per_query: u32,
    /// Who changed it last, if known
    pub set_by: Option<String>,
}

impl Default for Setting {
    fn default() -> Self {
        Self { minutes_per_query: 2, set_by: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(events: u64) -> Size {
        Size { tier: "hot".into(), events, bytes: Some(events * 10) }
    }

    fn date(text: &str) -> Date {
        text.parse().unwrap()
    }

    #[test]
    fn overlapping_slices_need_one_cut() {
        assert_eq!(least_cuts([].into_iter()), 0);
        // The same day in three indices, then half of it
        assert_eq!(least_cuts([(0, 10), (1, 10), (0, 9), (0, 5)].into_iter()), 1);
        // Both halves were too much, so the whole takes three queries
        assert_eq!(least_cuts([(0, 10), (0, 5), (5, 10)].into_iter()), 2);
        assert_eq!(least_cuts([(20, 30), (0, 10), (10, 20), (5, 25)].into_iter()), 3);
    }

    #[test]
    fn work_done_again_counts_once() {
        let mut work = Work::default();
        for _ in 0..2 {
            work.plan("a", size(5));
            work.cut("a", 0, 10, true);
            work.finish("a");
        }
        work.plan("a", size(99)); // grew after it was searched
        work.plan("b", size(7));
        work.plan("c", size(9));
        work.plan("not searched", size(1000));
        work.cut("b", 0, 10, false);
        let record = work.record(&["a", "b", "c"].into(), &["c"].into());
        assert_eq!(
            record,
            json!({
                "tiers": [{ "tier": "hot", "indices": 2, "events": 12, "bytes": 120 }], "reused": [],
                "timeouts": 1, "queries_avoided": 1
            })
        );
    }

    #[test]
    fn old_files_do_not_say_how_much_they_covered() {
        let mut work = Work::default();
        assert_eq!(work.record(&BTreeSet::new(), &BTreeSet::new())["timeouts"], 0);
        work.finish("a");
        assert!(work.record(&BTreeSet::new(), &BTreeSet::new()).is_null());
    }

    #[test]
    fn dates_come_from_file_names() {
        assert_eq!(created("20261222T031500123Z"), Time::parse("2026-12-22T03:15:00Z").ok());
        assert_eq!(created("lauger-search-20261222T031500Z"), Time::parse("2026-12-22T03:15:00Z").ok());
        for other in ["", "results", "20261399T031500Z", "2026-12-22T03:15"] {
            assert_eq!(created(other), None, "{other}");
        }
    }

    fn report(events: u64) -> Value {
        json!({
            "results": [
                { "result": "match", "events": 4 },
                { "result": "partial", "reasons": ["timed out"] },
                { "result": "partial", "reasons": ["unmapped"] }
            ],
            "work": {
                "tiers": [{ "tier": "hot", "indices": 1, "events": events, "bytes": 10 }],
                "timeouts": 3, "queries_avoided": 2
            }
        })
    }

    fn past<'a>(day: &str, report: &'a Value) -> Past<'a> {
        Past {
            created: Some(date(day)),
            owner: Some("a/ann"),
            filtered: false,
            work: &report["work"],
            iocs: checked(report).iter().filter(|checked| **checked).count() as u64,
            matches: 1,
            events: 4,
            can_read: true,
        }
    }

    #[test]
    fn gaps_and_hidden_searches_are_left_out() {
        let (new, mut old) = (report(100), report(0));
        old.as_object_mut().unwrap().remove("work");
        // An IOC that no index has a field for was not checked, and the old
        // report doesn't say that anything was searched
        assert_eq!((checked(&new), checked(&old)), (vec![true, true, false], vec![true, false, false]));
        let mut totals = Totals::new(date("2026-12-22"), Some(7));
        totals.add(past("2026-12-22", &new));
        totals.add(Past { can_read: false, owner: Some("a/bob"), ..past("2026-12-20", &new) });
        totals.add(Past { filtered: true, ..past("2026-12-20", &new) });
        totals.add(past("2026-12-16", &old));
        totals.add(past("2026-12-15", &new)); // too long ago
        totals.add(Past { created: None, ..past("2026-12-22", &new) });
        let different = Different { iocs: 2, matched: 1 };
        let record = totals.record(&Setting { minutes_per_query: 5, ..Default::default() }, &different);

        assert_eq!((&record["searches"], &record["analysts"]), (&json!(4), &json!(2)));
        assert_eq!(record["searched"]["events"], 200);
        assert_eq!((&record["searched"]["iocs"], &record["searched"]["different_iocs"]), (&json!(7), &json!(2)));
        assert_eq!(record["found"], json!({ "iocs": 1, "events": 12, "searches": 3, "hidden_searches": 1 }));
        assert_eq!((&record["saved"]["queries"], &record["saved"]["minutes"]), (&json!(6), &json!(30)));
        assert_eq!(record["left_out"], json!({ "too_old": 1, "filtered": 1, "undated": 0 }));
        let steps = record["steps"].as_array().unwrap();
        assert_eq!((steps.len(), &record["unit"]), (7, &json!("day")));
        assert_eq!(
            steps[4],
            json!({ "from": "2026-12-20", "searches": 2, "events": 100, "iocs": 4, "queries_avoided": 4 })
        );
    }

    #[test]
    fn long_ranges_have_wider_steps() {
        let report = report(1);
        for (days, first, unit, count) in [
            (Some(30), "2026-12-01", "day", 30),
            (Some(90), "2026-12-01", "week", 14),
            (None, "2025-01-31", "month", 24),
        ] {
            let mut totals = Totals::new(date("2026-12-22"), days);
            totals.add(past(first, &report));
            let record = totals.record(&Setting::default(), &Different::default());
            let steps = record["steps"].as_array().unwrap();
            assert_eq!((&record["unit"], steps.len()), (&json!(unit), count));
            assert_eq!(steps.iter().filter(|step| step["searches"] == 1).count(), 1);
        }
    }
}
