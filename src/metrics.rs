//! What lauger has done for the team: how much was searched and found, and how
//! many smaller queries nobody had to run by hand.
//!
//! Each search keeps a record of its own work in its results file. The totals
//! are added up from those in memory, without asking Elasticsearch anything.
//! Whatever an older file doesn't say is left out, never guessed.

use crate::ioc::Ioc;
use crate::plan::Row;
use anyhow::{Context, Result};
use chrono::{Datelike, Days, Months, NaiveDate, NaiveDateTime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

/// What one search has done, over all of its runs. Work that is done again after
/// resuming counts once, because everything here goes by index and time.
#[derive(Debug, Clone, Default)]
pub struct Work {
    sizes: BTreeMap<String, Size>,
    /// Indices that were finished, by original name
    done: BTreeSet<String>,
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
        let mut tiers: BTreeMap<&str, Sum> = BTreeMap::new();
        for size in done.difference(unmapped).filter_map(|index| self.sizes.get(*index)) {
            tiers.entry(&size.tier).or_default().add(1, size.events, size.bytes.unwrap_or(0));
        }
        json!({
            "tiers": tiers.iter().map(|(tier, sum)| sum.record(tier)).collect::<Vec<_>>(),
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

/// A saved or running search
pub struct Past<'a, 'r> {
    pub created: Option<NaiveDate>,
    pub owner: Option<&'a str>,
    pub iocs: &'a [Ioc],
    pub filtered: bool,
    pub report: &'r Value,
    /// May whoever asks see its results?
    pub can_read: bool,
}

/// Names of results files hold the time the search was made, such as
/// "20261222T031500123Z".
pub fn created(id: &str) -> Option<NaiveDateTime> {
    let is_time = |text: &&[u8]| {
        text.iter().enumerate().all(|(i, byte)| if i == 8 { *byte == b'T' } else { byte.is_ascii_digit() })
    };
    let time = id.as_bytes().windows(15).find(is_time)?;
    NaiveDateTime::parse_from_str(std::str::from_utf8(time).ok()?, "%Y%m%dT%H%M%S").ok()
}

/// One bar in the charts
#[derive(Default, Serialize)]
struct Step {
    searches: u64,
    events: u64,
    iocs: u64,
    queries_avoided: u64,
}

pub struct Totals<'a> {
    today: NaiveDate,
    first: Option<NaiveDate>,
    searches: u64,
    analysts: HashSet<&'a str>,
    iocs: u64,
    different_iocs: HashSet<&'a str>,
    tiers: BTreeMap<String, Sum>,
    timeouts: u64,
    queries: u64,
    /// Searches that don't say how much they covered
    too_old: u64,
    filtered: u64,
    undated: u64,
    matched: HashSet<&'a str>,
    matching_events: u64,
    matching_searches: u64,
    hidden: u64,
    days: BTreeMap<NaiveDate, Step>,
}

impl<'a> Totals<'a> {
    /// For the last so many days, or for all time
    pub fn new(today: NaiveDate, days: Option<u32>) -> Self {
        Self {
            today,
            first: days.map(|days| today - Days::new(u64::from(days.max(1)) - 1)),
            searches: 0,
            analysts: HashSet::new(),
            iocs: 0,
            different_iocs: HashSet::new(),
            tiers: BTreeMap::new(),
            timeouts: 0,
            queries: 0,
            too_old: 0,
            filtered: 0,
            undated: 0,
            matched: HashSet::new(),
            matching_events: 0,
            matching_searches: 0,
            hidden: 0,
            days: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, past: Past<'a, '_>) {
        let Past { created, owner, iocs, filtered, report, can_read } = past;
        // Planned only, or too long ago
        if report.is_null() || self.first.is_some_and(|first| created.is_none_or(|created| created < first)) {
            return;
        }
        let number = |value: &Value| value.as_u64().unwrap_or(0);
        let list = |value: &'_ Value| value.as_array().cloned().unwrap_or_default();
        let mut step = Step { searches: 1, ..Default::default() };
        self.analysts.extend(owner);

        let work = &report["work"];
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

        let searched_any = list(&work["tiers"]).iter().chain(&list(&report["tiers"])).any(|tier| {
            // An older report counts searched indices by tier. A new one has both.
            number(&tier["searched"]) > 0 || number(&tier["events"]) > 0
        });
        let mut matches = 0;
        for (ioc, result) in iocs.iter().zip(report["results"].as_array().into_iter().flatten()) {
            let unmapped = result["reasons"].as_array().is_some_and(|reasons| reasons.contains(&json!("unmapped")));
            if result["result"] != "partial" || (searched_any && !unmapped) {
                step.iocs += 1;
                self.different_iocs.insert(&ioc.value);
            }
            if can_read && result["result"] == "match" {
                matches += 1;
                self.matched.insert(&ioc.value);
                self.matching_events += number(&result["events"]);
            }
        }
        self.matching_searches += u64::from(matches > 0);
        self.hidden += u64::from(!can_read);

        self.searches += 1;
        self.iocs += step.iocs;
        self.queries += step.queries_avoided;
        let Some(created) = created else {
            self.undated += 1;
            return;
        };
        let day = self.days.entry(created).or_default();
        day.searches += step.searches;
        day.events += step.events;
        day.iocs += step.iocs;
        day.queries_avoided += step.queries_avoided;
    }

    pub fn record(mut self, setting: &Setting) -> Value {
        let mut all = Sum::default();
        for sum in self.tiers.values() {
            all.add(sum.indices, sum.events, sum.bytes);
        }
        let (unit, steps) = self.steps();
        json!({
            "searches": self.searches,
            "analysts": self.analysts.len(),
            "searched": {
                "iocs": self.iocs, "different_iocs": self.different_iocs.len(),
                "events": all.events, "bytes": all.bytes, "indices": all.indices,
                "tiers": self.tiers.iter().map(|(tier, sum)| sum.record(tier)).collect::<Vec<_>>()
            },
            "found": {
                "iocs": self.matched.len(), "events": self.matching_events, "searches": self.matching_searches,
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
        let unit = match (self.today - first).num_days() {
            ..=31 => "day",
            32..=370 => "week",
            _ => "month",
        };
        let start = |day: NaiveDate| match unit {
            "day" => day,
            "week" => day - Days::new(day.weekday().num_days_from_monday().into()),
            _ => day.with_day(1).unwrap_or(day),
        };
        let mut steps: BTreeMap<NaiveDate, Step> = BTreeMap::new();
        let mut next = start(first);
        while next <= self.today {
            steps.insert(next, Step::default());
            next = match unit {
                "day" => next + Days::new(1),
                "week" => next + Days::new(7),
                _ => next + Months::new(1),
            };
        }
        for (day, from) in std::mem::take(&mut self.days) {
            let step = steps.entry(start(day)).or_default();
            step.searches += from.searches;
            step.events += from.events;
            step.iocs += from.iocs;
            step.queries_avoided += from.queries_avoided;
        }
        let record = |(from, step): (NaiveDate, Step)| {
            let mut record = json!(step);
            record["from"] = json!(from.to_string());
            record
        };
        (unit, steps.into_iter().map(record).collect())
    }
}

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

pub struct SettingFile {
    path: PathBuf,
    setting: Mutex<Setting>,
}

impl SettingFile {
    pub fn open(path: PathBuf) -> Result<Self> {
        let setting = if path.exists() {
            let text = std::fs::read(&path).with_context(|| format!("could not read {}", path.display()))?;
            serde_json::from_slice(&text).with_context(|| format!("{} is damaged", path.display()))?
        } else {
            Setting::default()
        };
        Ok(Self { path, setting: Mutex::new(setting) })
    }

    pub fn get(&self) -> Setting {
        self.setting.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn set(&self, new: Setting) -> Result<()> {
        let mut setting = self.setting.lock().unwrap_or_else(PoisonError::into_inner);
        // Renaming replaces the file in one step, so it is never half written
        let draft = self.path.with_extension("tmp");
        std::fs::write(&draft, serde_json::to_vec_pretty(&new)?)?;
        std::fs::rename(&draft, &self.path)?;
        *setting = new;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(events: u64) -> Size {
        Size { tier: "hot".into(), events, bytes: Some(events * 10) }
    }

    fn date(text: &str) -> NaiveDate {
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
                "tiers": [{ "tier": "hot", "indices": 2, "events": 12, "bytes": 120 }],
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
        assert_eq!(created("20261222T031500123Z"), date("2026-12-22").and_hms_opt(3, 15, 0));
        assert_eq!(created("lauger-search-20261222T031500Z"), date("2026-12-22").and_hms_opt(3, 15, 0));
        for other in ["", "results", "20261399T031500Z", "2026-12-22T03:15"] {
            assert_eq!(created(other), None, "{other}");
        }
    }

    fn iocs() -> Vec<Ioc> {
        crate::ioc::parse_list("198.51.100.1\n198.51.100.2\nbad.example").unwrap()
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

    #[test]
    fn gaps_and_hidden_searches_are_left_out() {
        let (iocs, new, mut old) = (iocs(), report(100), report(0));
        old.as_object_mut().unwrap().remove("work");
        let past = |day: &str, report| Past {
            created: Some(date(day)), owner: Some("a/ann"), iocs: &iocs, filtered: false, report, can_read: true,
        };
        let mut totals = Totals::new(date("2026-12-22"), Some(7));
        totals.add(past("2026-12-22", &new));
        totals.add(Past { can_read: false, owner: Some("a/bob"), ..past("2026-12-20", &new) });
        totals.add(Past { filtered: true, ..past("2026-12-20", &new) });
        totals.add(past("2026-12-16", &old));
        totals.add(past("2026-12-15", &new)); // too long ago
        totals.add(Past { created: None, ..past("2026-12-22", &new) });
        totals.add(past("2026-12-22", &Value::Null)); // never started
        let record = totals.record(&Setting { minutes_per_query: 5, ..Default::default() });

        assert_eq!((&record["searches"], &record["analysts"]), (&json!(4), &json!(2)));
        assert_eq!(record["searched"]["events"], 200);
        // An IOC that no index has a field for was not checked, and the old
        // report doesn't say that anything was searched
        assert_eq!((&record["searched"]["iocs"], &record["searched"]["different_iocs"]), (&json!(7), &json!(2)));
        assert_eq!(record["found"], json!({ "iocs": 1, "events": 12, "searches": 3, "hidden_searches": 1 }));
        assert_eq!((&record["saved"]["queries"], &record["saved"]["minutes"]), (&json!(6), &json!(30)));
        assert_eq!(record["left_out"], json!({ "too_old": 1, "filtered": 1, "undated": 0 }));
        let steps = record["steps"].as_array().unwrap();
        assert_eq!((steps.len(), &record["unit"]), (7, &json!("day")));
        assert_eq!(steps[4], json!({ "from": "2026-12-20", "searches": 2, "events": 100, "iocs": 4, "queries_avoided": 4 }));
    }

    #[test]
    fn long_ranges_have_wider_steps() {
        let (iocs, report) = (iocs(), report(1));
        for (days, first, unit, count) in
            [(Some(30), "2026-12-01", "day", 30), (Some(90), "2026-12-01", "week", 14), (None, "2025-01-31", "month", 24)]
        {
            let mut totals = Totals::new(date("2026-12-22"), days);
            totals.add(Past {
                created: Some(date(first)), owner: None, iocs: &iocs, filtered: false, report: &report, can_read: true,
            });
            let record = totals.record(&Setting::default());
            let steps = record["steps"].as_array().unwrap();
            assert_eq!((&record["unit"], steps.len()), (&json!(unit), count));
            assert_eq!(steps.iter().filter(|step| step["searches"] == 1).count(), 1);
        }
    }
}
