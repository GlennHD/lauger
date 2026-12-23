//! The results file doubles as a journal, so a stopped search can carry on.
//!
//! It starts with a "search" record holding what was asked for. Each finished
//! piece adds its events and then a "searched" record, written together. Each
//! index that needs nothing more adds an "index_done" record. A resumed search
//! trusts everything up to the last of these records and cuts off the rest.
//!
//! Each slice of time that had to be cut in half adds a "cut" record, for the
//! metrics.
//!
//! If a search on a server fails, a "failed" record at the end says why.
//!
//! Each run also adds a "plan" record with the indices in scope. If one is
//! deleted before it was searched, a resumed search can then say so. Its "time" is
//! when that run began, which decides when the events after it expire (see expiry.rs).

use crate::fields::{CLASSES, Class, Rules};
use crate::filter::Filter;
use crate::ioc::{Group, Ioc};
use crate::metrics::{Size, Work};
use crate::request::Slice;
use crate::reuse::{SEARCHES_LIKE, missed_by};
use crate::time::Time;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::Path;

const VERSION: u64 = 1;

/// Indices that are not in scope for every type of IOC, by original name, with the types
/// that they are in scope for
pub type OnlyFor = BTreeMap<String, BTreeSet<Class>>;

/// What the analyst asked for. Resuming never changes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Scope {
    /// All the data
    pub target: String,
    /// The data for each type of IOC, because a template is only for one type. A type that
    /// is not in here has no data, so its IOCs are not searched. If this is empty, all of
    /// `target` is for every type.
    pub targets: BTreeMap<Class, String>,
    pub start: Time,
    pub end: Time,
    pub iocs: Vec<Ioc>,
    /// Which fields count as an IP, a domain or a hash, besides lauger's own
    pub rules: Rules,
    /// Only events that pass all of these are searched
    pub filters: Vec<Filter>,
    pub search_message: bool,
    /// The search that this one follows, whose results it can use (see reuse.rs): its id
    /// on a server, or the path of its results file
    pub earlier: Option<String>,
    /// Who runs the search, on a server with sign-in
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found {
    pub count: u64,
    pub first: i64,
    pub last: i64,
    /// Events in the results file
    pub saved: u64,
    /// Events that were in it, until they expired
    pub removed: u64,
    /// The fields that matched, and in how many of the saved events
    pub fields: BTreeMap<String, u64>,
}

impl Found {
    pub fn add(&mut self, new: &Found) {
        self.first = if self.count == 0 { new.first } else { self.first.min(new.first) };
        self.last = self.last.max(new.last);
        self.count += new.count;
        self.saved += new.saved;
        self.removed += new.removed;
        for (field, count) in &new.fields {
            *self.fields.entry(field.clone()).or_default() += count;
        }
    }
}

/// The parts of one index already searched for one batch of IOCs
#[derive(Debug, Default)]
pub struct Searched {
    pub groups: BTreeSet<Group>,
    pub parts: Vec<Part>,
}

/// A slice of time, searched in one shard or in all of them
#[derive(Debug)]
pub struct Part {
    pub slice: Slice,
    pub shard: Option<usize>,
    /// How many shards the index had. Shrinking an index changes this.
    pub shards: Option<usize>,
}

/// What an earlier run finished
#[derive(Debug, Default)]
pub struct Journal {
    /// Finished indices by original name, with the groups of IOCs unmapped there
    pub done: BTreeMap<String, Vec<Group>>,
    /// Unfinished work, by original index name and batch number
    pub searched: HashMap<(String, usize), Searched>,
    pub found: Vec<Found>,
    /// Every index in scope so far, by original name, and the time it covers
    pub planned: BTreeMap<String, Slice>,
    /// The lowest `SEARCHES_LIKE` of the versions of lauger that searched. None if nothing
    /// was searched.
    pub like: Option<u32>,
    /// See `auth::Data`
    pub unconfirmed: BTreeSet<String>,
    /// Indices in which a role hid something from whoever searched, by original name
    pub limited: BTreeSet<String>,
    pub only: OnlyFor,
    /// Matching events in each index, by original name and the place of the IOC
    pub matches: BTreeMap<String, BTreeMap<usize, u64>>,
    /// Indices with results from an earlier search, and which one searched them
    pub reused: BTreeMap<String, String>,
    /// When events last expired (see expiry.rs), in milliseconds since 1970
    pub removed_at: Option<i64>,
    /// For the metrics
    pub work: Work,
    /// Bytes of the file to keep
    pub length: u64,
}

impl Scope {
    /// The data to search for a type of IOC, if any was chosen
    pub fn target_for(&self, class: Class) -> Option<&str> {
        if self.targets.is_empty() { Some(&self.target) } else { self.targets.get(&class).map(String::as_str) }
    }

    /// Types of IOC in the list that no data was chosen for
    pub fn not_chosen(&self) -> BTreeSet<Class> {
        let asked = self.iocs.iter().map(|ioc| Class::of(ioc.group.kind));
        asked.filter(|class| self.target_for(*class).is_none()).collect()
    }

    /// In a sentence, such as "domains and hashes"
    pub fn not_chosen_text(classes: &BTreeSet<Class>) -> String {
        classes.iter().map(|class| class.plural()).collect::<Vec<_>>().join(" and ")
    }

    /// The same search again, up to a later time. It can use results of this one.
    pub fn follow(&self, name: &str, end: Time) -> Self {
        Self { end: end.max(self.end), earlier: Some(name.into()), ..self.clone() }
    }

    pub fn record(&self) -> Value {
        json!({
            "type": "search", "version": VERSION, "target": self.target, "targets": self.targets,
            "start": iso(self.start.millis()), "end": iso(self.end.millis()),
            "search_message": self.search_message, "owner": self.owner, "earlier": self.earlier, "filters": self.filters, "fields": self.rules,
            "iocs": self.iocs.iter().map(|ioc| [ioc.group.name(), ioc.value.clone(), ioc.comment.clone()]).collect::<Vec<_>>()
        })
    }

    pub fn read(record: &Value) -> Result<Self> {
        // Older files call it a "hunt"
        ensure!(
            record["type"] == "search" || record["type"] == "hunt",
            "this is not a lauger results file that can be resumed"
        );
        ensure!(record["version"] == json!(VERSION), "this file is from another version of lauger");
        let iocs = record["iocs"].as_array().context("no IOCs in the file")?.iter().map(|ioc| {
            let value = ioc[1].as_str().context("an IOC has no value")?.to_string();
            // Older files have no comments
            let comment = ioc[2].as_str().unwrap_or_default().to_string();
            Ok(Ioc { group: group(&ioc[0])?, value, comment })
        });
        let date = |field: &str| Time::from_millis(millis(&record[field])?).context("date out of range");
        Ok(Self {
            target: record["target"].as_str().context("no target in the file")?.to_string(),
            targets: match record.get("targets") {
                Some(targets) => serde_json::from_value(targets.clone()).context("bad targets")?,
                None => BTreeMap::new(), // an older file
            },
            start: date("start")?,
            end: date("end")?,
            iocs: iocs.collect::<Result<_>>()?,
            filters: match record.get("filters") {
                Some(filters) => serde_json::from_value(filters.clone()).context("bad filters")?,
                None => Vec::new(), // an older file
            },
            // An older file names the fields of every IOC instead
            rules: match record.get("fields") {
                Some(rules) => serde_json::from_value(rules.clone()).context("bad fields")?,
                None => Rules::default(),
            },
            search_message: record["search_message"].as_bool().context("a setting is missing")?,
            earlier: record["earlier"].as_str().map(String::from),
            owner: record["owner"].as_str().map(String::from),
        })
    }
}

/// Read the file of an earlier search.
pub fn read(mut file: impl BufRead) -> Result<(Scope, Journal)> {
    let mut line = Vec::new();
    let mut position = file.read_until(b'\n', &mut line)? as u64;
    ensure!(line.ends_with(b"\n"), "the file has no complete first line");
    let header = serde_json::from_slice(&line).context("the file has no complete first line")?;
    let scope = Scope::read(&header)?;
    let mut journal = Journal { length: position, ..Journal::new(&scope) };

    let mut broken = None;
    loop {
        line.clear();
        let read = file.read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok((scope, journal));
        }
        // A crash can cut the last line short, but never an earlier one
        if let Some(position) = broken {
            bail!("the file is damaged at byte {position}");
        }
        // Even if only the end of its line is missing, the next record must not follow on it
        let record = serde_json::from_slice::<Value>(&line).ok().filter(|_| line.ends_with(b"\n"));
        let Some(record) = record else {
            broken = Some(position);
            continue;
        };
        position += read as u64;
        if journal.add(&record).with_context(|| format!("bad record before byte {position}"))? {
            journal.length = position;
        }
    }
}

/// Write down why a search failed, so that it is still known after a restart.
/// Resuming cuts this off again.
pub fn save_failure(path: &Path, message: &str) -> Result<()> {
    let mut file = File::options().read(true).append(true).open(path)?;
    // Behind a record that was cut short, this would make the file look damaged
    let mut last = [0];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last)?;
    ensure!(last == *b"\n", "its last record was cut short");
    let record = json!({ "type": "failed", "message": message });
    file.write_all(format!("{record}\n").as_bytes())?;
    Ok(())
}

impl Journal {
    /// For a search that has not started
    pub fn new(scope: &Scope) -> Self {
        Self { found: vec![Found::default(); scope.iocs.len()], ..Default::default() }
    }

    /// Did an older lauger search for some of these IOCs in fewer ways than this one?
    pub fn is_outdated(&self, scope: &Scope) -> bool {
        let missed = missed_by(self.like.unwrap_or(SEARCHES_LIKE));
        scope.iocs.iter().any(|ioc| missed.contains(&ioc.group.kind))
    }

    /// Returns true if everything up to this record can be trusted.
    pub fn add(&mut self, record: &Value) -> Result<bool> {
        let index = || Ok::<_, anyhow::Error>(record["index"].as_str().context("no index")?.to_string());
        if let Some(search) = record["reused"].as_str() {
            self.reused.insert(index()?, search.into());
            self.work.reuse(&index()?);
        }
        if record["partly_reused"].is_string() {
            self.work.reuse(&index()?);
        }
        note_like(&mut self.like, record);
        match record["type"].as_str() {
            Some("searched") => {
                let batch = record["batch"].as_u64().context("no batch")? as usize;
                let searched = self.searched.entry((index()?, batch)).or_default();
                searched.groups.extend(groups(&record["ioc_types"])?);
                let slice = Slice { from: millis(&record["from"])?, to: millis(&record["to"])? };
                if !record["events_removed_at"].is_null() {
                    self.removed_at = self.removed_at.max(Some(millis(&record["events_removed_at"])?));
                }
                let number = |field: &str| record[field].as_u64().map(|number| number as usize);
                searched.parts.push(Part { slice, shard: number("shard"), shards: number("shards") });
                for new in record["matches"].as_array().context("no matches")? {
                    let number = |field: &str| new[field].as_u64().context("a number is missing");
                    let ioc = number("ioc")? as usize;
                    let found = self.found.get_mut(ioc).context("unknown IOC")?;
                    *self.matches.entry(index()?).or_default().entry(ioc).or_default() += number("events")?;
                    found.add(&Found {
                        count: number("events")?,
                        first: millis(&new["first_match"])?,
                        last: millis(&new["last_match"])?,
                        saved: number("events_saved")?,
                        removed: new["events_removed"].as_u64().unwrap_or(0),
                        fields: serde_json::from_value(new["fields"].clone()).unwrap_or_default(),
                    });
                }
                Ok(true)
            }
            Some("index_done") => {
                self.work.finish(&index()?);
                self.done.insert(index()?, groups(&record["unmapped"])?);
                Ok(true)
            }
            Some("plan") => {
                let unconfirmed = record["unconfirmed"].as_array().into_iter().flatten();
                self.unconfirmed = unconfirmed.filter_map(|name| name.as_str().map(String::from)).collect();
                let limited = record["limited"].as_array().into_iter().flatten();
                self.limited.extend(limited.filter_map(|name| name.as_str().map(String::from)));
                for index in record["indices"].as_array().context("no indices")? {
                    let name = index["index"].as_str().context("no index")?;
                    let slice = Slice { from: millis(&index["from"])?, to: millis(&index["to"])? };
                    self.planned.insert(name.into(), slice);
                    if let Some(only) = only_for(index)? {
                        self.only.insert(name.into(), only);
                    }
                    // Older files have no sizes
                    if let (Some(tier), Some(events)) = (index["tier"].as_str(), index["events"].as_u64()) {
                        self.work.plan(name, Size { tier: tier.into(), events, bytes: index["bytes"].as_u64() });
                    }
                }
                Ok(true)
            }
            Some("cut") => {
                let timed_out = record["timed_out"].as_bool().context("a setting is missing")?;
                self.work.cut(&index()?, millis(&record["from"])?, millis(&record["to"])?, timed_out);
                Ok(true)
            }
            // Events count once their "searched" record follows. The report at
            // the end of a finished search is written again after resuming.
            _ => Ok(false),
        }
    }
}

impl Searched {
    /// What is left of an index with this many shards.
    pub fn remaining(&self, whole: Slice, shards: usize) -> Vec<(Slice, Option<usize>)> {
        // Between two neighbouring edges, every part covers all or nothing
        let mut edges = BTreeSet::from([whole.from, whole.to]);
        // Shard numbers mean something else if the index was shrunk since
        let parts: Vec<&Part> = self
            .parts
            .iter()
            .filter(|part| part.shard.is_none() || part.shards.is_none_or(|then| then == shards))
            .collect();
        for Part { slice, .. } in &parts {
            edges.extend([slice.from, slice.to].into_iter().filter(|t| (whole.from..whole.to).contains(t)));
        }
        let edges: Vec<i64> = edges.into_iter().collect();
        let mut left: Vec<(Slice, Option<usize>)> = Vec::new();
        for pair in edges.windows(2) {
            let slice = Slice { from: pair[0], to: pair[1] };
            let covering: Vec<Option<usize>> = parts
                .iter()
                .filter(|part| part.slice.from <= slice.from && slice.to <= part.slice.to)
                .map(|part| part.shard)
                .collect();
            if covering.is_empty() {
                left.push((slice, None));
            } else if !covering.contains(&None) {
                left.extend((0..shards).map(Some).filter(|n| !covering.contains(n)).map(|n| (slice, n)));
            }
        }
        left
    }
}

/// Keep the lowest `SEARCHES_LIKE` of the records of searching. Older versions of lauger
/// didn't save it, and the oldest didn't even save plans.
pub fn note_like(like: &mut Option<u32>, record: &Value) {
    match record["type"].as_str() {
        Some("plan") => {
            let now = record["searches_like"].as_u64().map_or(1, |like| like as u32);
            *like = Some(like.map_or(now, |before| before.min(now)));
        }
        Some("searched" | "index_done") => drop(like.get_or_insert(1)),
        _ => {}
    }
}

/// The types of IOC that an index in a "plan" record is in scope for. None if all are.
pub fn only_for(index: &Value) -> Result<Option<BTreeSet<Class>>> {
    let Some(only) = index.get("only_for") else { return Ok(None) };
    let only: BTreeSet<Class> = serde_json::from_value(only.clone()).context("unknown IOC type")?;
    Ok((only.len() < CLASSES.len()).then_some(only))
}

pub fn iso(millis: i64) -> String {
    Time::from_millis(millis).map_or("?".into(), Time::iso)
}

pub fn millis(value: &Value) -> Result<i64> {
    let text = value.as_str().context("a time is missing")?;
    Ok(Time::parse(text)?.millis())
}

fn groups(value: &Value) -> Result<Vec<Group>> {
    value.as_array().context("no IOC types")?.iter().map(group).collect()
}

fn group(value: &Value) -> Result<Group> {
    value.as_str().and_then(Group::from_name).context("unknown IOC type")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::Rule;

    fn scope() -> Scope {
        Scope {
            target: "logs".into(),
            targets: BTreeMap::from([(Class::Ip, "logs".into())]),
            start: Time::from_millis(0).unwrap(),
            end: Time::from_millis(9_000).unwrap(),
            iocs: vec![Ioc {
                group: Group::from_name("ip:source.ip,custom.ip").unwrap(),
                value: "198.51.100.1".into(),
                comment: "C2, from a report".into(),
            }],
            rules: Rules { ip: Rule { add: vec!["*_ip".into()], leave_out: Vec::new() }, ..Rules::default() },
            filters: vec![Filter {
                field: "host.name".into(),
                operator: crate::filter::Operator::Is,
                values: vec!["web-1".into()],
            }],
            search_message: false,
            earlier: Some("20261122T031500123Z".into()),
            owner: Some("native1/bob".into()),
        }
    }

    fn searched() -> String {
        json!({
            "type": "searched", "index": "a", "batch": 0, "shard": null, "ioc_types": ["ip"],
            "from": iso(0), "to": iso(5_000),
            "matches": [{ "ioc": 0, "events": 2, "events_saved": 1, "fields": { "a_ip": 1 }, "first_match": iso(1), "last_match": iso(9) }]
        })
        .to_string()
    }

    #[test]
    fn files_from_before_the_rename_still_open() {
        let mut record = scope().record();
        assert_eq!(record["type"], "search");
        record["type"] = json!("hunt");
        assert_eq!(Scope::read(&record).unwrap(), scope());
        record["type"] = json!("event");
        assert!(Scope::read(&record).is_err());
    }

    #[test]
    fn a_cut_off_file_keeps_only_finished_work() {
        let good = format!("{}\n{{\"type\":\"event\"}}\n{}\n", scope().record(), searched());
        for tail in ["", "{\"type\":\"event\"}\n", "{\"type\":\"event\"}\n{\"type\":\"sear"] {
            let (read_scope, journal) = read(format!("{good}{tail}").as_bytes()).unwrap();
            assert_eq!(read_scope, scope());
            assert_eq!(journal.length, good.len() as u64);
            assert_eq!(
                journal.found,
                [Found {
                    count: 2,
                    first: 1,
                    last: 9,
                    saved: 1,
                    removed: 0,
                    fields: BTreeMap::from([("a_ip".into(), 1)])
                }]
            );
        }
    }

    #[test]
    fn a_file_can_be_cut_off_anywhere() {
        let whole = format!("{}\n{{\"type\":\"event\"}}\n{}\n", scope().record(), searched());
        let first = whole.find('\n').unwrap() + 1;
        for cut in 0..=whole.len() {
            let Ok((_, journal)) = read(&whole.as_bytes()[..cut]) else {
                assert!(cut < first, "cut at {cut}");
                continue;
            };
            // The next record is written here, so it must be the start of a line
            assert!(whole[..journal.length as usize].ends_with('\n'), "cut at {cut}");
        }
    }

    #[test]
    fn damaged_and_foreign_files_are_refused() {
        let damaged = format!("{}\nnonsense\n{}\n", scope().record(), searched());
        for bad in [damaged.as_str(), "", "{\"type\":\"event\"}\n", "text\n"] {
            assert!(read(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn remaining_work_skips_finished_slices_and_shards() {
        let slice = |from, to| Slice { from, to };
        let searched = Searched {
            groups: BTreeSet::new(),
            parts: [(slice(0, 10), None), (slice(10, 20), Some(0)), (slice(10, 20), Some(2))]
                .into_iter()
                .map(|(slice, shard)| Part { slice, shard, shards: Some(3) })
                .collect(),
        };
        assert_eq!(searched.remaining(slice(0, 30), 3), [(slice(10, 20), Some(1)), (slice(20, 30), None)]);
        assert!(searched.remaining(slice(0, 10), 3).is_empty());
        // Once shrunk to one shard, what was searched shard by shard is searched again
        assert_eq!(searched.remaining(slice(0, 20), 1), [(slice(10, 20), None)]);
    }
}
