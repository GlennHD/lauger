//! Which computers, users and addresses are in the events that matched, for one search or
//! for all of an investigation. This is what an analyst asks after "did it match?".
//!
//! It reads saved events only and asks Elasticsearch nothing. lauger doesn't save every
//! event, and some expire, so each reply says whether some are missing.

use crate::api::{Reply, Server, Wanted, blocking, event_time, find_file, read_events, step};
use crate::audit::Action;
use crate::auth::Caller;
use crate::filter::collect;
use crate::journal::iso;
use crate::search::source_name;
use anyhow::Result;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::Arc;

/// The page and the report don't need more. The reply says how many there are.
const MOST: usize = 1000;
/// IOCs with their events over time
const MOST_TIMES: usize = 100;

/// What to look for, with the fields that have it. The first field that is there counts.
const KINDS: [(&str, &[&str]); 3] = [
    ("computer", &["host.name", "host.hostname"]),
    ("user", &["user.name"]),
    // Whoever is on the other side of the IOC, so destinations only count if the source matched
    ("address", &["source.ip", "client.ip", "destination.ip", "server.ip"]),
];

/// Whether names of computers, users or addresses come from this field
pub fn is_name(field: &str) -> bool {
    KINDS.iter().any(|(_, fields)| fields.contains(&field))
}

#[derive(Default)]
struct Seen {
    iocs: BTreeSet<String>,
    events: u64,
    first: Option<i64>,
    last: Option<i64>,
    /// For a computer its addresses, and for an address its computers
    with: BTreeSet<String>,
}

/// When the saved events of each IOC happened, in steps of the same length
struct Times {
    /// In whole steps since 1970
    first: i64,
    step: i64,
    steps: usize,
    /// By IOC and its type: events in each step, and those without a usable time
    rows: BTreeMap<(String, String), (Vec<u64>, u64)>,
}

impl Times {
    fn new(from: i64, to: i64) -> Self {
        let step = step(to - from);
        let first = from.div_euclid(step);
        let steps = ((to - 1).div_euclid(step) - first + 1).max(1) as usize;
        Self { first, step, steps, rows: BTreeMap::new() }
    }

    fn add(&mut self, ioc: &str, ioc_type: &str, time: Option<i64>) {
        let (counts, unplaced) =
            self.rows.entry((ioc.into(), ioc_type.into())).or_insert_with(|| (vec![0; self.steps], 0));
        let place = time.and_then(|time| usize::try_from(time.div_euclid(self.step) - self.first).ok());
        match place.and_then(|place| counts.get_mut(place)) {
            Some(count) => *count += 1,
            None => *unplaced += 1,
        }
    }

    fn record(&self) -> Value {
        let row = |((ioc, ioc_type), (counts, unplaced)): (&(String, String), &(Vec<u64>, u64))| json!({ "ioc": ioc, "ioc_type": ioc_type, "counts": counts, "unplaced": unplaced });
        // Those that kept coming back first, because that can be a beacon
        let mut rows: Vec<_> = self.rows.iter().collect();
        rows.sort_by_key(|(_, (counts, _))| {
            std::cmp::Reverse((counts.iter().filter(|&&n| n > 0).count(), counts.iter().sum::<u64>()))
        });
        json!({
            "from": iso(self.first * self.step), "step_ms": self.step,
            "iocs": rows.into_iter().take(MOST_TIMES).map(row).collect::<Vec<_>>(), "total": self.rows.len()
        })
    }
}

#[derive(Default)]
pub struct Affected {
    times: Option<Times>,
    /// By kind, field and name
    rows: HashMap<(&'static str, &'static str, String), Seen>,
    /// Events that were counted, for each name. Several IOCs and searches can find the same one.
    counted: HashSet<u64>,
    /// Events that name nobody
    nameless: HashSet<u64>,
}

fn hash(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

impl Affected {
    /// Also count when the events between these times happened
    fn with_times(from: i64, to: i64) -> Self {
        Self { times: Some(Times::new(from, to)), ..Self::default() }
    }

    /// `record` is a saved event, as in a results file.
    fn add(&mut self, record: &Value) {
        let text = |name: &str| record[name].as_str().unwrap_or_default();
        // The same event keeps its id when ILM renames the index
        let event = hash((source_name(text("index")), text("id")));
        let ioc = text("ioc");
        let matched = |field: &str| record["fields"].as_array().is_some_and(|all| all.iter().any(|one| one == field));
        let time = event_time(&record["event"]["@timestamp"]);
        if let Some(times) = &mut self.times {
            times.add(ioc, text("ioc_type"), time);
        }
        let mut computers = Vec::new();
        let mut named = false;
        for (kind, fields) in KINDS {
            let found = fields.iter().filter(|field| !matched(field)).find_map(|field| {
                let mut names = Vec::new();
                collect(&record["event"], field, &mut names);
                names.retain(|name| !name.is_empty() && name != ioc);
                (!names.is_empty()).then_some((*field, names))
            });
            let Some((field, names)) = found else { continue };
            named = true;
            if kind == "computer" {
                computers = names.iter().map(|name| (kind, field, name.clone())).collect();
            } else if kind == "address" {
                for key in &computers {
                    let computer = self.rows.entry(key.clone()).or_default();
                    computer.with.extend(names.iter().cloned());
                    for name in &names {
                        let address = self.rows.entry((kind, field, name.clone())).or_default();
                        address.with.insert(key.2.clone());
                    }
                }
                if computers.is_empty() {
                    // It is also seen without a computer, so it needs a line of its own
                    for name in &names {
                        let address = self.rows.entry((kind, field, name.clone())).or_default();
                        address.with.insert(String::new());
                    }
                }
            }
            for name in names {
                let new = self.counted.insert(hash((kind, &name, event)));
                let seen = self.rows.entry((kind, field, name)).or_default();
                seen.events += u64::from(new);
                if !seen.iocs.contains(ioc) {
                    seen.iocs.insert(ioc.into());
                }
                seen.first = seen.first.into_iter().chain(time).min();
                seen.last = seen.last.max(time);
            }
        }
        if !named {
            self.nameless.insert(event);
        }
    }

    /// Add the saved events of a search, but not those of some IOCs, as (type, IOC).
    pub fn read(&mut self, file: &Path, without: &HashSet<(String, String)>) -> Result<()> {
        let everything = Wanted::default();
        read_events(file, 0, &everything, |record| {
            let text = |name: &str| record[name].as_str().unwrap_or_default().to_string();
            if without.is_empty() || !without.contains(&(text("ioc_type"), text("ioc"))) {
                self.add(&record);
            }
            true
        })?;
        Ok(())
    }

    /// Those with the most IOCs first. `complete` says whether every matching event was there to read.
    pub fn record(mut self, complete: bool) -> Value {
        // A computer that only has one address, and that address no other computer, is one line.
        // A log server has many addresses, so they stay.
        let single = |seen: &Seen| (seen.with.len() == 1).then(|| seen.with.first().cloned()).flatten();
        let pairs: HashSet<(String, String)> = self
            .rows
            .iter()
            .filter(|((kind, ..), _)| *kind == "computer")
            .filter_map(|((.., name), seen)| Some((name.clone(), single(seen)?)))
            .collect();
        self.rows.retain(|(kind, _, name), seen| {
            *kind != "address" || single(seen).is_none_or(|computer| !pairs.contains(&(computer, name.clone())))
        });
        let total = self.rows.len();
        let mut rows: Vec<_> = self.rows.into_iter().collect();
        rows.sort_by(|((_, _, a), x), ((_, _, b), y)| {
            (y.iocs.len(), y.events).cmp(&(x.iocs.len(), x.events)).then_with(|| a.cmp(b))
        });
        let rows = rows.into_iter().take(MOST).map(|((kind, field, name), seen)| {
            json!({
                "kind": kind, "field": field, "name": name, "iocs": seen.iocs, "events": seen.events,
                "address": single(&seen).filter(|_| kind == "computer"),
                "first": seen.first.map(iso), "last": seen.last.map(iso)
            })
        });
        let mut record = json!({
            "affected": rows.collect::<Vec<_>>(), "total": total, "nameless": self.nameless.len(), "complete": complete
        });
        if let Some(times) = self.times {
            record["over_time"] = times.record();
        }
        record
    }
}

/// Whether every event that these results count was saved and is still there
pub fn all_saved(results: &[Value]) -> bool {
    results.iter().all(|result| result["events_saved"] == result["events"])
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/searches/{id}/affected", get(show)).with_state(server)
}

async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
) -> Reply<Json<Value>> {
    let path = find_file(&server, &id, &caller, Action::OpenEvents).await?;
    let (complete, from, to) = {
        let mut searches = server.searches();
        let entry = server.find(&mut searches, &id)?;
        let complete = entry.report_part("coverage") == "complete"
            && entry.report_part("results").as_array().is_some_and(|results| all_saved(results));
        (complete, entry.scope.start.millis(), entry.scope.end.millis())
    };
    let made = blocking(move || {
        let mut affected = Affected::with_times(from, to);
        if let Some(path) = path {
            affected.read(&path, &HashSet::new())?;
        }
        Ok(affected.record(complete))
    });
    made.await.map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(ioc: &str, field: &str, id: &str, event: Value) -> Value {
        json!({ "ioc": ioc, "ioc_type": "ip", "fields": [field], "index": "logs-000001", "id": id, "event": event })
    }

    fn rows(affected: Affected) -> Vec<String> {
        let record = affected.record(true);
        let row = |row: &Value| {
            let iocs = row["iocs"].as_array().unwrap().len();
            format!("{} {} {iocs} {}", row["kind"].as_str().unwrap(), row["name"].as_str().unwrap(), row["events"])
        };
        record["affected"].as_array().unwrap().iter().map(row).collect()
    }

    #[test]
    fn an_event_counts_once_for_each_name() {
        let mut affected = Affected::default();
        let one = json!({ "@timestamp": "2026-01-02T00:00:00Z", "host": { "name": "pc-1" }, "user.name": "ann" });
        affected.add(&event("a", "x", "1", one.clone()));
        affected.add(&event("b", "x", "1", one.clone()));
        // The same event, after ILM moved its index to frozen
        let mut moved = event("a", "x", "1", one);
        moved["index"] = json!("partial-logs-000001");
        affected.add(&moved);
        affected.add(&event("a", "x", "2", json!({ "@timestamp": 1_000, "host.hostname": "pc-2" })));
        affected.add(&event("a", "x", "3", json!({ "message": "nobody" })));
        let record = Affected { nameless: affected.nameless.clone(), ..Default::default() }.record(false);
        assert_eq!((&record["nameless"], &record["complete"]), (&json!(1), &json!(false)));
        assert_eq!(rows(affected), ["user ann 2 1", "computer pc-1 2 1", "computer pc-2 1 1"]);
    }

    #[test]
    fn the_address_is_the_other_side_of_the_ioc() {
        let both = json!({ "source": { "ip": "10.0.0.1" }, "destination": { "ip": "192.0.2.1" } });
        for (ioc, field, expected) in [
            ("192.0.2.1", "destination.ip", "10.0.0.1"),
            ("10.0.0.1", "source.ip", "192.0.2.1"),
            ("10.0.0.0/8", "source.ip", "192.0.2.1"),
            ("10.0.0.1", "message", "192.0.2.1"),
            ("bad.example", "dns.question.name", "10.0.0.1"),
        ] {
            let mut affected = Affected::default();
            affected.add(&event(ioc, field, "1", both.clone()));
            assert_eq!(rows(affected), [format!("address {expected} 1 1")], "{ioc} in {field}");
        }
    }

    #[test]
    fn iocs_that_kept_coming_back_are_first() {
        const DAY: i64 = 86_400_000;
        let mut affected = Affected::with_times(0, 30 * DAY);
        let add = |affected: &mut Affected, ioc: &str, time: Value| {
            affected.add(&event(ioc, "x", &format!("{ioc} {time}"), json!({ "@timestamp": time })));
        };
        for minute in 0..20 {
            add(&mut affected, "once", json!(minute * 60_000));
        }
        (0..30).for_each(|day| add(&mut affected, "beacon", json!(day * DAY)));
        add(&mut affected, "odd", json!("yesterday"));
        add(&mut affected, "odd", json!(-DAY));
        let found = affected.record(true)["over_time"].take();
        assert_eq!((&found["from"], &found["step_ms"]), (&json!("1970-01-01T00:00:00+00:00"), &json!(DAY / 2)));
        let row = |i: usize| {
            let counts: Vec<u64> = serde_json::from_value(found["iocs"][i]["counts"].clone()).unwrap();
            let ioc = found["iocs"][i]["ioc"].as_str().unwrap().to_string();
            (ioc, counts.len(), counts.iter().filter(|&&n| n > 0).count(), counts.iter().sum::<u64>())
        };
        let expected = [("beacon", 60, 30, 30), ("once", 60, 1, 20), ("odd", 60, 0, 0)];
        assert_eq!([row(0), row(1), row(2)], expected.map(|(ioc, a, b, c)| (ioc.to_string(), a, b, c)));
        assert_eq!(found["iocs"][2]["unplaced"], 2);
        assert_eq!(rows_over_time(Affected::default()), Value::Null);
    }

    fn rows_over_time(affected: Affected) -> Value {
        affected.record(true)["over_time"].take()
    }

    #[test]
    fn missing_events_are_noticed() {
        let result = |events: u64, saved: u64| json!({ "events": events, "events_saved": saved });
        assert!(all_saved(&[result(0, 0), result(3, 3)]));
        assert!(!all_saved(&[result(1, 1), result(3, 2)]));
    }

    #[test]
    fn a_computer_and_its_only_address_are_one_line() {
        let logged = |host: &str, ip: &str| json!({ "host.name": host, "source.ip": ip });
        let mut affected = Affected::default();
        let events = [logged("pc-1", "10.0.0.1"), logged("log-server", "10.0.0.2"), logged("log-server", "10.0.0.3")];
        for (n, one) in events.into_iter().enumerate() {
            affected.add(&event("a", "x", &n.to_string(), one));
        }
        affected.add(&event("a", "x", "9", json!({ "source.ip": "10.0.0.4" })));
        let expected = [
            "computer log-server 1 2",
            "address 10.0.0.2 1 1",
            "address 10.0.0.3 1 1",
            "address 10.0.0.4 1 1",
            "computer pc-1 1 1",
        ];
        assert_eq!(rows(affected), expected);
    }

    #[test]
    fn expected_matches_are_left_out() {
        let dir = crate::store::TestDir::new("affected");
        let path = dir.0.join("one.ndjson");
        let line = |ioc: &str, host: &str| {
            let mut record = event(ioc, "x", host, json!({ "host.name": host }));
            record["type"] = json!("event");
            format!("{record}\n")
        };
        std::fs::write(&path, line("a", "pc-1") + &line("b", "pc-2")).unwrap();
        let mut affected = Affected::default();
        affected.read(&path, &HashSet::from([("ip".into(), "a".into())])).unwrap();
        assert_eq!(rows(affected), ["computer pc-2 1 1"]);
    }
}
