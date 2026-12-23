//! Which computers, users and addresses are in the events that matched, for one search or
//! for all of an investigation. This is what an analyst asks after "did it match?".
//!
//! It reads saved events only and asks Elasticsearch nothing. lauger doesn't save every
//! event, and some expire, so each reply says whether some are missing.

use crate::api::{Reply, Server, Wanted, blocking, event_time, find_file, read_events};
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
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::Arc;

/// The page and the report don't need more. The reply says how many there are.
const MOST: usize = 1000;

/// What to look for, with the fields that have it. The first field that is there counts.
const KINDS: [(&str, &[&str]); 3] = [
    ("computer", &["host.name", "host.hostname"]),
    ("user", &["user.name"]),
    // Whoever is on the other side of the IOC, so destinations only count if the source matched
    ("address", &["source.ip", "client.ip", "destination.ip", "server.ip"]),
];

#[derive(Default)]
struct Seen {
    iocs: BTreeSet<String>,
    events: u64,
    first: Option<i64>,
    last: Option<i64>,
    /// For a computer its addresses, and for an address its computers
    with: BTreeSet<String>,
}

#[derive(Default)]
pub struct Affected {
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
    /// `record` is a saved event, as in a results file.
    fn add(&mut self, record: &Value) {
        let text = |name: &str| record[name].as_str().unwrap_or_default();
        // The same event keeps its id when ILM renames the index
        let event = hash((source_name(text("index")), text("id")));
        let ioc = text("ioc");
        let matched = |field: &str| record["fields"].as_array().is_some_and(|all| all.iter().any(|one| one == field));
        let time = event_time(&record["event"]["@timestamp"]);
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
        json!({
            "affected": rows.collect::<Vec<_>>(), "total": total, "nameless": self.nameless.len(), "complete": complete
        })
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
    let complete = {
        let mut searches = server.searches();
        let entry = server.find(&mut searches, &id)?;
        entry.report_part("coverage") == "complete"
            && entry.report_part("results").as_array().is_some_and(|results| all_saved(results))
    };
    let made = blocking(move || {
        let mut affected = Affected::default();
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
