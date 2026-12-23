//! Search again, but only what an earlier search didn't cover: `search --again`, and
//! "Search again", "Up to now" on the page.
//!
//! The new search has the same IOCs, fields and filters, and goes on to now. What the
//! earlier one found in an index is copied into the new results file, if that index
//! still holds exactly the same events. Everything else is searched in full.
//!
//! Events can arrive long after their `@timestamp`, so dates never decide this.
//! Elasticsearch numbers every write to a shard, one after the other, and reports the
//! last number without reading any data. If those numbers are the same as before the
//! earlier search, nothing was added, changed or deleted since. Frozen data can't
//! change at all, so it is only paid for once.
//!
//! These must all be the same too, or the index is searched again:
//!
//! - How many of its events are in the range, as seen by whoever searches. That
//!   notices access to other events, and events that were written but could not be
//!   searched yet when the earlier search counted them.
//! - The fields that would be searched, and who searches, with their roles. For someone
//!   else's search, whoever carries on must be able to read all of its data, without
//!   roles that hide some of it. The server checks that before this gets the file. With
//!   as many events in the range, the other analyst then can't have missed any.
//! - Which index it is (see `Version::is_same_data`), because names can be used again.
//!
//! All of this is in the "plan" record of a results file, as a "mark" on each index.

use crate::api::owner_name;
use crate::expiry::Runs;
use crate::ioc::{KINDS, Kind};
use crate::journal::{Journal, Scope, iso};
use crate::plan::{Plan, Row};
use crate::search::original_name;
use crate::{Elastic, metrics};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Raise this whenever a new version of lauger would find something in an index that
/// this one doesn't. Results from before are then not used again. Also add to
/// `missed_by`, and a step to `store::STEPS` with `history::read_again`.
/// 2: finds domains that are logged with a dot at the end
/// 3: notices ignored values in indices with more than 1,000 fields that have them
pub const SEARCHES_LIKE: u32 = 3;
const ACCESS_TIMEOUT: Duration = Duration::from_secs(15);

/// The state of an index, from what Elasticsearch knows without reading events
#[derive(Debug, Clone, PartialEq)]
pub struct Version {
    /// Of the index, or of the snapshot it is mounted from
    id: String,
    created: String,
    /// Is it mounted from a snapshot? Those can't change.
    mounted: bool,
    /// The number of the last write to each shard
    writes: Vec<i64>,
}

impl Version {
    /// `settings` and `stats` are what Elasticsearch replies for one index. None if
    /// that doesn't say enough.
    pub fn read(settings: &Value, stats: &Value, shards: usize) -> Option<Self> {
        let text = |name: &str| settings[name].as_str().map(String::from);
        let snapshot = text("index.store.snapshot.snapshot_uuid");
        let mounted = snapshot.is_some();
        let last_write = |shard: usize| {
            let copies = stats["shards"][shard.to_string()].as_array()?;
            let numbers = &copies.iter().find(|copy| copy["routing"]["primary"] == json!(true))?["seq_no"];
            let last = numbers["max_seq_no"].as_i64()?;
            // Until all copies have it, a failure can undo a write and use its number again
            (mounted || numbers["global_checkpoint"].as_i64() == Some(last)).then_some(last)
        };
        Some(Self {
            id: snapshot.or(text("index.uuid"))?,
            created: text("index.creation_date")?,
            mounted,
            writes: (0..shards).map(last_write).collect::<Option<_>>()?,
        })
    }
}

/// What must not have changed for results to be used again
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mark {
    id: String,
    created: String,
    mounted: bool,
    /// A hash of everything else
    state: String,
    /// The same without who searched. Empty in files from before this was saved.
    #[serde(default)]
    for_anyone: String,
}

impl Mark {
    /// `fields` stands for the fields that a search would use, and `access` for who searches.
    pub fn new(version: &Version, fields: &str, access: &str) -> Self {
        let Version { id, created, mounted, writes } = version.clone();
        Self {
            id,
            created,
            mounted,
            state: hash(&(SEARCHES_LIKE, &writes, fields, access)),
            for_anyone: hash(&(SEARCHES_LIKE, writes, fields)),
        }
    }

    /// Does an index with this mark still hold what it held at the time of `earlier`?
    /// Both are called `name`, apart from what ILM adds.
    fn is_same_data(&self, earlier: &Mark, name: &str, someone_else: bool) -> bool {
        let same = if someone_else {
            self.for_anyone == earlier.for_anyone && !self.for_anyone.is_empty()
        } else {
            self.state == earlier.state
        };
        if !same {
            return false;
        }
        // An index gets a new id when ILM mounts it from a snapshot, but keeps the time
        // it was made. Unless ILM made a copy first, to merge that: then only the name is
        // left. Data streams never use the name of an index again.
        self.id == earlier.id || (self.mounted && (self.created == earlier.created || name.starts_with(".ds-")))
    }
}

/// Kinds of IOC that this lauger would find more of than one from before. `like` is the
/// `SEARCHES_LIKE` of that one. So "no match" from back then can't be trusted.
pub fn missed_by(like: u32) -> &'static [Kind] {
    // 2 only added to domains, but 3 is about values that can be any kind
    if like < 3 { &KINDS } else { &[] }
}

/// Something short that is only the same for the same value
pub fn hash(value: &impl std::fmt::Debug) -> String {
    let hash = Sha256::digest(format!("{value:?}"));
    hash[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Who is searching, with which roles or API key. None if Elasticsearch doesn't say.
pub async fn access(elastic: &Elastic) -> Option<String> {
    let ask = elastic.get_once("_security/_authenticate");
    let user = tokio::time::timeout(ACCESS_TIMEOUT, ask).await.ok()?.ok()?;
    let name = user["username"].as_str()?;
    let realm = user["authentication_realm"]["name"].as_str();
    let mut roles: Vec<&str> = user["roles"].as_array()?.iter().filter_map(Value::as_str).collect();
    roles.sort();
    Some(hash(&(name, realm, roles, user["api_key"]["id"].as_str())))
}

/// An index in the earlier results file
#[derive(Debug, Default)]
struct Past {
    /// How many events were in the range, and the mark, when it was searched
    planned: Option<(u64, Mark)>,
    /// A role hid some of it from whoever searched
    limited: bool,
    begun: bool,
    done: bool,
    /// Matching events, by the place of the IOC in the list
    matches: BTreeMap<usize, u64>,
}

/// An earlier search, to use results from
#[derive(Debug)]
pub struct Earlier {
    path: PathBuf,
    /// How the first record of the new search calls it
    name: String,
    scope: Scope,
    /// Someone else made it, or the same person under an old user name
    someone_else: bool,
    /// By original name
    indices: HashMap<String, Past>,
    /// It looked for matches without an `@timestamp`, and there were none
    none_undated: bool,
}

impl Earlier {
    /// Read the results file of an earlier search with the same scope, apart from the dates.
    /// The caller has checked that the analyst may see its results.
    pub fn read(path: &Path, name: &str, scope: &Scope) -> Result<Self> {
        let mut lines = BufReader::new(File::open(path)?).split(b'\n');
        let first = lines.next().context("the file is empty")??;
        let old = Scope::read(&serde_json::from_slice(&first)?)?;
        let asked =
            |scope: &Scope| (scope.iocs.clone(), scope.rules.clone(), scope.filters.clone(), scope.search_message);
        ensure!(asked(&old) == asked(scope) && old.targets == scope.targets, "it did not search for the same");
        let mut earlier = Self {
            path: path.into(),
            name: name.into(),
            someone_else: old.owner != scope.owner,
            scope: old,
            indices: HashMap::new(),
            none_undated: false,
        };
        for line in lines {
            let line = line?;
            if is_event(&line) {
                continue;
            }
            let Ok(record) = serde_json::from_slice::<Value>(&line) else {
                break; // cut short by a crash
            };
            earlier.add(&record);
        }
        Ok(earlier)
    }

    fn add(&mut self, record: &Value) {
        let index = record["index"].as_str().unwrap_or_default();
        match record["type"].as_str() {
            Some("plan") => {
                for index in record["indices"].as_array().into_iter().flatten() {
                    let past = self.indices.entry(index["index"].as_str().unwrap_or_default().into()).or_default();
                    let mark = serde_json::from_value(index["mark"].clone()).ok();
                    let now = index["events"].as_u64().zip(mark);
                    // If it changed between two runs, what the first one searched is out of date
                    if !past.begun {
                        past.planned = now;
                    } else if !past.done && past.planned != now {
                        past.planned = None;
                    }
                }
                for name in record["limited"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    if let Some(past) = self.indices.get_mut(name) {
                        past.limited = true;
                    }
                }
            }
            Some("searched") => {
                let past = self.indices.entry(index.into()).or_default();
                past.begun = true;
                for found in record["matches"].as_array().into_iter().flatten() {
                    if let (Some(ioc), Some(events)) = (found["ioc"].as_u64(), found["events"].as_u64()) {
                        *past.matches.entry(ioc as usize).or_default() += events;
                    }
                }
            }
            Some("index_done") => {
                let past = self.indices.entry(index.into()).or_default();
                (past.begun, past.done) = (true, true);
            }
            // Events without a time are not in the counts, so nothing shows whether someone
            // else could see them all
            Some("report") => {
                self.none_undated = !self.someone_else && record["report"]["undated_events"] == json!(0);
            }
            _ => {}
        }
    }

    /// Why this index has to be searched, or None if its results can be used again
    fn why_search(&self, row: &Row, mark: Option<&Mark>, limited: bool) -> Option<Why> {
        let name = &*original_name(&row.name);
        let Some(past) = self.indices.get(name) else {
            return Some(Why::New);
        };
        let same = past.planned.as_ref().zip(mark).is_some_and(|((events, earlier), now)| {
            // With as many events, all of them in the earlier range, they are the same ones
            *events == row.events
                && row.first >= self.scope.start
                && row.last <= self.scope.end
                // More can be seen now, if the role is gone
                && (!past.limited || limited && !self.someone_else)
                && now.is_same_data(earlier, name, self.someone_else)
        });
        match (past.done, same) {
            (true, true) => None,
            (true, false) => Some(Why::Changed),
            (false, same) => Some(Why::Unfinished { same }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Why {
    /// The earlier search didn't have it
    New,
    /// The earlier search didn't finish it. If it is still the same, then what was
    /// searched doesn't have to be searched again.
    Unfinished { same: bool },
    /// It changed since, or can't be compared
    Changed,
}

/// What a search takes from an earlier one, and why it searches the rest itself
#[derive(Debug, Default)]
pub struct Reuse {
    earlier: Option<Earlier>,
    /// Why the earlier search can't be used at all
    problem: Option<String>,
    /// Indices to copy the results of, by original name
    pub indices: BTreeSet<String>,
    /// Indices to copy what there is of, and then search the rest
    partly: BTreeSet<String>,
    new: usize,
    unfinished: usize,
    changed: usize,
    /// Indices of the earlier search that hold no events in the range any more
    gone: usize,
}

impl Reuse {
    /// Decide for each index in the plan. `journal` is what the new search has done
    /// already, if it was stopped before.
    pub fn new(
        earlier: Result<Earlier>,
        plan: &Plan,
        marks: &BTreeMap<String, Mark>,
        limited: &BTreeSet<String>,
        journal: &Journal,
    ) -> Self {
        let earlier = match earlier {
            Ok(earlier) => earlier,
            Err(error) => return Self { problem: Some(format!("{error:#}")), ..Self::default() },
        };
        let mut reuse = Self::default();
        let mut now: BTreeSet<Cow<str>> = plan.failed.iter().map(|index| original_name(&index.name)).collect();
        for row in &plan.rows {
            let name = &*original_name(&row.name);
            now.insert(original_name(&row.name));
            if journal.reused.contains_key(name) {
                continue;
            }
            let begun = journal.done.contains_key(name) || journal.searched.keys().any(|(index, _)| index == name);
            match earlier.why_search(row, marks.get(name), limited.contains(name)) {
                None if !begun => drop(reuse.indices.insert(name.into())),
                None | Some(Why::Changed) => reuse.changed += 1,
                Some(Why::New) => reuse.new += 1,
                Some(Why::Unfinished { same }) => {
                    reuse.unfinished += 1;
                    if same && !begun {
                        reuse.partly.insert(name.into());
                    }
                }
            }
        }
        reuse.gone = earlier.indices.keys().filter(|name| !now.contains(name.as_str())).count();
        reuse.earlier = Some(earlier);
        reuse
    }

    /// Copy what the earlier search found into the file of the new one, and into its journal.
    pub fn copy(&self, file: &mut File, journal: &mut Journal) -> Result<()> {
        let Some(earlier) = self.earlier.as_ref().filter(|_| !self.indices.is_empty() || !self.partly.is_empty())
        else {
            return Ok(());
        };
        let mut left: BTreeSet<&str> = self.indices.iter().map(String::as_str).collect();
        let mut runs = Runs::new(&earlier.name, &earlier.path)?;
        // Events come before the record that says they count
        let mut events: Vec<u8> = Vec::new();
        for line in BufReader::new(File::open(&earlier.path)?).split(b'\n') {
            let line = line?;
            if is_event(&line) {
                events.extend(line);
                events.push(b'\n');
                continue;
            }
            let Ok(mut record) = serde_json::from_slice::<Value>(&line) else {
                break;
            };
            let index = record["index"].as_str().unwrap_or_default();
            let is_done = record["type"] == "index_done";
            runs.follow(&record);
            if (is_done || record["type"] == "searched") && (left.contains(index) || self.partly.contains(index)) {
                if is_done {
                    left.remove(index);
                }
                // The search that really read it, if the earlier one didn't either
                let key = if self.partly.contains(index) { "partly_reused" } else { "reused" };
                let old = record["reused"].as_str().or(record["partly_reused"].as_str());
                let search = old.unwrap_or(&earlier.name).to_string();
                // Copying events doesn't make them younger, or they would never expire
                let read = iso(runs.of(&record));
                record.as_object_mut().context("not a record")?.retain(|key, _| !key.ends_with("reused"));
                record[key] = json!(search);
                record["read"] = json!(read);
                events.extend(format!("{record}\n").into_bytes());
                file.write_all(&events).context("could not save results")?;
                journal.add(&record)?;
            }
            events.clear();
        }
        ensure!(left.is_empty(), "the results file of the earlier search changed while it was read");
        Ok(())
    }

    /// Must events without an `@timestamp` be looked for in this index?
    pub fn check_undated(&self, name: &str, journal: &Journal) -> bool {
        let none = self.earlier.as_ref().is_some_and(|earlier| earlier.none_undated);
        !none || !journal.reused.contains_key(&*original_name(name))
    }

    /// How many matching events of each IOC the earlier search didn't have. An index
    /// that changed is searched again in full, so compare each one with itself.
    pub fn new_events(&self, matches: &BTreeMap<String, BTreeMap<usize, u64>>, iocs: usize) -> Option<Vec<u64>> {
        let earlier = self.earlier.as_ref()?;
        let mut new = vec![0; iocs];
        for (index, found) in matches {
            let before = earlier.indices.get(index).map(|past| &past.matches);
            for (ioc, events) in found {
                let before = before.and_then(|before| before.get(ioc)).unwrap_or(&0);
                new[*ioc] += events.saturating_sub(*before);
            }
        }
        Some(new)
    }

    /// For the plan and the report (see API.md). `reused` says which search each index
    /// comes from.
    pub fn record(&self, reused: &BTreeMap<String, String>) -> Value {
        let mut from: BTreeMap<&str, usize> = BTreeMap::new();
        for search in reused.values() {
            *from.entry(search).or_default() += 1;
        }
        let planned = self.indices.iter().filter(|name| !reused.contains_key(*name)).count();
        if let Some(earlier) = self.earlier.as_ref().filter(|_| planned > 0) {
            *from.entry(&earlier.name).or_default() += planned;
        }
        let from: Vec<Value> = from
            .iter()
            .map(|(search, indices)| {
                let made = metrics::created(search).map(|time| iso(time.millis()));
                json!({ "search": search, "created": made, "indices": indices })
            })
            .collect();
        let known = self.earlier.is_some();
        json!({
            "indices": reused.len() + planned, "from": from, "problem": self.problem,
            "owner": self.earlier.as_ref().filter(|earlier| earlier.someone_else)
                .and_then(|earlier| owner_name(earlier.scope.owner.as_deref()?)),
            "earlier_to": self.earlier.as_ref().map(|earlier| iso(earlier.scope.end.millis())),
            "new": known.then_some(self.new), "changed": known.then_some(self.changed),
            "unfinished": known.then_some(self.unfinished), "gone": known.then_some(self.gone)
        })
    }

    pub fn print(&self, name: &str, journal: &Journal) {
        println!("\nCompared with the earlier search {name}");
        if let Some(problem) = &self.problem {
            println!("  Its results can't be used, so everything is searched: {problem}");
            return;
        }
        println!(
            "  {} indices have not changed since, so their results are used again.",
            self.indices.len() + journal.reused.len()
        );
        println!(
            "  To search: {} new, {} changed or not comparable, {} that it did not finish.",
            self.new, self.changed, self.unfinished
        );
        if self.gone > 0 {
            println!(
                "  {} of its indices have no data in this range any more. This search says nothing about them.",
                self.gone
            );
        }
    }
}

/// Nearly all of a file is these, and their type comes last.
pub fn is_event(line: &[u8]) -> bool {
    line.ends_with(b"\"type\":\"event\"}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(id: &str, created: &str) -> Value {
        json!({ "index.uuid": id, "index.creation_date": created })
    }

    fn mounted(snapshot: &str, created: &str) -> Value {
        let mut settings = settings("new", created);
        settings["index.store.snapshot.snapshot_uuid"] = json!(snapshot);
        settings
    }

    fn stats(last: i64, everywhere: i64) -> Value {
        let replica = json!({ "routing": { "primary": false }, "seq_no": { "max_seq_no": 1, "global_checkpoint": 1 } });
        let primary = json!({ "routing": { "primary": true }, "seq_no": { "max_seq_no": last, "global_checkpoint": everywhere } });
        json!({ "shards": { "0": [replica, primary] } })
    }

    fn mark(settings: &Value, last: i64) -> Mark {
        Mark::new(&Version::read(settings, &stats(last, last), 1).unwrap(), "fields", "me")
    }

    #[test]
    fn a_write_or_another_index_is_noticed() {
        let before = mark(&settings("a", "1"), 7);
        let same = |settings: &Value, last: i64, name: &str| mark(settings, last).is_same_data(&before, name, false);
        assert!(same(&settings("a", "1"), 7, "logs"));
        assert!(!same(&settings("a", "1"), 8, "logs"), "an event arrived late");
        assert!(!same(&settings("b", "2"), 7, "logs"), "made again under the same name");
        // ILM moved it to a colder tier
        assert!(same(&mounted("s", "1"), 7, "logs"));
        assert!(!same(&mounted("s", "1"), 8, "logs"), "an event arrived before that");
        // It was copied first, so only names that are never used again will do
        assert!(!same(&mounted("s", "2"), 7, "logs"));
        assert!(same(&mounted("s", "2"), 7, ".ds-logs-2026.01.01-000001"));
        // From cold to frozen
        assert!(mark(&mounted("s", "2"), 7).is_same_data(&mark(&mounted("s", "3"), 7), "logs", false));
    }

    #[test]
    fn whoever_searches_and_the_fields_must_be_the_same() {
        let version = Version::read(&settings("a", "1"), &stats(7, 7), 1).unwrap();
        let before = Mark::new(&version, "fields", "me");
        assert!(!Mark::new(&version, "more fields", "me").is_same_data(&before, "logs", true));
        let other = Mark::new(&version, "fields", "someone else");
        assert!(!other.is_same_data(&before, "logs", false));
        assert!(other.is_same_data(&before, "logs", true), "the server checked their access");
        let mut old = json!(before);
        old.as_object_mut().unwrap().remove("for_anyone");
        assert!(!other.is_same_data(&serde_json::from_value(old).unwrap(), "logs", true));
    }

    #[test]
    fn unclear_answers_give_no_version() {
        let (good, stats) = (settings("a", "1"), stats(7, 7));
        assert!(Version::read(&good, &stats, 1).is_some());
        assert_eq!(Version::read(&good, &stats, 2), None, "a shard did not answer");
        assert_eq!(Version::read(&json!({}), &stats, 1), None);
        assert_eq!(Version::read(&good, &json!({}), 1), None);
        assert_eq!(Version::read(&good, &self::stats(7, 6), 1), None, "not all copies have it yet");
    }
}
