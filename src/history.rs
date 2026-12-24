//! Who already searched for an IOC, over what, and what was missed.
//!
//! This is an index of the results files, in the database. The files stay the only
//! truth: when the server starts, `catch_up` reads every file that is new or has
//! changed, so the tables can be emptied at any time. What a file doesn't confirm is
//! never claimed here.
//!
//! An earlier search counts only for the data, fields, filters and dates it covered.
//! Nothing here says that an IOC needs no search: whoever searched may have been able
//! to read less, and events may have arrived since.

use crate::api::{self, State};
use crate::auth::{Analyst, Data};
use crate::columns::{self, Columns, Conditions, PageEnd, Seen};
use crate::expiry::{self, Run};
use crate::fields::{Class, Rules};
use crate::ioc::{Group, Ioc, Kind, refang};
use crate::journal::{OnlyFor, Scope, iso, note_like, only_for};
use crate::links::Links;
use crate::metrics;
use crate::request::Slice;
use crate::reuse::{SEARCHES_LIKE, missed_by};
use crate::search::{NOT_CHOSEN, Why, original_name};
use crate::store::Store;
use crate::time::Time;
use anyhow::{Context, Result};
use ipnet::IpNet;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, params_from_iter};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;
use std::time::SystemTime;

/// Files read at once while catching up
const CHUNK: usize = 256;
/// Earlier searches looked at for each IOC. More than this are "1,000 or more".
const MOST: usize = 1_000;

/// For `store::STEPS`. The tables start empty, and `catch_up` fills them.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "-- The data that searches touched. Many searches share one list.
         CREATE TABLE past_sources (number INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, names TEXT NOT NULL) STRICT;
         -- 'size' and 'modified' are of the file when it was read, and 'asked' is a
         -- hash of its first line. Times are in milliseconds since 1970.
         CREATE TABLE past_search
         (number INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
          size INTEGER NOT NULL, modified INTEGER NOT NULL, asked BLOB NOT NULL,
          created INTEGER NOT NULL, owner TEXT, target TEXT NOT NULL,
          start INTEGER NOT NULL, end INTEGER NOT NULL,
          filters TEXT NOT NULL, fields TEXT NOT NULL, search_message INTEGER NOT NULL,
          state TEXT NOT NULL, message TEXT, coverage TEXT, no_data_before TEXT,
          ioc_count INTEGER NOT NULL, matches INTEGER,
          groups TEXT NOT NULL, work TEXT NOT NULL,
          sources INTEGER REFERENCES past_sources) STRICT;
         CREATE TABLE past_value
         (number INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, UNIQUE (kind, value)) STRICT;
         -- One line for each IOC of each search. 'part' is its place in 'groups'.
         -- 'looked' is 1 if some data was searched for it.
         CREATE TABLE past_ioc
         (value INTEGER NOT NULL, created INTEGER NOT NULL, search INTEGER NOT NULL,
          part INTEGER NOT NULL, comment TEXT, looked INTEGER NOT NULL, result TEXT, coverage TEXT,
          events INTEGER, first_match TEXT, last_match TEXT, reasons TEXT,
          PRIMARY KEY (value, created, search)) STRICT, WITHOUT ROWID;
         CREATE INDEX past_comment ON past_ioc (comment) WHERE comment IS NOT NULL;",
    )?;
    Ok(())
}

/// For `store::STEPS`: what the list of searches and the metrics need. Every file is
/// read again, to fill the new columns.
pub fn add_lists(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "-- 'checked' is as in metrics.rs. In 'past_search' it is a count.
         ALTER TABLE past_ioc ADD COLUMN checked INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE past_search ADD COLUMN checked INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE past_search ADD COLUMN matching_events INTEGER NOT NULL DEFAULT 0;
         UPDATE past_search SET modified = -1;
         CREATE INDEX past_newest ON past_search (created, number);
         CREATE INDEX past_by_search ON past_ioc (search);
         CREATE INDEX past_match ON past_ioc (search) WHERE result = 'match';",
    )?;
    Ok(())
}

/// For `store::STEPS`: `past_sources` holds an `auth::Data` instead of a list of names.
/// Every file is read again.
pub fn add_unconfirmed(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch("UPDATE past_search SET modified = -1, sources = NULL; DELETE FROM past_sources;")?;
    Ok(())
}

/// For `store::STEPS`: read every file again, because lauger makes something else of them now.
pub fn read_again(db: &Transaction, _: &Path) -> Result<()> {
    db.execute("UPDATE past_search SET modified = -1", [])?;
    Ok(())
}

/// For `store::STEPS`: what the lists need to tell searches without a name apart, and to
/// say what the analyst left out. Every file is read again.
pub fn add_left_out(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "ALTER TABLE past_search ADD COLUMN first_ioc TEXT;
         -- As in the report: tiers, as JSON, if nothing else is missing
         ALTER TABLE past_search ADD COLUMN left_out TEXT;
         ALTER TABLE past_ioc ADD COLUMN left_out TEXT;
         UPDATE past_search SET modified = -1;",
    )?;
    Ok(())
}

// Reading a results file

/// What became of one index, for one group of IOCs
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Status {
    Searched,
    /// It has no fields for these IOCs, or lacks one that a filter needs
    Unmapped,
    /// Some of it was searched, but not all
    Partial,
    Missed,
    /// It is not in scope for them: a template for another type of IOC chose it
    Outside,
}

/// An index in scope, by original name
#[derive(Debug, PartialEq)]
pub struct Looked {
    /// The time it covers. Older files don't say.
    pub slice: Option<Slice>,
    /// Whether that starts and ends with an event. If the index could not be looked
    /// up, it is the whole range of the search.
    pub exact: bool,
    /// For each of the groups asked for
    pub groups: Vec<Status>,
    /// IOC types with values or fields in this index that no search can find
    pub not_searchable: BTreeSet<Kind>,
    /// The types of IOC that it is in scope for. None if all are.
    pub only: Option<BTreeSet<Class>>,
}

/// The groups of IOCs in a search, in a fixed order
pub fn groups(scope: &Scope) -> Vec<Group> {
    let groups: BTreeSet<&Group> = scope.iocs.iter().map(|ioc| &ioc.group).collect();
    groups.into_iter().cloned().collect()
}

/// What a results file confirms about each index. None if the file doesn't say which
/// indices were in scope. `finished` says whether it ends with a report: before
/// that, whatever is not done was missed.
pub fn indices(file: impl BufRead, groups: &[Group], finished: bool) -> Result<Option<BTreeMap<String, Looked>>> {
    let mut slices: BTreeMap<String, (Slice, bool)> = BTreeMap::new();
    let mut done: HashMap<String, Vec<Group>> = HashMap::new();
    let mut gaps: HashMap<String, BTreeSet<Kind>> = HashMap::new();
    let mut not_searchable: HashMap<String, BTreeSet<Kind>> = HashMap::new();
    let mut unmapped: HashMap<String, Vec<Group>> = HashMap::new();
    let mut begun: HashMap<String, BTreeSet<Group>> = HashMap::new();
    let mut limited: BTreeSet<String> = BTreeSet::new();
    let mut only = OnlyFor::new();
    let mut planned = false;
    let mut like = None;
    for line in file.split(b'\n') {
        let line = line?;
        // Nearly all of a file is these, and their type comes last
        if line.ends_with(b"\"type\":\"event\"}") {
            continue;
        }
        let Ok(record) = serde_json::from_slice::<Value>(&line) else {
            break; // cut short by a crash
        };
        let index = || original_name(record["index"].as_str().unwrap_or_default()).to_string();
        let named = |field: &str| -> Option<Vec<Group>> {
            record[field].as_array()?.iter().map(|name| Group::from_name(name.as_str()?)).collect()
        };
        note_like(&mut like, &record);
        match record["type"].as_str() {
            Some("plan") => {
                planned = true;
                let names = record["limited"].as_array().into_iter().flatten();
                limited.extend(names.filter_map(|name| name.as_str().map(String::from)));
                for index in record["indices"].as_array().context("no indices")? {
                    let time = |field: &str| Some(Time::parse(index[field].as_str()?).ok()?.millis());
                    let slice = Slice { from: time("from").context("no start")?, to: time("to").context("no end")? };
                    let name = index["index"].as_str().context("no index")?;
                    if let Some(classes) = only_for(index)? {
                        only.insert(name.into(), classes);
                    }
                    // A later plan can know of events that came after it was searched
                    if !done.contains_key(name) {
                        slices.insert(name.into(), (slice, !index["events"].is_null()));
                    }
                }
            }
            Some("index_done") => drop(done.insert(index(), named("unmapped").context("no IOC types")?)),
            Some("searched") => begun.entry(index()).or_default().extend(named("ioc_types").context("no IOC types")?),
            Some("not_searched") => {
                let kinds = record["ioc_types"].as_array().context("no IOC types")?.iter();
                let kinds: Option<Vec<Kind>> = kinds.map(|name| Some(Group::from_name(name.as_str()?)?.kind)).collect();
                let kinds = kinds.context("unknown IOC type")?;
                if record["reason"] == Why::NotSearchable.name() {
                    not_searchable.entry(index()).or_default().extend(&kinds);
                }
                gaps.entry(index()).or_default().extend(kinds);
            }
            Some("unmapped") => drop(unmapped.insert(index(), named("ioc_types").context("no IOC types")?)),
            _ => {}
        }
    }
    if !planned && !finished {
        return Ok(None);
    }
    let names: BTreeSet<&String> = slices.keys().chain(done.keys()).chain(gaps.keys()).collect();
    let missed = missed_by(like.unwrap_or(SEARCHES_LIKE));
    let mut all = BTreeMap::new();
    for name in names {
        let status = |group: &Group| match (done.get(name), gaps.get(name)) {
            (Some(absent), _) if absent.contains(group) => Status::Unmapped,
            (Some(_), _) => Status::Searched,
            (None, Some(kinds)) if finished && !kinds.contains(&group.kind) => {
                if unmapped.get(name).is_some_and(|absent| absent.contains(group)) {
                    Status::Unmapped
                } else {
                    Status::Searched
                }
            }
            _ if begun.get(name).is_some_and(|groups| groups.contains(group)) => Status::Partial,
            _ => Status::Missed,
        };
        let is_outside =
            |group: &Group| only.get(name).is_some_and(|classes| !classes.contains(&Class::of(group.kind)));
        // Whoever searched it could not see everything in it
        let status = |group: &Group| match status(group) {
            _ if is_outside(group) => Status::Outside,
            Status::Searched if limited.contains(name) => Status::Partial,
            Status::Unmapped if limited.contains(name) => Status::Missed,
            status => status,
        };
        // An earlier run planned it, but its events were gone by the last one
        if finished && !done.contains_key(name) && !gaps.contains_key(name) {
            continue;
        }
        all.insert(
            name.clone(),
            Looked {
                slice: slices.get(name).map(|(slice, _)| *slice),
                exact: slices.get(name).is_some_and(|(_, exact)| *exact),
                groups: groups
                    .iter()
                    .map(|group| match status(group) {
                        // An older lauger looked for these in fewer ways
                        Status::Searched if missed.contains(&group.kind) => Status::Partial,
                        status => status,
                    })
                    .collect(),
                not_searchable: not_searchable.remove(name).filter(|_| !done.contains_key(name)).unwrap_or_default(),
                only: only.get(name).cloned(),
            },
        );
    }
    Ok(Some(all))
}

/// How many indices, by what became of them
#[derive(Debug, Default, Clone, PartialEq)]
struct Tally {
    searched: u64,
    partial: u64,
    unmapped: u64,
    missed: u64,
}

/// A results file, as the index keeps it
struct Past {
    size: i64,
    modified: i64,
    asked: Vec<u8>,
    scope: Scope,
    state: State,
    message: Option<String>,
    report: Value,
    groups: Vec<Group>,
    /// For each group. None if the file doesn't say.
    tallies: Option<Vec<Tally>>,
    /// When its events were read. None if the file is damaged.
    runs: Option<Vec<Run>>,
}

fn stat(path: &Path) -> Result<(i64, i64)> {
    let file = path.metadata()?;
    let modified = file.modified()?.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    Ok((file.len() as i64, modified.as_nanos() as i64))
}

fn read(id: &str, path: &Path) -> Result<Past> {
    // If it changes while being read, this no longer fits and it is read again
    let (size, modified) = stat(path)?;
    let mut line = Vec::new();
    BufReader::new(File::open(path)?).read_until(b'\n', &mut line)?;
    let (scope, state, message, report) = api::read_end(path)?;
    let groups = groups(&scope);
    let finished = matches!(state, State::Partial | State::Complete);
    let indices = indices(BufReader::new(File::open(path)?), &groups, finished)?;
    let tallies = indices.map(|indices| {
        let mut tallies = vec![Tally::default(); groups.len()];
        for looked in indices.values() {
            for (tally, status) in tallies.iter_mut().zip(&looked.groups) {
                match status {
                    Status::Searched => tally.searched += 1,
                    Status::Partial => tally.partial += 1,
                    Status::Unmapped => tally.unmapped += 1,
                    Status::Missed => tally.missed += 1,
                    Status::Outside => {}
                }
            }
        }
        tallies
    });
    let runs = expiry::runs(id, path);
    if let Err(error) = &runs {
        eprintln!("Events in {id}.ndjson can't expire: {error:#}");
    }
    let (asked, runs) = (Sha256::digest(&line).to_vec(), runs.ok());
    Ok(Past { size, modified, asked, scope, state, message, report, groups, tallies, runs })
}

// Keeping the index up to date

/// Read a search's file into the index, again if it is there already. If the file
/// can't be read, nothing is claimed about it.
pub fn save(store: &Store, id: &str, path: &Path) -> Result<()> {
    match read(id, path) {
        Ok(past) => save_read(store, id, path, &past),
        Err(error) => {
            eprintln!("Ignoring {id}.ndjson: {error:#}");
            forget(store, &HashSet::from([id]))
        }
    }
}

fn save_read(store: &Store, id: &str, path: &Path, past: &Past) -> Result<()> {
    store.write(|db| {
        // Its owner can have deleted it since it was read. That takes the file away in a
        // `write` of its own, so here it is either still there or gone for good.
        if path.exists() { insert(db, id, past) } else { forget_in(db, &HashSet::from([id])) }
    })
}

fn insert(db: &Transaction, id: &str, past: &Past) -> Result<()> {
    let Past { scope, report, .. } = past;
    let data = Data::of(report);
    let sources = if data.names.is_empty() { None } else { Some(sources_number(db, &serde_json::to_string(&data)?)?) };
    let created = metrics::created(id).map_or(0, Time::millis);
    let before: Option<(i64, Vec<u8>)> = db
        .prepare_cached("SELECT number, asked FROM past_search WHERE id = ?1")?
        .query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    if let Some((number, asked)) = &before
        && *asked != past.asked
    {
        // Somebody replaced the file. lauger never changes what was asked for.
        db.execute("DELETE FROM past_ioc WHERE search = ?1", [number])?;
    }
    let results = report["results"].as_array().filter(|results| results.len() == scope.iocs.len());
    let matches = results.map(|results| results.iter().filter(|result| result["result"] == "match").count() as i64);
    let checked = if results.is_some() { metrics::checked(report) } else { Vec::new() };
    let matched = results.into_iter().flatten().filter(|result| result["result"] == "match");
    let events: i64 = matched.filter_map(|result| result["events"].as_i64()).sum();
    let groups: Vec<Value> = past
        .groups
        .iter()
        .enumerate()
        .map(|(i, group)| {
            let indices = past.tallies.as_ref().map(|tallies| {
                let Tally { searched, partial, unmapped, missed } = tallies[i];
                json!({
                    "total": searched + partial + unmapped + missed, "searched": searched, "partial": partial,
                    "unmapped": unmapped, "not_searched": missed
                })
            });
            json!({ "fields": group.fields, "automatic_fields": group.is_automatic(), "indices": indices })
        })
        .collect();
    let number: i64 = db
        .prepare_cached(
            "INSERT INTO past_search (id, size, modified, asked, created, owner, target, start, end, filters, fields,
              search_message, state, message, coverage, no_data_before, ioc_count, matches, groups, work, sources,
              checked, matching_events, runs, first_ioc, left_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21,
              ?22, ?23, ?24, ?25, ?26)
             ON CONFLICT (id) DO UPDATE SET size = excluded.size, modified = excluded.modified, asked = excluded.asked,
              owner = excluded.owner, target = excluded.target, start = excluded.start, end = excluded.end,
              filters = excluded.filters, fields = excluded.fields, search_message = excluded.search_message,
              state = excluded.state, message = excluded.message, coverage = excluded.coverage,
              no_data_before = excluded.no_data_before, ioc_count = excluded.ioc_count, matches = excluded.matches,
              groups = excluded.groups, work = excluded.work, sources = excluded.sources,
              checked = excluded.checked, matching_events = excluded.matching_events, runs = excluded.runs,
              first_ioc = excluded.first_ioc, left_out = excluded.left_out
             RETURNING number",
        )?
        .query_row(
            params![
                id,
                past.size,
                past.modified,
                past.asked,
                created,
                scope.owner,
                scope.target,
                scope.start.millis(),
                scope.end.millis(),
                serde_json::to_string(&scope.filters)?,
                serde_json::to_string(&scope.rules)?,
                scope.search_message,
                past.state.name(),
                past.message,
                report["coverage"].as_str(),
                report["no_data_before"].as_str(),
                scope.iocs.len() as i64,
                matches,
                serde_json::to_string(&groups)?,
                report["work"].to_string(),
                sources,
                checked.iter().filter(|checked| **checked).count() as i64,
                events,
                past.runs.as_ref().map(serde_json::to_string).transpose()?,
                scope.iocs.first().map(|ioc| &ioc.value),
                report.get("left_out").map(Value::to_string)
            ],
            |row| row.get(0),
        )?;

    let mut add = db.prepare_cached(
        "INSERT OR REPLACE INTO past_ioc
         (value, created, search, part, comment, looked, result, coverage, events, first_match, last_match, reasons,
          checked, left_out)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;
    for (i, ioc) in scope.iocs.iter().enumerate() {
        let part = past.groups.binary_search(&ioc.group).ok().context("an IOC without a group")?;
        let result = results.map(|results| &results[i]);
        let is = |field: &str, wanted: &str| result.is_some_and(|result| result[field] == wanted);
        // Whatever isn't clear is partial
        let name = if is("result", "match") {
            "match"
        } else if is("result", "no match") {
            "no match"
        } else {
            "partial"
        };
        let looked = match &past.tallies {
            Some(tallies) => tallies[part].searched + tallies[part].partial > 0,
            None => report["progress"]["done"].as_u64().is_some_and(|done| done > 0),
        };
        let text = |field: &str| result.and_then(|result| result[field].as_str());
        add.execute(params![
            value_number(db, ioc)?,
            created,
            number,
            part as i64,
            Some(&ioc.comment).filter(|comment| !comment.is_empty()),
            // This never depends on a match, because everyone sees it
            result.is_some() && looked,
            result.map(|_| name),
            result.map(|_| if is("coverage", "complete") { "complete" } else { "partial" }),
            result.and_then(|result| result["events"].as_i64()),
            text("first_match"),
            text("last_match"),
            result.and_then(|result| result.get("reasons")).map(Value::to_string),
            checked.get(i).is_some_and(|checked| *checked),
            result.and_then(|result| result.get("left_out")).map(Value::to_string)
        ])?;
    }
    Ok(())
}

fn sources_number(db: &Connection, data: &str) -> rusqlite::Result<i64> {
    let hash = Sha256::digest(data).to_vec();
    db.prepare_cached("INSERT OR IGNORE INTO past_sources (hash, names) VALUES (?1, ?2)")?.execute((&hash, data))?;
    db.prepare_cached("SELECT number FROM past_sources WHERE hash = ?1")?.query_row([hash], |row| row.get(0))
}

fn value_number(db: &Connection, ioc: &Ioc) -> rusqlite::Result<i64> {
    let key = (ioc.group.kind.name(), &ioc.value);
    if let Some(number) = find_value(db, key.0, key.1)? {
        return Ok(number);
    }
    db.prepare_cached("INSERT INTO past_value (kind, value) VALUES (?1, ?2)")?.execute(key)?;
    Ok(db.last_insert_rowid())
}

fn find_value(db: &Connection, kind: &str, value: &str) -> rusqlite::Result<Option<i64>> {
    db.prepare_cached("SELECT number FROM past_value WHERE kind = ?1 AND value = ?2")?
        .query_row((kind, value), |row| row.get(0))
        .optional()
}

/// Make the index fit these results files, by id: read what is new or has changed, and
/// forget what is gone or damaged.
pub fn catch_up(store: &Store, dir: &Path, ids: &[String]) -> Result<()> {
    let known: HashMap<String, (i64, i64)> = store.read(|db| {
        db.prepare("SELECT id, size, modified FROM past_search")?
            .query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?
            .collect::<rusqlite::Result<_>>()
    })?;
    let path = |id: &str| dir.join(format!("{id}.ndjson"));
    let mut gone: HashSet<&str> = known.keys().map(String::as_str).collect();
    let mut wanted = Vec::new();
    for id in ids {
        gone.remove(id.as_str());
        if known.get(id) != stat(&path(id)).ok().as_ref() || !known.contains_key(id) {
            wanted.push(id.as_str());
        }
    }
    if wanted.len() > CHUNK {
        println!("Reading {} saved searches. This happens once.", wanted.len());
    }
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    for ids in wanted.chunks(CHUNK) {
        let read: Vec<(&str, Result<Past>)> = std::thread::scope(|scope| {
            let some = ids.chunks(ids.len().div_ceil(threads));
            let parts: Vec<_> = some
                .map(|ids| scope.spawn(move || ids.iter().map(|id| (*id, read(id, &path(id)))).collect::<Vec<_>>()))
                .collect();
            parts.into_iter().flat_map(|part| part.join().expect("reading a file panicked")).collect()
        });
        store.write(|db| {
            for (id, past) in &read {
                match past {
                    Ok(past) => insert(db, id, past)?,
                    Err(error) => {
                        eprintln!("Ignoring {id}.ndjson: {error:#}");
                        gone.insert(id);
                    }
                }
            }
            anyhow::Ok(())
        })?;
    }
    forget(store, &gone)
}

/// Take searches out of the index, because their files are gone.
pub fn forget(store: &Store, gone: &HashSet<&str>) -> Result<()> {
    if gone.is_empty() {
        return Ok(());
    }
    store.write(|db| {
        forget_in(db, gone)?;
        // A file that was replaced can leave some behind too
        db.execute_batch(
            "DELETE FROM past_value WHERE NOT EXISTS (SELECT 1 FROM past_ioc WHERE past_ioc.value = past_value.number);
             DELETE FROM past_sources WHERE number NOT IN (SELECT sources FROM past_search WHERE sources IS NOT NULL)",
        )?;
        Ok(())
    })
}

/// The same, as part of a larger change. It looks only at what these searches had, because
/// everyone waits for it.
pub fn forget_in(db: &Transaction, gone: &HashSet<&str>) -> Result<()> {
    db.execute_batch("CREATE TEMP TABLE gone (number INTEGER PRIMARY KEY)")?;
    for id in gone {
        db.execute("INSERT INTO gone SELECT number FROM past_search WHERE id = ?1", [id])?;
    }
    db.execute_batch(
        "CREATE TEMP TABLE gone_value AS
          SELECT DISTINCT value FROM past_ioc WHERE search IN (SELECT number FROM gone);
         CREATE TEMP TABLE gone_sources AS
          SELECT DISTINCT sources FROM past_search WHERE number IN (SELECT number FROM gone) AND sources IS NOT NULL;
         DELETE FROM past_ioc WHERE search IN (SELECT number FROM gone);
         DELETE FROM past_search WHERE number IN (SELECT number FROM gone);
         DELETE FROM past_value WHERE number IN (SELECT value FROM gone_value)
          AND NOT EXISTS (SELECT 1 FROM past_ioc WHERE past_ioc.value = past_value.number);
         DELETE FROM past_sources WHERE number IN (SELECT sources FROM gone_sources)
          AND number NOT IN (SELECT sources FROM past_search WHERE sources IS NOT NULL);
         DROP TABLE gone; DROP TABLE gone_value; DROP TABLE gone_sources",
    )?;
    Ok(())
}

// Looking up IOCs

/// How an IOC that was searched for relates to the one asked about. If a search has
/// several of these, the first says the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Relation {
    Same,
    /// It includes this one, such as a range that holds this IP. Its matches can be
    /// of something else.
    Wider,
    /// It is only a part of this one: the exact domain, without subdomains
    Narrower,
}

impl Relation {
    fn name(self) -> &'static str {
        match self {
            Relation::Same => "same",
            Relation::Wider => "wider",
            Relation::Narrower => "narrower",
        }
    }
}

/// An IOC as `POST /api/iocs` writes it
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    pub ioc: String,
    pub ioc_type: String,
}

fn ranges(db: &Connection) -> rusqlite::Result<Vec<(String, IpNet)>> {
    let all: Vec<String> = db
        .prepare("SELECT value FROM past_value WHERE kind = 'cidr'")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(all.into_iter().filter_map(|text| text.parse().ok().map(|range| (text, range))).collect())
}

/// This IOC, and the others that say something about it
fn related(wanted: &Wanted, ranges: &[(String, IpNet)]) -> Vec<(Kind, String, Relation)> {
    let Some(kind) = Kind::from_name(&wanted.ioc_type) else {
        return Vec::new();
    };
    let value = &wanted.ioc;
    let mut all = vec![(kind, value.clone(), Relation::Same)];
    match kind {
        Kind::Ip | Kind::Cidr => {
            let holds = |range: &IpNet| match kind {
                Kind::Ip => value.parse::<IpAddr>().is_ok_and(|ip| range.contains(&ip)),
                _ => value.parse::<IpNet>().is_ok_and(|other| range.contains(&other)),
            };
            let wider = ranges.iter().filter(|(text, range)| text != value && holds(range));
            all.extend(wider.map(|(text, _)| (Kind::Cidr, text.clone(), Relation::Wider)));
        }
        Kind::Domain | Kind::Subdomains => {
            let mut name = value.trim_start_matches("*.");
            all.push(match kind {
                Kind::Domain => (Kind::Subdomains, format!("*.{name}"), Relation::Wider),
                _ => (Kind::Domain, name.into(), Relation::Narrower),
            });
            while let Some((_, parent)) = name.split_once('.')
                && parent.contains('.')
            {
                all.push((Kind::Subdomains, format!("*.{parent}"), Relation::Wider));
                name = parent;
            }
        }
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 | Kind::Email | Kind::Filename => {}
    }
    all
}

/// The place of one line in `past_ioc`
type Place = (i64, i64, i64); // created, search, value

/// Newest first, with each search only once
fn sort<T>(lines: &mut Vec<T>, key: impl Fn(&T) -> (Place, Relation)) {
    lines.sort_by_key(|line| {
        let ((created, search, _), relation) = key(line);
        (Reverse((created, search)), relation)
    });
    lines.dedup_by_key(|line| key(line).0.1);
}

struct Line {
    place: Place,
    relation: Relation,
    matched: bool,
    owner: Option<String>,
    sources: Option<i64>,
}

/// Earlier searches of one IOC, before it is known which the analyst can read
struct Earlier {
    wanted: Wanted,
    /// Newest first
    lines: Vec<Line>,
    /// Running now
    running: Vec<(Place, Relation)>,
}

/// Earlier searches of many IOCs
pub struct Found {
    all: Vec<Earlier>,
    sources: Sources,
}

/// Lists of data by number. Whether an analyst can read a search depends on these.
#[derive(Default)]
pub struct Sources(HashMap<i64, Data>);

impl Sources {
    pub fn read(db: &Connection, numbers: impl IntoIterator<Item = i64>) -> Result<Self> {
        let mut all = HashMap::new();
        let mut find = db.prepare_cached("SELECT names FROM past_sources WHERE number = ?1")?;
        for number in numbers.into_iter().collect::<BTreeSet<_>>() {
            let names: String = find.query_row([number], |row| row.get(0))?;
            all.insert(number, serde_json::from_str(&names)?);
        }
        Ok(Self(all))
    }

    /// For `Analyst::learn`
    pub fn names(&self) -> BTreeSet<String> {
        self.0.values().flat_map(|data| &data.names).cloned().collect()
    }

    /// The same rule as for the search itself
    pub fn can_read(&self, analyst: &Analyst, owner: &Option<String>, sources: Option<i64>) -> bool {
        let data = sources.and_then(|number| self.0.get(&number));
        analyst.can_read(owner, data.unwrap_or(&Data::default()))
    }
}

/// States of the searches that are in memory, by id. They are newer than the index.
pub type Live = BTreeMap<String, State>;

/// The searches whose results are in a reply, and their owners. This must be in the
/// audit log before the reply is sent.
pub type Shown = BTreeMap<String, Option<String>>;

/// Look up who searched these. Then `Analyst::learn` the names of the data, and call
/// `Found::record`.
pub fn find(store: &Store, wanted: Vec<Wanted>, live: &Live, analyst: &Analyst) -> Result<Found> {
    store.read(|db| {
        let ranges = ranges(db)?;
        let mut running = Vec::new();
        for (id, _) in live.iter().filter(|(_, state)| state.is_active()) {
            let mut find = db.prepare_cached("SELECT created, number FROM past_search WHERE id = ?1")?;
            running.extend(find.query_row([id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?);
        }
        let mut newest = db.prepare_cached(
            "SELECT created, search, result = 'match' FROM past_ioc
             WHERE value = ?1 AND looked = 1 ORDER BY created DESC, search DESC LIMIT ?2",
        )?;
        let mut holds =
            db.prepare_cached("SELECT 1 FROM past_ioc WHERE value = ?1 AND created = ?2 AND search = ?3")?;
        let mut whose = db.prepare_cached("SELECT owner, sources FROM past_search WHERE number = ?1")?;
        let mut searches: HashMap<i64, (Option<String>, Option<i64>)> = HashMap::new();
        let mut all = Vec::new();
        for wanted in wanted {
            let mut earlier = Earlier { lines: Vec::new(), running: Vec::new(), wanted };
            for (kind, value, relation) in related(&earlier.wanted, &ranges) {
                let Some(value) = find_value(db, kind.name(), &value)? else {
                    continue;
                };
                for &(created, search) in &running {
                    if holds.exists((value, created, search))? {
                        earlier.running.push(((created, search, value), relation));
                    }
                }
                let rows = newest.query_map((value, MOST as i64), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
                for row in rows {
                    let (created, search, matched) = row?;
                    let (owner, sources) = match searches.get(&search) {
                        Some(known) => known.clone(),
                        None => {
                            let known = whose.query_row([search], |row| Ok((row.get(0)?, row.get(1)?)))?;
                            searches.insert(search, known);
                            searches[&search].clone()
                        }
                    };
                    earlier.lines.push(Line { place: (created, search, value), relation, matched, owner, sources });
                }
            }
            if earlier.lines.is_empty() && earlier.running.is_empty() {
                continue;
            }
            sort(&mut earlier.lines, |line| (line.place, line.relation));
            sort(&mut earlier.running, |line| *line);
            all.push(earlier);
        }
        let unsure = searches.values().filter(|(whose, _)| analyst.needs_check(whose));
        Ok(Found { sources: Sources::read(db, unsure.filter_map(|(_, sources)| *sources))?, all })
    })
}

impl Found {
    pub fn sources(&self) -> &Sources {
        &self.sources
    }

    /// The reply of `POST /api/history` (see API.md)
    pub fn record(&self, store: &Store, analyst: &Analyst, live: &Live) -> Result<(Value, Shown)> {
        let shown = RefCell::default();
        let reply = store.read(|db| {
            let mut all = Vec::new();
            for Earlier { wanted, lines, running } in &self.all {
                // None if it was deleted since `find`
                let full = |place: Place, relation| {
                    let line = read_line(db, place, relation)?;
                    line.map(|line| line.record(&self.sources, analyst, live, &mut shown.borrow_mut())).transpose()
                };
                let can_read = |line: &&Line| self.sources.can_read(analyst, &line.owner, line.sources);
                let (same, related): (Vec<_>, Vec<_>) = lines.iter().partition(|line| line.relation == Relation::Same);
                // Of the same IOC if there are any
                let first = |wanted: &dyn Fn(&&Line) -> bool| {
                    let mut all = same.iter().chain(&related).copied().filter(wanted);
                    all.find_map(|line| full(line.place, line.relation).transpose()).transpose()
                };
                all.push(json!({
                    "ioc": wanted.ioc, "ioc_type": wanted.ioc_type,
                    "searches": same.len(), "related_searches": related.len(),
                    "running": running.first().map(|(place, relation)| full(*place, *relation)).transpose()?.flatten(),
                    "latest": first(&|_| true)?,
                    "latest_match": first(&|line| line.matched && can_read(line))?,
                    "hidden_results": lines.iter().any(|line| !can_read(&line))
                }));
            }
            anyhow::Ok(json!({ "iocs": all }))
        })?;
        Ok((reply, shown.into_inner()))
    }
}

/// An earlier search of one IOC, with all there is to say about it
struct Full {
    id: String,
    created: i64,
    owner: Option<String>,
    sources: Option<i64>,
    state: String,
    /// What everyone may know
    open: Value,
    /// What was found, and what depends on it. `coverage` replaces the open one.
    results: Value,
}

/// None if the search is gone
fn read_line(db: &Connection, (created, search, value): Place, relation: Relation) -> Result<Option<Full>> {
    let parse = |row: &Row, name: &str| -> rusqlite::Result<Value> {
        let text: Option<String> = row.get(name)?;
        Ok(text.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default())
    };
    let mut find = db.prepare_cached(
        "SELECT v.kind, v.value AS ioc, p.part, p.comment, p.looked, p.result, p.coverage, p.events, p.first_match,
          p.last_match, p.reasons, p.left_out, s.id, s.owner, s.target, s.start, s.end, s.filters, s.fields, s.search_message,
          s.state, s.coverage AS whole_coverage, s.left_out AS whole_left_out, s.work, s.no_data_before, s.groups, s.sources, s.first_ioc,
          (SELECT name FROM search_name WHERE search = s.id) AS name
         FROM past_ioc p JOIN past_search s ON s.number = p.search JOIN past_value v ON v.number = p.value
         WHERE p.value = ?1 AND p.created = ?2 AND p.search = ?3",
    )?;
    let line = find.query_row((value, created, search), |row| {
        let text = |name: &str| row.get::<_, Option<String>>(name);
        let group = parse(row, "groups")?[row.get::<_, i64>("part")? as usize].take();
        let (result, coverage) = (text("result")?, text("coverage")?);
        // Without data for this type of IOC, it was not searched in any tier
        let not_chosen = parse(row, "reasons")? == json!([NOT_CHOSEN]);
        let tiers = if not_chosen { BTreeSet::new() } else { tiers_of(&json_in(text("work")?)) };
        Ok(Full {
            id: row.get("id")?,
            created,
            owner: row.get("owner")?,
            sources: row.get("sources")?,
            state: row.get("state")?,
            open: json!({
                "ioc": text("ioc")?, "ioc_type": text("kind")?, "relation": relation.name(), "comment": text("comment")?.unwrap_or_default(),
                "name": text("name")?, "first_ioc": text("first_ioc")?,
                "target": text("target")?, "from": iso(row.get("start")?), "to": iso(row.get("end")?),
                "filters": parse(row, "filters")?, "fields": all_types(row)?,
                "ioc_fields": group["fields"], "automatic_fields": group["automatic_fields"],
                "search_message": row.get::<_, bool>("search_message")?,
                "searched": row.get::<_, bool>("looked")?, "indices": group["indices"], "coverage": text("whole_coverage")?,
                "search_left_out": json_in(text("whole_left_out")?), "tiers": tiers
            }),
            results: json!({
                "events_minimum": result.as_deref() == Some("match") && coverage.as_deref() != Some("complete"),
                "result": result, "coverage": coverage, "events": row.get::<_, Option<i64>>("events")?,
                "first_match": text("first_match")?, "last_match": text("last_match")?,
                "reasons": parse(row, "reasons")?, "left_out": parse(row, "left_out")?, "no_data_before": text("no_data_before")?
            }),
        })
    });
    Ok(line.optional()?)
}

impl Full {
    fn record(self, sources: &Sources, analyst: &Analyst, live: &Live, shown: &mut Shown) -> Result<Value> {
        let can_read = sources.can_read(analyst, &self.owner, self.sources);
        if can_read && !self.results["result"].is_null() {
            shown.insert(self.id.clone(), self.owner.clone());
        }
        let mut record = self.open;
        record["id"] = json!(self.id);
        record["created"] = json!((self.created > 0).then(|| iso(self.created)));
        record["state"] = json!(live.get(&self.id).map_or(self.state.as_str(), |state| state.name()));
        record["owner"] = json!(self.owner.as_deref().and_then(api::owner_name));
        record["yours"] = json!(analyst.owns(&self.owner));
        record["can_read"] = json!(can_read);
        let results = self.results.as_object().context("no results")?.clone();
        for (name, value) in results {
            if can_read {
                record[name] = value;
            } else if name != "coverage" {
                record[name] = Value::Null;
            }
        }
        Ok(record)
    }
}

/// One page of all the searches of an IOC, newest first
pub struct Page {
    lines: Vec<Full>,
    sources: Sources,
    next: Option<String>,
}

/// Where a page ended: when the last search on it was made, and its number
pub type Before = (i64, i64);

/// `before` is the `next` of the page before.
pub fn page(store: &Store, wanted: &Wanted, before: Option<Before>, limit: usize, analyst: &Analyst) -> Result<Page> {
    store.read(|db| {
        let before = before.unwrap_or((i64::MAX, i64::MAX));
        let mut places = Vec::new();
        for (kind, value, relation) in related(wanted, &ranges(db)?) {
            let Some(value) = find_value(db, kind.name(), &value)? else {
                continue;
            };
            let mut find = db.prepare_cached(
                "SELECT created, search, value FROM past_ioc WHERE value = ?1 AND (created, search) < (?2, ?3)
                 ORDER BY created DESC, search DESC LIMIT ?4",
            )?;
            let rows = find.query_map((value, before.0, before.1, limit as i64 + 1), |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            for row in rows {
                places.push((row?, relation));
            }
        }
        sort(&mut places, |place| *place);
        let more = places.len() > limit;
        places.truncate(limit);
        let next = places.last().filter(|_| more).map(|((created, search, _), _)| format!("{created}.{search}"));
        let lines = places.into_iter().filter_map(|(place, relation)| read_line(db, place, relation).transpose());
        let lines = lines.collect::<Result<Vec<_>>>()?;
        let unsure = lines.iter().filter(|line| analyst.needs_check(&line.owner)).filter_map(|line| line.sources);
        Ok(Page { sources: Sources::read(db, unsure)?, lines, next })
    })
}

/// Read a page's `next`.
pub fn parse_before(text: &str) -> Option<Before> {
    let (created, search) = text.split_once('.')?;
    Some((created.parse().ok()?, search.parse().ok()?))
}

impl Page {
    pub fn sources(&self) -> &Sources {
        &self.sources
    }

    /// The reply of `GET /api/history` (see API.md)
    pub fn record(self, analyst: &Analyst, live: &Live) -> Result<(Value, Shown)> {
        let mut shown = Shown::new();
        let lines = self.lines.into_iter().map(|line| line.record(&self.sources, analyst, live, &mut shown));
        let lines = lines.collect::<Result<Vec<_>>>()?;
        Ok((json!({ "searches": lines, "next": self.next }), shown))
    }
}

/// What everyone may know about a search
pub struct Brief {
    pub id: String,
    pub owner: Option<String>,
    created: i64,
    name: Option<String>,
    first_ioc: Option<String>,
    left_out: Value,
    target: String,
    range: (i64, i64),
    filters: Value,
    ioc_count: i64,
    state: String,
    coverage: Option<String>,
    tiers: BTreeSet<String>,
}

impl Brief {
    pub fn record(&self, analyst: &Analyst, live: &Live) -> Value {
        json!({
            "id": self.id, "created": (self.created > 0).then(|| iso(self.created)),
            "owner": self.owner.as_deref().and_then(api::owner_name), "yours": analyst.owns(&self.owner),
            "name": self.name, "first_ioc": self.first_ioc, "left_out": self.left_out,
            "tiers": self.tiers, "target": self.target, "from": iso(self.range.0), "to": iso(self.range.1), "filters": self.filters,
            "ioc_count": self.ioc_count, "coverage": self.coverage,
            "state": live.get(&self.id).map_or(self.state.as_str(), |state| state.name())
        })
    }
}

/// The tiers that a search looked at, from its "work"
fn tiers_of(work: &Value) -> BTreeSet<String> {
    let sums = ["tiers", "reused"].iter().filter_map(|part| work[part].as_array()).flatten();
    sums.filter_map(|sum| sum["tier"].as_str()).flat_map(|tier| tier.split('+').map(String::from)).collect()
}

/// What a search said about fields, for every type of IOC. What was indexed before a type
/// existed says nothing about it, and the page needs all of them.
fn all_types(row: &Row) -> rusqlite::Result<Value> {
    let rules: Rules = serde_json::from_str(&row.get::<_, String>("fields")?).unwrap_or_default();
    Ok(json!(rules))
}

fn json_in(text: Option<String>) -> Value {
    text.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

/// None if there is no such search.
pub fn brief(db: &Connection, id: &str) -> Result<Option<Brief>> {
    let mut find = db.prepare_cached(
        "SELECT owner, created, target, start, end, filters, ioc_count, state, coverage, first_ioc, left_out,
          (SELECT name FROM search_name WHERE search = id), work FROM past_search WHERE id = ?1",
    )?;
    let brief = find.query_row([id], |row| {
        let filters: String = row.get(5)?;
        Ok(Brief {
            id: id.into(),
            owner: row.get(0)?,
            created: row.get(1)?,
            target: row.get(2)?,
            range: (row.get(3)?, row.get(4)?),
            filters: serde_json::from_str(&filters).unwrap_or_default(),
            ioc_count: row.get(6)?,
            state: row.get(7)?,
            coverage: row.get(8)?,
            first_ioc: row.get(9)?,
            left_out: json_in(row.get(10)?),
            name: row.get(11)?,
            tiers: tiers_of(&json_in(row.get(12)?)),
        })
    });
    Ok(brief.optional()?)
}

// The list of all searches

/// If more IOCs or comments than this hold a text, nearly every search will
const MANY: i64 = 5_000;

/// Which searches to list. Texts are parts of what they are compared with.
#[derive(Debug, Default)]
pub struct Listing {
    /// In an IOC or its comment
    pub ioc: Option<String>,
    /// There, or in the name, the data, the analyst's name, the state or a filter
    pub find: Option<String>,
    /// Only those of these owners. None within is someone without sign-in.
    pub owners: Option<Vec<Option<String>>>,
    /// Only these
    pub ids: Option<Vec<String>>,
    pub columns: Columns,
    /// For what depends on who asks: see `Server::look`
    pub seen: Seen,
    pub before: Option<PageEnd>,
    pub limit: usize,
}

/// A search in the list
pub struct Listed {
    pub id: String,
    pub owner: Option<String>,
    sources: Option<i64>,
    /// As in `GET /api/searches`, but `matches` and `message` need access
    pub record: Value,
}

/// One page of the list
pub struct List {
    pub lines: Vec<Listed>,
    pub next: Option<String>,
    sources: Sources,
}

impl List {
    pub fn sources(&self) -> &Sources {
        &self.sources
    }

    pub fn can_read(&self, analyst: &Analyst, line: &Listed) -> bool {
        self.sources.can_read(analyst, &line.owner, line.sources)
    }
}

/// An SQL condition: the search `s` has an IOC or comment that holds the text in
/// this parameter
fn holds_ioc(db: &Connection, text: &str, parameter: &str) -> rusqlite::Result<String> {
    let few = |query: &str| -> rusqlite::Result<bool> {
        let count = format!("SELECT count(*) FROM ({query} LIMIT {MANY})");
        Ok(db.query_row(&count, [text], |row| row.get::<_, i64>(0))? < MANY)
    };
    // A rare text is quickest to look for first, and a common one search by search
    let rare = few("SELECT 1 FROM past_value WHERE instr(value, ?1)")?
        && few("SELECT 1 FROM past_ioc WHERE comment IS NOT NULL AND instr(lower(comment), ?1)")?;
    Ok(if rare {
        format!(
            "s.number IN (SELECT search FROM past_ioc
              WHERE value IN (SELECT number FROM past_value WHERE instr(value, {parameter}))
              UNION SELECT search FROM past_ioc INDEXED BY past_comment WHERE comment IS NOT NULL AND instr(lower(comment), {parameter}))"
        )
    } else {
        format!(
            "EXISTS (SELECT 1 FROM past_ioc p JOIN past_value v ON v.number = p.value
              WHERE p.search = s.number AND (instr(v.value, {parameter}) OR instr(lower(p.comment), {parameter})))"
        )
    })
}

/// Which searches fit, in SQL, with what to sort by and the order. The states in `live` are
/// newer than the index.
fn fitting(db: &Connection, listing: &Listing, live: &Live) -> Result<(Conditions, String, String)> {
    let clean = |text: &Option<String>| {
        let text = refang(text.as_deref().unwrap_or_default().trim()).to_lowercase();
        text.trim_start_matches("*.").to_string()
    };
    let (ioc, find) = (clean(&listing.ioc), clean(&listing.find));
    let mut all = Conditions::default();
    let (key, order) = listing.columns.add_to(&mut all, live, &listing.seen, listing.before.as_ref());
    if !ioc.is_empty() {
        let text = all.value(ioc.clone());
        all.and(&holds_ioc(db, &ioc, &text)?);
    }
    if !find.is_empty() {
        let text = all.value(find.clone());
        let in_ioc = holds_ioc(db, &find, &text)?;
        all.and(&format!(
            "(instr(lower(s.target), {text}) OR instr(lower(n.name), {text})
              OR instr(lower(substr(s.owner, instr(s.owner, '/') + 1)), {text})
              OR instr({}, {text})
              OR EXISTS (SELECT 1 FROM json_each(s.filters) f
               WHERE instr(lower(f.value ->> 'field'), {text}) OR instr(lower(f.value ->> 'values'), {text}))
              OR {in_ioc})",
            columns::state_in_words()
        ));
    }
    if let Some(owners) = &listing.owners {
        let owners = all.value(serde_json::to_string(owners)?);
        all.and(&format!("EXISTS (SELECT 1 FROM json_each({owners}) o WHERE o.value IS s.owner)"));
    }
    if let Some(ids) = &listing.ids {
        let ids = all.value(serde_json::to_string(ids)?);
        all.and(&format!("s.id IN (SELECT value FROM json_each({ids}))"));
    }
    Ok((all, key, order))
}

pub fn list(store: &Store, listing: &Listing, live: &Live, analyst: &Analyst) -> Result<List> {
    store.read(|db| {
        let (mut all, key, order) = fitting(db, listing, live)?;
        let limit = listing.limit;
        let most = all.value(limit as i64 + 1);
        let mut query = db.prepare_cached(&format!(
            "SELECT s.*, n.name AS name, {key} AS sort_key FROM {} WHERE 1{} ORDER BY {order} LIMIT {most}",
            all.tables, all.sql
        ))?;
        let rows = query.query_map(params_from_iter(all.values), |row| {
            let place: Before = (row.get("created")?, row.get("number")?);
            let key = match row.get_ref("sort_key")? {
                ValueRef::Integer(number) => json!(number),
                ValueRef::Text(text) => json!(String::from_utf8_lossy(text)),
                _ => Value::Null,
            };
            Ok((place, key, Listed::read(row)?))
        })?;
        let mut lines = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let more = lines.len() > limit;
        lines.truncate(limit);
        let next = lines.last().filter(|_| more).map(|(place, key, _)| listing.columns.next(*place, key.clone()));
        let lines: Vec<Listed> = lines.into_iter().map(|(.., line)| line).collect();
        let unsure = lines.iter().filter(|line| analyst.needs_check(&line.owner)).filter_map(|line| line.sources);
        Ok(List { sources: Sources::read(db, unsure)?, lines, next })
    })
}

/// The ids and owners of all that fit, on every page
pub fn ids(store: &Store, listing: &Listing, live: &Live) -> Result<Vec<(String, Option<String>)>> {
    store.read(|db| {
        let (all, ..) = fitting(db, listing, live)?;
        let mut find = db.prepare_cached(&format!("SELECT s.id, s.owner FROM {} WHERE 1{}", all.tables, all.sql))?;
        let ids = find.query_map(params_from_iter(all.values), |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(ids.collect::<rusqlite::Result<_>>()?)
    })
}

impl Listed {
    fn read(row: &Row) -> rusqlite::Result<Self> {
        let text = |name: &str| row.get::<_, Option<String>>(name);
        let parse = |name: &str| -> rusqlite::Result<Value> {
            Ok(serde_json::from_str(&row.get::<_, String>(name)?).unwrap_or_default())
        };
        let created: i64 = row.get("created")?;
        let owner = text("owner")?;
        let record = json!({
            "id": text("id")?, "created": (created > 0).then(|| iso(created)),
            "state": text("state")?, "coverage": text("coverage")?, "message": text("message")?,
            "owner": owner.as_deref().and_then(api::owner_name),
            "name": text("name")?, "first_ioc": text("first_ioc")?, "left_out": json_in(text("left_out")?),
            "tiers": tiers_of(&parse("work")?), "target": text("target")?, "from": iso(row.get("start")?), "to": iso(row.get("end")?),
            "search_message": row.get::<_, bool>("search_message")?,
            "filters": parse("filters")?, "fields": all_types(row)?,
            "ioc_count": row.get::<_, i64>("ioc_count")?, "matches": row.get::<_, Option<i64>>("matches")?
        });
        Ok(Self { id: row.get("id")?, owner, sources: row.get("sources")?, record })
    }
}

/// Everyone who made a search
pub fn owners(store: &Store) -> Result<BTreeSet<String>> {
    store.read(|db| {
        let mut find = db.prepare("SELECT DISTINCT owner FROM past_search WHERE owner IS NOT NULL")?;
        Ok(find.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?)
    })
}

// Totals for the metrics

fn first_moment(totals: &metrics::Totals) -> i64 {
    totals.first().map_or(i64::MIN, crate::time::start_of)
}

/// The data of the searches that `add_up` will add, except where the analyst needs no check
pub fn sources_to_check(store: &Store, totals: &metrics::Totals, analyst: &Analyst) -> Result<Sources> {
    store.read(|db| {
        let mut find =
            db.prepare("SELECT DISTINCT owner, sources FROM past_search WHERE created >= ?1 AND sources IS NOT NULL")?;
        let all = find.query_map([first_moment(totals)], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let all = all.collect::<rusqlite::Result<Vec<(Option<String>, i64)>>>()?;
        Sources::read(db, all.into_iter().filter(|(owner, _)| analyst.needs_check(owner)).map(|(_, sources)| sources))
    })
}

/// Add every search that has searched something. `can_read` gets its number, owner and
/// data, and says whether what it found counts.
fn add_searches(
    db: &Connection,
    totals: &mut metrics::Totals,
    links: &Links,
    mut can_read: impl FnMut(i64, &Option<String>, Option<i64>) -> bool,
) -> Result<()> {
    let mut find = db.prepare(
        "SELECT number, created, owner, sources, filters <> '[]' AS filtered, work, checked, matches, matching_events
         FROM past_search WHERE created >= ?1 AND coverage IS NOT NULL",
    )?;
    let mut rows = find.query([first_moment(totals)])?;
    while let Some(row) = rows.next()? {
        let created: i64 = row.get("created")?;
        let owner: Option<String> = row.get("owner")?;
        let can_read = can_read(row.get("number")?, &owner, row.get("sources")?);
        // One person counts once, whatever their names were
        let owner = owner.map(|owner| links.now(&owner));
        let work: Value = serde_json::from_str(&row.get::<_, String>("work")?)?;
        let count = |name: &str| row.get::<_, Option<i64>>(name).map(|count| count.unwrap_or(0) as u64);
        totals.add(metrics::Past {
            created: Time::from_millis(created).filter(|_| created > 0).map(|time| time.date()),
            owner: owner.as_deref(),
            filtered: row.get("filtered")?,
            work: &work,
            iocs: count("checked")?,
            matches: count("matches")?,
            events: count("matching_events")?,
            can_read,
        });
    }
    Ok(())
}

/// What each analyst searched, without anything about what that found
pub fn by_analyst(
    store: &Store,
    mut totals: metrics::Totals,
    links: &Links,
) -> Result<BTreeMap<String, metrics::Step>> {
    store.read(|db| add_searches(db, &mut totals, links, |_, _, _| false))?;
    Ok(totals.by_analyst())
}

/// Add every search that has searched something to the totals. What was found counts
/// only where `Analyst::learn` has shown that they can read it.
pub fn add_up(
    store: &Store,
    totals: &mut metrics::Totals,
    analyst: &Analyst,
    sources: &Sources,
    links: &Links,
) -> Result<metrics::Different> {
    let first = first_moment(totals);
    store.read(|db| {
        let mut readable: HashSet<i64> = HashSet::new();
        add_searches(db, totals, links, |number, owner, data| {
            let can_read = sources.can_read(analyst, owner, data);
            if can_read {
                readable.insert(number);
            }
            can_read
        })?;
        let iocs: i64 = db.query_row(
            "SELECT count(*) FROM past_value v
             WHERE EXISTS (SELECT 1 FROM past_ioc p WHERE p.value = v.number AND p.created >= ?1 AND p.checked = 1)",
            [first],
            |row| row.get(0),
        )?;
        let mut find = db.prepare("SELECT value, search FROM past_ioc WHERE result = 'match' AND created >= ?1")?;
        let mut matched: HashSet<i64> = HashSet::new();
        let mut rows = find.query([first])?;
        while let Some(row) = rows.next()? {
            if readable.contains(&row.get(1)?) {
                matched.insert(row.get(0)?);
            }
        }
        Ok(metrics::Different { iocs: iocs as u64, matched: matched.len() as u64 })
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::filter::{Filter, Operator};
    use crate::ioc;
    use crate::store::TestDir;

    pub const DAY: i64 = 86_400_000;

    /// The results file of a finished search. Each index is searched, unmapped or
    /// missed for everything.
    pub fn file(iocs: &str, owner: Option<&str>, indices: &[(&str, Status)], matched: &[&str]) -> String {
        let time = |ms| Time::from_millis(ms).unwrap();
        let scope = Scope {
            target: "logs-*".into(),
            targets: Default::default(),
            start: time(0),
            end: time(9 * DAY),
            iocs: ioc::parse_list(iocs).unwrap(),
            rules: Default::default(),
            filters: vec![Filter { field: "host.name".into(), operator: Operator::Exists, values: Vec::new() }],
            search_message: false,
            earlier: None,
            owner: owner.map(String::from),
        };
        let kinds: Vec<&str> = groups(&scope).iter().map(|group| group.kind.name()).collect();
        let all: Vec<String> = groups(&scope).iter().map(Group::name).collect();
        let plan: Vec<Value> =
            indices.iter().map(|(name, _)| json!({ "index": name, "from": iso(0), "to": iso(DAY) })).collect();
        let mut lines =
            vec![scope.record(), json!({ "type": "plan", "searches_like": SEARCHES_LIKE, "indices": plan })];
        let complete = indices.iter().all(|(_, status)| *status != Status::Missed);
        for (name, status) in indices {
            lines.push(match status {
                Status::Missed => {
                    json!({ "type": "not_searched", "index": name, "ioc_types": kinds, "reason": "failed" })
                }
                Status::Unmapped => json!({ "type": "index_done", "index": name, "unmapped": all }),
                _ => json!({ "type": "index_done", "index": name, "unmapped": [] }),
            });
        }
        let coverage = if complete { "complete" } else { "partial" };
        let results: Vec<Value> = scope
            .iocs
            .iter()
            .map(|ioc| {
                let found = matched.contains(&ioc.value.as_str());
                let result = if found {
                    "match"
                } else if complete {
                    "no match"
                } else {
                    "partial"
                };
                json!({ "ioc": ioc.value, "result": result, "coverage": coverage, "events": u64::from(found) })
            })
            .collect();
        let sources: Vec<&str> = indices.iter().map(|(name, _)| *name).collect();
        let report = json!({
            "coverage": coverage, "results": results, "sources": sources, "progress": { "done": 1 },
            "searches_like": SEARCHES_LIKE
        });
        lines.push(json!({ "type": "report", "report": report }));
        lines.iter().map(|line| format!("{line}\n")).collect()
    }

    pub fn analyst() -> Analyst {
        let queue = crate::queue::Queue::start(1, 1);
        let elastic = crate::Elastic::new(
            reqwest::Client::new(),
            "http://127.0.0.1:1",
            String::new(),
            std::time::Duration::ZERO,
            queue,
        );
        Analyst::new(None, None, false, elastic)
    }

    pub struct Folder {
        dir: TestDir,
        pub store: Store,
    }

    impl Folder {
        pub fn new(name: &str) -> Self {
            let dir = TestDir::new(name);
            Self { store: Store::open(&dir.0).unwrap(), dir }
        }

        pub fn write(&self, id: &str, text: &str) {
            std::fs::write(self.dir.0.join(format!("{id}.ndjson")), text).unwrap();
        }

        pub fn catch_up(&self) {
            let files =
                std::fs::read_dir(&self.dir.0).unwrap().map(|file| file.unwrap().file_name().into_string().unwrap());
            let mut ids: Vec<String> =
                files.filter_map(|name| Some(name.strip_suffix(".ndjson")?.to_string())).collect();
            ids.sort();
            catch_up(&self.store, &self.dir.0, &ids).unwrap();
        }

        fn count(&self, table: &str) -> i64 {
            self.store.read(|db| db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row.get(0))).unwrap()
        }

        /// The short history of one IOC
        fn ask(&self, ioc: &str, ioc_type: &str) -> Value {
            let wanted = vec![Wanted { ioc: ioc.into(), ioc_type: ioc_type.into() }];
            let found = find(&self.store, wanted, &Live::new(), &analyst()).unwrap();
            found.record(&self.store, &analyst(), &Live::new()).unwrap().0["iocs"].get(0).cloned().unwrap_or_default()
        }

        /// Ids and relations of all the searches of one IOC, by pages of two
        fn all(&self, ioc: &str, ioc_type: &str) -> Vec<(String, String)> {
            let wanted = Wanted { ioc: ioc.into(), ioc_type: ioc_type.into() };
            let (mut all, mut before) = (Vec::new(), None);
            loop {
                let record = page(&self.store, &wanted, before, 2, &analyst())
                    .unwrap()
                    .record(&analyst(), &Live::new())
                    .unwrap()
                    .0;
                let text = |line: &Value, name: &str| line[name].as_str().unwrap().to_string();
                all.extend(
                    record["searches"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|line| (text(line, "id"), text(line, "relation"))),
                );
                match record["next"].as_str() {
                    Some(next) => before = parse_before(next),
                    None => return all,
                }
            }
        }
    }

    #[test]
    fn what_was_indexed_before_a_type_existed_lists_fields_for_every_type() {
        let folder = Folder::new("fields-of-every-type");
        let text = file("198.51.100.7", None, &[("logs-a", Status::Searched)], &[]);
        folder.write("20260101T000000000Z", &text);
        folder.catch_up();
        // As it was written before there were email addresses and file names
        let old = r#"{"ip":{"add":["client"],"leave_out":[]},"domain":{"add":[],"leave_out":[]}}"#;
        folder.store.write(|db| db.execute("UPDATE past_search SET fields = ?1", [old])).unwrap();
        let listing = Listing { limit: 1, ..Default::default() };
        let listed = list(&folder.store, &listing, &Live::new(), &analyst()).unwrap().lines.remove(0).record;
        for fields in [&listed["fields"], &folder.ask("198.51.100.7", "ip")["latest"]["fields"]] {
            assert_eq!(fields["ip"], json!({ "add": ["client"], "leave_out": [] }));
            assert_eq!(fields["filename"], json!({ "add": [], "leave_out": [] }));
        }
    }

    #[test]
    fn a_search_that_is_deleted_meanwhile_is_left_out() {
        let folder = Folder::new("deleted-meanwhile");
        let (old, new) = ("20260101T000000000Z", "20260102T000000000Z");
        for id in [old, new] {
            folder.write(id, &file("198.51.100.7", None, &[("logs-a", Status::Searched)], &["198.51.100.7"]));
        }
        folder.catch_up();
        let (live, analyst) = (Live::default(), analyst());
        let wanted = Wanted { ioc: "198.51.100.7".into(), ioc_type: "ip".into() };
        let found = find(&folder.store, vec![wanted], &live, &analyst).unwrap();
        folder.store.write(|db| forget_in(db, &HashSet::from([new]))).unwrap();
        let (reply, _) = found.record(&folder.store, &analyst, &live).unwrap();
        assert_eq!(
            (&reply["iocs"][0]["latest"]["id"], &reply["iocs"][0]["latest_match"]["id"]),
            (&json!(old), &json!(old))
        );

        // Its file was read just before it was deleted
        let path = folder.dir.0.join(format!("{old}.ndjson"));
        let past = read(old, &path).unwrap();
        std::fs::remove_file(&path).unwrap();
        save_read(&folder.store, old, &path, &past).unwrap();
        assert_eq!(folder.all("198.51.100.7", "ip"), []);
    }

    #[tokio::test]
    async fn related_iocs_are_found_and_told_apart() {
        let folder = Folder::new("related");
        let searched = [("logs-a", Status::Searched)];
        folder.write(
            "20260101T000000000Z",
            &file("198.51.100.0/24\n*.bad.example", None, &searched, &["198.51.100.0/24"]),
        );
        folder.write("20260102T000000000Z", &file("198.51.100.7\nbad.example,domain+exact", None, &searched, &[]));
        folder.write(
            "20260103T000000000Z",
            &file("198.51.100.70\n*.example.com\nboth.example\nboth.example,domain+exact", None, &searched, &[]),
        );
        folder.catch_up();
        let line = |day: u32, relation: &str| (format!("2026010{day}T000000000Z"), relation.to_string());
        assert_eq!(folder.all("198.51.100.7", "ip"), [line(2, "same"), line(1, "wider")]);
        assert_eq!(folder.all("198.51.100.0/24", "cidr"), [line(1, "same")]);
        assert_eq!(folder.all("198.51.100.128/25", "cidr"), [line(1, "wider")]);
        assert_eq!(folder.all("*.bad.example", "domain+subdomains"), [line(2, "narrower"), line(1, "same")]);
        assert_eq!(folder.all("a.bad.example", "domain+exact"), [line(1, "wider")]);
        assert_eq!(folder.all("notbad.example", "domain+exact"), []);
        assert_eq!(folder.all("both.example", "domain+exact"), [line(3, "same")]);
        // The range matched, but that can have been another IP
        let found = folder.ask("198.51.100.7", "ip");
        assert_eq!((&found["searches"], &found["related_searches"]), (&json!(1), &json!(1)));
        assert_eq!(
            (&found["latest"]["result"], &found["latest_match"]["relation"]),
            (&json!("no match"), &json!("wider"))
        );
        assert_eq!(found["latest"]["filters"][0]["field"], "host.name");
    }

    #[tokio::test]
    async fn data_without_the_fields_does_not_count_as_searched() {
        let folder = Folder::new("unmapped");
        let part = [("a", Status::Searched), ("b", Status::Unmapped), ("c", Status::Missed)];
        folder.write("20260101T000000000Z", &file("198.51.100.7", None, &part, &[]));
        folder.write("20260102T000000000Z", &file("198.51.100.8", None, &[("a", Status::Unmapped)], &[]));
        folder.catch_up();
        let latest = &folder.ask("198.51.100.7", "ip")["latest"];
        assert_eq!(
            latest["indices"],
            json!({ "total": 3, "searched": 1, "partial": 0, "unmapped": 1, "not_searched": 1 })
        );
        assert_eq!(latest["result"], "partial");
        // Nothing was searched, so nobody has looked for it
        assert_eq!(folder.ask("198.51.100.8", "ip"), Value::Null);
        assert_eq!(folder.all("198.51.100.8", "ip").len(), 1);
    }

    #[tokio::test]
    async fn only_changed_files_are_read_and_lost_ones_are_forgotten() {
        let folder = Folder::new("changes");
        let searched = [("a", Status::Searched)];
        let ids = ["20260101T000000000Z", "20260102T000000000Z", "20260103T000000000Z"];
        for (n, id) in ids.iter().enumerate() {
            folder.write(id, &file(&format!("198.51.100.7\n198.51.100.{},,note {n}", n + 10), None, &searched, &[]));
        }
        folder.catch_up();
        assert_eq!((folder.count("past_search"), folder.count("past_ioc"), folder.count("past_value")), (3, 6, 4));
        // A file that has not changed is not read again
        folder.store.write(|db| db.execute("UPDATE past_search SET target = 'kept'", [])).unwrap();
        folder.write(ids[1], &file("192.0.2.1", None, &searched, &["192.0.2.1"])); // replaced by hand
        folder.write(ids[2], "nonsense\n");
        folder.catch_up();
        assert_eq!(folder.all("198.51.100.7", "ip"), [(ids[0].into(), "same".into())]);
        assert_eq!(folder.ask("198.51.100.7", "ip")["latest"]["target"], "kept");
        assert_eq!(folder.ask("192.0.2.1", "ip")["latest"]["target"], "logs-*");
        assert_eq!((folder.count("past_search"), folder.count("past_value"), folder.count("past_sources")), (2, 3, 1));
        std::fs::remove_file(folder.dir.0.join(format!("{}.ndjson", ids[0]))).unwrap();
        save(&folder.store, ids[1], &folder.dir.0.join("gone")).unwrap();
        folder.catch_up();
        assert_eq!(folder.ask("198.51.100.7", "ip"), Value::Null);
        assert_eq!((folder.count("past_search"), folder.count("past_ioc")), (1, 1));
    }

    /// Everything the list and the metrics say, worked out from the files alone
    #[tokio::test]
    async fn the_list_and_the_totals_fit_a_scan_of_the_files() {
        let folder = Folder::new("scan");
        let mut ids = Vec::new();
        for n in 0..23_u64 {
            let id = format!("202601{:02}T000000{:03}Z", n / 4 + 1, n);
            let iocs = format!("198.51.100.{}\n*.c{}.example,,Case {}", n % 5 + 1, n % 7, n % 3);
            let owner = [None, Some("native1/bob"), Some("native1/Ann")][n as usize % 3];
            let status = [Status::Searched, Status::Missed, Status::Unmapped][n as usize / 2 % 3];
            let first = iocs.lines().next().unwrap();
            let matched = if n % 2 == 0 { vec![first] } else { vec![] };
            let mut text = file(&iocs, owner, &[(["logs-a", "logs-b"][n as usize % 2], status)], &matched);
            if n % 6 == 5 {
                // Cut off before its report
                text.truncate(text.trim_end().rfind('\n').unwrap() + 1);
            }
            folder.write(&id, &text);
            ids.push(id);
        }
        folder.catch_up();
        let scanned: Vec<_> = ids
            .iter()
            .rev()
            .map(|id| (id, api::read_end(&folder.dir.0.join(format!("{id}.ndjson"))).unwrap()))
            .collect();

        // "stopped" is newer than the file of one of them
        let live = Live::from([(ids[7].clone(), State::Searching)]);
        let listed = |ioc: &str, find: &str, owners: Option<Vec<Option<String>>>| {
            let (mut all, mut before) = (Vec::new(), None);
            loop {
                let (ioc, find) = (Some(ioc.to_string()), Some(find.to_string()));
                let listing = Listing { ioc, find, owners: owners.clone(), before, limit: 4, ..Default::default() };
                let list = list(&folder.store, &listing, &live, &analyst()).unwrap();
                assert!(list.lines.len() <= 4);
                all.extend(list.lines.into_iter().map(|line| (line.id, line.record["matches"].clone())));
                match list.next {
                    Some(next) => before = PageEnd::parse(&next),
                    None => return all,
                }
            }
        };
        let bob = Some("native1/bob".to_string());
        for text in ["", "198.51.100.1", "198.51.100[.]3", "*.C1.example", "case 2", "logs-", "bob", "ann", "native1"]
            .into_iter()
            .chain(["searching", "stopped", "complete", "host.name", "nothing"])
        {
            for owners in [None, Some(vec![None]), Some(vec![bob.clone(), None])] {
                let wanted = text.replace("[.]", ".").to_lowercase();
                let wanted = wanted.trim_start_matches("*.");
                let scan = |only_iocs: bool| -> Vec<(String, Value)> {
                    let fits = |id: &str, scope: &Scope, state: State| {
                        let state = live.get(id).copied().unwrap_or(state).name();
                        let name = scope.owner.as_deref().and_then(api::owner_name).unwrap_or_default();
                        let in_ioc =
                            |ioc: &Ioc| [&ioc.value, &ioc.comment].iter().any(|t| t.to_lowercase().contains(wanted));
                        scope.iocs.iter().any(in_ioc)
                            || !only_iocs
                                && [&scope.target, &name, state, "host.name"]
                                    .iter()
                                    .any(|t| t.to_lowercase().contains(wanted))
                    };
                    let kept = scanned.iter().filter(|(id, (scope, state, ..))| {
                        owners.as_ref().is_none_or(|owners| owners.contains(&scope.owner)) && fits(id, scope, *state)
                    });
                    kept.map(|(id, (_, _, _, report))| {
                        let count = |all: &Vec<Value>| all.iter().filter(|one| one["result"] == "match").count();
                        (id.to_string(), json!(report["results"].as_array().map(count)))
                    })
                    .collect()
                };
                assert_eq!(listed("", text, owners.clone()), scan(false), "{text:?} by {owners:?}");
                assert_eq!(listed(text, "", owners.clone()), scan(true), "{text:?} in IOCs, by {owners:?}");
            }
        }

        // Without sign-in only searches without an owner can be read here
        let today = jiff::civil::date(2026, 1, 7);
        for days in [None, Some(3)] {
            let (mut expected, mut iocs, mut matched) =
                (metrics::Totals::new(today, days), HashSet::new(), HashSet::new());
            for (id, (scope, _, _, report)) in &scanned {
                let created = metrics::created(id).unwrap().date();
                if report.is_null() || expected.first().is_some_and(|first| created < first) {
                    continue;
                }
                let can_read = scope.owner.is_none();
                let results = report["results"].as_array().unwrap();
                let checked = metrics::checked(report);
                iocs.extend(
                    scope.iocs.iter().zip(&checked).filter(|(_, checked)| **checked).map(|(ioc, _)| &ioc.value),
                );
                let found = scope.iocs.iter().zip(results).filter(|(_, result)| result["result"] == "match");
                matched.extend(found.clone().filter(|_| can_read).map(|(ioc, _)| &ioc.value));
                expected.add(metrics::Past {
                    created: Some(created),
                    owner: scope.owner.as_deref(),
                    filtered: true,
                    work: &report["work"],
                    iocs: checked.iter().filter(|checked| **checked).count() as u64,
                    matches: found.clone().count() as u64,
                    events: found.filter_map(|(_, result)| result["events"].as_u64()).sum(),
                    can_read,
                });
            }
            assert!(!matched.is_empty());
            let different = metrics::Different { iocs: iocs.len() as u64, matched: matched.len() as u64 };
            let mut totals = metrics::Totals::new(today, days);
            let sources = sources_to_check(&folder.store, &totals, &analyst()).unwrap();
            assert_eq!(sources.names(), BTreeSet::from(["logs-a".into(), "logs-b".into()]));
            let found = add_up(&folder.store, &mut totals, &analyst(), &sources, &Links::default()).unwrap();
            let setting = metrics::Setting::default();
            assert_eq!(totals.record(&setting, &found), expected.record(&setting, &different));
        }
    }

    #[test]
    fn what_a_role_hid_is_not_covered() {
        let iocs = crate::ioc::parse_list("203.0.113.7").unwrap();
        let group = iocs[0].group.clone();
        let index = |name: &str| json!({ "index": name, "from": "2026-01-01T00:00:00Z", "to": "2026-01-02T00:00:00Z", "events": 5 });
        let lines = [
            json!({ "type": "plan", "searches_like": SEARCHES_LIKE, "limited": ["a"], "indices": [index("a"), index("b")] }),
            json!({ "type": "index_done", "index": "a", "unmapped": [] }),
            json!({ "type": "index_done", "index": "b", "unmapped": [] }),
        ];
        let file = lines.map(|line| line.to_string()).join("\n");
        let found = indices(file.as_bytes(), &[group], true).unwrap().unwrap();
        let status = |name: &str| found[name].groups[0];
        assert!(status("a") == Status::Partial && status("b") == Status::Searched);
    }
}
