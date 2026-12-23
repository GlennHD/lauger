//! Expiry: removing the events that lauger saved, some time after it read them.
//!
//! A results file holds copies of log data. Once these are older than a limit, the file
//! is written again without them. Everything else stays: what was searched, what was
//! not, which IOCs matched, how often and when. So coverage never changes, and a match
//! stays a match. For each part of an index, the file then says how many events were
//! removed ("events_removed") and when ("events_removed_at").
//!
//! - It is off until an admin sets a limit, after seeing what that would remove. The
//!   first removal comes `NOTICE` later, because it can't be undone.
//! - Age counts from the start of the run that read an event from Elasticsearch. "Search
//!   new data" copies events, which does not make them younger.
//! - Searches in an open investigation are left alone, and so is what an analyst
//!   chose to keep (`kept`), until the date they gave.
//! - Nobody may learn from this that a search had matches: without access to its data,
//!   even an admin only sees that it is past the limit, and the audit log has a line
//!   for each of those, whether or not it had events.
//!
//! Only files in the results folder are changed. Nothing here talks to Elasticsearch,
//! except to ask what an admin can read.

use crate::api::{self, Failure, Reply, Server, bad, blocking, broken, failure};
use crate::audit::{Action, Outcome, Who};
use crate::auth::{Analyst, Caller};
use crate::history::Sources;
use crate::journal::{Scope, iso, millis};
use crate::names::is_unfit;
use crate::reuse::is_event;
use crate::time::Time;
use crate::{metrics, store};
use anyhow::{Context, Result};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path as UrlPath, Query, State as Shared};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const DAY: i64 = 24 * 60 * 60 * 1000;
/// From setting a limit to the first removal, so that analysts can keep what they need
const NOTICE: i64 = 7 * DAY;
/// Events of an investigation stay this long after it was closed
const AFTER_CLOSING: i64 = 14 * DAY;
const MAX_DAYS: u32 = 3_650;
/// Events can be kept this much longer at a time
const MAX_KEPT: i64 = 366 * DAY;
const MAX_REASON: usize = 300;
/// Searches and problems shown to admins
const SHOWN: usize = 100;
const EVERY: Duration = Duration::from_secs(60 * 60);
const SETTING: &str = "expiry";
const LAST: &str = "last expiry";
/// The new file, until it replaces the old one. Backups leave out this kind of name.
const TEMPORARY: &str = "expiry.tmp";

/// For `store::STEPS`. Times are in milliseconds since 1970.
pub fn make_tables(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "-- What `runs` returns, as JSON. Null if the file is damaged. Every file is read
         -- again, to fill it.
         ALTER TABLE past_search ADD COLUMN runs TEXT;
         UPDATE past_search SET modified = -1;
         -- 'kind' is search or investigation
         CREATE TABLE kept
         (kind TEXT NOT NULL, id TEXT NOT NULL, until INTEGER NOT NULL, by TEXT, reason TEXT NOT NULL,
          time INTEGER NOT NULL, PRIMARY KEY (kind, id)) STRICT;
         -- Everything read up to 'upto' has expired, and that is in the audit log
         CREATE TABLE expired (search TEXT PRIMARY KEY, upto INTEGER NOT NULL) STRICT;",
    )?;
    Ok(())
}

// Results files

/// Tells when the events in a results file were read from Elasticsearch, while going
/// through its records
pub struct Runs(i64);

impl Runs {
    /// `name` is the id of the search, or the path of its file.
    pub fn new(name: &str, path: &Path) -> Result<Self> {
        // Files from before runs were dated only have the time in their name
        let created = metrics::created(name).map(Time::millis);
        Ok(Self(match created {
            Some(created) => created,
            None => Time::from(path.metadata()?.modified()?).millis(),
        }))
    }

    /// Call this for each record that is not an event.
    pub fn follow(&mut self, record: &Value) {
        if record["type"] == "plan"
            && let Ok(time) = millis(&record["time"])
        {
            self.0 = time;
        }
    }

    /// When the events before this "searched" record were read
    pub fn of(&self, record: &Value) -> i64 {
        // Set if they were copied from another search
        let copied = || {
            let search = record["reused"].as_str().or(record["partly_reused"].as_str())?;
            Some(metrics::created(search)?.millis())
        };
        millis(&record["read"]).ok().or_else(copied).unwrap_or(self.0)
    }
}

/// Events, and the record that follows them
struct Block {
    /// When these events were read
    read: i64,
    /// Whole lines
    events: Vec<u8>,
    count: u64,
    /// As text and parsed. None at the end of the file.
    record: Option<(Vec<u8>, Value)>,
}

/// Go through a results file, block by block.
fn blocks(
    name: &str,
    path: &Path,
    parse: impl Fn(&[u8]) -> serde_json::Result<Value>,
    mut each: impl FnMut(Block) -> Result<()>,
) -> Result<()> {
    let mut runs = Runs::new(name, path)?;
    let mut file = BufReader::new(File::open(path)?);
    let (mut events, mut count) = (Vec::new(), 0);
    loop {
        let mut line = Vec::new();
        file.read_until(b'\n', &mut line)?;
        let Some(text) = line.strip_suffix(b"\n") else {
            // A crash cut the last line short. It can be part of an event.
            events.extend(line);
            if !events.is_empty() {
                each(Block { read: runs.0, events, count, record: None })?;
            }
            return Ok(());
        };
        let record = if is_event(text) { None } else { Some(parse(text)?) };
        let Some(record) = record.filter(|record| record["type"] != "event") else {
            events.extend(line);
            count += 1;
            continue;
        };
        let read = if record["type"] == "searched" { runs.of(&record) } else { runs.0 };
        runs.follow(&record);
        let events = std::mem::take(&mut events);
        each(Block { read, events, count: std::mem::take(&mut count), record: Some((line, record)) })?;
    }
}

/// What `Runs` and `blocks` need of a record
#[derive(Serialize, Deserialize)]
struct Dated {
    #[serde(default)]
    r#type: Value,
    #[serde(default)]
    time: Value,
    #[serde(default)]
    read: Value,
    #[serde(default)]
    reused: Value,
    #[serde(default)]
    partly_reused: Value,
}

/// The saved events that were read at the same time. There can be none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub read: i64,
    pub events: u64,
    pub bytes: u64,
}

/// What a results file holds, oldest first. Empty if nothing was searched.
pub fn runs(name: &str, path: &Path) -> Result<Vec<Run>> {
    let mut all: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
    // With all of its indices, a "plan" record can take megabytes. This leaves them out.
    let parse = |text: &[u8]| Ok(json!(serde_json::from_slice::<Dated>(text)?));
    blocks(name, path, parse, |block| {
        let searched = block.record.as_ref().is_some_and(|(_, record)| record["type"] == "searched");
        if searched || !block.events.is_empty() {
            let run = all.entry(block.read).or_default();
            *run = (run.0 + block.count, run.1 + block.events.len() as u64);
        }
        Ok(())
    })?;
    Ok(all.into_iter().map(|(read, (events, bytes))| Run { read, events, bytes }).collect())
}

/// Move this many events of one IOC from saved to removed.
fn count_removed(result: &mut Value, removed: u64) {
    let number = |name: &str| result[name].as_u64().unwrap_or(0);
    let (saved, before) = (number("events_saved"), number("events_removed"));
    result["events_saved"] = json!(saved.saturating_sub(removed));
    result["events_removed"] = json!(before + removed);
}

/// Copy a results file, without the events that were read up to a time.
fn copy_without(name: &str, path: &Path, upto: i64, now: i64, out: &mut impl Write) -> Result<()> {
    let mut first = Vec::new();
    BufReader::new(File::open(path)?).read_until(b'\n', &mut first)?;
    let scope = Scope::read(&serde_json::from_slice(&first)?)?;
    let place: HashMap<(&str, &str), usize> =
        scope.iocs.iter().enumerate().map(|(i, ioc)| ((ioc.value.as_str(), ioc.group.kind.name()), i)).collect();
    let mut removed = vec![0; scope.iocs.len()];
    let mut results = 0;
    let mut any = false;
    blocks(
        name,
        path,
        |text| serde_json::from_slice(text),
        |Block { read, events, record, .. }| {
            let expired = read <= upto && !events.is_empty();
            any |= expired;
            if !expired {
                out.write_all(&events)?;
            }
            let Some((mut line, mut record)) = record else {
                return Ok(());
            };
            let mut changed = false;
            match record["type"].as_str() {
                Some("searched") if expired => {
                    for found in record["matches"].as_array_mut().context("no matches")? {
                        let saved = found["events_saved"].as_u64().context("a number is missing")?;
                        let ioc = found["ioc"].as_u64().context("no IOC")? as usize;
                        *removed.get_mut(ioc).context("unknown IOC")? += saved;
                        count_removed(found, saved);
                    }
                    record["events_removed_at"] = json!(iso(now));
                    changed = true;
                }
                // Events from requests that timed out are at the end, without a record that
                // counts them
                _ if expired => {
                    for line in events.split(|&byte| byte == b'\n').filter(|line| !line.is_empty()) {
                        let event: Value = serde_json::from_slice(line)?;
                        let ioc =
                            (event["ioc"].as_str().unwrap_or_default(), event["ioc_type"].as_str().unwrap_or_default());
                        removed[*place.get(&ioc).context("an event of an unknown IOC")?] += 1;
                    }
                }
                _ => {}
            }
            // These have the totals, in the order of the IOCs
            match record["type"].as_str() {
                Some("result") if any => {
                    count_removed(&mut record, *removed.get(results).context("too many results")?);
                    results += 1;
                    changed = true;
                }
                Some("report") if any => {
                    let report = &mut record["report"];
                    let all = report["results"].as_array_mut().filter(|all| all.len() == removed.len());
                    all.context("no results")?.iter_mut().zip(&removed).for_each(|(one, n)| count_removed(one, *n));
                    report["events_removed_at"] = json!(iso(now));
                    changed = true;
                }
                _ => {}
            }
            if changed {
                line = format!("{record}\n").into_bytes();
            }
            Ok(out.write_all(&line)?)
        },
    )
}

// What expires when

/// The limit, for the whole team
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Setting {
    /// None if events never expire
    days: Option<u32>,
    /// Nothing is removed before this
    starts: i64,
    by: Option<String>,
    time: Option<i64>,
}

impl Setting {
    /// When the first events would be removed with this limit
    fn first_removal(&self, days: u32, now: i64) -> i64 {
        // Less than before needs notice again
        if self.days.is_some_and(|before| before <= days) { self.starts.max(now) } else { now + NOTICE }
    }

    fn record(&self) -> Value {
        json!({
            "days": self.days, "starts": self.days.map(|_| iso(self.starts)),
            "set_by": self.by, "set_at": self.time.map(iso)
        })
    }
}

/// For when the database is in use already. Otherwise use `Store::setting`.
fn setting(db: &Connection) -> Result<Setting> {
    let find = "SELECT value FROM setting WHERE name = ?1";
    let text: Option<String> = db.query_row(find, [SETTING], |row| row.get(0)).optional()?;
    text.map_or(Ok(Setting::default()), |text| Ok(serde_json::from_str(&text)?))
}

/// How the last removal went
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Last {
    time: i64,
    problems: Vec<String>,
    problem_count: usize,
}

/// A search, and what decides when its events expire
struct Stored {
    id: String,
    owner: Option<String>,
    created: i64,
    target: String,
    name: Option<String>,
    first_ioc: Option<String>,
    sources: Option<i64>,
    /// None if the file is damaged
    runs: Option<Vec<Run>>,
    /// See the table "expired"
    upto: i64,
    /// Kept until then, by an analyst or an investigation. `i64::MAX` while one is open.
    until: Option<i64>,
}

/// Finds all searches, or one of them. That one is a query of its own, which can use the
/// index, because `expire` makes everyone wait for it.
fn find_stored(one: bool) -> String {
    let which = if one { "s.id = ?1" } else { "?1 IS NULL" };
    format!(
        "WITH held (search, until) AS (
          SELECT x.search, CASE i.status WHEN 'open' THEN 9223372036854775807 ELSE i.updated + ?2 END
           FROM investigation_search x JOIN investigation i ON i.id = x.investigation
          UNION ALL SELECT id, until FROM kept WHERE kind = 'search'
          UNION ALL SELECT x.search, k.until FROM kept k
           JOIN investigation_search x ON x.investigation = CAST(k.id AS INTEGER) WHERE k.kind = 'investigation')
         SELECT s.id, s.owner, s.created, s.target, s.sources, s.runs, e.upto, h.until,
          (SELECT name FROM search_name WHERE search = s.id), s.first_ioc
         FROM past_search s LEFT JOIN expired e ON e.search = s.id
          LEFT JOIN (SELECT search, max(until) AS until FROM held GROUP BY search) h ON h.search = s.id
         WHERE {which} ORDER BY s.created, s.id"
    )
}

fn stored(db: &Connection, id: Option<&str>) -> rusqlite::Result<Vec<Stored>> {
    let mut find = db.prepare_cached(&find_stored(id.is_some()))?;
    let read = |row: &Row| {
        let runs: Option<String> = row.get(5)?;
        Ok(Stored {
            id: row.get(0)?,
            owner: row.get(1)?,
            created: row.get(2)?,
            target: row.get(3)?,
            sources: row.get(4)?,
            runs: runs.and_then(|runs| serde_json::from_str(&runs).ok()),
            upto: row.get::<_, Option<i64>>(6)?.unwrap_or(i64::MIN),
            until: row.get(7)?,
            name: row.get(8)?,
            first_ioc: row.get(9)?,
        })
    };
    find.query_map(params![id, AFTER_CLOSING], read)?.collect()
}

impl Stored {
    fn runs(&self) -> &[Run] {
        self.runs.as_deref().unwrap_or_default()
    }

    /// Whether anything read up to this time has not expired yet
    fn is_past(&self, upto: i64) -> bool {
        self.runs().iter().any(|run| run.read <= upto && (run.bytes > 0 || run.read > self.upto))
    }

    fn is_kept(&self, at: i64) -> bool {
        self.until.is_some_and(|until| until > at)
    }

    /// Events and bytes that were read up to this time
    fn sum(&self, upto: i64) -> (u64, u64) {
        let old = self.runs().iter().filter(|run| run.read <= upto);
        old.fold((0, 0), |(events, bytes), run| (events + run.events, bytes + run.bytes))
    }
}

/// Who chose to keep a search, if that counts. Without a limit nobody can see or end it.
pub fn kept_search(server: &Server, db: &Connection, id: &str) -> Result<Option<Value>> {
    if !server.has_admins() || setting(db)?.days.is_none() {
        return Ok(None);
    }
    Ok(kept(db, "search", id, Time::now().millis())?)
}

/// Who keeps the events of a search or investigation, and why
fn kept(db: &Connection, kind: &str, id: &str, now: i64) -> rusqlite::Result<Option<Value>> {
    let mut find =
        db.prepare_cached("SELECT until, by, reason, time FROM kept WHERE kind = ?1 AND id = ?2 AND until > ?3")?;
    find.query_row(params![kind, id, now], |row| kept_record(row, 0)).optional()
}

fn kept_record(row: &Row, first: usize) -> rusqlite::Result<Value> {
    Ok(json!({
        "until": iso(row.get(first)?), "by": row.get::<_, Option<String>>(first + 1)?,
        "reason": row.get::<_, String>(first + 2)?, "time": iso(row.get(first + 3)?)
    }))
}

/// For the page of an investigation: null if events never expire
pub fn of_investigation(db: &Connection, id: i64) -> Result<Value> {
    let Some(days) = setting(db)?.days else {
        return Ok(Value::Null);
    };
    let kept = kept(db, "investigation", &id.to_string(), Time::now().millis())?;
    Ok(json!({ "days": days, "days_after_closing": AFTER_CLOSING / DAY, "kept": kept }))
}

/// For the page of a search: when its events will be removed. Null if it has none, or
/// if events never expire. Only for those who may see its results, because it says that
/// there were matches.
pub fn of_search(server: &Server, id: &str) -> Result<Value> {
    let setting: Setting = server.store.setting(SETTING)?;
    let Some(days) = setting.days.filter(|_| server.has_admins()) else {
        return Ok(Value::Null);
    };
    let now = Time::now().millis();
    server.store.read(|db| {
        let Some(search) = stored(db, Some(id))?.pop() else {
            return Ok(Value::Null);
        };
        let Some(oldest) = search.runs().iter().find(|run| run.bytes > 0) else {
            return Ok(Value::Null);
        };
        let open = search.until == Some(i64::MAX);
        let removal = (oldest.read + i64::from(days) * DAY).max(setting.starts).max(search.until.unwrap_or(0));
        Ok(json!({
            "days": days, "removal": (!open).then(|| iso(removal)), "in_open_investigation": open,
            "kept": kept(db, "search", id, now)?
        }))
    })
}

// Removing

/// Remove what has expired, every hour while the server runs.
pub async fn keep_removing(server: Arc<Server>) {
    if !server.has_admins() && server.store.setting::<Setting>(SETTING).is_ok_and(|setting| setting.days.is_some()) {
        eprintln!("WARNING: a limit for saved events is set, but without --admin-role nothing expires.");
    }
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let this = server.clone();
        let work = move || remove_expired(&this, Time::now().millis());
        match tokio::task::spawn_blocking(work).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("Could not remove expired events: {error:#}"),
            Err(error) => eprintln!("Could not remove expired events: {error}"),
        }
        tokio::time::sleep(EVERY).await;
    }
}

/// A new file that was cut off by a crash can hold events, so it must not stay.
pub fn clean_up(dir: &Path) -> Result<()> {
    match std::fs::remove_file(dir.join(TEMPORARY)) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("could not remove {TEMPORARY}"))
        }
        _ => Ok(()),
    }
}

fn remove_expired(server: &Server, now: i64) -> Result<()> {
    let setting: Setting = server.store.setting(SETTING)?;
    // Without admins nobody could change the limit, so then it does not apply
    let Some(days) = setting.days.filter(|_| server.has_admins() && setting.starts <= now) else {
        return Ok(());
    };
    server.read_unread()?;
    let upto = now - i64::from(days) * DAY;
    let mut problems = Vec::new();
    for search in server.store.read(|db| stored(db, None))? {
        if server.is_stopping() {
            return Ok(());
        }
        let start = Instant::now();
        if search.runs.is_none() {
            problems.push(format!("{}: its results file is damaged, so its events stay", search.id));
        } else if search.is_past(upto)
            && !search.is_kept(now)
            && let Err(error) = expire(server, &search, days, now)
        {
            problems.push(format!("{}: {error:#}", search.id));
        }
        // Years of searches can expire at once, so leave half of the time to the analysts
        std::thread::sleep(start.elapsed());
    }
    clean_up(server.dir())?;
    problems.iter().for_each(|problem| eprintln!("Could not remove expired events of {problem}"));
    let problem_count = problems.len();
    problems.truncate(SHOWN);
    server.store.change_setting(LAST, &Last { time: now, problems, problem_count })
}

/// Remove the expired events of one search. Leaves it alone if it is running, or if
/// anything changed meanwhile: the next time comes in an hour.
fn expire(server: &Server, search: &Stored, days: u32, now: i64) -> Result<()> {
    let (id, path, new) = (&search.id, server.path(&search.id), server.dir().join(TEMPORARY));
    let upto = now - i64::from(days) * DAY;
    let stat = || -> Result<(u64, SystemTime)> {
        let file = path.metadata()?;
        Ok((file.len(), file.modified()?))
    };
    if !path.exists() {
        return Ok(()); // its owner just deleted it
    }
    let before = stat()?;
    let mut report = None;
    if search.sum(upto).1 > 0 {
        clean_up(server.dir())?;
        let mut file = BufWriter::new(store::create_new(&new)?);
        copy_without(id, &path, upto, now, &mut file)?;
        let file = file.into_inner()?;
        // Old files without dates count from this
        file.set_modified(before.1)?;
        file.sync_all()?;
        report = Some(api::read_end(&new)?.3);
    }
    {
        // Nobody can start it, keep it or change the limit from here on
        let mut searches = server.searches();
        if searches.get(id).is_some_and(|entry| entry.state.is_active()) || !stat().is_ok_and(|now| now == before) {
            return Ok(());
        }
        let done = server.store.write(|db| {
            let due = stored(db, Some(id))?.pop().is_some_and(|search| search.is_past(upto) && !search.is_kept(now));
            let limit = setting(db)?;
            if !due || limit.days != Some(days) || limit.starts > now {
                return Ok(false);
            }
            let details = json!({ "search": { "id": id, "owner": search.owner }, "days": days });
            let audit = |outcome| server.audit.write(&Who::default(), Action::RemoveEvents, outcome, details.clone());
            audit(Outcome::Success).context("the audit log can't be written")?;
            if report.is_some()
                && let Err(error) = std::fs::rename(&new, &path)
            {
                let _ = audit(Outcome::Failure);
                return Err(error).context("could not replace its results file");
            }
            db.execute("INSERT OR REPLACE INTO expired (search, upto) VALUES (?1, ?2)", params![id, upto])?;
            anyhow::Ok(true)
        })?;
        let Some(report) = report.filter(|_| done) else {
            return Ok(());
        };
        if let Some(entry) = searches.get_mut(id) {
            entry.replace_report(report);
        }
    }
    server.remember(id);
    Ok(())
}

// Request handlers

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/searches/{id}/keep", post(keep_search))
        .route("/api/investigations/{id}/keep", post(keep_investigation))
        .with_state(server)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    /// A limit to try out
    days: Option<u32>,
}

fn check_days(days: u32) -> Reply<()> {
    if (1..=MAX_DAYS).contains(&days) { Ok(()) } else { Err(bad(format!("days must be from 1 to {MAX_DAYS}"))) }
}

/// What a limit would remove, the first time
struct Preview {
    first_removal: i64,
    upto: i64,
    due: Vec<Stored>,
    /// Past the limit, but in an open investigation or kept
    kept: usize,
    sources: Sources,
}

fn preview(server: &Server, analyst: &Analyst, days: u32, now: i64) -> Result<Preview> {
    server.read_unread()?;
    let setting: Setting = server.store.setting(SETTING)?;
    let first_removal = setting.first_removal(days, now);
    let upto = first_removal - i64::from(days) * DAY;
    server.store.read(|db| {
        let past = stored(db, None)?.into_iter().filter(|search| search.is_past(upto));
        let (kept, due): (Vec<Stored>, Vec<Stored>) = past.partition(|search| search.is_kept(first_removal));
        let unsure = due.iter().filter(|search| analyst.needs_check(&search.owner)).filter_map(|search| search.sources);
        Ok(Preview { first_removal, upto, kept: kept.len(), sources: Sources::read(db, unsure)?, due })
    })
}

impl Preview {
    /// How much a search has says that it had matches, so that needs access to its data.
    fn record(&self, analyst: &Analyst) -> Value {
        let (mut events, mut bytes, mut hidden, mut shown) = (0, 0, 0, Vec::new());
        for search in &self.due {
            let sum = self.sources.can_read(analyst, &search.owner, search.sources).then(|| search.sum(self.upto));
            match sum {
                Some(sum) => (events, bytes) = (events + sum.0, bytes + sum.1),
                None => hidden += 1,
            }
            if shown.len() < SHOWN {
                shown.push(json!({
                    "id": search.id, "created": (search.created > 0).then(|| iso(search.created)),
                    "owner": search.owner.as_deref().and_then(api::owner_name), "target": search.target,
                    "name": search.name, "first_ioc": search.first_ioc,
                    "events": sum.map(|sum| sum.0), "bytes": sum.map(|sum| sum.1)
                }));
            }
        }
        json!({
            "first_removal": iso(self.first_removal), "read_before": iso(self.upto), "searches": self.due.len(),
            "events": events, "bytes": bytes, "hidden_searches": hidden, "kept_searches": self.kept, "oldest": shown
        })
    }
}

/// The limit, what is kept, and what a limit would remove
pub async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    query: Result<Query<Wanted>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(Wanted { days }) = query?;
    days.map(check_days).transpose()?;
    let now = Time::now().millis();
    let (this, who) = (server.clone(), caller.clone());
    let (mut reply, preview) = blocking(move || {
        let setting: Setting = this.store.setting(SETTING)?;
        let Last { time, problems, problem_count } = this.store.setting(LAST)?;
        let kept: Vec<Value> = this.store.read(|db| {
            let mut find = db
                .prepare_cached("SELECT kind, id, until, by, reason, time FROM kept WHERE until > ?1 ORDER BY until")?;
            let all = find.query_map([now], |row| {
                let mut record = kept_record(row, 2)?;
                record["kind"] = json!(row.get::<_, String>(0)?);
                record["id"] = json!(row.get::<_, String>(1)?);
                Ok(record)
            })?;
            all.collect::<rusqlite::Result<_>>()
        })?;
        let preview = days.or(setting.days).map(|days| preview(&this, &who, days, now)).transpose()?;
        let mut reply = setting.record();
        reply["kept"] = json!(kept);
        reply["last"] = json!(
            (time > 0).then(|| json!({ "time": iso(time), "problems": problems, "problem_count": problem_count }))
        );
        Ok((reply, preview))
    })
    .await?;
    if let Some(preview) = &preview {
        caller.learn(preview.sources.names()).await;
    }
    reply["preview"] = json!(preview.map(|preview| preview.record(&caller)));
    Ok(Json(reply))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewLimit {
    /// None to turn it off
    days: Option<u32>,
    /// `searches` in the preview that the admin saw
    seen: Option<usize>,
}

pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<NewLimit>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(NewLimit { days, seen }) = body?;
    days.map(check_days).transpose()?;
    let now = Time::now().millis();
    if let Some(days) = days {
        let (this, who) = (server.clone(), caller.clone());
        let due = blocking(move || preview(&this, &who, days, now)).await?.due.len();
        if seen.is_none_or(|seen| seen < due) {
            let error =
                format!("this would remove the events of {due} searches, which is not what you saw: look again");
            return Err(Failure(StatusCode::CONFLICT, json!({ "error": error, "searches": due })));
        }
    }
    let old: Setting = server.store.setting(SETTING).map_err(broken)?;
    let starts = days.map_or(0, |days| old.first_removal(days, now));
    let setting = Setting { days, starts, by: caller.name.clone(), time: Some(now) };
    server.record(
        &caller,
        Action::ChangeExpiry,
        json!({ "setting": { "days": days }, "earlier": { "days": old.days } }),
    )?;
    server.store.change_setting(SETTING, &setting).map_err(broken)?;
    Ok(Json(setting.record()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keep {
    /// None to let the events expire as usual
    until: Option<String>,
    #[serde(default)]
    reason: String,
}

impl Keep {
    /// The date in milliseconds since 1970, and the reason
    fn check(self, now: i64) -> Reply<Option<(i64, String)>> {
        let Some(until) = self.until else {
            return Ok(None);
        };
        let until = Time::parse(&until)
            .map_err(|_| bad(format!("{until:?} is not a time such as 2027-07-01T00:00:00Z")))?
            .millis();
        if until <= now || until > now + MAX_KEPT {
            return Err(bad("choose a date in the next 12 months. You can do this again later"));
        }
        let reason = self.reason.trim();
        if reason.is_empty() || reason.chars().count() > MAX_REASON || reason.chars().any(is_unfit) {
            return Err(bad(format!("give a reason of up to {MAX_REASON} characters, on one line")));
        }
        Ok(Some((until, reason.into())))
    }
}

/// `details` name the search or investigation, for the audit log.
async fn save_kept(
    server: Arc<Server>,
    caller: Caller,
    (kind, id): (&'static str, String),
    keep: Option<(i64, String)>,
    mut details: Value,
) -> Reply<Json<Value>> {
    let now = Time::now().millis();
    details["keep_until"] = json!(keep.as_ref().map(|(until, _)| iso(*until)));
    let saved = blocking(move || {
        Ok(server.store.write(|db| {
            match &keep {
                Some((until, reason)) => db.execute(
                    "INSERT OR REPLACE INTO kept (kind, id, until, by, reason, time) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![kind, id, until, caller.name, reason, now],
                )?,
                None => db.execute("DELETE FROM kept WHERE kind = ?1 AND id = ?2", [kind, &id])?,
            };
            server.record(&caller, Action::KeepEvents, details)?;
            Ok::<_, Failure>(kept(db, kind, &id, now)?)
        }))
    });
    Ok(Json(json!({ "kept": saved.await?? })))
}

/// Keep the events of a search longer. Whoever can see them can do this, whoever made
/// the search. Admins can end it without access.
async fn keep_search(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Keep>, JsonRejection>,
) -> Reply<Json<Value>> {
    let keep = body?.0.check(Time::now().millis())?;
    let (can_read, details) = server.can_read(&id, &caller).await?;
    if !can_read && !(keep.is_none() && caller.is_admin()) {
        server.audit.try_write(&caller.who, Action::KeepEvents, Outcome::Failure, details);
        return Err(failure(StatusCode::FORBIDDEN, api::NO_ACCESS));
    }
    save_kept(server, caller, ("search", id), keep, details).await
}

/// The same for all the searches in an investigation, once it is closed
async fn keep_investigation(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<Keep>, JsonRejection>,
) -> Reply<Json<Value>> {
    let keep = body?.0.check(Time::now().millis())?;
    server.store.read(|db| crate::investigations::is_there(db, id))?;
    let details = json!({ "investigation": { "id": id } });
    save_kept(server, caller, ("investigation", id.to_string()), keep, details).await
}

/// Let everything in a results file expire, and check that nothing else changed.
#[cfg(test)]
pub fn check_file(path: &Path) {
    let read = |path: &Path| {
        let (scope, state, message, mut report) = api::read_end(path).unwrap();
        for result in report["results"].as_array_mut().into_iter().flatten() {
            count_removed(result, 0); // files that were never changed don't need the second number
            let sum = result["events_saved"].as_u64().unwrap() + result["events_removed"].as_u64().unwrap();
            (result["events_saved"], result["events_removed"]) = (json!(sum), Value::Null);
        }
        if report.is_object() {
            report["events_removed_at"] = Value::Null;
        }
        (scope, state, message, report)
    };
    let new = path.with_extension("tmp");
    let before = read(path);
    let saved: u64 = runs("x", path).unwrap().iter().map(|run| run.events).sum();
    copy_without("x", path, i64::MAX, 0, &mut File::create(&new).unwrap()).unwrap();
    assert_eq!(read(&new), before);
    assert_eq!(runs("x", &new).unwrap().iter().map(|run| run.bytes).sum::<u64>(), 0);
    assert!(!std::fs::read_to_string(&new).unwrap().contains("\"type\":\"event\""));
    if before.3["events_removed_at"].is_null() && !before.3.is_null() {
        let (_, _, _, report) = api::read_end(&new).unwrap();
        let results = report["results"].as_array().unwrap().iter();
        let left: u64 = results.clone().map(|result| result["events_saved"].as_u64().unwrap()).sum();
        let removed: u64 = results.map(|result| result["events_removed"].as_u64().unwrap()).sum();
        assert_eq!(left, 0);
        assert!(removed >= saved);
    }
    std::fs::rename(&new, path).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users, with_admins};
    use crate::store::TestDir;

    fn now() -> i64 {
        Time::now().millis()
    }

    /// Set a limit, and return the reply. eve is the admin.
    async fn set(eve: &Test, days: u32) -> Value {
        let seen = eve.get(&format!("admin/expiry?days={days}")).await["preview"]["searches"].clone();
        let (status, reply) = eve.post("admin/expiry", json!({ "days": days, "seen": seen })).await;
        assert_eq!(status, 200, "{reply}");
        reply
    }

    async fn expire(server: &Arc<Server>, days: i64) {
        let server = server.clone();
        tokio::task::spawn_blocking(move || remove_expired(&server, now() + days * DAY)).await.unwrap().unwrap();
    }

    fn removals(test: &Test) -> usize {
        test.audited().iter().filter(|line| line["event"]["action"] == "remove-events").count()
    }

    #[test]
    fn one_search_is_found_without_reading_all() {
        let dir = TestDir::new("expiry-query");
        let store = crate::store::Store::open(&dir.0).unwrap();
        let steps: Vec<String> = store
            .read(|db| {
                let mut explain = db.prepare(&format!("EXPLAIN QUERY PLAN {}", find_stored(true)))?;
                explain.query_map(params!["x", 0], |row| row.get(3))?.collect::<rusqlite::Result<_>>()
            })
            .unwrap();
        assert!(steps.iter().any(|step| step.starts_with("SEARCH s USING INDEX")), "{steps:?}");
    }

    #[tokio::test]
    async fn events_expire_but_what_was_found_and_covered_stays() {
        let (test, server) =
            Test::and_server("expiry", with_admins(elastic_with_users(Arc::default()).await), |_| ()).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let search = bob.begin().await;
        let before = bob.wait(&search, "complete").await;
        assert_eq!(before["expiry"], Value::Null);
        let id = search.strip_prefix("searches/").unwrap();
        // Nothing happens until an admin sets a limit
        expire(&server, 3_000).await;
        assert_eq!(bob.get(&search).await, before);

        // eve can't read all of the data, so she isn't told whether there are events
        let preview = eve.get("admin/expiry?days=3").await["preview"].clone();
        assert_eq!((&preview["searches"], &preview["hidden_searches"]), (&json!(1), &json!(1)));
        assert_eq!((&preview["events"], &preview["oldest"][0]["events"]), (&json!(0), &Value::Null));
        assert_eq!(eve.get("admin/expiry?days=30").await["preview"]["searches"], 0);
        assert_eq!(eve.post("admin/expiry", json!({ "days": 3, "seen": 0 })).await.0, 409);
        assert_eq!(eve.post("admin/expiry", json!({ "days": 3 })).await.0, 409);
        assert_eq!(eve.post("admin/expiry", json!({ "days": 0, "seen": 9 })).await.0, 400);
        set(&eve, 3).await;
        let expiry = bob.get(&search).await["expiry"].clone();
        let removal = millis(&expiry["removal"]).unwrap();
        assert!((removal - now() - NOTICE).abs() < 60_000, "not at once: {expiry}");
        assert_eq!(eve.get(&search).await["expiry"], Value::Null, "this would say that it has matches");
        expire(&server, 6).await;
        assert_eq!(bob.get(&search).await["report"], before["report"]);

        // Kept, in an investigation, and then neither
        let until = |days: i64| json!({ "until": iso(now() + days * DAY), "reason": "for the report" });
        let keep = format!("{search}/keep");
        assert_eq!(eve.post(&keep, until(20)).await.0, 403);
        for bad in
            [until(-1), until(400), json!({ "until": iso(now() + DAY) }), json!({ "until": "soon", "reason": "x" })]
        {
            assert_eq!(ann.post(&keep, bad.clone()).await.0, 400, "{bad}");
        }
        assert_eq!(ann.post(&keep, until(20)).await.0, 200);
        assert_eq!(bob.get(&search).await["expiry"]["kept"]["by"], "ann");
        assert_eq!(eve.get("admin/expiry").await["kept"][0]["id"], id);
        expire(&server, 19).await;
        assert_eq!(eve.post(&keep, json!({ "until": null })).await.0, 200, "admins can end it");
        let (_, investigation) = bob.post("investigations", json!({ "title": "x", "searches": [id] })).await;
        assert_eq!(bob.get(&search).await["expiry"]["in_open_investigation"], true);
        expire(&server, 300).await;
        let closed = json!({ "version": 1, "status": "closed", "conclusion": "done" });
        assert_eq!(bob.post("investigations/1", closed).await.0, 200, "{investigation}");
        expire(&server, 13).await;
        assert_eq!(bob.post("investigations/1/keep", until(40)).await.0, 200);
        expire(&server, 39).await;
        assert_eq!(bob.get("investigations/1").await["expiry"]["kept"]["by"], "bob");
        assert_eq!(bob.get(&search).await["report"], before["report"]);
        assert_eq!(removals(&test), 0);
        let page = bob.get(&format!("{search}/events?limit=1")).await;
        assert_eq!(page["events_removed"], 0);

        expire(&server, 41).await;
        let after = bob.get(&search).await;
        assert_eq!((&after["state"], &after["matches"]), (&json!("complete"), &json!(1)));
        let (old, new) = (&before["report"]["results"], &after["report"]["results"]);
        assert_eq!((&new[0]["result"], &new[0]["events"]), (&json!("match"), &json!(2)));
        assert_eq!((&new[0]["events_saved"], &new[0]["events_removed"]), (&json!(0), &json!(2)));
        assert_eq!((&new[1]["result"], &new[1]["events_removed"]), (&json!("no match"), &json!(0)));
        for name in ["first_match", "last_match", "matched_fields", "coverage"] {
            assert_eq!(old[0][name], new[0][name]);
        }
        assert!(after["report"]["events_removed_at"].is_string());
        assert_eq!(after["expiry"], Value::Null);
        assert!(!std::fs::read_to_string(server.path(id)).unwrap().contains("\"event\":{"));
        assert!(!test.dir.join(TEMPORARY).exists());

        // Every way to look at them says so
        let events = bob.get(&format!("{search}/events")).await;
        assert_eq!((&events["events"], &events["events_removed"]), (&json!([]), &json!(2)));
        assert_eq!(
            bob.status(&format!("{search}/events?after={}", page["next"])).await,
            400,
            "not the end of the list"
        );
        assert_eq!(bob.get(&format!("{search}/timeline")).await["events_removed"], 2);
        assert!(bob.text(&format!("{search}/events.csv")).await.contains("NOT IN THIS FILE: 2 saved events"));
        let clean = bob.text(&format!("{search}/events.csv?ioc=198.51.100.2")).await;
        assert_eq!(clean.lines().count(), 1);
        let report = bob.get("investigations/1/report").await;
        assert_eq!((&report["results"][0]["result"], &report["results"][0]["events"]), (&json!("match"), &json!(2)));
        assert!(report["events_removed_at"].is_string());
        assert!(bob.text("investigations/1/report.html").await.contains("because they had expired"));
        let history = bob.get("history?ioc=198.51.100.1&ioc_type=ip").await["searches"][0].clone();
        assert_eq!((&history["result"], &history["events"]), (&json!("match"), &json!(2)));

        // It is written down once, without saying whether there was anything
        assert_eq!(removals(&test), 1);
        expire(&server, 60).await;
        assert_eq!(removals(&test), 1);
        let line = test.audited().into_iter().find(|line| line["event"]["action"] == "remove-events").unwrap();
        assert_eq!((&line["lauger"]["search"]["id"], &line["user"]), (&json!(id), &Value::Null));
        assert!(!line.to_string().contains("events\":"));

        // Searching again has its own events
        let next = bob.post(&format!("{search}/again"), json!({})).await.1["id"].as_str().unwrap().to_string();
        let next = format!("searches/{next}");
        bob.wait(&next, "ready").await;
        bob.post(&format!("{next}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = bob.wait(&next, "complete").await;
        assert_eq!(done["report"]["results"][0]["events"], 2);
        assert_eq!(done["report"]["results"][0]["result"], "match");
    }

    #[tokio::test]
    async fn searches_without_events_expire_in_the_log_too() {
        let (test, server) =
            Test::and_server("expiry-none", with_admins(elastic_with_users(Arc::default()).await), |_| ()).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let body = json!({ "target": "logs", "iocs": "198.51.100.1", "from": "1970-01-01T00:00:00Z" });
        let planned = bob.post("searches", body).await.1["id"].as_str().unwrap().to_string();
        bob.wait(&format!("searches/{planned}"), "ready").await;
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        // As if nothing had matched
        let path = server.path(search.strip_prefix("searches/").unwrap());
        check_file(&path);
        set(&eve, 1).await;
        expire(&server, 10).await;
        // One that never searched anything has nothing that could expire
        assert_eq!(removals(&test), 1);

        // Without an audit log nothing is removed, and the admin sees why
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        std::fs::rename(test.dir.join("audit"), test.dir.join("aside")).unwrap();
        expire(&server, 10).await;
        let text = std::fs::read_to_string(server.path(search.strip_prefix("searches/").unwrap())).unwrap();
        assert!(text.contains("\"type\":\"event\""));
        std::fs::rename(test.dir.join("aside"), test.dir.join("audit")).unwrap();
        let last = eve.get("admin/expiry").await["last"].clone();
        assert_eq!(last["problem_count"], 1);
        assert!(last["problems"][0].as_str().unwrap().contains("audit log"), "{last}");
        expire(&server, 10).await;
        assert_eq!((removals(&test), &eve.get("admin/expiry").await["last"]["problem_count"]), (2, &json!(0)));
    }

    /// The file of a search in two runs, with events copied from an earlier search. The
    /// last event is from a request that timed out.
    fn file() -> String {
        let first = json!({
            "type": "search", "version": 1, "target": "logs", "start": iso(0), "end": iso(9), "search_message": false,
            "iocs": [["ip", "198.51.100.1", ""], ["ip", "198.51.100.2", ""]]
        });
        let event = |ioc: u8| json!({ "type": "event", "ioc": format!("198.51.100.{ioc}"), "ioc_type": "ip", "event": { "ioc": ioc } });
        let searched = |ioc: u8, more: Value| {
            let found = json!({ "ioc": ioc - 1, "events": 5, "events_saved": 1, "fields": {}, "first_match": iso(1), "last_match": iso(2) });
            let mut record = json!({
                "type": "searched", "index": format!("i{ioc}"), "batch": 0, "shard": null, "ioc_types": ["ip"],
                "from": iso(0), "to": iso(9), "matches": [found]
            });
            record.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            record
        };
        let result = |ioc: u8, saved: u8| json!({ "ioc": format!("198.51.100.{ioc}"), "result": "match", "events_saved": saved });
        let plan = |time: i64| json!({ "type": "plan", "time": iso(time), "indices": [] });
        let lines = [
            first,
            plan(20 * DAY),
            event(1),
            searched(1, json!({ "reused": "x", "read": iso(10 * DAY) })),
            event(1),
            searched(1, json!({ "reused": "19700116T000000000Z" })), // from before these had dates
            event(2),
            searched(2, json!({})),
            plan(30 * DAY),
            event(2),
            searched(2, json!({})),
            event(2),
            json!({ "type": "not_searched" }),
            json!({ "type": "result", "ioc": "198.51.100.1", "events_saved": 2 }),
            json!({ "type": "result", "ioc": "198.51.100.2", "events_saved": 3 }),
            json!({ "type": "report", "report": { "coverage": "partial", "results": [result(1, 2), result(2, 3)] } }),
        ];
        lines.iter().map(|line| format!("{line}\n")).collect()
    }

    #[test]
    fn copied_events_keep_their_age() {
        let dir = TestDir::new("expiry-runs");
        let (path, new) = (dir.0.join("x.ndjson"), dir.0.join("new"));
        std::fs::write(&path, file()).unwrap();
        let days = |path: &Path| -> Vec<(i64, u64)> {
            runs("x", path).unwrap().iter().map(|run| (run.read / DAY, run.events)).collect()
        };
        assert_eq!(days(&path), [(10, 1), (15, 1), (20, 1), (30, 2)]);
        let mut removed = Vec::new();
        for upto in [9, 10, 20, 30] {
            copy_without("x", &path, upto * DAY, upto * DAY, &mut File::create(&new).unwrap()).unwrap();
            if upto == 9 {
                assert_eq!(std::fs::read(&new).unwrap(), std::fs::read(&path).unwrap(), "nothing was old enough");
            }
            std::fs::rename(&new, &path).unwrap();
            let report = api::read_end(&path).unwrap().3;
            let number = |ioc: usize, name: &str| report["results"][ioc][name].as_u64().unwrap_or(0);
            removed.push([0, 1].map(|ioc| (number(ioc, "events_saved"), number(ioc, "events_removed"))));
        }
        assert_eq!(removed, [[(2, 0), (3, 0)], [(1, 1), (3, 0)], [(0, 2), (2, 1)], [(0, 2), (0, 3)]]);
        assert_eq!(days(&path), [(10, 0), (15, 0), (20, 0), (30, 0)]);
        let (_, journal) = crate::search::read_results(&path).unwrap();
        assert_eq!((journal.found[0].count, journal.found[0].saved, journal.found[0].removed), (10, 0, 2));
        assert_eq!(journal.removed_at, Some(30 * DAY));
    }

    #[test]
    fn a_file_cut_short_loses_its_last_event_and_a_damaged_one_is_left_alone() {
        let dir = TestDir::new("expiry-cut");
        let path = dir.0.join("x.ndjson");
        let text = file();
        let cut = text.match_indices("\"event\":{").nth(3).unwrap().0 + 20;
        std::fs::write(&path, &text[..cut]).unwrap();
        let mut new = Vec::new();
        copy_without("x", &path, i64::MAX, 0, &mut new).unwrap();
        assert!(new.ends_with(b"\n") && !String::from_utf8(new).unwrap().contains("\"type\":\"event\""));
        std::fs::write(&path, text.replacen("{\"type\":\"not_searched\"}", "nonsense", 1)).unwrap();
        assert!(runs("x", &path).is_err());
        assert!(copy_without("x", &path, i64::MAX, 0, &mut Vec::new()).is_err());
    }
}
