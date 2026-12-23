//! Investigations: the searches around one incident, with notes, people and one report
//! over all of them. API.md describes the requests.
//!
//! Everyone can read and change every investigation, as with searches. What a search
//! found is never kept here. It is only in the report, which `combined` makes anew
//! from the results files that the analyst has access to.
//!
//! Nothing gets lost: a change made on top of a version that is no longer the latest is
//! refused with the latest one, earlier texts are kept, and every change is listed.

use crate::affected::Affected;
use crate::api::{Failure, Reply, Server, State, bad, blocking, broken, failure, owner_name};
use crate::audit::Action;
use crate::auth::Caller;
use crate::combined::{self, Combined, Input};
use crate::expiry;
use crate::given::{self, Given};
use crate::history::{self, Live};
use crate::ioc::{self, Kind};
use crate::journal::iso;
use crate::names::is_unfit;
use crate::report;
use crate::steps;
use crate::time::Time;
use crate::timeline;
use anyhow::Result;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Extension, Path as UrlPath, Query, State as Shared};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::types::Value as Sql;
use rusqlite::{Connection, Transaction, params, params_from_iter};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

const MAX_TITLE: usize = 200;
const MAX_TEXT: usize = 50_000;
const MAX_REASON: usize = 1_000;
const MAX_LINK: usize = 2_000;
const MAX_TAGS: usize = 20;
const MAX_TAG: usize = 40;
const MAX_PEOPLE: usize = 100;
const MAX_SEARCHES: usize = 200;
/// The latest changes that the page gets
const SHOWN_CHANGES: usize = 200;

/// For `store::STEPS`. Times are in milliseconds since 1970, and people are
/// "<realm>/<user name>", or null without sign-in.
pub fn make_tables(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE investigation
         (id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER NOT NULL, title TEXT NOT NULL,
          summary TEXT NOT NULL, link TEXT NOT NULL, status TEXT NOT NULL, conclusion TEXT NOT NULL,
          owner TEXT, created INTEGER NOT NULL, created_by TEXT, updated INTEGER NOT NULL) STRICT;
         CREATE INDEX investigation_updated ON investigation (updated);
         CREATE TABLE investigation_tag
         (investigation INTEGER NOT NULL REFERENCES investigation, tag TEXT NOT NULL,
          PRIMARY KEY (investigation, tag)) STRICT, WITHOUT ROWID;
         CREATE TABLE investigation_person
         (investigation INTEGER NOT NULL REFERENCES investigation, person TEXT NOT NULL,
          PRIMARY KEY (investigation, person)) STRICT, WITHOUT ROWID;
         -- By the name of the results file, which can be gone
         CREATE TABLE investigation_search
         (investigation INTEGER NOT NULL REFERENCES investigation, search TEXT NOT NULL,
          added INTEGER NOT NULL, added_by TEXT, PRIMARY KEY (investigation, search)) STRICT, WITHOUT ROWID;
         CREATE INDEX investigation_of_search ON investigation_search (search);
         CREATE TABLE investigation_note
         (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation INTEGER NOT NULL REFERENCES investigation) STRICT;
         CREATE INDEX note_of_investigation ON investigation_note (investigation);
         -- Every version of a note. An empty text means that it was removed.
         CREATE TABLE investigation_note_text
         (note INTEGER NOT NULL REFERENCES investigation_note, version INTEGER NOT NULL, text TEXT NOT NULL,
          author TEXT, time INTEGER NOT NULL, PRIMARY KEY (note, version)) STRICT, WITHOUT ROWID;
         -- What the team makes of a match. The newest line for an IOC counts, and an
         -- empty mark takes it back.
         CREATE TABLE investigation_mark
         (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation INTEGER NOT NULL REFERENCES investigation,
          kind TEXT NOT NULL, value TEXT NOT NULL, mark TEXT NOT NULL, reason TEXT NOT NULL,
          author TEXT, time INTEGER NOT NULL) STRICT;
         CREATE INDEX mark_of_investigation ON investigation_mark (investigation, kind, value);
         -- Who changed what, as JSON with the earlier values
         CREATE TABLE investigation_change
         (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation INTEGER NOT NULL REFERENCES investigation,
          time INTEGER NOT NULL, person TEXT, what TEXT NOT NULL) STRICT;
         CREATE INDEX change_of_investigation ON investigation_change (investigation);",
    )?;
    Ok(())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/investigations", get(list).post(create))
        .route("/api/investigations/{id}", get(show).post(change))
        .route("/api/investigations/{id}/searches", post(change_searches))
        .route("/api/investigations/{id}/notes", post(add_note))
        .route("/api/investigations/{id}/notes/{note}", get(show_note).post(change_note))
        .route("/api/investigations/{id}/marks", post(mark))
        .route("/api/investigations/{id}/marks/several", post(mark_several))
        .route("/api/investigations/{id}/report", get(show_report))
        .route("/api/investigations/{id}/affected", get(show_affected))
        .route("/api/investigations/{id}/report.html", get(export_html))
        .route("/api/investigations/{id}/report.csv", get(export_csv))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(server)
}

// Checking what analysts send

/// One line that others will see
pub fn line(name: &str, text: &str, most: usize) -> Reply<String> {
    let text = text.trim();
    if text.chars().count() > most || text.chars().any(is_unfit) {
        return Err(bad(format!("{name} can have up to {most} characters, on one line")));
    }
    Ok(text.into())
}

fn title(text: &str) -> Reply<String> {
    let title = line("the title", text, MAX_TITLE)?;
    if title.is_empty() { Err(bad("an investigation needs a title")) } else { Ok(title) }
}

fn long_text(name: &str, text: &str) -> Reply<String> {
    let text = text.trim().replace("\r\n", "\n");
    if text.chars().count() > MAX_TEXT {
        return Err(bad(format!("{name} can have up to {MAX_TEXT} characters")));
    }
    Ok(text)
}

/// The page makes this a link, so it must not be able to run anything.
fn link(text: &str) -> Reply<String> {
    let link = line("the link", text, MAX_LINK)?;
    let is_web = ["http://", "https://"].iter().any(|start| link.starts_with(start));
    if !link.is_empty() && (!is_web || link.contains(char::is_whitespace)) {
        return Err(bad("the link must start with https:// or http://"));
    }
    Ok(link)
}

fn tags(tags: &[String]) -> Reply<BTreeSet<String>> {
    let tags = tags.iter().map(|tag| Ok(line("a tag", tag, MAX_TAG)?.to_lowercase()));
    let mut tags = tags.collect::<Reply<BTreeSet<String>>>()?;
    tags.remove("");
    if tags.len() > MAX_TAGS {
        return Err(bad(format!("use up to {MAX_TAGS} tags")));
    }
    Ok(tags)
}

// Reading

fn now() -> i64 {
    Time::now().millis()
}

pub fn person(id: &str) -> Value {
    json!({ "id": id, "name": owner_name(id).unwrap_or_else(|| id.into()) })
}

pub fn person_name(id: Option<String>) -> Option<String> {
    owner_name(&id?)
}

fn texts(db: &Connection, query: &str, id: i64) -> rusqlite::Result<Vec<String>> {
    db.prepare_cached(query)?.query_map([id], |row| row.get(0))?.collect()
}

fn searches_of(db: &Connection, id: i64) -> rusqlite::Result<Vec<String>> {
    texts(db, "SELECT search FROM investigation_search WHERE investigation = ?1 ORDER BY added, search", id)
}

pub fn is_there(db: &Connection, id: i64) -> Reply<()> {
    let there = db.prepare_cached("SELECT 1 FROM investigation WHERE id = ?1")?.exists([id])?;
    if there { Ok(()) } else { Err(failure(StatusCode::NOT_FOUND, "no such investigation")) }
}

/// Closed ones stay as they are, so that a report can be trusted later.
pub fn check_open(db: &Connection, id: i64) -> Reply<()> {
    is_there(db, id)?;
    let status: String = db.query_row("SELECT status FROM investigation WHERE id = ?1", [id], |row| row.get(0))?;
    if status == "open" {
        return Ok(());
    }
    Err(failure(StatusCode::CONFLICT, "this investigation is closed: open it again to change it"))
}

/// Do they lead it, or are they one of its people?
pub fn is_on(db: &Connection, id: i64, caller: &Caller) -> rusqlite::Result<bool> {
    let mut find = db.prepare_cached(
        "SELECT owner FROM investigation WHERE id = ?1
         UNION ALL SELECT person FROM investigation_person WHERE investigation = ?1",
    )?;
    let people = find.query_map([id], |row| row.get(0))?.collect::<rusqlite::Result<Vec<Option<String>>>>()?;
    Ok(people.iter().any(|person| caller.owns(person)))
}

/// If a timeline is only for those on it, nobody else may put themselves there. Admins may,
/// because the lead can be gone, and everyone sees it.
fn may_change_people(db: &Connection, id: i64, caller: &Caller) -> rusqlite::Result<bool> {
    Ok(caller.is_admin() || timeline::may_read(db, id, caller)?)
}

/// What is in the list
fn brief(db: &Connection, id: i64, caller: &Caller) -> Reply<Value> {
    is_there(db, id)?;
    let mut record = db
        .prepare_cached(
            "SELECT version, title, summary, link, status, conclusion, owner, created, created_by, updated,
              (SELECT count(*) FROM investigation_search WHERE investigation = id),
              (SELECT count(*) FROM investigation_note n JOIN investigation_note_text t ON t.note = n.id
               WHERE n.investigation = investigation.id AND t.text != ''
                AND t.version = (SELECT max(version) FROM investigation_note_text WHERE note = n.id))
             FROM investigation WHERE id = ?1",
        )?
        .query_row([id], |row| {
            let text = |place| row.get::<_, String>(place);
            let owner: Option<String> = row.get(6)?;
            Ok(json!({
                "id": id, "version": row.get::<_, i64>(0)?, "title": text(1)?, "summary": text(2)?, "link": text(3)?,
                "status": text(4)?, "conclusion": text(5)?, "owner": owner.as_deref().map(person),
                "created": iso(row.get(7)?), "created_by": person_name(row.get(8)?), "updated": iso(row.get(9)?),
                "search_count": row.get::<_, i64>(10)?, "note_count": row.get::<_, i64>(11)?
            }))
        })?;
    record["tags"] = json!(texts(db, "SELECT tag FROM investigation_tag WHERE investigation = ?1 ORDER BY tag", id)?);
    let people = texts(db, "SELECT person FROM investigation_person WHERE investigation = ?1 ORDER BY person", id)?;
    record["joined"] = json!(people.iter().any(|id| caller.owns(&Some(id.clone()))));
    record["reads_timeline"] = json!(timeline::may_read(db, id, caller)?);
    record["can_change_people"] = json!(may_change_people(db, id, caller)?);
    record["people"] = people.iter().map(|id| person(id)).collect();
    Ok(record)
}

fn notes(db: &Connection, id: i64) -> Reply<Vec<Value>> {
    let mut find = db.prepare_cached(
        "SELECT n.id, last.version, last.text, first.author, first.time, last.author, last.time
         FROM investigation_note n
         JOIN investigation_note_text first ON first.note = n.id AND first.version = 1
         JOIN investigation_note_text last ON last.note = n.id
          AND last.version = (SELECT max(version) FROM investigation_note_text WHERE note = n.id)
         WHERE n.investigation = ?1 ORDER BY n.id",
    )?;
    let notes = find.query_map([id], |row| {
        let version: i64 = row.get(1)?;
        let edited = json!({ "by": person_name(row.get(5)?), "time": iso(row.get(6)?) });
        Ok(json!({
            "id": row.get::<_, i64>(0)?, "version": version, "text": row.get::<_, String>(2)?,
            "author": person_name(row.get(3)?), "time": iso(row.get(4)?),
            "edited": if version > 1 { edited } else { Value::Null }
        }))
    })?;
    Ok(notes.collect::<rusqlite::Result<_>>()?)
}

/// Everything but what the searches found
fn whole(db: &Connection, id: i64, caller: &Caller, live: &Live) -> Reply<Value> {
    let mut record = brief(db, id, caller)?;
    let mut searches = Vec::new();
    let mut find = db.prepare_cached(
        "SELECT search, added, added_by FROM investigation_search WHERE investigation = ?1 ORDER BY added, search",
    )?;
    let rows = find.query_map([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    for row in rows {
        let (search, added, by): (String, i64, Option<String>) = row?;
        let known = history::brief(db, &search).map_err(broken)?;
        let mut line = known.map_or(json!({ "id": search, "state": "lost" }), |known| known.record(caller, live));
        line["added"] = json!(iso(added));
        line["added_by"] = json!(person_name(by));
        searches.push(line);
    }
    record["searches"] = json!(searches);
    record["steps"] = json!(steps::of(db, id)?);
    let sees_timeline = timeline::may_read(db, id, caller)?;
    // Null says that there can be one
    record["timeline"] = if sees_timeline { json!(timeline::of(db, id)?) } else { Value::Null };
    record["notes"] = json!(notes(db, id)?);
    record["expiry"] = expiry::of_investigation(db, id).map_err(broken)?;
    let mut find = db.prepare_cached(
        "SELECT time, person, what FROM investigation_change WHERE investigation = ?1 ORDER BY id DESC LIMIT ?2",
    )?;
    let changes = find.query_map((id, SHOWN_CHANGES as i64), |row| {
        let what: String = row.get(2)?;
        let mut what: Value = serde_json::from_str(&what).unwrap_or_default();
        if !sees_timeline && what.get("timeline").is_some() {
            what["timeline"] = Value::Null;
        }
        Ok(json!({ "time": iso(row.get(0)?), "by": person_name(row.get(1)?), "what": what }))
    })?;
    record["changes"] = json!(changes.collect::<rusqlite::Result<Vec<_>>>()?);
    // lauger keeps no list of users, so these are the ones who have done something
    record["known_people"] = known_people(db, caller)?.iter().map(|id| person(id)).collect();
    Ok(record)
}

/// Everyone who signed in, made a search or worked on an investigation
pub fn known_people(db: &Connection, caller: &Caller) -> rusqlite::Result<BTreeSet<String>> {
    let mut find = db.prepare_cached(
        "SELECT owner FROM past_search WHERE owner IS NOT NULL UNION SELECT person FROM investigation_person
         UNION SELECT person FROM investigation_change WHERE person IS NOT NULL UNION SELECT id FROM person",
    )?;
    let mut people: BTreeSet<String> = find.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
    people.extend(caller.owner.clone());
    Ok(people)
}

// Changing

/// One change to an investigation, in one transaction. If it can't be written to the
/// audit log, it does not happen. `work` returns what it did, for the list of changes
/// and for the audit log. Nothing if there was nothing to do.
pub async fn change_one(
    server: &Arc<Server>,
    caller: &Caller,
    id: i64,
    work: impl FnOnce(&Transaction, &Caller) -> Reply<Option<Did>> + Send + 'static,
) -> Reply<Value> {
    let (this, who) = (server.clone(), caller.clone());
    let live = server.live();
    let done = blocking(move || {
        Ok(this.store.write(|db| {
            if let Some(Did { what, details }) = work(db, &who)? {
                db.execute("UPDATE investigation SET updated = ?2 WHERE id = ?1", (id, now()))?;
                add_change(db, id, &who, &what)?;
                let mut investigation = json!({ "id": id });
                investigation.as_object_mut().into_iter().for_each(|all| all.extend(details.clone()));
                this.record(&who, Action::ChangeInvestigation, json!({ "investigation": investigation }))?;
            }
            whole(db, id, &who, &live)
        }))
    });
    done.await?
}

pub struct Did {
    what: Value,
    /// For the audit log, so nothing that was written
    details: Map<String, Value>,
}

impl Did {
    pub fn new(what: Value, details: Value) -> Reply<Option<Self>> {
        let Value::Object(details) = details else { unreachable!("details are an object") };
        Ok(Some(Self { what, details }))
    }
}

fn add_change(db: &Transaction, id: i64, caller: &Caller, what: &Value) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO investigation_change (investigation, time, person, what) VALUES (?1, ?2, ?3, ?4)",
        params![id, now(), caller.owner, what.to_string()],
    )?;
    Ok(())
}

/// Somebody else was faster. They get the latest, so that nothing is lost.
pub fn conflict(current: Value) -> Failure {
    let error = "someone else changed this in the meantime: look at their version first";
    Failure(StatusCode::CONFLICT, json!({ "error": error, "current": current }))
}

fn set_tags(db: &Transaction, id: i64, tags: &BTreeSet<String>) -> rusqlite::Result<()> {
    db.execute("DELETE FROM investigation_tag WHERE investigation = ?1", [id])?;
    for tag in tags {
        db.execute("INSERT INTO investigation_tag (investigation, tag) VALUES (?1, ?2)", (id, tag))?;
    }
    Ok(())
}

/// Returns the ones that were not there yet.
fn add_searches(db: &Transaction, id: i64, searches: &BTreeSet<String>, caller: &Caller) -> Reply<Vec<String>> {
    let mut added = Vec::new();
    for search in searches {
        if history::brief(db, search).map_err(broken)?.is_none() {
            return Err(failure(StatusCode::NOT_FOUND, format!("there is no search {search:?}")));
        }
        let new = db.execute(
            "INSERT OR IGNORE INTO investigation_search (investigation, search, added, added_by) VALUES (?1, ?2, ?3, ?4)",
            params![id, search, now(), caller.owner],
        )?;
        if new > 0 {
            added.push(search.clone());
        }
    }
    if searches_of(db, id)?.len() > MAX_SEARCHES {
        return Err(bad(format!("an investigation can have up to {MAX_SEARCHES} searches")));
    }
    Ok(added)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    title: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    link: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    searches: BTreeSet<String>,
}

async fn create(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let Json(new) = body?;
    let (title, summary, link) = (title(&new.title)?, long_text("the summary", &new.summary)?, link(&new.link)?);
    let tags = tags(&new.tags)?;
    let live = server.live();
    let made = blocking(move || {
        server.read_unread()?;
        Ok(server.store.write(|db| {
            db.execute(
                "INSERT INTO investigation
                 (version, title, summary, link, status, conclusion, owner, created, created_by, updated)
                 VALUES (1, ?1, ?2, ?3, 'open', '', ?4, ?5, ?4, ?5)",
                params![title, summary, link, caller.owner, now()],
            )?;
            let id = db.last_insert_rowid();
            set_tags(db, id, &tags)?;
            let searches = add_searches(db, id, &new.searches, &caller)?;
            add_change(db, id, &caller, &json!({ "created": true, "added": searches }))?;
            let details = json!({ "investigation": { "id": id, "added": searches } });
            server.record(&caller, Action::CreateInvestigation, details)?;
            whole(db, id, &caller, &live)
        }))
    });
    Ok((StatusCode::CREATED, Json(made.await??)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    /// The one that the analyst saw
    version: i64,
    title: Option<String>,
    summary: Option<String>,
    link: Option<String>,
    tags: Option<Vec<String>>,
    status: Option<Status>,
    conclusion: Option<String>,
    owner: Option<String>,
    people: Option<BTreeSet<String>>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Open,
    Closed,
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<Change>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(new) = body?;
    let status = new.status.map(|status| if status == Status::Open { "open" } else { "closed" });
    // Whatever is a single text
    let mut texts: Vec<(&'static str, String)> = Vec::new();
    texts.extend(new.title.map(|text| title(&text)).transpose()?.map(|text| ("title", text)));
    texts.extend(new.summary.map(|text| long_text("the summary", &text)).transpose()?.map(|text| ("summary", text)));
    texts.extend(new.link.map(|text| link(&text)).transpose()?.map(|text| ("link", text)));
    let conclusion = new.conclusion.map(|text| long_text("the conclusion", &text)).transpose()?;
    texts.extend(conclusion.map(|text| ("conclusion", text)));
    texts.extend(status.map(|status| ("status", status.into())));
    let new_tags = new.tags.map(|list| tags(&list)).transpose()?;
    let work = move |db: &Transaction, caller: &Caller| {
        let before = brief(db, id, caller)?;
        if before["version"] != new.version {
            return Err(conflict(before));
        }
        if new.status != Some(Status::Open) {
            check_open(db, id)?;
        }
        // The earlier value of whatever changed
        let mut changed = Map::new();
        for (name, text) in &texts {
            if before[name] != *text {
                changed.insert(name.to_string(), before[name].clone());
                db.execute(&format!("UPDATE investigation SET {name} = ?2 WHERE id = ?1"), params![id, text])?;
            }
        }
        if let Some(tags) = &new_tags
            && before["tags"] != json!(tags)
        {
            changed.insert("tags".into(), before["tags"].clone());
            set_tags(db, id, tags)?;
        }
        let changes_owner = new.owner.as_ref().is_some_and(|owner| before["owner"]["id"] != **owner);
        let new_people = new.people.as_ref().map(|people| people.iter().map(|id| person(id)).collect::<Value>());
        let changes_people = new_people.is_some_and(|people| before["people"] != people);
        if (changes_owner || changes_people) && !may_change_people(db, id, caller)? {
            let error = "only the people on this investigation and admins can change who is on it";
            return Err(failure(StatusCode::FORBIDDEN, error));
        }
        let known = known_people(db, caller)?;
        let check = |person: &String| match known.contains(person) {
            true => Ok(()),
            false => Err(bad(format!("{person:?} has not used lauger yet, so they can't be chosen"))),
        };
        if let Some(owner) = &new.owner
            && changes_owner
        {
            check(owner)?;
            changed.insert("owner".into(), before["owner"]["name"].clone());
            db.execute("UPDATE investigation SET owner = ?2 WHERE id = ?1", params![id, owner])?;
            given::tell(db, caller, id, Given::Lead, owner)?;
        }
        if let Some(people) = &new.people
            && changes_people
        {
            people.iter().try_for_each(check)?;
            if people.len() > MAX_PEOPLE {
                return Err(bad(format!("up to {MAX_PEOPLE} people can be on an investigation")));
            }
            let names = before["people"].as_array().into_iter().flatten().map(|person| person["name"].clone());
            changed.insert("people".into(), names.collect());
            db.execute("DELETE FROM investigation_person WHERE investigation = ?1", [id])?;
            for person in people {
                db.execute(
                    "INSERT INTO investigation_person (investigation, person) VALUES (?1, ?2)",
                    params![id, person],
                )?;
                if !before["people"].as_array().into_iter().flatten().any(|old| old["id"] == *person) {
                    given::tell(db, caller, id, Given::Person, person)?;
                }
            }
        }
        if changed.is_empty() {
            return Ok(None);
        }
        db.execute("UPDATE investigation SET version = version + 1 WHERE id = ?1", [id])?;
        let after = brief(db, id, caller)?;
        if after["status"] == "closed" && after["conclusion"] == "" {
            return Err(bad("write a conclusion before closing, for whoever finds this in a few years"));
        }
        let names: Vec<&String> = changed.keys().collect();
        let mut details = json!({ "changed": names });
        // Who is responsible, and whether it is closed, matter to an auditor
        if changed.contains_key("status") {
            details["status"] = after["status"].clone();
        }
        if changed.contains_key("owner") {
            details["owner"] = after["owner"]["id"].clone();
        }
        let mut what = json!({ "changed": changed });
        for name in ["status", "owner", "people"] {
            if what["changed"].get(name).is_some() {
                what[name] = after[name].clone();
            }
        }
        Did::new(what, details)
    };
    Ok(Json(change_one(&server, &caller, id, work).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchList {
    #[serde(default)]
    add: BTreeSet<String>,
    #[serde(default)]
    remove: BTreeSet<String>,
}

async fn change_searches(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<SearchList>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(SearchList { add, remove }) = body?;
    let this = server.clone();
    blocking(move || this.read_unread()).await?;
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        let mut removed = Vec::new();
        for search in &remove {
            let key = (id, search);
            if db.execute("DELETE FROM investigation_search WHERE investigation = ?1 AND search = ?2", key)? > 0 {
                removed.push(search);
            }
        }
        let added = add_searches(db, id, &add, caller)?;
        if added.is_empty() && removed.is_empty() {
            return Ok(None);
        }
        let what = json!({ "added": added, "removed": removed });
        Did::new(what.clone(), what)
    };
    Ok(Json(change_one(&server, &caller, id, work).await?))
}

// Notes

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewNote {
    text: String,
}

fn save_note(db: &Transaction, note: i64, version: i64, text: &str, caller: &Caller) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO investigation_note_text (note, version, text, author, time) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![note, version, text, caller.owner, now()],
    )?;
    Ok(())
}

async fn add_note(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<NewNote>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let text = long_text("a note", &body?.0.text)?;
    if text.is_empty() {
        return Err(bad("the note is empty"));
    }
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        db.execute("INSERT INTO investigation_note (investigation) VALUES (?1)", [id])?;
        let note = db.last_insert_rowid();
        save_note(db, note, 1, &text, caller)?;
        Did::new(json!({ "note": note, "how": "added" }), json!({ "note": note }))
    };
    Ok((StatusCode::CREATED, Json(change_one(&server, &caller, id, work).await?)))
}

/// Every version of a note, oldest first
fn note_versions(db: &Connection, id: i64, note: i64) -> Reply<Vec<Value>> {
    let mut find = db.prepare_cached(
        "SELECT t.version, t.text, t.author, t.time FROM investigation_note n
         JOIN investigation_note_text t ON t.note = n.id WHERE n.investigation = ?1 AND n.id = ?2 ORDER BY t.version",
    )?;
    let versions = find.query_map([id, note], |row| {
        let (version, text): (i64, String) = (row.get(0)?, row.get(1)?);
        Ok(json!({ "version": version, "text": text, "author": person_name(row.get(2)?), "time": iso(row.get(3)?) }))
    })?;
    let versions = versions.collect::<rusqlite::Result<Vec<_>>>()?;
    if versions.is_empty() { Err(failure(StatusCode::NOT_FOUND, "no such note")) } else { Ok(versions) }
}

async fn show_note(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath((id, note)): UrlPath<(i64, i64)>,
) -> Reply<Json<Value>> {
    let this = server.clone();
    let versions = blocking(move || Ok(this.store.read(|db| note_versions(db, id, note)))).await??;
    server.record(&caller, Action::OpenInvestigation, json!({ "investigation": { "id": id } }))?;
    Ok(Json(json!({ "id": note, "versions": versions })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangedNote {
    /// The one that the analyst saw
    version: i64,
    /// Empty to remove it
    text: String,
}

async fn change_note(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath((id, note)): UrlPath<(i64, i64)>,
    body: Result<Json<ChangedNote>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(ChangedNote { version, text }) = body?;
    let text = long_text("a note", &text)?;
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        let latest = note_versions(db, id, note)?.pop().expect("there is one at least");
        if latest["version"] != version {
            return Err(conflict(latest));
        }
        if latest["text"] == text {
            return Ok(None);
        }
        save_note(db, note, version + 1, &text, caller)?;
        let how = if text.is_empty() { "removed" } else { "edited" };
        Did::new(json!({ "note": note, "how": how }), json!({ "note": note }))
    };
    Ok(Json(change_one(&server, &caller, id, work).await?))
}

// What the team makes of a match

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewMark {
    ioc: String,
    ioc_type: String,
    /// None takes it back
    mark: Option<Mark>,
    #[serde(default)]
    reason: String,
    /// The `id` of the mark that the analyst saw, if there was one
    replaces: Option<i64>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mark {
    Expected,
    Suspicious,
}

fn marks(db: &Connection, id: i64) -> rusqlite::Result<HashMap<(String, String), Value>> {
    let mut find = db.prepare_cached(
        "SELECT id, kind, value, mark, reason, author, time FROM investigation_mark
         WHERE id IN (SELECT max(id) FROM investigation_mark WHERE investigation = ?1 GROUP BY kind, value)",
    )?;
    let marks = find.query_map([id], |row| {
        let mark = json!({
            "id": row.get::<_, i64>(0)?, "mark": row.get::<_, String>(3)?, "reason": row.get::<_, String>(4)?,
            "by": person_name(row.get(5)?), "time": iso(row.get(6)?)
        });
        Ok(((row.get(1)?, row.get(2)?), mark))
    })?;
    marks.collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeveralMarks {
    iocs: Vec<Marked>,
    mark: Option<Mark>,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Marked {
    ioc: String,
    ioc_type: String,
    replaces: Option<i64>,
}

async fn mark(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<NewMark>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(NewMark { ioc, ioc_type, mark, reason, replaces }) = body?;
    save_marks(&server, &caller, id, vec![Marked { ioc, ioc_type, replaces }], mark, &reason).await
}

/// The same for several IOCs: all of them, or none if someone changed one in the meantime
async fn mark_several(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<SeveralMarks>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(SeveralMarks { iocs, mark, reason }) = body?;
    if iocs.is_empty() {
        return Err(bad("choose at least one match"));
    }
    save_marks(&server, &caller, id, iocs, mark, &reason).await
}

/// A mark says that there was a match. So only those who can see the match can set or
/// see it, and it is not in the list of changes.
async fn save_marks(
    server: &Arc<Server>,
    caller: &Caller,
    id: i64,
    iocs: Vec<Marked>,
    mark: Option<Mark>,
    reason: &str,
) -> Reply<Json<Value>> {
    let reason = line("the reason", reason, MAX_REASON)?;
    if mark.is_some() && reason.is_empty() {
        return Err(bad("give a reason, for those who read this later"));
    }
    let combined = put_together(server, caller, id).await?;
    let mut wanted = Vec::new();
    for Marked { ioc, ioc_type, replaces } in iocs {
        let kind = Kind::from_name(&ioc_type).ok_or_else(|| bad("no such type of IOC"))?;
        if combined.row(kind, &ioc).is_none_or(|row| row.result != "match") {
            return Err(failure(StatusCode::FORBIDDEN, "you can only mark an IOC with a match that you can see"));
        }
        wanted.push((kind.name(), ioc, replaces));
    }
    let (this, who) = (server.clone(), caller.clone());
    let saved = blocking(move || {
        Ok(this.store.write(|db| {
            check_open(db, id)?;
            let mut latest = marks(db, id)?;
            let name = match mark {
                Some(Mark::Expected) => "expected",
                Some(Mark::Suspicious) => "suspicious",
                None => "",
            };
            for (kind, ioc, replaces) in wanted {
                let latest = latest.remove(&(kind.into(), ioc.clone()));
                if latest.as_ref().and_then(|latest| latest["id"].as_i64()) != replaces {
                    return Err(conflict(latest.unwrap_or_default()));
                }
                db.execute(
                    "INSERT INTO investigation_mark (investigation, kind, value, mark, reason, author, time)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![id, kind, ioc, name, reason, who.owner, now()],
                )?;
            }
            // Its time of change stays the same, because everyone sees that
            this.record(
                &who,
                Action::ChangeInvestigation,
                json!({ "investigation": { "id": id, "changed": ["mark"] } }),
            )
        }))
    });
    saved.await??;
    report_reply(server, caller, id, Action::OpenReport).await.map(|(report, _)| Json(report))
}

// Finding investigations

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Wanted {
    /// open, closed or all
    status: Option<String>,
    /// In the title, the texts, the tags or an IOC
    text: Option<String>,
    /// The id of someone who owns it or is on it, or "me"
    person: Option<String>,
    tag: Option<String>,
    /// Only those with this search
    search: Option<String>,
    before: Option<String>,
    limit: Option<usize>,
}

async fn list(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    query: Result<Query<Wanted>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(wanted) = query?;
    Ok(Json(blocking(move || Ok(server.store.read(|db| find(db, &wanted, &caller)))).await??))
}

/// For the home page: the open ones that changed last, of everyone or of the caller
pub fn open_ones(db: &Connection, caller: &Caller, team: bool, limit: usize) -> Reply<Value> {
    // Without sign-in, nobody owns any of them
    let person = (!team && caller.owner.is_some()).then(|| "me".into());
    let wanted = Wanted { status: Some("open".into()), person, limit: Some(limit), ..Default::default() };
    Ok(find(db, &wanted, caller)?["investigations"].take())
}

fn find(db: &Connection, wanted: &Wanted, caller: &Caller) -> Reply<Value> {
    let mut conditions = vec!["1"];
    let mut values: Vec<Sql> = Vec::new();
    match wanted.status.as_deref() {
        None | Some("all") => {}
        Some(status @ ("open" | "closed")) => {
            conditions.push("status = ?");
            values.push(status.to_string().into());
        }
        Some(_) => return Err(bad("\"status\" must be open, closed or all")),
    }
    if let Some(text) = wanted.text.as_deref().map(str::trim).filter(|text| !text.is_empty()) {
        let like = |text: &str| format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        // Of notes, only the latest version counts
        conditions.push(
            r"(title LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\' OR conclusion LIKE ? ESCAPE '\'
               OR link LIKE ? ESCAPE '\'
               OR id IN (SELECT investigation FROM investigation_tag WHERE tag LIKE ? ESCAPE '\')
               OR id IN (SELECT n.investigation FROM investigation_note n JOIN investigation_note_text t ON t.note = n.id
                         WHERE t.text LIKE ? ESCAPE '\'
                          AND t.version = (SELECT max(version) FROM investigation_note_text WHERE note = n.id))
               OR id IN (SELECT x.investigation FROM past_value v JOIN past_ioc i ON i.value = v.number
                         JOIN past_search s ON s.number = i.search JOIN investigation_search x ON x.search = s.id
                         WHERE v.value LIKE ? ESCAPE '\'))",
        );
        values.extend((0..6).map(|_| Sql::from(like(text))));
        values.push(like(&ioc::refang(text)).into());
    }
    let all = |query: &str| -> rusqlite::Result<Vec<String>> {
        db.prepare(query)?.query_map([], |row| row.get(0))?.collect()
    };
    let people =
        all("SELECT owner FROM investigation WHERE owner IS NOT NULL UNION SELECT person FROM investigation_person")?;
    let theirs;
    if let Some(person) = &wanted.person {
        // Someone can have had other names before
        let is_wanted = |id: &&String| if person == "me" { caller.owns(&Some(id.to_string())) } else { *id == person };
        let names: Vec<Sql> = people.iter().filter(is_wanted).map(|name| Sql::from(name.clone())).collect();
        let marks = vec!["?"; names.len()].join(", ");
        theirs = format!(
            "(owner IN ({marks}) OR id IN (SELECT investigation FROM investigation_person WHERE person IN ({marks})))"
        );
        conditions.push(&theirs);
        values.extend(names.iter().cloned().chain(names.clone()));
    }
    if let Some(tag) = &wanted.tag {
        conditions.push("id IN (SELECT investigation FROM investigation_tag WHERE tag = ?)");
        values.push(tag.to_lowercase().into());
    }
    if let Some(search) = &wanted.search {
        conditions.push("id IN (SELECT investigation FROM investigation_search WHERE search = ?)");
        values.push(search.clone().into());
    }
    if let Some(before) = &wanted.before {
        let (updated, id) =
            history::parse_before(before).ok_or_else(|| bad("\"before\" must be the \"next\" of another page"))?;
        conditions.push("(updated, id) < (?, ?)");
        values.extend([Sql::from(updated), id.into()]);
    }
    let limit = wanted.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(bad("\"limit\" must be between 1 and 200"));
    }
    values.push((limit as i64 + 1).into());
    let query = format!(
        "SELECT id, updated FROM investigation WHERE {} ORDER BY updated DESC, id DESC LIMIT ?",
        conditions.join(" AND ")
    );
    let mut found: Vec<(i64, i64)> = db
        .prepare(&query)?
        .query_map(params_from_iter(values), |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let more = found.len() > limit;
    found.truncate(limit);
    let next = found.last().filter(|_| more).map(|(id, updated)| format!("{updated}.{id}"));
    let found = found.iter().map(|(id, _)| brief(db, *id, caller)).collect::<Reply<Vec<_>>>()?;

    // What there is to choose from
    let tags = all("SELECT tag FROM investigation_tag GROUP BY tag ORDER BY count(*) DESC, tag LIMIT 200")?;
    let people: Vec<Value> = people.iter().map(|id| person(id)).collect();
    Ok(json!({ "investigations": found, "next": next, "tags": tags, "people": people }))
}

async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Json<Value>> {
    let (this, who, live) = (server.clone(), caller.clone(), server.live());
    let record = blocking(move || {
        this.read_unread()?;
        Ok(this.store.read(|db| whole(db, id, &who, &live)))
    });
    let record = record.await??;
    // Notes can tell of results
    server.record(&caller, Action::OpenInvestigation, json!({ "investigation": { "id": id } }))?;
    Ok(Json(record))
}

// The report

/// What the searches of an investigation found and covered together, as far as this
/// analyst may see it
async fn put_together(server: &Arc<Server>, caller: &Caller, id: i64) -> Reply<Combined> {
    let (this, live) = (server.clone(), server.live());
    let read = blocking(move || {
        let searches = this.store.read(|db| {
            is_there(db, id)?;
            Ok::<_, Failure>(searches_of(db, id)?)
        });
        Ok(searches.map(|searches| {
            let read = |search: String| {
                let state = live.get(&search).copied();
                let running = state.is_some_and(State::is_active);
                let evidence = this.evidence.read(&search, &this.path(&search), running);
                let evidence = evidence.inspect_err(|error| eprintln!("Could not read {search}.ndjson: {error:#}"));
                (search, evidence.ok(), state)
            };
            searches.into_iter().map(read).collect::<Vec<_>>()
        }))
    });
    let read = read.await??;
    let unsure = read.iter().filter_map(|(_, evidence, _)| evidence.as_ref());
    let unsure = unsure.filter(|evidence| caller.needs_check(&evidence.scope.owner));
    caller.learn(unsure.flat_map(|evidence| evidence.data.names.iter().cloned()).collect()).await;
    let who = caller.clone();
    blocking(move || {
        let inputs = read.into_iter().map(|(id, evidence, state)| Input::new(id, evidence, state, &who));
        Ok(combined::combine(&inputs.collect::<Vec<_>>(), &who))
    })
    .await
}

/// The report, and the rest of the investigation. This writes the audit log.
async fn report_reply(server: &Arc<Server>, caller: &Caller, id: i64, action: Action) -> Reply<(Value, Value)> {
    let combined = put_together(server, caller, id).await?;
    let details = json!({ "investigation": { "id": id, "searches": combined.shown } });
    let (this, who, live) = (server.clone(), caller.clone(), server.live());
    let made = blocking(move || {
        let mut report = combined.record();
        let read = this.store.read(|db| Ok::<_, Failure>((marks(db, id)?, whole(db, id, &who, &live)?)));
        Ok(read.map(|(marks, whole)| {
            for row in report["results"].as_array_mut().into_iter().flatten() {
                let text = |name: &str| row[name].as_str().unwrap_or_default().to_string();
                let mark = marks.get(&(text("ioc_type"), text("ioc"))).filter(|_| row["result"] == "match");
                row["mark"] = json!(mark);
            }
            report["made"] = json!(iso(now()));
            report["made_for"] = json!(who.name);
            (report, whole)
        }))
    });
    let made = made.await??;
    server.record(caller, action, details)?;
    Ok(made)
}

async fn show_report(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Json<Value>> {
    report_reply(&server, &caller, id, Action::OpenReport).await.map(|(report, _)| Json(report))
}

/// The computers, users and addresses in the matches of its searches, as far as this analyst
/// may read them. Matches that someone called expected are left out.
async fn affected(server: &Arc<Server>, report: &Value) -> Reply<Value> {
    let rows = || report["results"].as_array().into_iter().flatten();
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let expected = rows().filter(|row| row["mark"]["mark"] == "expected");
    let expected: HashSet<_> = expected.map(|row| (text(&row["ioc_type"]), text(&row["ioc"]))).collect();
    let parts = report["searches"].as_array().into_iter().flatten();
    let readable = parts.filter(|part| part["part"] == "counted" || part["part"] == "running");
    let searches: Vec<String> = readable.map(|part| text(&part["id"])).collect();
    let mut complete = report["coverage"] == "complete";
    let this = server.clone();
    blocking(move || {
        let mut found = Affected::default();
        for search in searches {
            let path = this.path(&search);
            complete &= this.evidence.read(&search, &path, true)?.has_all_events();
            found.read(&path, &expected)?;
        }
        let mut record = found.record(complete);
        record["expected"] = json!(expected.len());
        Ok(record)
    })
    .await
}

async fn show_affected(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Json<Value>> {
    let (report, _) = report_reply(&server, &caller, id, Action::OpenReport).await?;
    affected(&server, &report).await.map(Json)
}

fn file(id: i64, ending: &str, kind: &str, text: String) -> Response {
    let name = format!("attachment; filename=\"investigation-{id}.{ending}\"");
    let headers = [(header::CONTENT_TYPE, kind.to_string()), (header::CONTENT_DISPOSITION, name)];
    (headers, text).into_response()
}

async fn export_html(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Response> {
    let (mut combined, investigation) = report_reply(&server, &caller, id, Action::ExportReport).await?;
    combined["affected"] = affected(&server, &combined).await?;
    Ok(file(id, "html", "text/html; charset=utf-8", report::html(&investigation, &combined)))
}

async fn export_csv(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Response> {
    let (combined, _) = report_reply(&server, &caller, id, Action::ExportReport).await?;
    Ok(file(id, "csv", "text/csv; charset=utf-8", report::csv(&combined)))
}

#[cfg(test)]
mod tests {
    use crate::api::tests::{Test, elastic_with_users};
    use serde_json::{Value, json};
    use std::sync::Arc;

    /// Make a search with bob's or ann's access, and finish it.
    async fn search(who: &Test, iocs: &str, frozen: &str) -> String {
        let body = json!({ "target": "logs", "iocs": iocs, "from": "1970-01-01T00:00:00Z" });
        let (status, search) = who.post("searches", body).await;
        assert_eq!(status, 201, "{search}");
        let id = search["id"].as_str().unwrap().to_string();
        let path = format!("searches/{id}");
        who.wait(&path, "ready").await;
        who.post(&format!("{path}/start"), json!({ "tiers": { "frozen": frozen } })).await;
        who.wait(&path, if frozen == "search" { "complete" } else { "partial" }).await;
        id
    }

    const FOUND: &str = "198.51.100.1";
    const CLEAN: &str = "198.51.100.2";

    /// The result and reasons for one IOC in a report
    fn result(report: &Value, ioc: &str) -> (String, Value) {
        let row = report["results"].as_array().unwrap().iter().find(|row| row["ioc"] == ioc).unwrap();
        (row["result"].as_str().unwrap().into(), row["reasons"].clone())
    }

    #[tokio::test]
    async fn a_report_adds_up_searches_and_hides_what_someone_may_not_see() {
        let test = Test::with_sign_in("inv-report", elastic_with_users(Arc::default()).await).await;
        assert_eq!((test.status("investigations").await, test.status("investigations/1/report").await), (401, 401));
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let half = search(&bob, &format!("{FOUND}\n{CLEAN},,from <b>mail</b>"), "exclude").await;
        let (status, made) = bob.post("investigations", json!({ "title": "Phish", "searches": [half] })).await;
        assert_eq!((status, &made["owner"]["name"], &made["searches"][0]["id"]), (201, &json!("bob"), &json!(half)));

        let report = ann.get("investigations/1/report").await;
        assert_eq!(result(&report, FOUND), ("match".into(), json!(["excluded", "not searched"])));
        assert_eq!(result(&report, CLEAN), ("partial".into(), json!(["excluded", "not searched"])));
        assert_eq!((&report["coverage"], &report["results"][0]["events_minimum"]), (&json!("partial"), &json!(true)));

        // ann searches all of it for one of them, and another one. The first in a list
        // always has a match here.
        let whole = search(&ann, &format!("192.0.2.9\n{CLEAN}"), "search").await;
        assert_eq!(ann.post("investigations/1/searches", json!({ "add": [whole] })).await.0, 200);
        let report = bob.get("investigations/1/report").await;
        assert_eq!(report["hidden_searches"], 1, "bob can't read all that ann searched");
        assert_eq!(result(&report, CLEAN), ("partial".into(), json!(["excluded", "hidden", "not searched"])));
        let report = ann.get("investigations/1/report").await;
        assert_eq!((result(&report, CLEAN).0.as_str(), &report["matches"]), ("no match", &json!(2)));
        assert_eq!(result(&report, FOUND).0, "match");

        // Only those who see a match can say something about it
        let mark = |mark: &str, replaces: Value| json!({ "ioc": FOUND, "ioc_type": "ip", "mark": mark, "reason": "a <scanner>", "replaces": replaces });
        assert_eq!(eve.post("investigations/1/marks", mark("expected", Value::Null)).await.0, 403);
        let (status, marked) = ann.post("investigations/1/marks", mark("expected", Value::Null)).await;
        assert_eq!((status, &marked["results"][0]["mark"]["mark"]), (200, &json!("expected")));
        let (status, reply) = bob.post("investigations/1/marks", mark("suspicious", Value::Null)).await;
        assert_eq!((status, &reply["current"]["by"]), (409, &json!("ann")));
        let id = marked["results"][0]["mark"]["id"].clone();
        assert_eq!(bob.post("investigations/1/marks", mark("suspicious", id)).await.0, 200);
        // Several at once are all or nothing
        let several = |iocs: Value| json!({ "iocs": iocs, "mark": "suspicious", "reason": "all <scanner>" });
        let newest = ann.get("investigations/1/report").await["results"][0]["mark"]["id"].clone();
        let one = |ioc: &str, replaces: &Value| json!({ "ioc": ioc, "ioc_type": "ip", "replaces": replaces });
        let path = "investigations/1/marks/several";
        assert_eq!(bob.post(path, several(json!([]))).await.0, 400);
        assert_eq!(bob.post(path, several(json!([one(FOUND, &Value::Null)]))).await.0, 409);
        assert_eq!(
            bob.post(path, several(json!([one(FOUND, &newest), one("192.0.2.200", &Value::Null)]))).await.0,
            403
        );
        assert_eq!(eve.post(path, several(json!([one(FOUND, &newest)]))).await.0, 403);
        assert_eq!(ann.get("investigations/1/report").await["results"][0]["mark"]["id"], newest);
        let (status, marked) = bob.post(path, several(json!([one(FOUND, &newest)]))).await;
        assert_eq!((status, &marked["results"][0]["mark"]["reason"]), (200, &json!("all <scanner>")));
        let mut clean = mark("expected", Value::Null);
        clean["ioc"] = json!(CLEAN);
        assert_eq!(ann.post("investigations/1/marks", clean).await.0, 403);

        // eve sees that there were two searches, and nothing of what they found
        let hidden = eve.get("investigations/1/report").await;
        assert_eq!(
            (&hidden["hidden_searches"], &hidden["matches"], &hidden["indices"]),
            (&json!(2), &json!(0), &json!(0))
        );
        for ioc in [FOUND, CLEAN] {
            assert_eq!(result(&hidden, ioc), ("partial".into(), json!(["hidden"])), "{ioc}");
        }
        // Nor who was affected. A match that someone called expected is left out for everyone.
        let affected = async |who: &Test| {
            let reply = who.get("investigations/1/affected").await;
            [&reply["nameless"], &reply["complete"], &reply["expected"]].map(Value::to_string).join(" ")
        };
        assert_eq!((affected(&eve).await, affected(&ann).await), ("0 false 0".into(), "2 false 0".into()));
        let report = ann.get("investigations/1/report").await;
        let id =
            report["results"].as_array().unwrap().iter().find(|row| row["ioc"] == FOUND).unwrap()["mark"]["id"].clone();
        ann.post("investigations/1/marks", mark("expected", id)).await;
        assert_eq!(affected(&ann).await, "2 false 1");
        let report = ann.get("investigations/1/report").await;
        let id =
            report["results"].as_array().unwrap().iter().find(|row| row["ioc"] == FOUND).unwrap()["mark"]["id"].clone();
        bob.post("investigations/1/marks", mark("suspicious", id)).await;
        let page = eve.get("investigations/1").await;
        let html = eve.text("investigations/1/report.html").await;
        let csv = eve.text("investigations/1/report.csv").await;
        for text in [page.to_string(), hidden.to_string(), html.clone(), csv.clone()] {
            for secret in ["scanner", "suspicious", "partial-old", "\"mark\":{"] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
        }
        assert!(html.contains("2 searches are left out"), "{html}");
        assert_eq!(csv.lines().filter(|line| line.contains("\"partial\"") && line.contains("hidden")).count(), 3);

        // The files say the same as the page, and run nothing
        let html = ann.text("investigations/1/report.html").await;
        assert!(html.contains("<strong>suspicious</strong>: a &lt;scanner&gt; (bob)"), "{html}");
        assert!(html.contains("from &lt;b&gt;mail&lt;/b&gt;") && !html.contains("<b>") && !html.contains("<script"));
        assert!(html.contains("2 IOCs matched, 1 had no match, and 0 can't be ruled out"));
        let csv = ann.text("investigations/1/report.csv").await;
        assert_eq!(csv.lines().count(), 4);

        // A search that never ran leaves everything open again
        let (_, planned) =
            bob.post("searches", json!({ "target": "logs", "iocs": CLEAN, "from": "1970-01-01T00:00:00Z" })).await;
        let id = planned["id"].as_str().unwrap();
        ann.post("investigations/1/searches", json!({ "add": [id] })).await;
        bob.wait(&format!("searches/{id}"), "ready").await;
        let report = ann.get("investigations/1/report").await;
        assert_eq!(result(&report, CLEAN), ("partial".into(), json!(["nothing searched"])));
        // So does one whose file is gone
        std::fs::remove_file(test.dir.join(format!("{id}.ndjson"))).unwrap();
        assert_eq!(result(&ann.get("investigations/1/report").await, CLEAN), ("partial".into(), json!(["lost"])));
        ann.post("investigations/1/searches", json!({ "remove": [id] })).await;
        assert_eq!(result(&ann.get("investigations/1/report").await, CLEAN).0, "no match");
    }

    #[tokio::test]
    async fn nobody_overwrites_a_colleague_and_nothing_is_lost() {
        let test = Test::with_sign_in("inv-edits", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let new = json!({ "title": "Phish", "tags": ["Mail", "mail", " "], "link": "https://cases.example/7" });
        let (_, made) = bob.post("investigations", new).await;
        assert_eq!((&made["tags"], &made["version"], &made["status"]), (&json!(["mail"]), &json!(1), &json!("open")));

        // Two people write at once
        let (_, noted) = bob.post("investigations/1/notes", json!({ "text": "first\r\nline" })).await;
        assert_eq!((&noted["notes"][0]["text"], &noted["notes"][0]["edited"]), (&json!("first\nline"), &Value::Null));
        let edit = |version: i64, text: &str| json!({ "version": version, "text": text });
        assert_eq!(ann.post("investigations/1/notes/1", edit(1, "by ann")).await.0, 200);
        let (status, reply) = bob.post("investigations/1/notes/1", edit(1, "by bob")).await;
        assert_eq!(
            (status, &reply["current"]["text"], &reply["current"]["author"]),
            (409, &json!("by ann"), &json!("ann"))
        );
        assert_eq!(bob.get("investigations/1").await["notes"][0]["text"], "by ann");
        let (_, after) = bob.post("investigations/1/notes/1", edit(2, "by both")).await;
        assert_eq!((&after["notes"][0]["author"], &after["notes"][0]["edited"]["by"]), (&json!("bob"), &json!("bob")));
        bob.post("investigations/1/notes/1", edit(3, "")).await;
        let versions = ann.get("investigations/1/notes/1").await;
        let texts: Vec<&Value> =
            versions["versions"].as_array().unwrap().iter().map(|version| &version["text"]).collect();
        assert_eq!(texts, ["first\nline", "by ann", "by both", ""]);
        assert_eq!(ann.get("investigations").await["investigations"][0]["note_count"], 0);

        let (status, _) = ann.post("investigations/1", json!({ "version": 1, "title": "Phish in May" })).await;
        assert_eq!(status, 200);
        let (status, reply) = bob.post("investigations/1", json!({ "version": 1, "summary": "x" })).await;
        assert_eq!((status, &reply["current"]["title"]), (409, &json!("Phish in May")));
        let (_, after) = bob.post("investigations/1", json!({ "version": 2, "summary": "x" })).await;
        assert_eq!(
            (&after["title"], &after["summary"], &after["version"]),
            (&json!("Phish in May"), &json!("x"), &json!(3))
        );
        assert_eq!(after["changes"][1]["what"], json!({ "changed": { "title": "Phish" } }));

        // Handing over, joining and closing
        let known = |name: &str| {
            after["known_people"].as_array().unwrap().iter().find(|person| person["name"] == name).unwrap()["id"]
                .clone()
        };
        let (_, after) = ann
            .post("investigations/1", json!({ "version": 3, "owner": known("ann"), "people": [known("bob")] }))
            .await;
        assert_eq!(
            (&after["owner"]["name"], &after["people"][0]["name"], &after["joined"]),
            (&json!("ann"), &json!("bob"), &json!(false))
        );
        assert_eq!(ann.post("investigations/1", json!({ "version": 4, "owner": "native1/nobody" })).await.0, 400);
        assert_eq!(
            ann.post("investigations/1", json!({ "version": 4, "status": "closed" })).await.0,
            400,
            "no conclusion"
        );
        assert_eq!(ann.get("investigations/1").await["status"], "open");
        let close = json!({ "version": 4, "status": "closed", "conclusion": "Blocked" });
        assert_eq!(ann.post("investigations/1", close).await.1["status"], "closed");
        assert_eq!(bob.post("investigations/1/notes", json!({ "text": "late" })).await.0, 409);
        assert_eq!(bob.post("investigations/1", json!({ "version": 5, "title": "x" })).await.0, 409);
        assert_eq!(bob.post("investigations/1", json!({ "version": 5, "status": "open" })).await.1["status"], "open");

        for (path, body, status) in [
            ("investigations", json!({ "title": " " }), 400),
            ("investigations", json!({ "title": "a\nb" }), 400),
            ("investigations", json!({ "title": "a", "link": "javascript:alert(1)" }), 400),
            ("investigations", json!({ "title": "a", "searches": ["../x"] }), 404),
            ("investigations/1/notes", json!({ "text": " " }), 400),
            ("investigations/1/notes/9", json!({ "version": 1, "text": "x" }), 404),
            ("investigations/9/notes", json!({ "text": "x" }), 404),
            ("investigations/9", json!({ "version": 1 }), 404),
        ] {
            assert_eq!(bob.post(path, body.clone()).await.0, status, "{path} {body}");
        }
        assert_eq!((bob.status("investigations/9").await, bob.status("investigations/9/report").await), (404, 404));
        assert_eq!(bob.get("investigations").await["investigations"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn old_investigations_can_be_found() {
        let test = Test::with_sign_in("inv-find", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let used = search(&bob, FOUND, "search").await;
        for (who, body) in [
            (&ann, json!({ "title": "Phish 100%", "tags": ["mail"] })),
            (&bob, json!({ "title": "Miner", "summary": "on web_1", "searches": [used] })),
            (&bob, json!({ "title": "Old", "tags": ["mail", "apt"] })),
        ] {
            assert_eq!(who.post("investigations", body).await.0, 201);
        }
        bob.post("investigations/2/notes", json!({ "text": "seen in the lobby" })).await;
        bob.post("investigations/3", json!({ "version": 1, "status": "closed", "conclusion": "Nothing" })).await;
        let find = async |query: &str| -> Vec<i64> {
            let found = ann.get(&format!("investigations?{query}")).await;
            let found = found["investigations"].as_array().unwrap_or_else(|| panic!("{found}")).clone();
            let mut found: Vec<i64> = found.iter().map(|one| one["id"].as_i64().unwrap()).collect();
            found.sort();
            found
        };
        for (query, expected) in [
            ("", &[1, 2, 3][..]),
            ("status=open", &[1, 2]),
            ("status=closed", &[3]),
            ("text=phish", &[1]),
            ("text=0%25", &[1]),
            ("text=%25", &[1]),
            ("text=web_1", &[2]),
            ("text=b_1", &[2]),
            ("text=lobby", &[2]),
            ("text=apt", &[3]),
            ("text=NOTHING", &[3]),
            ("text=198.51.100%5B.%5D1", &[2]),
            ("text=198.51.100.2", &[]),
            ("tag=mail&status=open", &[1]),
            ("person=me", &[1]),
            ("person=native1/bob", &[2, 3]),
            (&format!("search={used}"), &[2]),
        ] {
            assert_eq!(find(query).await, expected, "{query}");
        }
        let first = ann.get("investigations?limit=2").await;
        assert_eq!(first["investigations"].as_array().unwrap().len(), 2);
        let next = first["next"].as_str().unwrap();
        let rest = ann.get(&format!("investigations?limit=2&before={next}")).await;
        assert_eq!((rest["investigations"].as_array().unwrap().len(), &rest["next"]), (1, &Value::Null));
        assert_eq!(first["tags"], json!(["mail", "apt"]));
        assert_eq!(ann.status("investigations?status=x").await, 400);
    }

    #[tokio::test]
    async fn without_an_audit_log_nothing_changes_and_no_report_is_shown() {
        let test = Test::with_sign_in("inv-audit", elastic_with_users(Arc::default()).await).await;
        let bob = test.browser("bob").await;
        bob.post("investigations", json!({ "title": "Phish" })).await;
        std::fs::rename(test.dir.join("audit"), test.dir.join("aside")).unwrap();
        assert_eq!(bob.post("investigations", json!({ "title": "Two" })).await.0, 500);
        assert_eq!(bob.post("investigations/1", json!({ "version": 1, "title": "Two" })).await.0, 500);
        assert_eq!(bob.post("investigations/1/notes", json!({ "text": "x" })).await.0, 500);
        for path in ["report", "report.html", "report.csv"] {
            assert_eq!(bob.status(&format!("investigations/1/{path}")).await, 500, "{path}");
        }
        let list = bob.get("investigations").await;
        assert_eq!(list["investigations"].as_array().unwrap().len(), 1);
        assert_eq!(
            (&list["investigations"][0]["title"], &list["investigations"][0]["note_count"]),
            (&json!("Phish"), &json!(0))
        );
    }
}
