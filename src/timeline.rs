//! What happened in an incident, in order: times with a line of text each, written by whoever works
//! on the investigation. A time can come from an event, but only text that someone wrote is kept,
//! never the event. So everyone can read it, like the notes, unless the admins decided that
//! it is only for the people on the investigation (see sharing.rs).

use crate::api::{Reply, Server, bad, failure};
use crate::auth::Caller;
use crate::investigations::{self, Did, change_one, check_open, conflict, is_on, person_name};
use crate::journal::iso;
use crate::time::Time;
use anyhow::Result;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const MAX_TEXT: usize = 300;
const MAX_ENTRIES: usize = 500;

/// For `store::STEPS`. Times are in milliseconds since 1970.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE investigation_timeline
         (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation INTEGER NOT NULL REFERENCES investigation,
          version INTEGER NOT NULL, time INTEGER NOT NULL, text TEXT NOT NULL, author TEXT) STRICT;
         CREATE INDEX timeline_of_investigation ON investigation_timeline (investigation, time);",
    )?;
    Ok(())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/investigations/{id}/timeline", post(add))
        .route("/api/investigations/{id}/timeline/{entry}", post(change))
        .with_state(server)
}

const COLUMNS: &str = "id, version, time, text, author";

fn record(row: &Row) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, i64>(0)?, "version": row.get::<_, i64>(1)?, "time": iso(row.get(2)?),
        "text": row.get::<_, String>(3)?, "author": person_name(row.get(4)?)
    }))
}

pub fn may_read(db: &Connection, investigation: i64, caller: &Caller) -> rusqlite::Result<bool> {
    Ok(caller.sharing.rules().timelines || is_on(db, investigation, caller)?)
}

fn check_access(db: &Connection, investigation: i64, caller: &Caller) -> Reply<()> {
    match may_read(db, investigation, caller)? {
        true => Ok(()),
        false => Err(failure(StatusCode::FORBIDDEN, "only the people on this investigation can see its timeline")),
    }
}

/// The first one first
pub fn of(db: &Connection, investigation: i64) -> rusqlite::Result<Vec<Value>> {
    let find = format!("SELECT {COLUMNS} FROM investigation_timeline WHERE investigation = ?1 ORDER BY time, id");
    db.prepare_cached(&find)?.query_map([investigation], record)?.collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    time: String,
    text: String,
}

fn check(time: &str, text: &str) -> Reply<(i64, String)> {
    let time = Time::parse(time).map_err(bad)?;
    Ok((time.millis(), investigations::line("an entry", text, MAX_TEXT)?))
}

async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let Json(new) = body?;
    let (time, text) = check(&new.time, &new.text)?;
    if text.is_empty() {
        return Err(bad("say what happened"));
    }
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        check_access(db, id, caller)?;
        if of(db, id)?.len() >= MAX_ENTRIES {
            return Err(bad(format!("a timeline can have up to {MAX_ENTRIES} entries")));
        }
        db.execute(
            "INSERT INTO investigation_timeline (investigation, version, time, text, author) VALUES (?1, 1, ?2, ?3, ?4)",
            params![id, time, text, caller.owner],
        )?;
        Did::new(json!({ "timeline": text, "how": "added" }), json!({ "timeline": db.last_insert_rowid() }))
    };
    Ok((StatusCode::CREATED, Json(change_one(&server, &caller, id, work).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Changed {
    /// The one that the analyst saw
    version: i64,
    time: String,
    /// Empty to remove the entry
    text: String,
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath((id, entry)): UrlPath<(i64, i64)>,
    body: Result<Json<Changed>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(new) = body?;
    let (time, text) = check(&new.time, &new.text)?;
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        check_access(db, id, caller)?;
        let find = format!("SELECT {COLUMNS} FROM investigation_timeline WHERE investigation = ?1 AND id = ?2");
        let before = db.query_row(&find, [id, entry], record).optional()?;
        let before = before.ok_or_else(|| failure(StatusCode::NOT_FOUND, "no such entry"))?;
        if before["version"] != new.version {
            return Err(conflict(before));
        }
        let how = if text.is_empty() {
            db.execute("DELETE FROM investigation_timeline WHERE id = ?1", [entry])?;
            "removed"
        } else if before["text"] != text || before["time"] != iso(time) {
            let set = "UPDATE investigation_timeline SET version = version + 1, time = ?2, text = ?3 WHERE id = ?1";
            db.execute(set, params![entry, time, text])?;
            "changed"
        } else {
            return Ok(None);
        };
        // With the text from before, so that nothing gets lost
        Did::new(json!({ "timeline": before["text"], "how": how }), json!({ "timeline": entry }))
    };
    Ok(Json(change_one(&server, &caller, id, work).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn a_timeline_is_in_order() {
        let test = Test::with_sign_in("timeline", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        ann.post("investigations", json!({ "title": "Phish" })).await;
        ann.post("investigations", json!({ "title": "Other" })).await;
        let path = "investigations/1/timeline";
        let entry = |time: &str, text: &str| json!({ "time": time, "text": text });
        assert_eq!(ann.post(path, entry("2026-07-02T10:00:00Z", "pc-1 calls <b>out</b>")).await.0, 201);
        let made = bob.post(path, entry("2026-07-01T12:00:00+02:00", "The mail arrives")).await.1;
        let texts = |reply: &Value| -> Vec<String> {
            let all = reply["timeline"].as_array().unwrap().iter();
            all.map(|one| one["text"].as_str().unwrap().to_string()).collect()
        };
        assert_eq!(texts(&made), ["The mail arrives", "pc-1 calls <b>out</b>"], "{made}");
        let first = &made["timeline"][0];
        assert_eq!((&first["author"], &first["time"]), (&json!("bob"), &json!("2026-07-01T10:00:00+00:00")));

        let change = |version: i64, time: &str, text: &str| json!({ "version": version, "time": time, "text": text });
        let later = change(1, "2026-07-03T00:00:00Z", "The mail arrives again");
        let moved = ann.post("investigations/1/timeline/2", later.clone()).await.1;
        assert_eq!(texts(&moved), ["pc-1 calls <b>out</b>", "The mail arrives again"]);
        let (status, reply) = bob.post("investigations/1/timeline/2", later).await;
        assert_eq!((status, &reply["current"]["version"]), (409, &json!(2)));
        let page = ann.text("investigations/1/report.html").await;
        assert!(page.contains("<h2>What happened</h2>") && page.contains("pc-1 calls &lt;b&gt;out"), "{page}");
        let removed = ann.post("investigations/1/timeline/1", change(1, "2026-07-01T00:00:00Z", "")).await.1;
        assert_eq!(texts(&removed), ["The mail arrives again"]);
        assert_eq!(removed["changes"][0]["what"], json!({ "timeline": "pc-1 calls <b>out</b>", "how": "removed" }));

        for (path, body, status) in [
            (path, entry("2026-07-01T00:00:00Z", " "), 400),
            (path, entry("yesterday", "a"), 400),
            (path, entry("2026-07-01T00:00:00Z", "a\nb"), 400),
            ("investigations/9/timeline", entry("2026-07-01T00:00:00Z", "a"), 404),
            ("investigations/2/timeline/2", change(2, "2026-07-01T00:00:00Z", "Not in this one"), 404),
        ] {
            assert_eq!(bob.post(path, body.clone()).await.0, status, "{path} {body}");
        }
        ann.post("investigations/1", json!({ "version": 1, "status": "closed", "conclusion": "Blocked" })).await;
        assert_eq!(ann.post(path, entry("2026-07-01T00:00:00Z", "late")).await.0, 409);
    }
}
