//! The next steps of an investigation: what is still to do, and who does it. They are part of the
//! investigation, so everyone can read and change them until it is closed. The home page lists
//! those that are for whoever looks.

use crate::api::{Reply, Server, bad, failure};
use crate::auth::Caller;
use crate::given::{self, Given};
use crate::investigations::{self, Did, change_one, check_open, conflict, person, person_name};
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

pub const MAX_TEXT: usize = 300;
pub const MAX_STEPS: usize = 200;
/// How many the home page shows
const SHOWN: usize = 8;

/// For `store::STEPS`. Times are in milliseconds since 1970, and people are "<realm>/<user name>".
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE investigation_step
         (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation INTEGER NOT NULL REFERENCES investigation,
          version INTEGER NOT NULL, text TEXT NOT NULL, person TEXT, done INTEGER, done_by TEXT) STRICT;
         CREATE INDEX step_of_investigation ON investigation_step (investigation);",
    )?;
    Ok(())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/investigations/{id}/steps", post(add))
        .route("/api/investigations/{id}/steps/{step}", post(change))
        .with_state(server)
}

const COLUMNS: &str = "id, version, text, person, done, done_by";

fn record(row: &Row) -> rusqlite::Result<Value> {
    let (who, done): (Option<String>, Option<i64>) = (row.get(3)?, row.get(4)?);
    Ok(json!({
        "id": row.get::<_, i64>(0)?, "version": row.get::<_, i64>(1)?, "text": row.get::<_, String>(2)?,
        "person": who.as_deref().map(person), "done": done.map(iso), "done_by": person_name(row.get(5)?)
    }))
}

/// Those that are open come first.
pub fn of(db: &Connection, investigation: i64) -> rusqlite::Result<Vec<Value>> {
    let find = format!(
        "SELECT {COLUMNS} FROM investigation_step WHERE investigation = ?1 ORDER BY done IS NOT NULL, coalesce(-done, id)"
    );
    db.prepare_cached(&find)?.query_map([investigation], record)?.collect()
}

/// What the caller has to do in open investigations, oldest first
pub fn mine(db: &Connection, caller: &Caller) -> rusqlite::Result<Vec<Value>> {
    let mut find = db.prepare_cached(
        "SELECT i.id, i.title, s.text, s.person FROM investigation_step s JOIN investigation i ON i.id = s.investigation
         WHERE s.done IS NULL AND s.person IS NOT NULL AND i.status = 'open' ORDER BY s.id",
    )?;
    let all = find.query_map([], |row| {
        let step = json!({
            "investigation": row.get::<_, i64>(0)?, "title": row.get::<_, String>(1)?, "text": row.get::<_, String>(2)?
        });
        Ok((row.get::<_, Option<String>>(3)?, step))
    })?;
    let mut mine = Vec::new();
    for one in all {
        let (who, step) = one?;
        if mine.len() < SHOWN && caller.owns(&who) {
            mine.push(step);
        }
    }
    Ok(mine)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    text: String,
    /// Who does it. Nobody yet if this is missing.
    person: Option<String>,
}

fn text(text: &str) -> Reply<String> {
    investigations::line("a step", text, MAX_TEXT)
}

fn check_person(db: &Connection, caller: &Caller, person: &Option<String>) -> Reply<()> {
    match person {
        Some(person) if !investigations::known_people(db, caller)?.contains(person) => {
            Err(bad(format!("{person:?} has not used lauger yet, so they can't be chosen")))
        }
        _ => Ok(()),
    }
}

async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let Json(new) = body?;
    let text = text(&new.text)?;
    if text.is_empty() {
        return Err(bad("the step is empty"));
    }
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        check_person(db, caller, &new.person)?;
        if of(db, id)?.len() >= MAX_STEPS {
            return Err(bad(format!("an investigation can have up to {MAX_STEPS} steps")));
        }
        db.execute(
            "INSERT INTO investigation_step (investigation, version, text, person) VALUES (?1, 1, ?2, ?3)",
            params![id, text, new.person],
        )?;
        let step = db.last_insert_rowid();
        if let Some(person) = &new.person {
            given::tell(db, caller, id, Given::Step(step), person)?;
        }
        Did::new(json!({ "step": text, "how": "added" }), json!({ "step": step }))
    };
    Ok((StatusCode::CREATED, Json(change_one(&server, &caller, id, work).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Changed {
    /// The one that the analyst saw
    version: i64,
    /// Empty to remove the step
    text: String,
    person: Option<String>,
    done: bool,
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath((id, step)): UrlPath<(i64, i64)>,
    body: Result<Json<Changed>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(new) = body?;
    let text = text(&new.text)?;
    let work = move |db: &Transaction, caller: &Caller| {
        check_open(db, id)?;
        let find = format!("SELECT {COLUMNS} FROM investigation_step WHERE investigation = ?1 AND id = ?2");
        let before = db.query_row(&find, [id, step], record).optional()?;
        let before = before.ok_or_else(|| failure(StatusCode::NOT_FOUND, "no such step"))?;
        if before["version"] != new.version {
            return Err(conflict(before));
        }
        let was_done = !before["done"].is_null();
        let same_person = before["person"]["id"].as_str() == new.person.as_deref();
        let how = if text.is_empty() {
            "removed"
        } else if new.done != was_done {
            if new.done { "done" } else { "opened again" }
        } else if before["text"] != text || !same_person {
            "changed"
        } else {
            return Ok(None);
        };
        if text.is_empty() {
            db.execute("DELETE FROM investigation_step WHERE id = ?1", [step])?;
        } else {
            // Whoever it was for can be someone whose name changed since
            if !same_person {
                check_person(db, caller, &new.person)?;
            }
            let (done, by) = match (new.done, was_done) {
                (true, false) => (Some(Time::now().millis()), caller.owner.clone()),
                _ => (None, None),
            };
            // Done stays as it was if it was done before
            db.execute(
                "UPDATE investigation_step SET version = version + 1, text = ?2, person = ?3,
                  done = CASE WHEN ?4 THEN coalesce(done, ?5) END, done_by = CASE WHEN ?4 THEN coalesce(done_by, ?6) END
                 WHERE id = ?1",
                params![step, text, new.person, new.done, done, by],
            )?;
            if let Some(person) = new.person.as_ref().filter(|_| !same_person) {
                given::tell(db, caller, id, Given::Step(step), person)?;
            }
        }
        // With the text from before, so that nothing gets lost
        Did::new(json!({ "step": before["text"], "how": how }), json!({ "step": step }))
    };
    Ok(Json(change_one(&server, &caller, id, work).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn steps_are_for_someone_until_they_are_done() {
        let test = Test::with_sign_in("steps", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        for who in [&ann, &bob] {
            who.post("investigations", json!({ "title": "Phish" })).await;
        }
        let new = json!({ "text": "Ask <b>IT</b> for the disk", "person": "native1/bob" });
        let (status, made) = ann.post("investigations/1/steps", new).await;
        let step = &made["steps"][0];
        assert_eq!((status, &step["person"]["name"], &step["done"]), (201, &json!("bob"), &Value::Null), "{made}");
        ann.post("investigations/1/steps", json!({ "text": "Block it" })).await;

        // Whoever it is for has it on their home page
        let expected = json!([{ "investigation": 1, "title": "Phish", "text": "Ask <b>IT</b> for the disk" }]);
        assert_eq!((&bob.get("home").await["steps"], &ann.get("home").await["steps"]), (&expected, &json!([])));

        let change = |version: i64, text: &str, done: bool| json!({ "version": version, "text": text, "person": "native1/bob", "done": done });
        let done = bob.post("investigations/1/steps/1", change(1, "Ask IT", true)).await.1;
        let last = &done["steps"][1];
        assert_eq!((&last["text"], &last["done_by"]), (&json!("Ask IT"), &json!("bob")), "{done}");
        assert!(last["done"].is_string());
        assert_eq!(bob.get("home").await["steps"], json!([]));
        let (status, reply) = ann.post("investigations/1/steps/1", change(1, "Mine", false)).await;
        assert_eq!((status, &reply["current"]["text"]), (409, &json!("Ask IT")));

        // A change to the text of one that is done keeps who did it
        let kept = ann.post("investigations/1/steps/1", change(2, "Ask IT now", true)).await.1;
        assert_eq!((&kept["steps"][1]["done"], &kept["steps"][1]["done_by"]), (&last["done"], &json!("bob")));
        let open = ann.post("investigations/1/steps/1", change(3, "Ask IT now", false)).await.1;
        assert_eq!((&open["steps"][0]["done"], &open["steps"][0]["done_by"]), (&Value::Null, &Value::Null));
        let page = ann.text("investigations/1/report.html").await;
        assert!(page.contains("Ask IT now") && page.contains("Block it"), "{page}");
        let removed = ann.post("investigations/1/steps/1", change(4, "", false)).await.1;
        assert_eq!(removed["steps"].as_array().unwrap().len(), 1);
        assert_eq!(removed["changes"][0]["what"], json!({ "step": "Ask IT now", "how": "removed" }));

        for (path, body, status) in [
            ("investigations/1/steps", json!({ "text": " " }), 400),
            ("investigations/1/steps", json!({ "text": "a\nb" }), 400),
            ("investigations/1/steps", json!({ "text": "a", "person": "native1/nobody" }), 400),
            ("investigations/9/steps", json!({ "text": "a" }), 404),
            ("investigations/2/steps/2", change(1, "Not in this one", false), 404),
        ] {
            assert_eq!(bob.post(path, body.clone()).await.0, status, "{path} {body}");
        }
        ann.post("investigations/1", json!({ "version": 1, "status": "closed", "conclusion": "Blocked" })).await;
        assert_eq!(ann.post("investigations/1/steps", json!({ "text": "late" })).await.0, 409);
    }
}
