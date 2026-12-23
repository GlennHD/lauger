//! Checklists that analysts save for the team, such as what to do about phishing. Adding one to
//! an investigation copies its steps, so nothing there changes with the checklist later.

use crate::api::{Reply, Server, bad, broken, failure};
use crate::audit::{Action, Outcome};
use crate::auth::Caller;
use crate::investigations::{Did, change_one, check_open, conflict, line, person_name};
use crate::journal::iso;
use crate::names;
use crate::steps::{self, MAX_STEPS, MAX_TEXT};
use crate::templates::Editor;
use crate::time::Time;
use anyhow::Result;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

const MOST: usize = 100;
/// Longer ones are hard to work through
const MOST_STEPS: usize = 50;

/// For `store::STEPS`. The steps are a JSON list of texts.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE checklist
         (id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER NOT NULL, name TEXT NOT NULL, owner TEXT,
          steps TEXT NOT NULL, changed INTEGER NOT NULL) STRICT",
    )?;
    Ok(())
}

struct Checklist {
    id: i64,
    version: i64,
    name: String,
    owner: Option<String>,
    steps: Vec<String>,
    changed: i64,
}

const COLUMNS: &str = "id, version, name, owner, steps, changed";

impl Checklist {
    fn read(row: &Row) -> rusqlite::Result<Self> {
        let steps: String = row.get(4)?;
        let steps = serde_json::from_str(&steps)
            .map_err(|error| rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, error.into()))?;
        let (id, version, name) = (row.get(0)?, row.get(1)?, row.get(2)?);
        Ok(Self { id, version, name, owner: row.get(3)?, steps, changed: row.get(5)? })
    }

    fn one(db: &Connection, id: i64) -> Reply<Self> {
        let find = format!("SELECT {COLUMNS} FROM checklist WHERE id = ?1");
        let found = db.query_row(&find, [id], Self::read).optional()?;
        found.ok_or_else(|| failure(StatusCode::NOT_FOUND, "no such checklist: it may have been deleted"))
    }

    fn all(db: &Connection) -> rusqlite::Result<Vec<Self>> {
        let mut find = db.prepare(&format!("SELECT {COLUMNS} FROM checklist"))?;
        let mut all: Vec<Self> = find.query_map([], Self::read)?.collect::<rusqlite::Result<_>>()?;
        all.sort_by_key(|one| one.name.to_lowercase());
        Ok(all)
    }

    fn record(&self, server: &Server, caller: &Caller) -> Value {
        json!({
            "id": self.id, "version": self.version, "name": self.name, "owner": person_name(self.owner.clone()), "steps": self.steps,
            "changed": iso(self.changed), "can_change": may_change(server, caller, &self.owner)
        })
    }
}

fn may_change(server: &Server, caller: &Caller, owner: &Option<String>) -> bool {
    Editor { owner: &caller.owner, is_admin: caller.is_admin(), links: &server.links }.owns(owner)
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/checklists", get(show_all).post(add))
        .route("/api/checklists/{id}", post(change))
        .route("/api/checklists/{id}/delete", post(remove))
        .route("/api/investigations/{id}/checklist", post(put_in))
        .with_state(server)
}

async fn show_all(Shared(server): Shared<Arc<Server>>, Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    let all = server.store.read(Checklist::all).map_err(broken)?;
    let all: Vec<Value> = all.iter().map(|one| one.record(&server, &caller)).collect();
    Ok(Json(json!({ "checklists": all })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    name: String,
    steps: Vec<String>,
    /// For a change: the one that the analyst saw
    version: Option<i64>,
}

/// The name, and the steps without empty or repeated ones
fn checked(new: &New) -> Reply<(String, Vec<String>)> {
    let name = names::clean(&new.name).map_err(bad)?.ok_or_else(|| bad("give the checklist a name"))?;
    let steps: Vec<String> = new.steps.iter().map(|step| line("a step", step, MAX_TEXT)).collect::<Reply<_>>()?;
    let mut seen = HashSet::from([String::new()]);
    let steps: Vec<String> = steps.into_iter().filter(|step| seen.insert(step.clone())).collect();
    if steps.is_empty() || steps.len() > MOST_STEPS {
        return Err(bad(format!("a checklist can have 1 to {MOST_STEPS} steps")));
    }
    Ok((name, steps))
}

/// Refuse a name that another checklist has. Compared here, because SQLite only knows upper
/// and lower case in English.
fn check_name(db: &Connection, name: &str, id: Option<i64>) -> Reply<usize> {
    let all = Checklist::all(db)?;
    if all.iter().any(|one| one.name.to_lowercase() == name.to_lowercase() && Some(one.id) != id) {
        return Err(failure(StatusCode::CONFLICT, "there is already a checklist with this name"));
    }
    Ok(all.len())
}

fn record_change(server: &Server, caller: &Caller, one: &Checklist, how: &str) -> Reply<()> {
    let details = json!({ "id": one.id, "name": one.name, "owner": one.owner, "how": how });
    server.record(caller, Action::ChangeChecklist, json!({ "checklist": details }))
}

/// The checklist, if the caller may change it
fn find_own(db: &Connection, server: &Server, caller: &Caller, id: i64) -> Reply<Checklist> {
    let one = Checklist::one(db, id)?;
    if may_change(server, caller, &one.owner) {
        return Ok(one);
    }
    let details = json!({ "checklist": { "id": id } });
    server.audit.try_write(&caller.who, Action::ChangeChecklist, Outcome::Failure, details);
    Err(failure(StatusCode::FORBIDDEN, "only its owner and admins can change this checklist"))
}

async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let (name, steps) = checked(&body?.0)?;
    server.store.write(|db| {
        if check_name(db, &name, None)? >= MOST {
            return Err(bad(format!("there can be {MOST} checklists: delete one first")));
        }
        db.execute(
            "INSERT INTO checklist (version, name, owner, steps, changed) VALUES (1, ?1, ?2, ?3, ?4)",
            params![name, caller.owner, json!(steps).to_string(), Time::now().millis()],
        )?;
        let made = Checklist::one(db, db.last_insert_rowid())?;
        record_change(&server, &caller, &made, "added")?;
        Ok((StatusCode::CREATED, Json(made.record(&server, &caller))))
    })
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(new) = body?;
    let (name, steps) = checked(&new)?;
    server.store.write(|db| {
        let old = find_own(db, &server, &caller, id)?;
        if new.version != Some(old.version) {
            return Err(conflict(old.record(&server, &caller)));
        }
        check_name(db, &name, Some(id))?;
        db.execute(
            "UPDATE checklist SET version = version + 1, name = ?2, steps = ?3, changed = ?4 WHERE id = ?1",
            params![id, name, json!(steps).to_string(), Time::now().millis()],
        )?;
        let now = Checklist::one(db, id)?;
        record_change(&server, &caller, &now, "changed")?;
        Ok(Json(now.record(&server, &caller)))
    })
}

async fn remove(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    _: axum::body::Bytes, // as in `api::again`
) -> Reply<Json<Value>> {
    server.store.write(|db| {
        let old = find_own(db, &server, &caller, id)?;
        db.execute("DELETE FROM checklist WHERE id = ?1", [id])?;
        record_change(&server, &caller, &old, "deleted")?;
        Ok(Json(json!({})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    checklist: i64,
}

/// Add the steps of a checklist that the investigation doesn't have yet.
async fn put_in(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<Wanted>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Wanted { checklist }) = body?;
    let work = move |db: &Transaction, _: &Caller| {
        check_open(db, id)?;
        let Checklist { name, steps, .. } = Checklist::one(db, checklist)?;
        let there = steps::of(db, id)?;
        let new: Vec<&String> = steps.iter().filter(|step| there.iter().all(|old| old["text"] != **step)).collect();
        if there.len() + new.len() > MAX_STEPS {
            return Err(bad(format!("an investigation can have up to {MAX_STEPS} steps")));
        }
        for step in &new {
            db.execute(
                "INSERT INTO investigation_step (investigation, version, text) VALUES (?1, 1, ?2)",
                params![id, step],
            )?;
        }
        if new.is_empty() {
            return Ok(None);
        }
        Did::new(json!({ "checklist": name, "steps": new.len() }), json!({ "checklist": checklist }))
    };
    Ok(Json(change_one(&server, &caller, id, work).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn a_checklist_puts_its_steps_in_an_investigation_once() {
        let test = Test::with_sign_in("checklists", elastic_with_users(Arc::default()).await).await;
        // eve is an admin
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let new = |name: &str, steps: Value| json!({ "name": name, "steps": steps });
        let (status, made) =
            ann.post("checklists", new("Phishing", json!([" Get the mail ", "", "Block <it>", "Get the mail"]))).await;
        assert_eq!((status, &made["steps"]), (201, &json!(["Get the mail", "Block <it>"])), "{made}");

        bob.post("investigations", json!({ "title": "Phish" })).await;
        bob.post("investigations/1/steps", json!({ "text": "Block <it>" })).await;
        let put_in = json!({ "checklist": 1 });
        let (status, now) = bob.post("investigations/1/checklist", put_in.clone()).await;
        let texts: Vec<_> = now["steps"].as_array().unwrap().iter().map(|step| step["text"].clone()).collect();
        assert_eq!((status, texts), (200, vec![json!("Block <it>"), json!("Get the mail")]));
        assert_eq!(now["changes"][0]["what"], json!({ "checklist": "Phishing", "steps": 1 }));
        // Nothing is left to add
        let again = bob.post("investigations/1/checklist", put_in.clone()).await.1;
        assert_eq!((&again["steps"], &again["changes"]), (&now["steps"], &now["changes"]));

        let changed = |version: i64| json!({ "name": "Phishing", "steps": ["Other"], "version": version });
        for (path, body, status) in [
            ("checklists", new("phishing", json!(["a"])), 409),
            ("checklists", new("", json!(["a"])), 400),
            ("checklists", new("Empty", json!([" "])), 400),
            ("checklists", new("Two lines", json!(["a\nb"])), 400),
            ("checklists/1", changed(1), 403),
            ("checklists/1/delete", json!({}), 403),
            ("checklists/9", changed(1), 404),
            ("investigations/1/checklist", json!({ "checklist": 9 }), 404),
            ("investigations/9/checklist", put_in.clone(), 404),
        ] {
            assert_eq!(bob.post(path, body.clone()).await.0, status, "{path} {body}");
        }
        assert_eq!(ann.post("checklists/1", changed(1)).await.1["version"], 2);
        let (status, reply) = eve.post("checklists/1", changed(1)).await;
        assert_eq!((status, &reply["current"]["steps"]), (409, &json!(["Other"])));
        // What was put in stays as it was
        assert_eq!(bob.get("investigations/1").await["steps"], now["steps"]);
        assert_eq!(eve.post("checklists/1/delete", json!({})).await.0, 200);
        assert_eq!(bob.get("checklists").await["checklists"], json!([]));
        bob.post("investigations/1", json!({ "version": 1, "status": "closed", "conclusion": "Blocked" })).await;
        assert_eq!(bob.post("investigations/1/checklist", put_in).await.0, 409);
    }
}
