//! Lists of IOCs that analysts save for the team, such as those of one campaign. A search gets
//! its own copy of the IOCs, so nothing about a search depends on a list later.

use crate::api::{List, MAX_IOC_BODY, Reply, Server, bad, failure, rejected_records};
use crate::audit::{Action, Outcome};
use crate::auth::Caller;
use crate::investigations::{conflict, person_name};
use crate::ioc;
use crate::journal::iso;
use crate::names;
use crate::templates::Editor;
use crate::time::Time;
use anyhow::Result;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Extension, Path as UrlPath, State as Shared};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const MAX_LISTS: i64 = 500;
/// As many as a file can have
const MAX_IOCS: usize = 10_000;

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE ioc_list
         (id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER NOT NULL, name TEXT NOT NULL, owner TEXT,
          iocs TEXT NOT NULL, count INTEGER NOT NULL, changed INTEGER NOT NULL) STRICT",
    )?;
    Ok(())
}

/// What everyone sees of a list, without its IOCs
struct Saved {
    id: i64,
    version: i64,
    name: String,
    owner: Option<String>,
    count: i64,
    changed: i64,
}

impl Saved {
    fn record(&self, server: &Server, caller: &Caller) -> Value {
        json!({
            "id": self.id, "version": self.version, "name": self.name, "owner": person_name(self.owner.clone()), "count": self.count,
            "changed": iso(self.changed), "can_change": may_change(server, caller, &self.owner)
        })
    }
}

/// Also for checklists
pub fn may_change(server: &Server, caller: &Caller, owner: &Option<String>) -> bool {
    let editor = Editor { owner: &caller.owner, is_admin: caller.is_admin(), links: &server.links };
    server.sharing.rules().lists || editor.owns(owner)
}

fn all(db: &Connection) -> rusqlite::Result<Vec<Saved>> {
    let read = |row: &rusqlite::Row| {
        Ok(Saved {
            id: row.get(0)?,
            version: row.get(1)?,
            name: row.get(2)?,
            owner: row.get(3)?,
            count: row.get(4)?,
            changed: row.get(5)?,
        })
    };
    let mut all: Vec<Saved> = db
        .prepare("SELECT id, version, name, owner, count, changed FROM ioc_list")?
        .query_map([], read)?
        .collect::<rusqlite::Result<_>>()?;
    all.sort_by_key(|list| list.name.to_lowercase());
    Ok(all)
}

pub fn router(server: Arc<Server>) -> Router {
    let limit = DefaultBodyLimit::max(MAX_IOC_BODY);
    Router::new()
        .route("/api/ioc-lists", get(show_all).post(add).layer(limit))
        .route("/api/ioc-lists/{id}", get(show).post(change).layer(limit))
        .route("/api/ioc-lists/{id}/delete", post(remove))
        .with_state(server)
}

async fn show_all(Shared(server): Shared<Arc<Server>>, Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    let all = server.store.read(all)?;
    let lists: Vec<Value> = all.iter().map(|list| list.record(&server, &caller)).collect();
    Ok(Json(json!({ "lists": lists })))
}

/// One list with its IOCs, in the form that a new search takes them
async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Json<Value>> {
    let (lists, iocs) = server.store.read(|db| {
        let iocs: Option<String> =
            db.query_row("SELECT iocs FROM ioc_list WHERE id = ?1", [id], |row| row.get(0)).optional()?;
        Ok::<_, rusqlite::Error>((all(db)?, iocs))
    })?;
    let (Some(list), Some(iocs)) = (lists.iter().find(|list| list.id == id), iocs) else { return Err(missing()) };
    let mut record = list.record(&server, &caller);
    record["iocs"] = serde_json::from_str(&iocs).map_err(crate::api::broken)?;
    Ok(Json(record))
}

fn missing() -> crate::api::Failure {
    failure(StatusCode::NOT_FOUND, "no such list: it may have been deleted")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    name: String,
    iocs: List,
    /// For a change: the one that the analyst saw
    version: Option<i64>,
}

/// The name, the IOCs as they are saved, and how many
fn checked(new: New) -> Reply<(String, String, i64)> {
    let name = names::clean(&new.name).map_err(bad)?.ok_or_else(|| bad("give the list a name"))?;
    let checked = new.iocs.check();
    let rejected = rejected_records(&checked);
    if !rejected.is_empty() {
        let error = format!("{} lines of the IOC list were not understood", rejected.len());
        return Err(crate::api::Failure(StatusCode::BAD_REQUEST, json!({ "error": error, "rejected": rejected })));
    }
    let iocs = ioc::merge(checked.into_iter().filter_map(|row| row.ioc.ok()));
    if iocs.is_empty() || iocs.len() > MAX_IOCS {
        return Err(bad(format!("a list can have 1 to {MAX_IOCS} IOCs")));
    }
    let row = |ioc: &ioc::Ioc| json!({ "ioc": ioc.value, "type": ioc.group.kind.name(), "fields": ioc.group.fields, "comment": ioc.comment });
    Ok((name, iocs.iter().map(row).collect::<Value>().to_string(), iocs.len() as i64))
}

/// Change the lists, and write that to the audit log, or that it was refused. Returns the list
/// as it is now, or as it was if it was deleted.
fn change_one(
    server: &Server,
    caller: &Caller,
    id: Option<i64>,
    how: &str,
    change: impl FnOnce(&Transaction, Option<&Saved>, &[Saved]) -> Reply<i64>,
) -> Reply<Json<Value>> {
    server.store.write(|db| {
        let before = all(db)?;
        let old = match id {
            Some(id) => Some(before.iter().find(|list| list.id == id).ok_or_else(missing)?),
            None => None,
        };
        if old.is_some_and(|old| !may_change(server, caller, &old.owner)) {
            let details = json!({ "ioc_list": { "id": id, "how": how } });
            server.audit.try_write(&caller.who, Action::ChangeIocList, Outcome::Failure, details);
            return Err(failure(StatusCode::FORBIDDEN, "only its owner and admins can change this list"));
        }
        let id = change(db, old, &before)?;
        let after = all(db)?;
        let list = after.iter().find(|list| list.id == id).or(old).ok_or_else(missing)?;
        let details = json!({ "id": id, "name": list.name, "count": list.count, "owner": list.owner, "how": how });
        // Nothing is saved if this fails
        server.record(caller, Action::ChangeIocList, json!({ "ioc_list": details }))?;
        Ok(Json(list.record(server, caller)))
    })
}

/// Compared here, because SQLite only knows upper and lower case in English
fn check_name(name: &str, id: Option<i64>, lists: &[Saved]) -> Reply<()> {
    let taken = lists.iter().any(|list| list.name.to_lowercase() == name.to_lowercase() && Some(list.id) != id);
    if taken { Err(failure(StatusCode::CONFLICT, "there is already a list with this name")) } else { Ok(()) }
}

async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let (name, iocs, count) = checked(body?.0)?;
    let made = change_one(&server, &caller, None, "added", |db, _, lists| {
        check_name(&name, None, lists)?;
        if lists.len() as i64 >= MAX_LISTS {
            return Err(bad(format!("there can be {MAX_LISTS} lists: delete one first")));
        }
        db.execute(
            "INSERT INTO ioc_list (version, name, owner, iocs, count, changed) VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            params![name, caller.owner, iocs, count, Time::now().millis()],
        )?;
        Ok(db.last_insert_rowid())
    })?;
    Ok((StatusCode::CREATED, made))
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(new) = body?;
    let version = new.version.ok_or_else(|| bad("say which version you changed"))?;
    let (name, iocs, count) = checked(new)?;
    change_one(&server, &caller, Some(id), "changed", |db, old, lists| {
        if let Some(old) = old.filter(|old| old.version != version) {
            return Err(conflict(old.record(&server, &caller)));
        }
        check_name(&name, Some(id), lists)?;
        db.execute(
            "UPDATE ioc_list SET version = version + 1, name = ?2, iocs = ?3, count = ?4, changed = ?5 WHERE id = ?1",
            params![id, name, iocs, count, Time::now().millis()],
        )?;
        Ok(id)
    })
}

async fn remove(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    _: axum::body::Bytes, // as in `api::again`
) -> Reply<Json<Value>> {
    let done = change_one(&server, &caller, Some(id), "deleted", |db, _, _| {
        db.execute("DELETE FROM ioc_list WHERE id = ?1", [id])?;
        Ok(id)
    });
    done.map(|_| Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn lists_are_for_everyone_but_only_their_owner_and_admins_change_them() {
        let test = Test::with_sign_in("lists", elastic_with_users(Arc::default()).await).await;
        assert_eq!(test.status("ioc-lists").await, 401);
        // eve is an admin
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let rows = json!([
            { "ioc": "bad[.]example", "type": "domain+exact", "fields": ["dns.question.name"], "comment": "C2" },
            { "ioc": "198.51.100.1" }, { "ioc": "198.51.100.1", "comment": "seen twice" }
        ]);
        let new = |name: &str, iocs: Value| json!({ "name": name, "iocs": iocs });
        let (status, made) = bob.post("ioc-lists", new(" Fin  7 ", rows)).await;
        assert_eq!((status, &made["name"], &made["count"]), (201, &json!("Fin 7"), &json!(2)), "{made}");
        let seen = &ann.get("ioc-lists").await["lists"][0];
        assert_eq!((&seen["owner"], &seen["can_change"]), (&json!("bob"), &json!(false)), "{seen}");

        // What comes out can be searched for as it is
        let iocs = ann.get("ioc-lists/1").await["iocs"].clone();
        let domain = iocs.as_array().unwrap().iter().find(|row| row["comment"] == "C2").unwrap();
        let expected =
            json!({ "ioc": "bad.example", "type": "domain+exact", "fields": ["dns.question.name"], "comment": "C2" });
        assert_eq!(domain, &expected);
        let search = json!({ "target": "day", "iocs": iocs, "last": "7d" });
        let (status, made) = ann.post("searches", search).await;
        assert_eq!((status, &made["ioc_count"]), (201, &json!(2)), "{made}");

        let changed = |version: i64| json!({ "name": "Fin 7", "iocs": "198.51.100.2", "version": version });
        for (path, body, status) in [
            ("ioc-lists", new("fin 7", json!("198.51.100.1")), 409),
            ("ioc-lists", new(" ", json!("198.51.100.1")), 400),
            ("ioc-lists", new("Empty", json!("")), 400),
            ("ioc-lists", new("Wrong", json!("198.51.100.1\nnot an ioc")), 400),
            ("ioc-lists/1", changed(1), 403),
            ("ioc-lists/1/delete", json!({}), 403),
            ("ioc-lists/9", changed(1), 404),
        ] {
            assert_eq!(ann.post(path, body.clone()).await.0, status, "{path} {body}");
        }
        let (status, now) = bob.post("ioc-lists/1", changed(1)).await;
        assert_eq!((status, &now["version"], &now["count"]), (200, &json!(2), &json!(1)));
        let (status, reply) = eve.post("ioc-lists/1", changed(1)).await;
        assert_eq!((status, &reply["current"]["version"]), (409, &json!(2)));
        assert_eq!(eve.post("ioc-lists/1/delete", json!({})).await.0, 200);
        assert_eq!(ann.status("ioc-lists/1").await, 404);
    }
}
