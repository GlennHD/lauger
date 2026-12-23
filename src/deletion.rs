//! Deleting searches, which only their owner may do. The results file goes, and so does
//! everything the database says about it. Only the audit log still knows that it existed.
//!
//! Nobody may lose what others rely on. So a search that is running, is in an
//! investigation, or that somebody chose to keep can't be deleted. A search that repeated it has
//! its own copy of the results, and stays as it is.
//!
//! Several at once are still deleted one by one, each with its own line in the audit log.
//! Those that can't be deleted stay, and the reply says why.

use crate::api::{Entry, Failure, Reply, Server, audit_details, bad, blocking, broken, failure, gone};
use crate::audit::{Action, Outcome};
use crate::auth::Caller;
use crate::history::{self, Brief, Live};
use crate::{expiry, restart};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/searches/{id}/delete", post(delete))
        .route("/api/searches/delete", post(delete_several))
        .route("/api/searches/delete/check", post(check))
        .with_state(server)
}

/// The tables with something about a search, other than what `history` made of its file.
/// Investigations and what is kept are not here, because they prevent this.
const TABLES: [&str; 8] =
    ["notification", "follower", "admin_notice", "template_use", "expired", "repeat", "search_name", "reminder"];
/// Searches to delete with one request, so that each takes a few seconds at most
const MOST: usize = 100;
/// Searches to name for each reason why some stay
const NAMED: usize = 5;

/// Why a search can't be deleted
enum Why {
    Gone,
    NotYours,
    Running(&'static str),
    /// A running search copies its results
    Continued,
    /// Which ones
    Investigation(Vec<Value>),
    Kept {
        by: String,
        until: String,
    },
}

impl Why {
    fn name(&self) -> &'static str {
        match self {
            Why::Gone => "gone",
            Why::NotYours => "not_yours",
            Why::Running(_) => "running",
            Why::Continued => "continued",
            Why::Investigation(_) => "investigation",
            Why::Kept { .. } => "kept",
        }
    }
}

impl From<Why> for Failure {
    fn from(why: Why) -> Self {
        let error = match why {
            Why::Gone => return gone(),
            Why::NotYours => {
                return failure(StatusCode::FORBIDDEN, "this search is someone else's: only they can delete it");
            }
            Why::Running(state) => format!("the search is {state}: stop it first"),
            Why::Continued => {
                "a search that goes on from this one is running: wait until it has copied the results".into()
            }
            Why::Investigation(investigations) => {
                let error = "the search is in an investigation, which needs its results: take it out there first";
                return Failure(StatusCode::CONFLICT, json!({ "error": error, "investigations": investigations }));
            }
            Why::Kept { by, until } => format!("{by} chose to keep this search until {until}: end that first"),
        };
        failure(StatusCode::CONFLICT, error)
    }
}

/// What stopped a deletion
enum Stopped {
    Why(Why),
    Failed(Failure),
}

impl From<Failure> for Stopped {
    fn from(failure: Failure) -> Self {
        Stopped::Failed(failure)
    }
}

impl From<rusqlite::Error> for Stopped {
    fn from(error: rusqlite::Error) -> Self {
        Stopped::Failed(error.into())
    }
}

/// Whose it is, and what is running now
fn check_running(id: &str, brief: &Brief, caller: &Caller, searches: &BTreeMap<String, Entry>) -> Result<(), Why> {
    if !caller.owns(&brief.owner) {
        return Err(Why::NotYours);
    }
    if let Some(entry) = searches.get(id).filter(|entry| entry.state.is_active()) {
        return Err(Why::Running(entry.state.name()));
    }
    let mut running = searches.values().filter(|entry| entry.state.is_active());
    if running.any(|entry| entry.scope.earlier.as_deref() == Some(id)) { Err(Why::Continued) } else { Ok(()) }
}

/// What people have chosen
fn check_unused(server: &Server, db: &Connection, id: &str) -> Result<(), Stopped> {
    let investigations: Vec<Value> = db
        .prepare_cached(
            "SELECT i.id, i.title, i.status FROM investigation i JOIN investigation_search s ON s.investigation = i.id
             WHERE s.search = ?1 ORDER BY i.id",
        )?
        .query_map([id], |row| {
            let (id, title, status): (i64, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
            Ok(json!({ "id": id, "title": title, "status": status }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if !investigations.is_empty() {
        return Err(Stopped::Why(Why::Investigation(investigations)));
    }
    if let Some(kept) = expiry::kept_search(server, db, id).map_err(broken)? {
        let until = kept["until"].as_str().unwrap_or_default().chars().take(10).collect();
        let by = kept["by"].as_str().unwrap_or("someone").into();
        return Err(Stopped::Why(Why::Kept { by, until }));
    }
    Ok(())
}

fn delete_one(server: &Server, caller: &Caller, id: &str) -> Result<(), Stopped> {
    server.read_unread().map_err(broken)?;
    let brief = server.store.read(|db| history::brief(db, id)).map_err(broken)?;
    let path = server.path(id);
    let Some(brief) = brief.filter(|_| path.exists()) else {
        return Err(Stopped::Why(Why::Gone));
    };
    let mut details = audit_details(id, &brief.owner);
    // Nobody can start it or carry on from it from here on
    let mut searches = server.searches();
    if let Err(why) = check_running(id, &brief, caller, &searches) {
        if matches!(why, Why::NotYours) {
            server.audit.try_write(&caller.who, Action::DeleteSearch, Outcome::Failure, details);
        }
        return Err(Stopped::Why(why));
    }
    let record = brief.record(caller, &Live::new());
    for (name, field) in [("target", "target"), ("from", "from"), ("to", "to"), ("iocs", "ioc_count")] {
        details["search"][name] = record[field].clone();
    }
    server.store.write(|db| {
        check_unused(server, db, id)?;
        history::forget_in(db, &HashSet::from([id])).map_err(broken)?;
        for table in TABLES {
            db.execute(&format!("DELETE FROM {table} WHERE search = ?1"), [id])?;
        }
        server.record(caller, Action::DeleteSearch, details.clone())?;
        // Last, because this can't be undone and everything before it can
        std::fs::remove_file(&path).map_err(|error| {
            server.audit.try_write(&caller.who, Action::DeleteSearch, Outcome::Failure, details);
            Stopped::Failed(broken(anyhow::Error::new(error).context("could not delete the results file")))
        })
    })?;
    searches.remove(id);
    server.evidence.forget(id);
    restart::note(server, id, None);
    Ok(())
}

async fn delete(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    _: axum::body::Bytes, // as in `api::again`
) -> Reply<Json<Value>> {
    match blocking(move || Ok(delete_one(&server, &caller, &id))).await? {
        Ok(()) => Ok(Json(json!({}))),
        Err(Stopped::Why(why)) => Err(why.into()),
        Err(Stopped::Failed(failure)) => Err(failure),
    }
}

// Several at once

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Several {
    ids: BTreeSet<String>,
}

/// Those that stay, by why
#[derive(Default)]
struct Staying(BTreeMap<&'static str, (usize, Vec<Value>)>);

impl Staying {
    fn add(&mut self, server: &Server, caller: &Caller, id: &str, why: Why) -> Reply<()> {
        let (count, named) = self.0.entry(why.name()).or_default();
        *count += 1;
        if named.len() < NAMED {
            let brief = server.store.read(|db| history::brief(db, id)).map_err(broken)?;
            let mut record = brief.map_or(json!({ "id": id }), |brief| brief.record(caller, &server.live()));
            if let Why::Investigation(investigations) = why {
                record["investigations"] = json!(investigations);
            }
            named.push(record);
        }
        Ok(())
    }

    fn record(self) -> Value {
        let groups = self.0.into_iter();
        groups.map(|(why, (count, named))| json!({ "why": why, "count": count, "searches": named })).collect()
    }
}

/// What `delete_several` would do now, without doing it
async fn check(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Several>, JsonRejection>,
) -> Reply<Json<Value>> {
    let ids = body?.0.ids;
    let sort_out = move || -> Reply<Value> {
        server.read_unread().map_err(broken)?;
        let (mut can, mut staying) = (Vec::new(), Staying::default());
        for id in ids {
            let checked = server.store.read(|db| {
                let brief = history::brief(db, &id).map_err(broken)?.ok_or(Stopped::Why(Why::Gone))?;
                check_running(&id, &brief, &caller, &server.searches()).map_err(Stopped::Why)?;
                check_unused(&server, db, &id)
            });
            match checked {
                Ok(()) => can.push(id),
                Err(Stopped::Why(why)) => staying.add(&server, &caller, &id, why)?,
                Err(Stopped::Failed(failure)) => return Err(failure),
            }
        }
        Ok(json!({ "can_delete": can, "staying": staying.record() }))
    };
    Ok(Json(blocking(move || Ok(sort_out())).await??))
}

async fn delete_several(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Several>, JsonRejection>,
) -> Reply<Json<Value>> {
    let ids = body?.0.ids;
    if ids.len() > MOST {
        return Err(bad(format!("delete at most {MOST} at a time")));
    }
    let work = move || -> Reply<Value> {
        let (mut deleted, mut staying) = (Vec::new(), Staying::default());
        for id in ids {
            match delete_one(&server, &caller, &id) {
                Ok(()) => deleted.push(id),
                Err(Stopped::Why(why)) => staying.add(&server, &caller, &id, why)?,
                // The next would fail too. Say what is gone already.
                Err(Stopped::Failed(Failure(status, mut error))) => {
                    error["deleted"] = json!(deleted);
                    return Err(Failure(status, error));
                }
            }
        }
        Ok(json!({ "deleted": deleted, "staying": staying.record() }))
    };
    Ok(Json(blocking(move || Ok(work())).await??))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users, with_admins};
    use crate::journal::iso;
    use crate::store::{Store, TestDir};
    use crate::time::Time;

    #[test]
    fn no_table_with_searches_is_forgotten() {
        let dir = TestDir::new("deletion-tables");
        let with_searches: BTreeSet<String> = Store::open(&dir.0)
            .unwrap()
            .read(|db| {
                db.prepare("SELECT m.name FROM sqlite_schema m, pragma_table_info(m.name) c WHERE m.type = 'table' AND c.name = 'search'")?
                    .query_map([], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()
            })
            .unwrap();
        // `check_unused` looks at the first, and `history` takes care of the second
        let others = ["investigation_search", "past_ioc"];
        let known: BTreeSet<String> = TABLES.into_iter().chain(others).map(String::from).collect();
        assert_eq!(with_searches, known, "a new table must go into TABLES");
    }

    #[tokio::test]
    async fn owners_delete_their_searches_and_nothing_of_them_stays() {
        let test = Test::with_sign_in("deleted", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let choice = json!({ "tiers": { "frozen": "search" } });
        let make = async || {
            let search = ann.create().await;
            ann.wait(&search, "ready").await;
            assert_eq!(ann.post(&format!("{search}/start"), choice.clone()).await.0, 202);
            ann.wait(&search, "complete").await;
            search
        };
        let (search, other) = (make().await, make().await);
        let id = search.strip_prefix("searches/").unwrap();
        let delete = format!("{search}/delete");

        // Only its owner can
        assert_eq!(test.post(&delete, json!({})).await.0, 401);
        assert_eq!(bob.post(&delete, json!({})).await.0, 403);
        assert_eq!(ann.post("searches/20200101T000000000Z/delete", json!({})).await.0, 404);

        // Not while others rely on it
        let new = json!({ "title": "Phishing", "searches": [id] });
        assert_eq!(bob.post("investigations", new).await.0, 201);
        let (status, refused) = ann.post(&delete, json!({})).await;
        assert_eq!((status, &refused["investigations"][0]["title"]), (409, &json!("Phishing")));
        assert_eq!(ann.post("investigations/1/searches", json!({ "remove": [id] })).await.0, 200);
        let eve = test.browser("eve").await;
        assert_eq!(eve.post("admin/expiry", json!({ "days": 90, "seen": 0 })).await.0, 200);
        let keep = json!({ "until": iso(Time::now().plus_days(9).millis()), "reason": "a trial" });
        assert_eq!(ann.post(&format!("{search}/keep"), keep).await.0, 200);
        let (status, refused) = ann.post(&delete, json!({})).await;
        assert!(status == 409 && refused["error"].as_str().unwrap().contains("chose to keep"), "{refused}");
        assert_eq!(ann.post(&format!("{search}/keep"), json!({ "until": null })).await.0, 200);

        // One that repeats it is planned while another has already ended
        let again = format!("{search}/again");
        let taken = format!("searches/{}", ann.post(&again, json!({})).await.1["id"].as_str().unwrap());
        ann.wait(&taken, "ready").await;
        assert_eq!(ann.post(&format!("{taken}/start"), choice.clone()).await.0, 202);
        let before = ann.wait(&taken, "complete").await;
        assert_eq!(before["report"]["earlier"]["problem"], Value::Null);
        let planned = format!("searches/{}", ann.post(&again, json!({})).await.1["id"].as_str().unwrap());
        ann.wait(&planned, "ready").await;

        assert_eq!(bob.post(&format!("{search}/follow"), json!({ "follow": true })).await.0, 200);
        let matched = async || ann.get("metrics").await["searches"].clone();
        assert_eq!(matched().await, 3);
        assert_eq!(ann.post(&delete, json!({})).await.0, 200);
        assert!(!test.dir.join(format!("{id}.ndjson")).exists());
        assert_eq!(ann.status(&search).await, 404);
        assert_eq!(ann.post(&delete, json!({})).await.0, 404);
        assert_eq!(matched().await, 2);
        for path in ["searches", "history?ioc=198.51.100.1&ioc_type=ip", "notifications"] {
            for who in [&ann, &bob] {
                let reply = who.get(path).await;
                let found =
                    |field: &str| reply[field].as_array().is_some_and(|all| all.iter().any(|one| one["id"] == id));
                assert!(!found("searches"), "{path}: {reply}");
            }
        }
        assert_eq!(bob.get("notifications").await["following"], json!([]));

        // What was copied from it stays, and what was only planned reads the data itself
        assert_eq!(ann.get(&taken).await["report"]["results"], before["report"]["results"]);
        assert_eq!(ann.post(&format!("{planned}/start"), choice.clone()).await.0, 202);
        let done = ann.wait(&planned, "complete").await;
        assert!(done["report"]["earlier"]["problem"].is_string(), "{}", done["report"]["earlier"]);
        assert_eq!(done["report"]["results"][0]["result"], "match");

        // The audit log says what was deleted, and by whom
        let log = test.audited();
        let line = log.iter().rfind(|line| line["event"]["action"] == "delete-search").unwrap();
        assert_eq!((&line["user"]["name"], &line["event"]["outcome"]), (&json!("ann"), &json!("success")));
        assert_eq!((&line["lauger"]["search"]["id"], &line["lauger"]["search"]["iocs"]), (&json!(id), &json!(2)));

        // It does not come back with a restart, and the others do
        let restarted = test.restarted(with_admins(elastic_with_users(Arc::default()).await)).await;
        let ann = restarted.browser("ann").await;
        assert_eq!((ann.status(&search).await, ann.status(&other).await), (404, 200));
        assert_eq!(ann.get("searches").await["searches"].as_array().unwrap().len(), 3);

        // Without the audit log it must not happen
        let audit = restarted.dir.join("audit");
        std::fs::rename(&audit, restarted.dir.join("aside")).unwrap();
        assert_eq!(ann.post(&format!("{other}/delete"), json!({})).await.0, 500);
        assert_eq!(ann.get("searches").await["searches"].as_array().unwrap().len(), 3);
        std::fs::rename(restarted.dir.join("aside"), &audit).unwrap();
        assert_eq!(ann.post(&format!("{other}/delete"), json!({})).await.0, 200);
    }

    #[tokio::test]
    async fn several_are_deleted_one_by_one_and_the_rest_say_why_they_stay() {
        let test = Test::with_sign_in("deleted-several", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let make = async |who: &Test| {
            let search = who.begin().await;
            who.wait(&search, "complete").await;
            search.strip_prefix("searches/").unwrap().to_string()
        };
        let own = [make(&ann).await, make(&ann).await, make(&ann).await];
        let theirs = make(&bob).await;
        let new = json!({ "title": "Phishing", "searches": [own[2]] });
        assert_eq!(bob.post("investigations", new).await.0, 201);
        let ids = json!({ "ids": [own[0], own[1], own[2], own[0], theirs, "20200101T000000000Z"] });

        let (status, before) = ann.post("searches/delete/check", ids.clone()).await;
        assert_eq!((status, &before["can_delete"]), (200, &json!([own[0], own[1]])));
        let why = |reply: &Value| -> Vec<String> {
            let groups = reply["staying"].as_array().unwrap().iter();
            groups.map(|group| format!("{} {}", group["why"].as_str().unwrap(), group["count"])).collect()
        };
        assert_eq!(why(&before), ["gone 1", "investigation 1", "not_yours 1"]);
        assert_eq!(before["staying"][1]["searches"][0]["investigations"][0]["title"], "Phishing");
        assert!(before["staying"][2]["searches"][0].get("matches").is_none());
        let lines = async || {
            let log = test.audited();
            let lines = log.iter().filter(|line| line["event"]["action"] == "delete-search");
            lines.map(|line| (line["event"]["outcome"].clone(), line["lauger"]["search"].clone())).collect::<Vec<_>>()
        };
        assert_eq!(lines().await, []); // looking deletes nothing

        // Nothing goes without its line in the audit log
        let audit = test.dir.join("audit");
        std::fs::rename(&audit, test.dir.join("aside")).unwrap();
        let (status, failed) = ann.post("searches/delete", ids.clone()).await;
        assert_eq!((status, &failed["deleted"]), (500, &json!([])));
        std::fs::rename(test.dir.join("aside"), &audit).unwrap();

        let (status, after) = ann.post("searches/delete", ids).await;
        assert_eq!((status, &after["deleted"], &after["staying"]), (200, &before["can_delete"], &before["staying"]));
        let lines = lines().await;
        let of = |outcome: &str| -> Vec<&Value> {
            lines.iter().filter(|(found, _)| found == outcome).map(|(_, search)| &search["id"]).collect()
        };
        assert_eq!((of("success"), of("failure")), (vec![&json!(own[0]), &json!(own[1])], vec![&json!(theirs)]));
        assert!(lines.iter().filter(|(found, _)| found == "success").all(|(_, one)| one["iocs"] == 2), "{lines:?}");
        assert_eq!(ann.get("searches").await["searches"].as_array().unwrap().len(), 2);
        assert!(!test.dir.join(format!("{}.ndjson", own[0])).exists());

        let many: Vec<String> = (0..=MOST).map(|n| n.to_string()).collect();
        assert_eq!(ann.post("searches/delete", json!({ "ids": many })).await.0, 400);
    }
}
