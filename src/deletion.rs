//! Deleting a search, which only its owner may do. Its results file goes, and so does
//! everything the database says about it. Only the audit log still knows that it existed.
//!
//! Nobody may lose what others rely on. So a search that is running, is in an
//! investigation, or that somebody chose to keep can't be deleted. A search that repeated it has
//! its own copy of the results, and stays as it is.

use crate::api::{Failure, Reply, Server, broken, failure};
use crate::audit::{Action, Outcome};
use crate::auth::Caller;
use crate::journal::iso;
use crate::{expiry, history, restart};
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/searches/{id}/delete", post(delete)).with_state(server)
}

/// The tables with something about a search, other than what `history` made of its file.
/// Investigations and what is kept are not here, because they prevent this.
const TABLES: [&str; 7] =
    ["notification", "follower", "admin_notice", "template_use", "expired", "repeat", "search_name"];

async fn delete(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    _: axum::body::Bytes, // as in `api::again`
) -> Reply<Json<Value>> {
    server.open_search(&id).await?;
    // Nobody can start it or carry on from it from here on
    let mut searches = server.searches();
    let entry = server.find_own(&mut searches, &id, &caller, Action::DeleteSearch)?;
    if entry.state.is_active() {
        return Err(failure(StatusCode::CONFLICT, format!("the search is {}: stop it first", entry.state.name())));
    }
    let mut details = entry.audit_details(&id);
    let scope = &entry.scope;
    details["search"]["target"] = json!(scope.target);
    details["search"]["from"] = json!(iso(scope.start.millis()));
    details["search"]["to"] = json!(iso(scope.end.millis()));
    details["search"]["iocs"] = json!(scope.iocs.len());
    let follows = |earlier: &Option<String>| earlier.as_ref() == Some(&id);
    if searches.values().any(|entry| entry.state.is_active() && follows(&entry.scope.earlier)) {
        let error = "a search that goes on from this one is running: wait until it has copied the results";
        return Err(failure(StatusCode::CONFLICT, error));
    }
    let path = server.path(&id);
    server.store.write(|db| {
        check_unused(&server, db, &id)?;
        history::forget_in(db, &HashSet::from([id.as_str()])).map_err(broken)?;
        for table in TABLES {
            db.execute(&format!("DELETE FROM {table} WHERE search = ?1"), [&id])?;
        }
        server.record(&caller, Action::DeleteSearch, details.clone())?;
        // Last, because this can't be undone and everything before it can
        std::fs::remove_file(&path).map_err(|error| {
            server.audit.try_write(&caller.who, Action::DeleteSearch, Outcome::Failure, details);
            broken(anyhow::Error::new(error).context("could not delete the results file"))
        })
    })?;
    searches.remove(&id);
    server.evidence.forget(&id);
    restart::note(&server, &id, None);
    Ok(Json(json!({})))
}

fn check_unused(server: &Server, db: &Connection, id: &str) -> Reply<()> {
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
        let error = "the search is in an investigation, which needs its results: take it out there first";
        return Err(Failure(StatusCode::CONFLICT, json!({ "error": error, "investigations": investigations })));
    }
    if let Some(kept) = expiry::kept_search(server, db, id).map_err(broken)? {
        let day: String = kept["until"].as_str().unwrap_or_default().chars().take(10).collect();
        let by = kept["by"].as_str().unwrap_or("someone");
        return Err(failure(
            StatusCode::CONFLICT,
            format!("{by} chose to keep this search until {day}: end that first"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users, with_admins};
    use crate::store::{Store, TestDir};
    use crate::time::Time;
    use std::collections::BTreeSet;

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
}
