//! What the bell on the page says: a search ended, needs a choice, or found something
//! while it is still running.
//!
//! The database keeps one line for each search, with only its latest news. Everything
//! else, such as how many IOCs matched, is looked up when someone asks, in the same way
//! and with the same access checks as the list of searches. So whoever can't read the data
//! learns that a search ended, but not that it found something.

use crate::api::{Reply, Server, State, bad, blocking, broken};
use crate::auth::{Analyst, Caller};
use crate::given;
use crate::history::Listing;
use crate::journal::iso;
use crate::message;
use crate::search::Progress;
use crate::store::Store;
use crate::time::Time;
use anyhow::Result;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

/// The other kinds are the names of states.
const MATCH: &str = "match";
/// Notifications in one reply
const MOST: usize = 50;
const KEPT_DAYS: i64 = 30;
/// How often to look whether a running search has found something
const LOOK: Duration = Duration::from_secs(1);

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "-- 'time' is in milliseconds since 1970, and no two are the same
         CREATE TABLE notification (search TEXT PRIMARY KEY, time INTEGER NOT NULL UNIQUE, kind TEXT NOT NULL) STRICT;
         -- Analysts are owners, or '' without sign-in
         CREATE TABLE notification_read
         (time INTEGER NOT NULL REFERENCES notification (time) ON DELETE CASCADE, analyst TEXT NOT NULL,
          PRIMARY KEY (time, analyst)) STRICT, WITHOUT ROWID;
         CREATE TABLE follower
         (search TEXT NOT NULL, analyst TEXT NOT NULL, PRIMARY KEY (search, analyst)) STRICT, WITHOUT ROWID;",
    )?;
    Ok(())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/notifications", get(show))
        .route("/api/notifications/read", post(mark_read))
        .route("/api/searches/{id}/follow", post(follow))
        .with_state(server)
}

/// Replace what was said about this search.
fn save(store: &Store, search: &str, kind: &str) -> rusqlite::Result<()> {
    store.write(|db| {
        let now = Time::now().millis();
        let old = now - KEPT_DAYS * 86_400_000;
        db.execute("DELETE FROM notification WHERE search = ?1 OR time < ?2", params![search, old])?;
        db.execute(
            "INSERT INTO notification (search, time, kind)
             SELECT ?1, max(?2, coalesce(max(time) + 1, 0)), ?3 FROM notification",
            params![search, now, kind],
        )?;
        Ok(())
    })
}

/// The search itself matters more than the news about it.
fn try_save(server: &Server, search: &str, kind: &str) {
    if let Err(error) = save(&server.store, search, kind) {
        eprintln!("Could not save a notification about {search}: {error}");
    }
}

/// A search was started, so how it ended before is no news any more.
pub fn started(server: &Server, search: &str) {
    let forget = |db: &Transaction| {
        db.execute("DELETE FROM notification WHERE search = ?1 AND kind != ?2", [search, MATCH]).map(drop)
    };
    if let Err(error) = server.store.write(forget) {
        eprintln!("Could not remove an old notification about {search}: {error}");
    }
}

/// A search is not running any more. `was_started` is false if it was only being planned.
pub fn ended(server: &Server, search: &str, state: State, was_started: bool) {
    // A search that was only planned is ready because its analyst is still working on it
    if state != State::Ready || was_started {
        try_save(server, search, state.name());
    }
}

/// How many IOCs matched. If the search repeats an earlier one, only those with new events.
fn matched(report: &Value, repeats: bool) -> usize {
    if repeats {
        return report["earlier"]["new_matches"].as_u64().unwrap_or_default() as usize;
    }
    report["results"].as_array().into_iter().flatten().filter(|record| record["result"] == "match").count()
}

/// Watch a search until it finds its first match. It never returns, so that the search
/// decides when to end.
pub async fn watch(server: &Server, search: &str, progress: &Progress, repeats: bool) -> Infallible {
    let found = || matched(&progress.lock().unwrap_or_else(PoisonError::into_inner), repeats) > 0;
    if !found() {
        loop {
            tokio::time::sleep(LOOK).await;
            if found() {
                break;
            }
        }
        try_save(server, search, MATCH);
    }
    std::future::pending().await
}

/// Who the caller is in these tables
fn name(analyst: &Analyst) -> &str {
    analyst.owner.as_deref().unwrap_or_default()
}

struct News {
    time: i64,
    kind: String,
    read: bool,
}

/// The latest news about the caller's own searches and those they follow
fn find(store: &Store, analyst: &Analyst) -> Result<HashMap<String, News>> {
    let names = serde_json::to_string(&analyst.names())?;
    store.read(|db| {
        let mut find = db.prepare_cached(
            "SELECT n.search, n.time, n.kind,
              EXISTS (SELECT 1 FROM notification_read r WHERE r.time = n.time AND r.analyst = ?2)
             FROM notification n JOIN past_search s ON s.id = n.search
             WHERE EXISTS (SELECT 1 FROM follower f WHERE f.search = n.search AND f.analyst = ?2)
              OR (EXISTS (SELECT 1 FROM json_each(?1) o WHERE o.value IS s.owner)
               -- Whoever stopped their own search knows
               AND (n.kind != 'stopped'
                OR EXISTS (SELECT 1 FROM admin_notice a WHERE a.search = n.search AND a.kind = 'stopped')))
             ORDER BY n.time DESC LIMIT ?3",
        )?;
        let rows = find.query_map(params![names, name(analyst), MOST as i64], |row| {
            Ok((row.get(0)?, News { time: row.get(1)?, kind: row.get(2)?, read: row.get(3)? }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    })
}

fn followed(store: &Store, analyst: &Analyst) -> rusqlite::Result<Vec<String>> {
    store.read(|db| {
        db.prepare_cached("SELECT search FROM follower WHERE analyst = ?1 ORDER BY search")?
            .query_map([name(analyst)], |row| row.get(0))?
            .collect()
    })
}

async fn show(Shared(server): Shared<Arc<Server>>, Extension(analyst): Extension<Arc<Analyst>>) -> Reply<Json<Value>> {
    let (this, caller) = (server.clone(), analyst.clone());
    let (news, following, given) = blocking(move || {
        this.read_unread()?;
        Ok((find(&this.store, &caller)?, followed(&this.store, &caller)?, given::to(&this.store, &caller)?))
    })
    .await?;
    let listing = Listing { ids: Some(news.keys().cloned().collect()), limit: MOST, ..Default::default() };
    let (searches, _) = if news.is_empty() { Default::default() } else { server.summaries(listing, &analyst).await? };
    let mut shown: Vec<(i64, Value)> = searches
        .into_iter()
        .filter_map(|search| {
            let News { time, kind, read } = news.get(search["id"].as_str()?)?;
            // The search itself is the truth, for example after a crash. `matches` is
            // null for those without access.
            let holds = if kind == MATCH {
                search["matches"].as_u64().is_some_and(|n| n > 0)
            } else {
                search["state"] == *kind
            };
            let record = json!({ "id": time, "time": iso(*time), "kind": kind, "read": read, "search": search });
            holds.then_some((*time, record))
        })
        .collect();
    shown.sort_by_key(|(time, _)| -time);
    let shown: Vec<Value> = shown.into_iter().map(|(_, record)| record).collect();
    let message = message::current(&server)?;
    Ok(Json(json!({ "notifications": shown, "following": following, "given": given, "message": message })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    ids: Vec<i64>,
    /// See given.rs
    #[serde(default)]
    given: Vec<i64>,
}

async fn mark_read(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Read>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Read { ids, given }) = body?;
    if ids.len() > MOST || given.len() > given::MOST {
        return Err(bad(format!("mark at most {MOST} at a time")));
    }
    let mark = |db: &Transaction| -> rusqlite::Result<()> {
        given::mark_read(db, &caller, &given)?;
        ids.iter().try_for_each(|id| {
            // One that was replaced in the meantime is ignored
            db.execute(
                "INSERT OR IGNORE INTO notification_read (time, analyst)
                 SELECT time, ?2 FROM notification WHERE time = ?1",
                params![id, name(&caller)],
            )
            .map(drop)
        })?;
        Ok(())
    };
    server.store.write(mark)?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Follow {
    follow: bool,
}

/// Everyone may follow any search, because everyone sees them all. It gives no access to
/// its results.
async fn follow(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Follow>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Follow { follow } = body?.0;
    server.open_search(&id).await?;
    let own = caller.owns(&server.find(&mut server.searches(), &id)?.scope.owner);
    if follow && own {
        return Err(bad("this search is yours, so you are told about it anyway"));
    }
    let change = |db: &Transaction| -> rusqlite::Result<()> {
        let who = [id.as_str(), name(&caller)];
        if follow {
            db.execute("INSERT OR IGNORE INTO follower (search, analyst) VALUES (?1, ?2)", who)?;
            // What happened before is on the page they are looking at
            db.execute(
                "INSERT OR IGNORE INTO notification_read (time, analyst)
                 SELECT time, ?2 FROM notification WHERE search = ?1",
                who,
            )?;
        } else {
            db.execute("DELETE FROM follower WHERE search = ?1 AND analyst = ?2", who)?;
        }
        Ok(())
    };
    server.store.write(change).map_err(broken)?;
    Ok(Json(json!({ "following": follow })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with, with_admins};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The kinds of the caller's news, with an "!" if they have not read it
    async fn kinds(analyst: &Test) -> Vec<String> {
        let reply = analyst.get("notifications").await;
        let news = reply["notifications"].as_array().unwrap();
        news.iter()
            .map(|one| format!("{}{}", one["kind"].as_str().unwrap(), if one["read"] == true { "" } else { "!" }))
            .collect()
    }

    async fn wait_for(analyst: &Test, wanted: &[&str]) {
        for _ in 0..500 {
            if kinds(analyst).await == wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never {wanted:?}: {}", analyst.get("notifications").await);
    }

    #[tokio::test]
    async fn only_those_with_access_hear_of_a_match() {
        // Until told otherwise, the frozen index never finishes. bob and eve can't read it.
        let busy = Arc::new(AtomicBool::new(true));
        let test = Test::with_sign_in("news", elastic_with(Arc::default(), busy.clone()).await).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let search = bob.begin().await;
        let follow = format!("{search}/follow");
        for other in [&ann, &eve] {
            assert_eq!(other.post(&follow, json!({ "follow": true })).await.0, 200);
        }
        assert_eq!(bob.post(&follow, json!({ "follow": true })).await.0, 400, "it is his own");
        assert_eq!(bob.post("searches/none/follow", json!({ "follow": true })).await.0, 404);
        wait_for(&bob, &["match!"]).await;
        wait_for(&ann, &["match!"]).await;
        let id = search.trim_start_matches("searches/");
        assert_eq!(
            eve.get("notifications").await,
            json!({ "notifications": [], "following": [id], "given": [], "message": null })
        );

        // What one has read is still new to the other
        let first = bob.get("notifications").await["notifications"][0]["id"].clone();
        assert_eq!(bob.post("notifications/read", json!({ "ids": [first, 12345] })).await.0, 200);
        assert_eq!((kinds(&bob).await, kinds(&ann).await), (vec!["match".into()], vec!["match!".into()]));
        assert_eq!(bob.post("notifications/read", json!({ "ids": vec![1; MOST + 1] })).await.0, 400);

        // Whoever stops their own search knows that, but its followers don't
        assert_eq!(bob.post(&format!("{search}/stop"), json!({})).await.0, 202);
        wait_for(&ann, &["stopped!"]).await;
        wait_for(&eve, &["stopped!"]).await;
        assert_eq!(kinds(&bob).await, [""; 0]);

        // How it ended is no news once it goes on
        let go = json!({ "tiers": { "frozen": "search" } });
        bob.post(&format!("{search}/start"), go.clone()).await;
        for analyst in [&ann, &bob, &eve] {
            assert_eq!(kinds(analyst).await, [""; 0]);
        }
        let stop = json!({ "reason": "upgrade" });
        assert_eq!(eve.post(&format!("admin/{search}/stop"), stop).await.0, 202);
        wait_for(&bob, &["stopped!"]).await;
        let news = bob.get("notifications").await["notifications"][0].clone();
        assert_eq!(news["search"]["stopped_by"]["reason"], "upgrade");

        busy.store(false, Ordering::Relaxed);
        assert_eq!(ann.post(&follow, json!({ "follow": false })).await.0, 200);
        bob.post(&format!("{search}/start"), go).await;
        wait_for(&bob, &["complete!"]).await;
        wait_for(&eve, &["complete!"]).await;
        assert_eq!(kinds(&ann).await, [""; 0]);
        let (his, hers) = (bob.get("notifications").await, eve.get("notifications").await);
        assert_eq!(his["notifications"][0]["search"]["matches"], 1);
        let hidden = &hers["notifications"][0]["search"];
        assert_eq!((&hidden["matches"], &hidden["can_read"]), (&Value::Null, &json!(false)));

        // Following it now tells nothing that is on its page already
        ann.post(&follow, json!({ "follow": true })).await;
        assert_eq!(kinds(&ann).await, ["complete"]);
        let again = test.restarted(with_admins(elastic_with(Arc::default(), busy).await)).await;
        assert_eq!(kinds(&again.browser("ann").await).await, ["complete"]);
        assert_eq!(again.browser("bob").await.get("notifications").await, his);
    }

    #[tokio::test]
    async fn failing_is_news_but_why_needs_access() {
        let locked = Arc::new(AtomicBool::new(false));
        let test = Test::with_sign_in("news-failed", elastic_with(locked.clone(), Arc::default()).await).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        assert_eq!(kinds(&bob).await, [""; 0], "it waits for him, and he knows");
        eve.post(&format!("{search}/follow"), json!({ "follow": true })).await;
        locked.store(true, Ordering::Relaxed);
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        wait_for(&bob, &["failed!"]).await;
        let message =
            async |analyst: &Test| analyst.get("notifications").await["notifications"][0]["search"]["message"].clone();
        assert!(message(&bob).await.as_str().unwrap().contains("no longer accepts"));
        assert_eq!((kinds(&eve).await, message(&eve).await), (vec!["failed!".into()], Value::Null));
    }

    #[test]
    fn matches_that_an_earlier_search_had_are_no_news() {
        let result = json!({ "result": "match" });
        let mut report = json!({ "results": [result, { "result": "partial" }], "earlier": { "new_matches": 0 } });
        assert_eq!((matched(&report, false), matched(&report, true)), (1, 0));
        report["earlier"]["new_matches"] = json!(2);
        assert_eq!(matched(&report, true), 2);
        assert_eq!((matched(&Value::Null, false), matched(&Value::Null, true)), (0, 0));
    }

    #[test]
    fn each_search_has_one_line_and_no_two_share_a_time() {
        let dir = crate::store::TestDir::new("news");
        let store = Store::open(&dir.0).unwrap();
        let lines = || -> Vec<(String, i64, String)> {
            let all = |db: &rusqlite::Connection| {
                db.prepare("SELECT search, time, kind FROM notification ORDER BY time")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()
            };
            store.read(all).unwrap()
        };
        for search in ["a", "b", "c", "a"] {
            save(&store, search, "partial").unwrap();
        }
        let now = lines();
        assert_eq!(now.iter().map(|(search, ..)| search.as_str()).collect::<Vec<_>>(), ["b", "c", "a"]);
        assert!(now.windows(2).all(|pair| pair[0].1 < pair[1].1), "{now:?}");

        // Old ones go away, together with who read them
        store
            .write(|db| {
                db.execute("UPDATE notification SET time = 1 WHERE search = 'b'", [])?;
                db.execute("INSERT INTO notification_read (time, analyst) VALUES (1, 'x')", [])
            })
            .unwrap();
        save(&store, "d", "failed").unwrap();
        assert_eq!(lines().len(), 3);
        let read: i64 =
            store.read(|db| db.query_row("SELECT count(*) FROM notification_read", [], |row| row.get(0))).unwrap();
        assert_eq!(read, 0);
    }
}
