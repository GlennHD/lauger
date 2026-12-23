//! Reminders to repeat a search every few days. Nothing runs by itself: the home page says
//! what is due, and "Search up to now" searches with the access of whoever clicks it. The
//! reminder then moves on to the new search, so each time only covers what is new.

use crate::api::{Reply, Server, bad, broken};
use crate::auth::{Analyst, Caller};
use crate::history::Listing;
use crate::preferences::person;
use crate::time::{Time, start_of};
use anyhow::Result;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

/// Reminders shown at once, the longest due first
const MOST: usize = 10;

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "-- 'due' is in milliseconds since 1970, and 'days' is how often
         CREATE TABLE reminder
         (search TEXT NOT NULL, person TEXT NOT NULL, days INTEGER NOT NULL, due INTEGER NOT NULL,
          PRIMARY KEY (search, person)) STRICT, WITHOUT ROWID;",
    )?;
    Ok(())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/searches/{id}/reminder", post(change)).with_state(server)
}

/// The start of that day, so that a reminder set in the afternoon is there the next morning
fn due_in(days: i64) -> i64 {
    start_of(Time::now().plus_days(days).date())
}

fn record(days: i64, due: i64) -> Value {
    json!({ "days": days, "due": Time::from_millis(due).map(Time::iso) })
}

/// The caller's reminder for this search, or null
pub fn of(server: &Server, caller: &Caller, search: &str) -> rusqlite::Result<Value> {
    let who = person(server, caller);
    let found = server.store.read(|db| {
        let find = "SELECT days, due FROM reminder WHERE search = ?1 AND person = ?2";
        db.query_row(find, [search, &who], |row| Ok(record(row.get(0)?, row.get(1)?))).optional()
    });
    Ok(found?.unwrap_or_default())
}

/// `new` searches up to now for the same as `old`.
pub fn carried_on(server: &Server, caller: &Caller, old: &str, new: &str) {
    let who = person(server, caller);
    let days = |db: &Transaction| {
        let take = "DELETE FROM reminder WHERE search = ?1 AND person = ?2 RETURNING days";
        db.query_row(take, [old, &who], |row| row.get::<_, i64>(0)).optional()
    };
    let saved = server.store.write(|db| {
        let Some(days) = days(db)? else { return Ok(0) };
        let add = "INSERT OR REPLACE INTO reminder (search, person, days, due) VALUES (?1, ?2, ?3, ?4)";
        db.execute(add, params![new, who, days, due_in(days)])
    });
    // The new search matters more
    if let Err(error) = saved {
        eprintln!("Could not move a reminder from {old} to {new}: {error}");
    }
}

/// The searches that the caller wanted to repeat by now, as in the list of searches
pub async fn due(server: &Arc<Server>, caller: &Caller, analyst: &Arc<Analyst>) -> Reply<Vec<Value>> {
    let who = person(server, caller);
    let reminders: HashMap<String, (i64, i64)> = server.store.read(|db| {
        db.prepare_cached(
            "SELECT search, days, due FROM reminder WHERE person = ?1 AND due <= ?2 ORDER BY due LIMIT ?3",
        )?
        .query_map(params![who, Time::now().millis(), MOST as i64], |row| {
            Ok((row.get(0)?, (row.get(1)?, row.get(2)?)))
        })?
        .collect::<rusqlite::Result<_>>()
    })?;
    if reminders.is_empty() {
        return Ok(Vec::new());
    }
    let listing = Listing { ids: Some(reminders.keys().cloned().collect()), limit: MOST, ..Default::default() };
    let mut searches = server.summaries(listing, analyst).await?.0;
    let when = |search: &Value| search["id"].as_str().and_then(|id| reminders.get(id)).copied();
    for search in &mut searches {
        search["reminder"] = when(search).map(|(days, due)| record(days, due)).unwrap_or_default();
    }
    searches.sort_by_key(|search| when(search).map(|(_, due)| due));
    Ok(searches)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    /// Null for no reminder
    days: Option<i64>,
}

/// Set a reminder, or start its wait again. Everyone may have one for any search, because
/// everyone sees them all, and repeating it checks their access.
async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Wanted>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Wanted { days } = body?.0;
    if days.is_some_and(|days| !(1..=365).contains(&days)) {
        return Err(bad("\"days\" must be between 1 and 365"));
    }
    server.open_search(&id).await?;
    server.find(&mut server.searches(), &id)?;
    let who = person(&server, &caller);
    let save = |db: &Transaction| match days {
        Some(days) => db.execute(
            "INSERT OR REPLACE INTO reminder (search, person, days, due) VALUES (?1, ?2, ?3, ?4)",
            params![id, who, days, due_in(days)],
        ),
        None => db.execute("DELETE FROM reminder WHERE search = ?1 AND person = ?2", [&id, &who]),
    };
    server.store.write(save).map_err(broken)?;
    Ok(Json(json!({ "reminder": of(&server, &caller, &id).map_err(broken)? })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn a_reminder_follows_the_newest_search() {
        let test = Test::with_sign_in("reminders", elastic_with_users(Arc::default()).await).await;
        let (ann, eve) = (test.browser("ann").await, test.browser("eve").await);
        let search = ann.create().await;
        ann.wait(&search, "ready").await;
        ann.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        ann.wait(&search, "complete").await;
        let reminder = format!("{search}/reminder");
        for bad in [json!({ "days": 0 }), json!({ "days": 366 })] {
            assert_eq!(ann.post(&reminder, bad).await.0, 400);
        }
        assert_eq!(ann.post("searches/none/reminder", json!({ "days": 7 })).await.0, 404);

        let (status, set) = ann.post(&reminder, json!({ "days": 7 })).await;
        assert_eq!((status, &set["reminder"]["days"]), (200, &json!(7)));
        assert!(set["reminder"]["due"].as_str().unwrap().contains("T00:00:00"), "{set}");
        assert_eq!(ann.get(&search).await["reminder"], set["reminder"]);
        assert_eq!(eve.get(&search).await["reminder"], Value::Null, "it is only ann's");
        assert_eq!(ann.get("home").await["due"], json!([]));

        // A week later. eve has one too, but can't read what was found
        eve.post(&reminder, json!({ "days": 1 })).await;
        let store = rusqlite::Connection::open(test.dir.join(crate::store::DATABASE)).unwrap();
        assert_eq!(store.execute("UPDATE reminder SET due = 1000", []).unwrap(), 2);
        let (hers, eves) = (ann.get("home").await["due"].clone(), eve.get("home").await["due"].clone());
        assert_eq!((&hers[0]["reminder"]["days"], &hers[0]["matches"]), (&json!(7), &json!(1)));
        assert_eq!((&eves[0]["reminder"]["days"], &eves[0]["matches"]), (&json!(1), &Value::Null));

        let (status, new) = ann.post(&format!("{search}/again"), json!({})).await;
        assert_eq!(status, 201, "{new}");
        assert_eq!(ann.get("home").await["due"], json!([]));
        assert_eq!(ann.get(&search).await["reminder"], Value::Null);
        let new = format!("searches/{}", new["id"].as_str().unwrap());
        assert_eq!(ann.get(&new).await["reminder"], set["reminder"]);
        assert_eq!(eve.get("home").await["due"][0]["id"], eves[0]["id"], "eve's stays");

        assert_eq!(ann.post(&format!("{new}/reminder"), json!({ "days": null })).await.1, json!({ "reminder": null }));
        assert_eq!(ann.get(&new).await["reminder"], Value::Null);
    }
}
