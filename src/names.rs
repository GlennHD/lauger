//! What analysts call their searches. A name is optional, and only for people: it is in the
//! database and not in the results file, so that the owner can change it at any time. Everyone
//! sees it, like the data and the IOCs of a search.

use crate::api::{Reply, Server, bad};
use crate::audit::Action;
use crate::auth::Caller;
use anyhow::{Result, ensure};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const LONGEST: usize = 100;

/// For `store::STEPS`. A search without a name has no line.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch("CREATE TABLE search_name (search TEXT PRIMARY KEY, name TEXT NOT NULL) STRICT")?;
    Ok(())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/searches/{id}/name", post(change)).with_state(server)
}

/// Can't be shown, or can change the order of the text around it, so that it says something else
pub fn is_unfit(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The name as it is saved, or None if there is nothing in it.
pub fn clean(name: &str) -> Result<Option<String>> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    ensure!(name.chars().count() <= LONGEST, "a name can have at most {LONGEST} characters");
    ensure!(!name.contains(is_unfit), "the name has characters that can't be shown");
    Ok(Some(name).filter(|name| !name.is_empty()))
}

pub fn read(db: &Connection, search: &str) -> rusqlite::Result<Option<String>> {
    db.prepare_cached("SELECT name FROM search_name WHERE search = ?1")?
        .query_row([search], |row| row.get(0))
        .optional()
}

pub fn save(db: &Connection, search: &str, name: Option<&str>) -> rusqlite::Result<()> {
    match name {
        Some(name) => {
            db.execute("INSERT OR REPLACE INTO search_name (search, name) VALUES (?1, ?2)", [search, name])?
        }
        None => db.execute("DELETE FROM search_name WHERE search = ?1", [search])?,
    };
    Ok(())
}

/// The name of a file to download. Only plain letters, because it goes in a header.
pub fn file_name(name: Option<&str>, id: &str) -> String {
    let plain: String =
        name.unwrap_or_default().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' }).collect();
    plain.split_whitespace().chain([id]).collect::<Vec<_>>().join("-")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    /// Null or empty takes the name away
    name: Option<String>,
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Change>, JsonRejection>,
) -> Reply<Json<Value>> {
    let name = clean(body?.0.name.as_deref().unwrap_or_default()).map_err(bad)?;
    server.open_search(&id).await?;
    let mut searches = server.searches();
    let entry = server.find_own(&mut searches, &id, &caller, Action::NameSearch)?;
    let mut details = entry.audit_details(&id);
    details["search"]["name"] = json!(name);
    server.store.write(|db| {
        save(db, &id, name.as_deref())?;
        server.record(&caller, Action::NameSearch, details)
    })?;
    entry.name.clone_from(&name);
    Ok(Json(json!({ "name": name })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[test]
    fn names_are_one_short_line() {
        assert_eq!(clean("  Beacons \n from\tlunch ").unwrap().as_deref(), Some("Beacons from lunch"));
        assert_eq!(clean(" \n ").unwrap(), None);
        assert!(clean(&"é".repeat(100)).is_ok() && clean(&"é".repeat(101)).is_err());
        assert!(clean("a\u{7}b").is_err());
        assert!(clean("\u{202e}kcatta").is_err() && clean("שלום").is_ok());
        assert_eq!(file_name(Some("Beacons: \"é\"\r\nx/../y"), "1Z"), "Beacons-x-y-1Z");
        assert_eq!(file_name(None, "1Z"), "1Z");
    }

    #[tokio::test]
    async fn only_the_owner_names_a_search_and_everyone_sees_it() {
        let test = Test::with_sign_in("names", elastic_with_users(Arc::default()).await).await;
        let (bob, ann) = (test.browser("bob").await, test.browser("ann").await);
        let search = bob.begin().await;
        bob.wait_quietly("complete").await;
        let shown = ann.get(&search).await;
        assert_eq!((&shown["name"], &shown["first_ioc"]), (&Value::Null, &shown["iocs"][0]["ioc"]));

        let rename = format!("{search}/name");
        assert_eq!(ann.post(&rename, json!({ "name": "Mine" })).await.0, 403);
        assert_eq!(bob.post(&rename, json!({ "name": "x".repeat(101) })).await.0, 400);
        assert_eq!(bob.post(&rename, json!({ "name": " Beacons  at lunch" })).await.1["name"], "Beacons at lunch");
        assert_eq!(ann.get(&search).await["name"], "Beacons at lunch");
        assert_eq!(ann.get("searches").await["searches"][0]["name"], "Beacons at lunch");
        assert_eq!(ann.get("searches?find=LUNCH").await["searches"].as_array().unwrap().len(), 1);
        assert_eq!(bob.get("notifications").await["notifications"][0]["search"]["name"], "Beacons at lunch");

        // A search that repeats it is about the same, until its owner says something else
        let (_, again) = bob.post(&format!("{search}/again"), json!({})).await;
        assert_eq!(again["name"], "Beacons at lunch");
        assert_eq!(bob.post(&rename, json!({ "name": null })).await.0, 200);
        assert_eq!(bob.get(&search).await["name"], Value::Null);
        assert_eq!(bob.get("searches?find=lunch").await["searches"].as_array().unwrap().len(), 1);
    }
}
