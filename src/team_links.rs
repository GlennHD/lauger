//! Links that admins put in the menu at the top right of every page, such as one to Kibana.
//! lauger never opens them itself. Every analyst can click them, so only web addresses can
//! be saved, and never one like `javascript:`, which would run in lauger's page.

use crate::api::{Reply, Server, bad, broken, failure};
use crate::audit::Action;
use crate::auth::Caller;
use crate::journal::iso;
use crate::names::is_unfit;
use crate::store::Store;
use crate::time::Time;
use anyhow::{Context, Result, ensure};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::Url;
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

/// More would not fit in a menu
const MOST: usize = 20;
const MAX_NAME: usize = 40;
const MAX_ADDRESS: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TeamLink {
    pub name: String,
    pub address: String,
    pub by: Option<String>,
    pub time: String,
}

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE team_link
         (number INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, address TEXT NOT NULL, by TEXT, time TEXT NOT NULL)
         STRICT",
    )?;
    Ok(())
}

/// In the order in which they were added
pub fn all(store: &Store) -> rusqlite::Result<Vec<TeamLink>> {
    store.read(|db| {
        let read = |row: &rusqlite::Row| {
            Ok(TeamLink { name: row.get(0)?, address: row.get(1)?, by: row.get(2)?, time: row.get(3)? })
        };
        db.prepare("SELECT name, address, by, time FROM team_link ORDER BY number")?.query_map([], read)?.collect()
    })
}

fn check_name(name: &str) -> Result<String> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    ensure!(!name.is_empty() && name.chars().count() <= MAX_NAME, "give a name of up to {MAX_NAME} characters");
    ensure!(!name.contains(is_unfit), "the name has characters that can't be shown");
    Ok(name)
}

/// The address as a browser reads it, so that what is shown is where it goes
pub fn check_address(address: &str) -> Result<String> {
    let url = Url::parse(address.trim()).context("use an address such as https://kibana.example.com")?;
    ensure!(matches!(url.scheme(), "https" | "http"), "the address must start with https:// or http://");
    ensure!(url.username().is_empty() && url.password().is_none(), "use an address without a user name or password");
    ensure!(url.as_str().len() <= MAX_ADDRESS, "the address can have at most {MAX_ADDRESS} characters");
    Ok(url.into())
}

// Request handlers

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/team-links", get(show)).with_state(server)
}

/// For everyone. Who added them is only on the page for admins.
async fn show(Shared(server): Shared<Arc<Server>>) -> Reply<Json<Value>> {
    let links = all(&server.store).map_err(broken)?;
    let links: Vec<Value> =
        links.into_iter().map(|link| json!({ "name": link.name, "address": link.address })).collect();
    Ok(Json(json!({ "links": links })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    name: String,
    address: String,
}

/// Add a link, or change the address of the one with this name. `admin::router` makes sure
/// that only admins get here and to `remove`.
pub async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(New { name, address }) = body?;
    let (name, address) = (check_name(&name).map_err(bad)?, check_address(&address).map_err(bad)?);
    let link = TeamLink { name, address, by: caller.name.clone(), time: iso(Time::now().millis()) };
    let links = all(&server.store).map_err(broken)?;
    if links.len() >= MOST && links.iter().all(|old| old.name != link.name) {
        return Err(bad(format!("the menu can hold {MOST} links: remove one first")));
    }
    let details = json!({ "team_link": { "saved": link.name, "address": link.address } });
    server.record(&caller, Action::ChangeTeamLinks, details)?;
    let TeamLink { name, address, by, time } = &link;
    server.store.write(|db| {
        db.execute(
            "INSERT INTO team_link (name, address, by, time) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (name) DO UPDATE SET address = ?2, by = ?3, time = ?4",
            params![name, address, by, time],
        )
    })?;
    Ok(Json(json!(link)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Old {
    name: String,
}

pub async fn remove(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Old>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Old { name }) = body?;
    if all(&server.store).map_err(broken)?.iter().all(|link| link.name != name) {
        return Err(failure(StatusCode::NOT_FOUND, "there is no link with this name"));
    }
    server.record(&caller, Action::ChangeTeamLinks, json!({ "team_link": { "removed": name } }))?;
    server.store.write(|db| db.execute("DELETE FROM team_link WHERE name = ?1", [&name]))?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_addresses_can_be_saved() {
        for (address, saved) in [
            ("https://kibana.example.com/app/discover#/?_g=()", "https://kibana.example.com/app/discover#/?_g=()"),
            (" http://wiki.example.com ", "http://wiki.example.com/"),
            ("HTTPS://Kibana.Example.com", "https://kibana.example.com/"),
        ] {
            assert_eq!(check_address(address).unwrap(), saved);
        }
        for address in [
            "",
            "kibana.example.com",
            "/app/discover",
            "//kibana.example.com",
            "javascript:alert(1)",
            " java\nscript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "https://ann:secret@kibana.example.com",
            "https://kibana.example.com@evil.example",
        ] {
            assert!(check_address(address).is_err(), "{address:?}");
        }
        assert!(check_address(&format!("https://a.example/{}", "a".repeat(MAX_ADDRESS))).is_err());
    }

    #[test]
    fn names_fit_in_the_menu() {
        assert_eq!(check_name("  Our \n Kibana ").unwrap(), "Our Kibana");
        for name in ["", "  ", "a\u{202e}b", &"a".repeat(MAX_NAME + 1)] {
            assert!(check_name(name).is_err(), "{name:?}");
        }
    }
}
