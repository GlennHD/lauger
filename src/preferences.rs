//! What each person chose for themselves: the time zone in which the page shows times, and the
//! Kibana space that "Open in Kibana" goes to, and the time range that a new search begins with.
//! None of them changes a search that was made.

use crate::api::{Reply, Server, bad, broken};
use crate::auth::Caller;
use crate::kibana;
use anyhow::{Result, ensure};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

/// As in the form for a new search
const MOST_DAYS: u32 = 36_500;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    /// Such as "America/Chicago", or "computer" for that of the browser. None is UTC.
    time_zone: Option<String>,
    /// The id of a space, as in its address: /s/soc. None is the one that the admin set.
    pub kibana_space: Option<String>,
    /// How far back a new search goes, until someone changes it in the form. None is 30.
    days: Option<u32>,
}

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch("CREATE TABLE preference (person TEXT PRIMARY KEY, time_zone TEXT, kibana_space TEXT) STRICT")?;
    Ok(())
}

/// For `store::STEPS`
pub fn add_days(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch("ALTER TABLE preference ADD COLUMN days INTEGER")?;
    Ok(())
}

fn is(text: &str, others: &str) -> bool {
    text.len() <= 64 && text.chars().all(|c| c.is_ascii_alphanumeric() || others.contains(c))
}

/// Could it be one? Only the browser knows them all, and it shows UTC for one that it doesn't know.
pub fn is_time_zone(text: &str) -> bool {
    is(text, "/_+-")
}

impl Preferences {
    fn check(mut self) -> Result<Self> {
        for value in [&mut self.time_zone, &mut self.kibana_space] {
            *value = value.take().map(|text| text.trim().to_string()).filter(|text| !text.is_empty());
        }
        ensure!(self.time_zone.as_deref().is_none_or(is_time_zone), "that is not a time zone");
        ensure!(
            self.kibana_space.as_deref().is_none_or(|space| is(space, "_-")),
            "use the space as it is in the address of Kibana: only letters, digits, _ and -"
        );
        ensure!(self.days.is_none_or(|days| (1..=MOST_DAYS).contains(&days)), "use 1 to {MOST_DAYS} days");
        Ok(self)
    }
}

/// Without sign-in there is only one person, who has no name.
pub fn person(server: &Server, caller: &Caller) -> String {
    caller.owner.as_ref().map(|owner| server.links.now(owner)).unwrap_or_default()
}

pub fn of(server: &Server, caller: &Caller) -> rusqlite::Result<Preferences> {
    let person = person(server, caller);
    let found = server.store.read(|db| {
        db.query_row("SELECT time_zone, kibana_space, days FROM preference WHERE person = ?1", [person], |row| {
            Ok(Preferences { time_zone: row.get(0)?, kibana_space: row.get(1)?, days: row.get(2)? })
        })
        .optional()
    });
    Ok(found?.unwrap_or_default())
}

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/preferences", get(show).post(change)).with_state(server)
}

/// `team_space` is where links to Kibana go by default, or null if there are none.
async fn show(Shared(server): Shared<Arc<Server>>, Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    let own = of(&server, &caller).map_err(broken)?;
    let team = kibana::setting(&server)?.map(|setting| kibana::space_of(&setting.address));
    Ok(Json(
        json!({ "time_zone": own.time_zone, "kibana_space": own.kibana_space, "days": own.days, "team_space": team }),
    ))
}

async fn change(
    shared: Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Preferences>, JsonRejection>,
) -> Reply<Json<Value>> {
    let new = body?.0.check().map_err(bad)?;
    let person = person(&shared.0, &caller);
    let save = |db: &Transaction| {
        db.execute(
            "INSERT OR REPLACE INTO preference (person, time_zone, kibana_space, days) VALUES (?1, ?2, ?3, ?4)",
            params![person, new.time_zone, new.kibana_space, new.days],
        )
    };
    shared.0.store.write(save).map_err(broken)?;
    show(shared, Extension(caller)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn everyone_has_their_own() {
        let test = Test::with_sign_in("preferences", elastic_with_users(Arc::default()).await).await;
        assert_eq!(test.status("preferences").await, 401);
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let nothing = json!({ "time_zone": null, "kibana_space": null, "days": null, "team_space": null });
        assert_eq!(ann.get("preferences").await, nothing);
        let new = json!({ "time_zone": "America/Chicago", "kibana_space": " tier-2 ", "days": 90 });
        assert_eq!(ann.post("preferences", new).await.0, 200);
        let saved = ann.get("preferences").await;
        assert_eq!((&saved["time_zone"], &saved["kibana_space"]), (&json!("America/Chicago"), &json!("tier-2")));
        assert_eq!(saved["days"], 90);
        assert_eq!(bob.get("preferences").await, nothing);
        for bad in [
            json!({ "time_zone": "<b>" }),
            json!({ "kibana_space": "../app" }),
            json!({ "days": 0 }),
            json!({ "other": 1 }),
        ] {
            assert!(ann.post("preferences", bad.clone()).await.0 >= 400, "{bad}");
        }
        assert_eq!(ann.get("preferences").await, saved);
        assert_eq!(ann.post("preferences", json!({ "kibana_space": "" })).await.1, nothing);
    }
}
