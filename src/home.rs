//! What the home page shows: the latest searches, with those that are running first, the
//! latest ones that found something, and open investigations.
//!
//! The searches come from `Server::summaries`, like the list of searches, so the access
//! rules are the same. Being in "found" says that a search matched, so one that the caller
//! can't read is left out of it, and nothing says so.

use crate::api::{Reply, Server, blocking};
use crate::auth::{Analyst, Caller};
use crate::columns::Asked;
use crate::history::Listing;
use crate::time::Time;
use crate::{investigations, reminders, steps, templates};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Query, State as Shared};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Searches in the list of the latest ones
const LATEST: usize = 8;
/// In "found", and investigations
const FEW: usize = 5;
/// How far "found" goes back
const FOUND_DAYS: i64 = 30;

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/home", get(show)).with_state(server)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    /// Everyone's searches and investigations, or only the caller's. Without it, everyone's
    /// if the caller has no searches yet.
    team: Option<bool>,
}

async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    Extension(analyst): Extension<Arc<Analyst>>,
    view: Result<Query<View>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(View { team }) = view?;
    let mut searches = latest(&server, &analyst, false).await?;
    let made = !searches.is_empty();
    let team = team.unwrap_or(!made);
    if team {
        searches = latest(&server, &analyst, true).await?;
    }
    let due = reminders::due(&server, &caller, &analyst).await?;
    let found = found(&server, &analyst).await?;
    let (this, who) = (server.clone(), caller.clone());
    let (investigations, steps, templates) = blocking(move || {
        Ok(this.store.read(|db| -> Reply<_> {
            Ok((investigations::open_ones(db, &who, team, FEW)?, steps::mine(db, &who)?, templates::how_many(db)?))
        }))
    })
    .await??;
    Ok(Json(json!({
        "team": team, "made": made, "templates": templates, "due": due, "steps": steps,
        "searches": searches, "found": found, "investigations": investigations
    })))
}

/// The newest searches, but first those that are running or wait for a turn
async fn latest(server: &Arc<Server>, analyst: &Arc<Analyst>, team: bool) -> Reply<Vec<Value>> {
    let active: Vec<String> = {
        let searches = server.searches();
        let wanted = searches.iter().filter(|(_, entry)| entry.state.is_active());
        wanted.filter(|(_, entry)| team || analyst.owns(&entry.scope.owner)).map(|(id, _)| id.clone()).collect()
    };
    let mut shown = Vec::new();
    if !active.is_empty() {
        let listing = Listing { ids: Some(active.clone()), limit: LATEST, ..Default::default() };
        shown = server.summaries(listing, analyst).await?.0;
    }
    let others = Asked::newest(!team, LATEST);
    let others = server.summaries(others.listing(server, analyst)?, analyst).await?.0;
    shown.extend(others.into_iter().filter(|one| !active.iter().any(|id| one["id"] == **id)));
    shown.truncate(LATEST);
    let searches = server.searches();
    for one in &mut shown {
        let entry = one["id"].as_str().and_then(|id| searches.get(id)).filter(|entry| entry.state.is_active());
        one["progress"] = entry.map(|entry| entry.progress()).unwrap_or_default();
    }
    Ok(shown)
}

/// The newest searches with a match that the caller can see. This filter leaves out the others.
async fn found(server: &Arc<Server>, analyst: &Arc<Analyst>) -> Reply<Vec<Value>> {
    let since = Time::now().minus_days(FOUND_DAYS).date();
    let wanted = Asked::matched(since, FEW);
    Ok(server.summaries(wanted.listing(server, analyst)?, analyst).await?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn ids(list: &Value) -> Vec<&str> {
        list.as_array().unwrap().iter().map(|one| one["id"].as_str().unwrap()).collect()
    }

    #[tokio::test]
    async fn it_shows_what_each_may_see_with_running_searches_first() {
        // While busy, the frozen index never finishes. bob and eve can't read it.
        let busy = Arc::new(AtomicBool::new(true));
        let test = Test::with_sign_in("home", elastic_with(Arc::default(), busy.clone()).await).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let empty = json!({
            "team": true, "made": false, "templates": 0, "due": [], "searches": [], "found": [], "steps": [], "investigations": []
        });
        assert_eq!(eve.get("home").await, empty);

        let running = ann.begin().await;
        let running = running.strip_prefix("searches/").unwrap();
        let newer = ann.create().await;
        ann.wait(&newer, "ready").await;
        let newer = newer.strip_prefix("searches/").unwrap();
        let home = ann.get("home").await;
        assert_eq!((&home["team"], &home["made"]), (&json!(false), &json!(true)));
        assert_eq!(ids(&home["searches"]), [running, newer]);
        assert!(home["searches"][0]["progress"].is_object() && home["searches"][1]["progress"].is_null(), "{home}");

        // Someone new sees the team, until they ask for their own
        assert_eq!(ids(&eve.get("home").await["searches"]), [running, newer]);
        assert_eq!(eve.get("home?team=false").await["searches"], json!([]));
        assert_eq!(eve.status("home?team=perhaps").await, 400);

        // Nothing tells those without access that it matched
        // Started again, because it waits a minute before it asks the busy index once more
        let search = format!("searches/{running}");
        ann.post(&format!("{search}/stop"), json!({})).await;
        ann.wait(&search, "stopped").await;
        busy.store(false, Ordering::Relaxed);
        ann.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        ann.wait(&search, "complete").await;
        for _ in 0..500 {
            if ann.get("home").await["found"] != json!([]) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let home = ann.get("home").await;
        assert_eq!((ids(&home["searches"]), ids(&home["found"])), (vec![newer, running], vec![running]));
        assert_eq!(home["found"][0]["matches"], 1);
        let hidden = eve.get("home").await;
        assert_eq!(hidden["found"], json!([]));
        assert_eq!(
            (&hidden["searches"][1]["matches"], &hidden["searches"][1]["can_read"]),
            (&Value::Null, &json!(false))
        );

        // bob is only on one of the investigations
        ann.post("investigations", json!({ "title": "Mine" })).await;
        let titles = async |analyst: &Test, path: &str| {
            let home = analyst.get(path).await;
            home["investigations"].as_array().unwrap().iter().map(|one| one["title"].clone()).collect::<Vec<_>>()
        };
        assert_eq!(titles(&ann, "home").await, ["Mine"]);
        assert_eq!(titles(&bob, "home?team=false").await, [""; 0]);
        assert_eq!(titles(&bob, "home?team=true").await, ["Mine"]);
        let (status, reply) =
            ann.post("investigations/1", json!({ "version": 1, "status": "closed", "conclusion": "Done" })).await;
        assert_eq!(status, 200, "{reply}");
        assert_eq!(titles(&ann, "home").await, [""; 0]);
    }
}
