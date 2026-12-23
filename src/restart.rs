//! Stopping the server without losing work, and carrying on afterwards.
//!
//! The database keeps a list of the searches that are running, with the tiers that
//! were chosen for each. One leaves the list when it ends, so whatever is still on
//! it after a start was cut off by a restart or a crash. Its owner can carry on with
//! all of theirs at once.

use crate::api::{Choices, Reply, Server, State, broken};
use crate::audit::Action;
use crate::auth::Caller;
use crate::history;
use axum::extract::State as Shared;
use axum::extract::rejection::JsonRejection;
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

const UNFINISHED: &str = "unfinished";
/// How long running searches get to write what they have when the server stops
const PATIENCE: Duration = Duration::from_secs(30);

/// No choices means that it was only being planned.
type Unfinished = BTreeMap<String, Option<Choices>>;

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/interrupted", get(show).post(change)).with_state(server)
}

/// Keep the list up to date. The caller holds the lock on the searches, so changes
/// can't cross.
pub fn note(server: &Server, id: &str, running: Option<&Option<Choices>>) {
    let change = || -> anyhow::Result<()> {
        let mut list: Unfinished = server.store.setting(UNFINISHED)?;
        match running {
            Some(choices) => {
                list.insert(id.to_string(), choices.clone());
            }
            None if list.remove(id).is_none() => return Ok(()),
            None => {}
        }
        server.store.change_setting(UNFINISHED, &list)
    };
    // The search itself matters more than being offered again after a restart
    if let Err(error) = change() {
        eprintln!("Could not note whether {id} is running: {error:#}");
    }
}

/// The caller's searches that a restart cut off. This also reads them from their
/// files, so that they are in memory afterwards.
async fn interrupted(server: &Server, caller: &Caller) -> Reply<Unfinished> {
    let list: Unfinished = server.store.setting(UNFINISHED).map_err(broken)?;
    let mut own = Unfinished::new();
    for (id, choices) in list {
        // After a crash everyone asks this, and files can be large. So read only theirs.
        let search = server.store.read(|db| history::brief(db, &id)).map_err(broken)?;
        if search.is_some_and(|search| caller.trusts(&search.owner)) {
            // One whose file is gone is left out below
            let _ = server.open_search(&id).await;
            own.insert(id, choices);
        }
    }
    let searches = server.searches();
    own.retain(|id, _| {
        searches.get(id).is_some_and(|entry| {
            let can_start = caller.trusts(&entry.scope.owner) && !entry.is_outdated();
            can_start && matches!(entry.state, State::Stopped | State::Ready)
        })
    });
    Ok(own)
}

async fn show(Shared(server): Shared<Arc<Server>>, Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    let list = interrupted(&server, &caller).await?;
    let searches = server.searches();
    let shown = list.keys().filter_map(|id| {
        let entry = searches.get(id)?;
        let first = entry.scope.iocs.first().map(|ioc| &ioc.value);
        Some(json!({ "id": id, "name": entry.name, "first_ioc": first, "target": entry.scope.target }))
    });
    Ok(Json(json!({ "searches": shown.collect::<Vec<_>>() })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    action: What,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum What {
    Resume,
    Dismiss,
}

/// Carry on with all of them, with the tiers chosen before, or take them off the list.
/// If data has since moved to a tier that needs a choice, that search asks for it.
async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Change>, JsonRejection>,
) -> Reply<Json<Value>> {
    let action = body?.0.action;
    let list = interrupted(&server, &caller).await?;
    if action == What::Resume {
        server.check_new_work()?;
    }
    let mut searches = server.searches();
    let mut ids = Vec::new();
    for (id, choices) in list {
        if action == What::Dismiss {
            note(&server, &id, None);
        } else {
            let entry = server.find_own(&mut searches, &id, &caller, Action::StartSearch)?;
            if entry.state.is_active() {
                continue; // started since the list was read
            }
            server.record(&caller, Action::StartSearch, entry.audit_details(&id))?;
            server.run(&caller, &id, entry, choices);
        }
        ids.push(id);
    }
    server.begin_waiting(&mut searches);
    Ok(Json(json!({ "ids": ids })))
}

/// Wait to be told to stop: Ctrl+C, or what `docker stop` and systemd send.
pub async fn stop_signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

/// Take no new work, stop what runs and wait until it is written. The stopped
/// searches stay on the list.
pub async fn shut_down(server: &Server) {
    server.stopping.store(true, Ordering::SeqCst);
    server.searches().values_mut().for_each(|entry| entry.stop());
    let written = async {
        while server.searches().values().any(|entry| entry.watch.is_some()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    if tokio::time::timeout(PATIENCE, written).await.is_err() {
        eprintln!("Some searches did not stop in time. They can still be carried on with.");
    }
}
