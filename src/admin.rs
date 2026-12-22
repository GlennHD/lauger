//! What admins can do: see the load, stop a search or give it low priority, and
//! limit how much runs at once.
//!
//! An admin is whoever has the Elasticsearch role named with `--admin-role`. This
//! gives no access to data: matches still need `Server::check_access`. Without the
//! role there are no admins and no limits but `--parallel`.

use crate::api::{Entry, Failure, Reply, Server, State, bad, broken, failure};
use crate::auth::Analyst;
use crate::journal::iso;
use crate::queue::{Load, Slots};
use crate::store::Store;
use anyhow::Result;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, Request, State as Shared};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

pub const SETTING: &str = "limits";
const MAX_REASON: usize = 300;
const MAX_SEARCHES: usize = 1_000;

/// None means no limit, other than the ones the server was started with
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Requests at once, for everyone together
    pub requests: Option<usize>,
    /// How many of those may be for frozen data
    pub frozen_requests: Option<usize>,
    /// Requests at once for each analyst
    pub requests_each: Option<usize>,
    /// Searches at once, for everyone together
    pub searches: Option<usize>,
    /// Searches at once for each analyst
    pub searches_each: Option<usize>,
    /// Why no waiting search may begin
    pub paused: Option<String>,
}

/// The limits, and who set them
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Setting {
    pub limits: Limits,
    pub by: Option<String>,
    pub time: Option<String>,
}

/// An admin changed someone's search. Everyone can see it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Notice {
    pub by: String,
    pub reason: String,
    pub time: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    Stopped,
    LowPriority,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Action::Stopped => "stopped",
            Action::LowPriority => "low priority",
        }
    }
}

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE admin_notice
         (search TEXT NOT NULL, action TEXT NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL, time TEXT NOT NULL,
          PRIMARY KEY (search, action)) STRICT",
    )?;
    Ok(())
}

/// Keep a notice about a search, or remove it.
pub fn save(store: &Store, search: &str, action: Action, notice: Option<&Notice>) -> rusqlite::Result<()> {
    store.write(|db| {
        match notice {
            Some(Notice { by, reason, time }) => db.execute(
                "INSERT OR REPLACE INTO admin_notice (search, action, by, reason, time) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![search, action.name(), by, reason, time],
            )?,
            None => db.execute("DELETE FROM admin_notice WHERE search = ?1 AND action = ?2", [search, action.name()])?,
        };
        Ok(())
    })
}

/// Give the searches of an earlier run their notices back.
pub fn load(store: &Store, searches: &mut BTreeMap<String, Entry>) -> rusqlite::Result<()> {
    store.read(|db| {
        let mut query = db.prepare("SELECT search, action, by, reason, time FROM admin_notice")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let Some(entry) = searches.get_mut(&row.get::<_, String>(0)?) else {
                continue; // its file was taken away
            };
            let notice = Notice { by: row.get(2)?, reason: row.get(3)?, time: row.get(4)? };
            if row.get::<_, String>(1)? == Action::Stopped.name() {
                entry.stopped_by = Some(notice);
            } else {
                entry.low_priority = Some(notice);
            }
        }
        Ok(())
    })
}

/// How many requests may run at once. Admins can't go above what the server was
/// started with, which whoever runs the cluster agreed to.
pub fn slots(limits: &Limits, most: &crate::plan::Limits) -> Slots {
    let all = limits.requests.unwrap_or(most.parallel).min(most.parallel);
    let frozen = limits.frozen_requests.unwrap_or(most.frozen).min(most.frozen).min(all);
    Slots { all, frozen, each: limits.requests_each.unwrap_or(all) }
}

/// Let waiting searches begin, as far as the limits allow. Analysts with the fewest
/// running go first. Called whenever a search starts or ends, or the limits change.
pub fn begin_waiting(limits: &Limits, searches: &mut BTreeMap<String, Entry>) {
    let mut running: HashMap<Option<String>, usize> = HashMap::new();
    for entry in searches.values().filter(|entry| entry.has_turn) {
        *running.entry(entry.scope.owner.clone()).or_default() += 1;
    }
    let each = limits.searches_each.unwrap_or(usize::MAX);
    let all = limits.searches.unwrap_or(usize::MAX);
    while limits.paused.is_none() && running.values().sum::<usize>() < all {
        let of = |entry: &Entry| running.get(&entry.scope.owner).copied().unwrap_or_default();
        let waiting = searches.values_mut().filter(|entry| entry.waiting.is_some() && of(entry) < each);
        let rank = |entry: &&mut Entry| {
            (entry.low_priority.is_some(), of(entry), entry.waiting.as_ref().map(|(since, _)| *since))
        };
        let Some(entry) = waiting.min_by_key(rank) else {
            break;
        };
        *running.entry(entry.scope.owner.clone()).or_default() += 1;
        entry.begin();
    }
    let full = running.values().sum::<usize>() >= all;
    for entry in searches.values_mut().filter(|entry| entry.waiting.is_some()) {
        entry.message = Some(match &limits.paused {
            Some(reason) => format!("An admin has paused new searches: {reason}"),
            None if full => format!("This starts by itself. The whole team may run {all} at once."),
            None => format!("This starts by itself. Each analyst may run {each} at once."),
        });
    }
}

// Request handlers

pub fn router() -> Router<Arc<Server>> {
    Router::new()
        .route("/api/admin", get(show))
        .route("/api/admin/limits", post(change_limits))
        .route("/api/admin/searches/{id}/stop", post(stop))
        .route("/api/admin/searches/{id}/priority", post(change_priority))
        .route_layer(middleware::from_fn(require))
}

/// Everything here is only for admins.
async fn require(request: Request, next: Next) -> Response {
    let admin = request.extensions().get::<Arc<Analyst>>().is_some_and(|analyst| analyst.is_admin());
    if !admin {
        return failure(StatusCode::FORBIDDEN, "only admins can do this").into_response();
    }
    next.run(request).await
}

async fn show(Shared(server): Shared<Arc<Server>>, Extension(analyst): Extension<Arc<Analyst>>) -> Reply<Json<Value>> {
    server.learn(None, &analyst).await;
    let setting: Setting = server.store.setting(SETTING).map_err(broken)?;
    let (load, frozen) = server.load();
    let searches = server.searches();
    let active = searches.iter().filter(|(_, entry)| entry.state.is_active());
    let active: Vec<Value> = active
        .map(|(id, entry)| {
            let mut record = entry.summary(id, &analyst);
            record["progress"] = entry.progress();
            record["load"] = json!(entry.watch.as_ref().map(|watch| watch.load()).unwrap_or_else(Load::default));
            record
        })
        .collect();
    Ok(Json(json!({
        "requests": { "running": load.running, "frozen": frozen, "waiting": load.waiting },
        "most": { "requests": server.limits.parallel, "frozen_requests": server.limits.frozen },
        "limits": setting.limits, "set_by": setting.by, "set_at": setting.time,
        "searches": active
    })))
}

/// Text that others will see
fn check_reason(text: &str) -> Reply<String> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > MAX_REASON || text.chars().any(char::is_control) {
        return Err(bad(format!("give a reason of up to {MAX_REASON} characters, on one line")));
    }
    Ok(text.into())
}

fn notice(analyst: &Analyst, reason: &str) -> Reply<Notice> {
    let by = analyst.name.clone().unwrap_or_default();
    Ok(Notice { by, reason: check_reason(reason)?, time: iso(Utc::now().timestamp_millis()) })
}

async fn change_limits(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    body: Result<Json<Limits>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(mut limits) = body?;
    let most = &server.limits;
    for (name, value, most) in [
        ("requests", limits.requests, most.parallel),
        ("frozen_requests", limits.frozen_requests, most.frozen),
        ("requests_each", limits.requests_each, most.parallel),
        ("searches", limits.searches, MAX_SEARCHES),
        ("searches_each", limits.searches_each, MAX_SEARCHES),
    ] {
        if value.is_some_and(|value| !(1..=most).contains(&value)) {
            return Err(bad(format!("{name} must be from 1 to {most}, or null for no other limit")));
        }
    }
    limits.paused = limits.paused.as_deref().map(check_reason).transpose()?;
    let setting = Setting { limits, by: analyst.name.clone(), time: Some(iso(Utc::now().timestamp_millis())) };
    server.change_limits(&setting).map_err(|error| broken(error.context("could not save the limits")))?;
    println!("{:?} changed the limits: {}", analyst.name(), json!(setting.limits));
    Ok(Json(json!({ "limits": setting.limits, "set_by": setting.by, "set_at": setting.time })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    reason: String,
}

fn not_saved(error: rusqlite::Error) -> Failure {
    broken(anyhow::Error::from(error).context("done, but it will be forgotten if the server restarts"))
}

/// Stop anyone's search. Its owner sees why, and can carry on with it.
async fn stop(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Stop>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let notice = notice(&analyst, &body?.0.reason)?;
    let mut searches = server.searches();
    let entry = server.find(&mut searches, &id)?;
    entry.stop()?;
    println!("{:?} stopped search {id}: {:?}", analyst.name(), notice.reason);
    // Even if this can't be saved, because a full disk is a reason to stop one
    entry.stopped_by = Some(notice);
    save(&server.store, &id, Action::Stopped, entry.stopped_by.as_ref()).map_err(not_saved)?;
    Ok((StatusCode::ACCEPTED, Json(entry.summary(&id, &analyst))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Priority {
    low: bool,
    /// Needed to lower it
    #[serde(default)]
    reason: String,
}

/// Low priority lets all other searches go first, until an admin takes it back.
async fn change_priority(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Priority>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Priority { low, reason }) = body?;
    let notice = if low { Some(notice(&analyst, &reason)?) } else { None };
    let mut searches = server.searches();
    let entry = server.find(&mut searches, &id)?;
    if low && entry.state == State::Complete {
        return Err(failure(StatusCode::CONFLICT, "the search is complete"));
    }
    println!("{:?} gave search {id} {} priority: {reason:?}", analyst.name(), if low { "low" } else { "normal" });
    entry.low_priority = notice;
    if let Some(watch) = &entry.watch {
        watch.set_low(low);
    }
    save(&server.store, &id, Action::LowPriority, entry.low_priority.as_ref()).map_err(not_saved)?;
    Ok(Json(entry.summary(&id, &analyst)))
}
