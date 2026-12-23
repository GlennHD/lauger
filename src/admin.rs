//! What admins can do: see the load, stop a search or give it low priority, and
//! limit how much runs at once.
//!
//! An admin is whoever has the Elasticsearch role named with `--admin-role`. This
//! gives no access to data: matches still need `Server::check_access`. Without the
//! role there are no admins and no limits but `--parallel`.

use crate::api::{Entry, Failure, Reply, Server, State, bad, blocking, broken, failure};
use crate::audit::{self, Action, Outcome};
use crate::auth::Caller;
use crate::common_values;
use crate::expiry;
use crate::history;
use crate::journal::iso;
use crate::kibana;
use crate::links::{self, Link};
use crate::message;
use crate::monitor;
use crate::names::is_unfit;
use crate::people;
use crate::profiles;
use crate::queue::{Load, Slots};
use crate::remote;
use crate::sharing;
use crate::signed_in;
use crate::store::Store;
use crate::team_links;
use crate::templates;
use crate::time::Time;
use crate::updates;
use crate::webhook;
use anyhow::Result;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path as UrlPath, Query, Request, State as Shared};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

pub const SETTING: &str = "limits";
/// Entries of the audit log in one reply
const AUDIT_PAGE: usize = 100;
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
    /// When frozen data may be searched
    pub frozen_hours: Option<Hours>,
    /// Why no waiting search may begin
    pub paused: Option<String>,
}

/// Whole hours in UTC. From 20 to 6 is overnight.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hours {
    from: u32,
    /// The hour at which it ends
    to: u32,
}

impl Hours {
    pub fn are_valid(self) -> bool {
        self.from < 24 && self.to < 24 && self.from != self.to
    }

    fn include(self, hour: u32) -> bool {
        if self.from < self.to { (self.from..self.to).contains(&hour) } else { hour >= self.from || hour < self.to }
    }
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
pub enum Kind {
    Stopped,
    LowPriority,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Stopped => "stopped",
            Kind::LowPriority => "low priority",
        }
    }
}

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE admin_notice
         (search TEXT NOT NULL, kind TEXT NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL, time TEXT NOT NULL,
          PRIMARY KEY (search, kind)) STRICT",
    )?;
    Ok(())
}

/// Keep a notice about a search, or remove it.
pub fn save(store: &Store, search: &str, kind: Kind, notice: Option<&Notice>) -> rusqlite::Result<()> {
    store.write(|db| {
        match notice {
            Some(Notice { by, reason, time }) => db.execute(
                "INSERT OR REPLACE INTO admin_notice (search, kind, by, reason, time) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![search, kind.name(), by, reason, time],
            )?,
            None => db.execute("DELETE FROM admin_notice WHERE search = ?1 AND kind = ?2", [search, kind.name()])?,
        };
        Ok(())
    })
}

/// Who stopped a search, and who gave it low priority
pub fn notices(store: &Store, search: &str) -> rusqlite::Result<(Option<Notice>, Option<Notice>)> {
    store.read(|db| {
        let mut find =
            db.prepare_cached("SELECT by, reason, time FROM admin_notice WHERE search = ?1 AND kind = ?2")?;
        let mut one = |kind: Kind| {
            let notice = |row: &Row| Ok(Notice { by: row.get(0)?, reason: row.get(1)?, time: row.get(2)? });
            find.query_row([search, kind.name()], notice).optional()
        };
        Ok((one(Kind::Stopped)?, one(Kind::LowPriority)?))
    })
}

/// How many requests may run at once. Admins can't go above what the server was
/// started with, which whoever runs the cluster agreed to.
pub fn slots(limits: &Limits, most: &crate::plan::Limits, hour: u32) -> Slots {
    let all = limits.requests.unwrap_or(most.parallel).min(most.parallel);
    let frozen = limits.frozen_requests.unwrap_or(most.frozen).min(most.frozen).min(all);
    let frozen_from = limits.frozen_hours.filter(|hours| !hours.include(hour)).map(|hours| hours.from);
    Slots { all, frozen, frozen_from, each: limits.requests_each.unwrap_or(all) }
}

/// Let waiting searches begin, as far as the limits allow. Analysts with the fewest
/// running go first. Called whenever a search starts or ends, or the limits change, and
/// every minute. Searches that can do nothing but wait for the hours of frozen data
/// don't count, or they would block all others. So when those hours begin, more
/// searches than the limit can be running for a while.
pub fn begin_waiting(limits: &Limits, searches: &mut BTreeMap<String, Entry>) {
    let mut running: HashMap<String, usize> = HashMap::new();
    for entry in searches.values().filter(|entry| entry.has_turn && entry.rests_until().is_none()) {
        *running.entry(entry.user.clone()).or_default() += 1;
    }
    let each = limits.searches_each.unwrap_or(usize::MAX);
    let all = limits.searches.unwrap_or(usize::MAX);
    while limits.paused.is_none() && running.values().sum::<usize>() < all {
        let of = |entry: &Entry| running.get(&entry.user).copied().unwrap_or_default();
        let waiting = searches.values_mut().filter(|entry| entry.waiting.is_some() && of(entry) < each);
        let rank = |entry: &&mut Entry| {
            (entry.low_priority.is_some(), of(entry), entry.waiting.as_ref().map(|(since, _)| *since))
        };
        let Some(entry) = waiting.min_by_key(rank) else {
            break;
        };
        *running.entry(entry.user.clone()).or_default() += 1;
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

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/admin", get(show))
        .route("/api/admin/limits", post(change_limits))
        .route("/api/admin/clusters", get(clusters))
        .route("/api/admin/webhook", post(webhook::change))
        .route("/api/admin/audit", get(audit_log))
        .route("/api/admin/expiry", get(expiry::show).post(expiry::change))
        .route("/api/admin/names", post(link_name))
        .route("/api/admin/names/remove", post(unlink_name))
        .route("/api/admin/common-values", post(common_values::add))
        .route("/api/admin/common-values/remove", post(common_values::remove))
        .route("/api/admin/message", post(message::change))
        .route("/api/admin/kibana", post(kibana::change))
        .route("/api/admin/sharing", post(sharing::change))
        .route("/api/admin/team-links", post(team_links::add))
        .route("/api/admin/team-links/remove", post(team_links::remove))
        .route("/api/admin/updates", post(updates::change))
        .route("/api/admin/updates/now", post(updates::ask))
        .route("/api/admin/updates/check", post(updates::look))
        .route("/api/admin/sign-ins", get(signed_in::show))
        .route("/api/admin/sign-ins/end", post(signed_in::end))
        .route("/api/admin/people/remove-picture", post(profiles::remove_picture))
        .route("/api/admin/metrics/people", post(people::change))
        .route("/api/admin/searches/{id}/stop", post(stop))
        .route("/api/admin/searches/{id}/priority", post(change_priority))
        .route_layer(middleware::from_fn_with_state(server.clone(), require))
        .with_state(server)
}

/// The other clusters, with the access of the admin who asks
async fn clusters(Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    let states = remote::states(&caller.elastic.share()).await;
    let states = states.map_err(|error| failure(StatusCode::BAD_GATEWAY, format!("{error:#}")))?;
    Ok(Json(json!({ "clusters": states, "asked": Time::now().iso() })))
}

/// The audit log, newest first. Reading it is written down as well.
async fn audit_log(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    wanted: Result<Query<audit::Wanted>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(wanted) = wanted?;
    server.record(&caller, Action::OpenAudit, json!({ "looked_for": wanted }))?;
    let dir = server.audit.dir.clone();
    let audit::Page { lines, next, back_to, damaged } =
        blocking(move || audit::read(&dir, &wanted, AUDIT_PAGE)).await?;
    let entries: Vec<Value> = lines
        .into_iter()
        .map(|mut line| {
            if let Some(details) = line["lauger"].as_object_mut() {
                details.remove("previous_hash");
            }
            json!({
                "number": line["event"]["sequence"], "time": line["@timestamp"], "user": line["user"]["id"],
                "user_name": line["user"]["name"],
                "address": line["source"]["ip"], "action": line["event"]["action"],
                "refused": line["event"]["outcome"] == "failure", "details": line["lauger"]
            })
        })
        .collect();
    let owners = known_owners(&server)?;
    Ok(Json(json!({
        "entries": entries, "next": next, "back_to": back_to, "damaged": damaged, "owners": owners
    })))
}

/// Everything here is only for admins.
async fn require(Shared(server): Shared<Arc<Server>>, request: Request, next: Next) -> Response {
    let caller = request.extensions().get::<Caller>().filter(|caller| !caller.is_admin());
    let action = match request.uri().path().rsplit('/').next() {
        _ if request.uri().path().starts_with("/api/admin/common-values") => Action::ChangeCommonValues,
        _ if request.uri().path().starts_with("/api/admin/team-links") => Action::ChangeTeamLinks,
        Some("updates") => Action::ChangeUpdates,
        Some("check") => Action::CheckForUpdates,
        Some("now") => Action::AskForUpdate,
        _ if request.uri().path().starts_with("/api/admin/people") => Action::ChangePicture,
        Some("end") => Action::EndSessions,
        Some("stop") => Action::StopOther,
        Some("priority") => Action::ChangePriority,
        Some("webhook") => Action::ChangeWebhook,
        Some("message") => Action::ChangeMessage,
        Some("kibana") => Action::ChangeKibana,
        Some("sharing") => Action::ChangeSharing,
        Some("names") => Action::LinkName,
        Some("remove") => Action::UnlinkName,
        Some("audit") => Action::OpenAudit,
        Some("people") => Action::ChangeSetting,
        Some("expiry") => Action::ChangeExpiry,
        _ => Action::ChangeLimits,
    };
    let Some(caller) = caller else {
        return next.run(request).await;
    };
    if request.method() == Method::POST || action == Action::OpenAudit {
        let details = json!({ "request": request.uri().path() });
        server.audit.try_write(&caller.who, action, Outcome::Failure, details);
    }
    failure(StatusCode::FORBIDDEN, "only admins can do this").into_response()
}

async fn show(Shared(server): Shared<Arc<Server>>, Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    server.learn_live(BTreeSet::new(), &caller).await;
    let setting: Setting = server.store.setting(SETTING).map_err(broken)?;
    let names = links::all(&server.store).map_err(broken)?;
    let common = common_values::all(&server.store).map_err(broken)?;
    let team_links = team_links::all(&server.store).map_err(broken)?;
    let updates = updates::show(&server).map_err(broken)?;
    let kibana = kibana::setting(&server)?;
    let sharing = sharing::setting(&server.store).map_err(broken)?;
    let owners = known_owners(&server)?;
    let webhook = server.webhook.record(&server.store).map_err(broken)?;
    let message = message::current(&server)?;
    let health = monitor::health(&server).map_err(broken)?;
    let (load, frozen) = server.load();
    let searches = server.searches();
    let active = searches.iter().filter(|(_, entry)| entry.state.is_active());
    let active: Vec<Value> = active
        .map(|(id, entry)| {
            let mut record = entry.summary(id, &caller);
            record["first_ioc"] = Value::Null; // what they search for is not needed here
            record["progress"] = entry.progress();
            record["load"] = json!(entry.watch.as_ref().map(|watch| watch.load()).unwrap_or_else(Load::default));
            record
        })
        .collect();
    Ok(Json(json!({
        "requests": { "running": load.running, "frozen": frozen, "waiting": load.waiting },
        "most": { "requests": server.limits.parallel, "frozen_requests": server.limits.frozen },
        "limits": setting.limits, "set_by": setting.by, "set_at": setting.time,
        "searches": active, "names": names, "owners": owners, "common_values": common, "webhook": webhook,
        "team_links": team_links, "kibana": kibana, "sharing": sharing, "updates": updates, "message": message, "health": health
    })))
}

/// Everyone who has made a search or a template
fn known_owners(server: &Server) -> Reply<BTreeSet<String>> {
    let mut owners = history::owners(&server.store).map_err(broken)?;
    let templates = templates::all(&server.store).map_err(broken)?;
    owners.extend(templates.into_iter().filter_map(|saved| saved.owner));
    Ok(owners)
}

/// Text that others will see
pub fn check_reason(text: &str) -> Reply<String> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > MAX_REASON || text.chars().any(is_unfit) {
        return Err(bad(format!("give a reason of up to {MAX_REASON} characters, on one line")));
    }
    Ok(text.into())
}

fn notice(caller: &Caller, reason: &str) -> Reply<Notice> {
    let by = caller.name.clone().unwrap_or_default();
    Ok(Notice { by, reason: check_reason(reason)?, time: iso(Time::now().millis()) })
}

async fn change_limits(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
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
    if limits.frozen_hours.is_some_and(|hours| !hours.are_valid()) {
        return Err(bad("frozen_hours must be two different hours from 0 to 23, or null for any hour"));
    }
    limits.paused = limits.paused.as_deref().map(check_reason).transpose()?;
    let setting = Setting { limits, by: caller.name.clone(), time: Some(iso(Time::now().millis())) };
    server.record(&caller, Action::ChangeLimits, json!({ "limits": setting.limits }))?;
    server.change_limits(&setting).map_err(|error| broken(error.context("could not save the limits")))?;
    Ok(Json(json!({ "limits": setting.limits, "set_by": setting.by, "set_at": setting.time })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewLink {
    old: String,
    new: String,
    reason: String,
}

/// An analyst's user name changed. `links` says what that changes and what it doesn't.
async fn link_name(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<NewLink>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(NewLink { old, new, reason }) = body?;
    let (old, new) = (old.trim().to_string(), new.trim().to_string());
    server.links.check(&old, &new).map_err(bad)?;
    let Notice { by, reason, time } = notice(&caller, &reason)?;
    let link = Link { old, new, by, reason, time };
    server.record(&caller, Action::LinkName, json!({ "old": link.old, "new": link.new, "reason": link.reason }))?;
    server.links.add(&server.store, &link).map_err(broken)?;
    Ok(Json(json!(link)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldName {
    old: String,
}

async fn unlink_name(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<OldName>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(OldName { old }) = body?;
    if !server.links.is_linked(&old) {
        return Err(failure(StatusCode::NOT_FOUND, "this name is not linked"));
    }
    server.record(&caller, Action::UnlinkName, json!({ "old": old, "new": server.links.now(&old) }))?;
    server.links.remove(&server.store, &old).map_err(broken)?;
    Ok(Json(json!({})))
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
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Stop>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let notice = notice(&caller, &body?.0.reason)?;
    server.open_search(&id).await?;
    {
        let mut searches = server.searches();
        let entry = server.find(&mut searches, &id)?;
        entry.check_active()?;
        // Even if none of this can be written, because a full disk is a reason to stop one
        let mut details = entry.audit_details(&id);
        details["reason"] = json!(notice.reason);
        server.audit.try_write(&caller.who, Action::StopOther, Outcome::Success, details);
        entry.stop();
        entry.stopped_by = Some(notice);
        save(&server.store, &id, Kind::Stopped, entry.stopped_by.as_ref()).map_err(not_saved)?;
    }
    // Only now, because Elasticsearch may be slow to answer
    server.learn(&id, &caller).await?;
    Ok((StatusCode::ACCEPTED, Json(server.find(&mut server.searches(), &id)?.summary(&id, &caller))))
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
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Priority>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Priority { low, reason }) = body?;
    let notice = if low { Some(notice(&caller, &reason)?) } else { None };
    server.learn(&id, &caller).await?;
    let mut searches = server.searches();
    let entry = server.find(&mut searches, &id)?;
    if low && entry.state == State::Complete {
        return Err(failure(StatusCode::CONFLICT, "the search is complete"));
    }
    let mut details = entry.audit_details(&id);
    details["priority"] = json!(if low { "low" } else { "normal" });
    details["reason"] = json!(notice.as_ref().map(|notice| &notice.reason));
    server.record(&caller, Action::ChangePriority, details)?;
    entry.low_priority = notice;
    if let Some(watch) = &entry.watch {
        watch.set_low(low);
    }
    save(&server.store, &id, Kind::LowPriority, entry.low_priority.as_ref()).map_err(not_saved)?;
    Ok(Json(entry.summary(&id, &caller)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_can_go_past_midnight() {
        let open = |from, to| (0..24).filter(|hour| Hours { from, to }.include(*hour)).collect::<Vec<_>>();
        assert_eq!(open(9, 12), [9, 10, 11]);
        assert_eq!(open(22, 2), [0, 1, 22, 23]);
        assert_eq!(open(22, 0), [22, 23]);
        assert!(!Hours { from: 5, to: 5 }.are_valid() && !Hours { from: 5, to: 24 }.are_valid());
    }
}
