//! The web API: the same searches as the command line, run by a server. API.md
//! describes the requests and replies.
//!
//! Each running search is its own task. They share one limit on requests, so many
//! analysts can't overload the cluster. The results files are the only storage:
//! `history` is an index of them, and a search that nobody uses is not in memory.
//! Everyone sees every search, but its results only if Elasticsearch lets them
//! read the data (`Server::check_access`).

use crate::admin::{self, Notice};
use crate::affected;
use crate::audit::{Action, Audit, Outcome};
use crate::auth::{self, Access, Analyst, Caller, Credentials, Data, Web};
use crate::checklists;
use crate::columns;
use crate::combined;
use crate::common_values;
use crate::expiry;
use crate::fields::{self, Class, Rules};
use crate::filter::Filter;
use crate::history::{self, Listing, Live};
use crate::investigations;
use crate::ioc::{self, Ioc};
use crate::journal::{self, Scope, iso};
use crate::kibana;
use crate::links::Links;
use crate::lists;
use crate::metrics::{self, Period, Setting, Totals};
use crate::notify;
use crate::page;
use crate::people;
use crate::plan::{self, Limits, Plan};
use crate::preferences;
use crate::profiles::{self, Around};
use crate::queue::{Load, Member, Watch};
use crate::quiet::Quiet;
use crate::related;
use crate::reminders;
use crate::remote;
use crate::repeats::Repeat;
use crate::search::{self, Progress, Ready, Tiers};
use crate::sharing::Sharing;
use crate::sso::Realm;
use crate::steps;
use crate::store::{self, Store};
use crate::team_links;
use crate::templates::{self, Chosen};
use crate::time::{Time, last_days};
use crate::timeline;
use crate::webhook::{self, Webhook};
use crate::{Elastic, HttpError, parse_days, parse_target};
use crate::{deletion, home, monitor, names, restart};
use anyhow::{Context, Result, ensure};
use axum::body::{Body, Bytes};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Extension, Path as UrlPath, Query, State as Shared};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use futures::{FutureExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// ILM moves indices, so an older plan is made again before searching
const PLAN_LIFETIME: Duration = Duration::from_secs(600);
/// Where to look for the report at the end of a results file
const MAX_REPORT: u64 = 16 * 1024 * 1024;
/// Room for a table of every IOC in an imported file, with comments
pub const MAX_IOC_BODY: usize = 8 * 1024 * 1024;
/// Bytes sent at a time in a download
const CHUNK: usize = 64 * 1024;
pub const NO_ACCESS: &str = "you need read access in Elasticsearch to all the data this search covers";
/// How long a search stays in memory after someone used it
const KEPT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    Planning,
    Ready,
    /// Started, but others go first
    Waiting,
    Searching,
    Stopped,
    Partial,
    Complete,
    Failed,
}

impl State {
    pub fn is_active(self) -> bool {
        matches!(self, State::Planning | State::Waiting | State::Searching)
    }

    pub fn name(self) -> &'static str {
        match self {
            State::Planning => "planning",
            State::Ready => "ready",
            State::Waiting => "waiting",
            State::Searching => "searching",
            State::Stopped => "stopped",
            State::Partial => "partial",
            State::Complete => "complete",
            State::Failed => "failed",
        }
    }
}

pub struct Entry {
    pub scope: Scope,
    /// Whose limits it counts for, once it runs: `Analyst::user`
    pub user: String,
    pub state: State,
    pub message: Option<String>,
    /// Waiting for the analyst to start it, and when it was planned
    ready: Option<(Instant, Ready)>,
    plan: Value,
    report: Progress,
    /// When someone last asked for it
    used: Instant,
    /// Sending on this stops the search
    stop: Option<oneshot::Sender<()>>,
    /// Since when it waits for its turn, and what to send on when that comes
    pub waiting: Option<(Instant, oneshot::Sender<()>)>,
    /// Counts for the limits on how many searches run at once
    pub has_turn: bool,
    /// What it asks of the cluster, while its task runs
    pub watch: Option<Watch>,
    /// The admin who stopped it last. Its owner can start it again.
    pub stopped_by: Option<Notice>,
    pub low_priority: Option<Notice>,
    pub name: Option<String>,
    /// What it was made from
    templates: Vec<templates::Used>,
}

pub struct Server {
    pub limits: Limits,
    /// Tiers the analyst must choose to search or exclude
    confirm: Vec<String>,
    dir: PathBuf,
    /// Those that are running or planned, or were used just now. `history` knows them
    /// all, and `open_search` reads one from its file.
    searches: Mutex<BTreeMap<String, Entry>>,
    /// Templates and settings
    pub store: Store,
    /// Searches whose file has changed since `history` read it, because that failed
    unread: Mutex<BTreeSet<String>>,
    /// Held while `history` reads a file, so that an older state can't replace a newer one.
    /// Files can be large, so pages must not wait for this.
    reading: Mutex<()>,
    pub audit: Arc<Audit>,
    /// What the audit log says about who used lauger when
    pub activity: people::Activity,
    /// Results files that a report was made from
    pub evidence: combined::Cache,
    /// If there are admins, the queue they set limits for
    queue: Option<Member>,
    team_limits: Mutex<admin::Limits>,
    /// User names that changed
    pub links: Arc<Links>,
    /// What admins decided about the work of others
    pub sharing: Arc<Sharing>,
    /// Who did something lately
    pub around: Arc<Around>,
    /// Held while checking that the folder can be written
    checking: tokio::sync::Mutex<()>,
    /// Bytes that must stay free for a new search
    pub min_free: u64,
    /// Messages to a channel of the team
    pub webhook: Webhook,
    /// Where the updater says what it does, if there is one
    pub updater: PathBuf,
    /// Told to stop, so no new work is taken
    pub stopping: AtomicBool,
}

/// An error reply
pub struct Failure(pub StatusCode, pub Value);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

impl From<JsonRejection> for Failure {
    fn from(error: JsonRejection) -> Self {
        bad(error.body_text())
    }
}

impl From<rusqlite::Error> for Failure {
    fn from(error: rusqlite::Error) -> Self {
        broken(error)
    }
}

impl From<QueryRejection> for Failure {
    fn from(error: QueryRejection) -> Self {
        bad(error.body_text())
    }
}

pub fn failure(status: StatusCode, error: impl std::fmt::Display) -> Failure {
    Failure(status, json!({ "error": error.to_string() }))
}

pub fn bad(error: impl std::fmt::Display) -> Failure {
    failure(StatusCode::BAD_REQUEST, error)
}

pub fn gone() -> Failure {
    failure(StatusCode::NOT_FOUND, "no such search: its owner may have deleted it")
}

/// Something is wrong on the server, such as a full disk
pub fn broken(error: impl Into<anyhow::Error>) -> Failure {
    failure(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", error.into()))
}

pub type Reply<T> = Result<T, Failure>;

/// Owners are "<realm>/<user name>".
pub fn owner_name(owner: &str) -> Option<String> {
    let (realm, name) = owner.split_once('/')?;
    Some(if realm == "_es_api_key" { format!("API key {name}") } else { name.into() })
}

/// What the one who runs the server wants to know, and when to refuse work
pub struct Watching {
    /// Where to serve counters for a monitoring system
    pub monitor: Option<SocketAddr>,
    /// Bytes that must stay free for a new search
    pub min_free: u64,
    /// Where admins may send messages to
    pub webhook_sites: Vec<String>,
}

pub async fn serve(
    elastic: Elastic,
    web: Web,
    sso: Option<(Vec<Realm>, Credentials)>,
    dir: PathBuf,
    limits: Limits,
    confirm: Vec<String>,
    watching: Watching,
) -> Result<()> {
    web.check(&elastic.url)?;
    let tls = match &web.tls {
        // The error says what is wrong with the files, but never shows the key
        Some((cert, key)) => {
            Some(RustlsConfig::from_pem_file(cert, key).await.context("could not use the certificate and key")?)
        }
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(web.listen)
        .await
        .with_context(|| format!("could not listen on {}", web.listen))?;
    let address = listener.local_addr()?;
    let access =
        if web.sign_in { Access::sign_in(elastic, tls.is_some(), web.proxy, sso)? } else { Access::local(elastic) };
    let access = access.with_admins(web.admin_role);
    let mut server = Server::open(dir, limits, confirm)?.with_admins(access.admin_queue())?.with_shared(&access)?;
    server.min_free = watching.min_free;
    server.webhook = Webhook::new(watching.webhook_sites)?;
    crate::updates::catch_up(&server);
    let server = Arc::new(server);
    let clock = server.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            clock.check_hours();
        }
    });
    tokio::spawn(expiry::keep_removing(server.clone()));
    monitor::used(); // counts from the start
    if let Some(address) = watching.monitor {
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("could not listen on {address} for monitoring"))?;
        let app = monitor::router(server.clone()).merge(monitor::checks(server.clone()));
        tokio::spawn(async move { axum::serve(listener, app).await });
    }
    let app = router(server.clone(), Arc::new(access)).into_make_service_with_connect_info::<SocketAddr>();
    println!("lauger is running at http{}://{address}", if tls.is_some() { "s" } else { "" });
    let serving = async {
        match tls {
            Some(tls) => {
                // Connections that never ask for anything must not pile up
                let server = axum_server::from_tcp_rustls(listener.into_std()?, tls)?;
                server.first_request_timeout(Duration::from_secs(30)).serve(app).await?
            }
            None => axum::serve(listener, app).await?,
        }
        Ok(())
    };
    tokio::select! {
        ended = serving => ended,
        () = restart::stop_signal() => {
            println!("Stopping: writing what running searches have found");
            restart::shut_down(&server).await;
            Ok(())
        }
    }
}

/// The requests that scripts can rely on, as `/api/v1/...`. API.md promises that they
/// keep working in the same way. A change that could break a script needs a `/api/v2/`.
/// The page uses them as `/api/...`, without that promise.
fn stable() -> Router<Arc<Server>> {
    Router::new()
        .route("/targets", get(targets))
        .route("/fields", post(fields))
        .route("/templates", get(templates::show_all))
        .route("/iocs", post(check_iocs).layer(DefaultBodyLimit::max(MAX_IOC_BODY)))
        .route("/history", get(ioc_history).post(many_histories).layer(DefaultBodyLimit::max(MAX_IOC_BODY)))
        .route("/searches", get(list).post(create).layer(DefaultBodyLimit::max(MAX_IOC_BODY)))
        .route("/searches/{id}", get(show))
        .route("/searches/{id}/start", post(start))
        .route("/searches/{id}/stop", post(stop))
        .route("/searches/{id}/again", post(again))
        .route("/searches/{id}/events", get(events))
        .route("/searches/{id}/query", get(whole_query))
        .route("/searches/{id}/timeline", get(timeline))
        .route("/searches/{id}/events.csv", get(events_csv))
        .route("/searches/{id}/file", get(results_file))
}

fn router(server: Arc<Server>, access: Arc<Access>) -> Router {
    let checks = monitor::checks(server.clone());
    let (audit, around) = (server.audit.clone(), server.around.clone());
    let sign_in = Router::new()
        .route("/api/session", get(auth::session))
        .route("/api/v1/session", get(auth::session))
        .route("/api/sign-in", post(auth::sign_in).layer(DefaultBodyLimit::max(16 * 1024)))
        .route("/api/sign-out", post(auth::sign_out))
        .route("/api/sso", post(auth::begin_sso))
        .route("/sso/oidc", get(auth::finish_oidc))
        .route("/sso/saml", post(auth::finish_saml))
        .with_state(access.clone());
    Router::new()
        .nest("/api", stable())
        .nest("/api/v1", stable())
        .route("/api/metrics", get(show_metrics).post(change_metrics))
        .with_state(server.clone())
        .merge(admin::router(server.clone()))
        .merge(investigations::router(server.clone()))
        .merge(affected::router(server.clone()))
        .merge(templates::router(server.clone()))
        .merge(expiry::router(server.clone()))
        .merge(deletion::router(server.clone()))
        .merge(names::router(server.clone()))
        .merge(columns::router(server.clone()))
        .merge(notify::router(server.clone()))
        .merge(home::router(server.clone()))
        .merge(people::router(server.clone()))
        .merge(team_links::router(server.clone()))
        .merge(kibana::router(server.clone()))
        .merge(profiles::router(server.clone()))
        .merge(preferences::router(server.clone()))
        .merge(reminders::router(server.clone()))
        .merge(steps::router(server.clone()))
        .merge(timeline::router(server.clone()))
        .merge(checklists::router(server.clone()))
        .merge(related::router(server.clone()))
        .merge(lists::router(server.clone()))
        .merge(restart::router(server.clone()))
        .merge(crate::import::router())
        // Runs after `require`, which says who it is
        .route_layer(middleware::from_fn_with_state(server, profiles::notice))
        // Everything above needs an analyst. What follows does not.
        .route_layer(middleware::from_fn_with_state(access.clone(), auth::require))
        .merge(sign_in)
        .merge(page::router())
        .layer(middleware::map_response(page::name_page))
        .layer(Extension(audit))
        .layer(Extension(around))
        .layer(Extension(access.clone()))
        .layer(middleware::from_fn_with_state(access, auth::guard))
        // For load balancers, which ask without the right host name
        .merge(checks)
}

// Planning and searching

impl Server {
    fn open(dir: PathBuf, limits: Limits, confirm: Vec<String>) -> Result<Self> {
        // This also makes sure that no other server uses the folder
        let store = Store::open(&dir)?;
        expiry::clean_up(&dir)?;
        let mut files = Vec::new();
        for file in std::fs::read_dir(&dir)? {
            let path = file?.path();
            let Some(id) = path.file_name().and_then(|name| name.to_str()?.strip_suffix(".ndjson")) else {
                continue;
            };
            if !is_id(id) {
                eprintln!("Ignoring {}: unexpected characters in its name", path.display());
                continue;
            }
            files.push(id.to_string());
        }
        files.sort();
        history::catch_up(&store, &dir, &files).context("could not read the saved searches")?;
        let audit = Arc::new(Audit::open(dir.join("audit"))?);
        let searches = Mutex::default();
        let (unread, reading, queue, team_limits, links) = Default::default();
        let (sharing, around, checking, evidence, activity) = Default::default();
        Ok(Self {
            limits,
            confirm,
            dir,
            searches,
            store,
            unread,
            reading,
            audit,
            queue,
            team_limits,
            links,
            sharing,
            around,
            checking,
            evidence,
            activity,
            min_free: 0,
            webhook: Webhook::new(Vec::new())?,
            updater: crate::updates::STATE.into(),
            stopping: AtomicBool::new(false),
        })
    }

    fn unread(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.unread.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bring what `history` knows about a search up to date with its file. If that
    /// fails, `history` can't be asked until it has worked. A search that has just ended
    /// stays in `live` until this is done, so nobody needs to wait for it.
    pub fn remember(&self, id: &str) {
        let _one_at_a_time = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        match history::save(&self.store, id, &self.path(id)) {
            Ok(()) => drop(self.unread().remove(id)),
            Err(error) => {
                self.unread().insert(id.into());
                eprintln!("Could not add {id} to the earlier searches yet: {error:#}");
            }
        }
    }

    /// Try again with the files that `remember` failed for. Nearly always there are none.
    pub fn read_unread(&self) -> Result<()> {
        if self.unread().is_empty() {
            return Ok(());
        }
        let _one_at_a_time = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let Some(id) = self.unread().first().cloned() else {
                return Ok(());
            };
            history::save(&self.store, &id, &self.path(&id))?;
            self.unread().remove(&id);
        }
    }

    /// The states that are newer than what the files say
    pub fn live(&self) -> Live {
        let searches = self.searches();
        searches.iter().filter(|(_, entry)| entry.is_live()).map(|(id, entry)| (id.clone(), entry.state)).collect()
    }

    /// Read a search from its file, unless it is in memory. This comes before `find`.
    pub async fn open_search(&self, id: &str) -> Reply<()> {
        if let Some(entry) = self.searches().get_mut(id) {
            entry.used = Instant::now();
            return Ok(());
        }
        let path = self.path(id);
        if !is_id(id) || !path.exists() {
            return Err(gone());
        }
        let mut entry = blocking(move || load(&path).context("could not read this search")).await?;
        (entry.stopped_by, entry.low_priority) = self.notices(id).map_err(broken)?;
        entry.templates = templates::used_by(&self.store, id)?;
        entry.name = self.store.read(|db| names::read(db, id))?;
        let mut searches = self.searches();
        if !self.path(id).exists() {
            return Err(gone()); // while it was read
        }
        searches.retain(|_, entry| entry.is_live() || entry.used.elapsed() < KEPT);
        searches.entry(id.into()).or_insert(entry);
        Ok(())
    }

    /// Which admin stopped a search, and which gave it low priority
    fn notices(&self, id: &str) -> Result<(Option<Notice>, Option<Notice>)> {
        let (stopped_by, low_priority) = admin::notices(&self.store, id)?;
        Ok((stopped_by, low_priority.filter(|_| self.queue.is_some())))
    }

    /// Without admins nobody could change limits and priorities, so then none apply.
    fn with_admins(mut self, queue: Option<Member>) -> Result<Self> {
        if queue.is_some() {
            self.queue = queue;
            self.use_limits(self.store.setting::<admin::Setting>(admin::SETTING)?.limits);
        }
        Ok(self)
    }

    /// What the server and everyone signed in have in common. After `with_admins`.
    fn with_shared(mut self, access: &Access) -> Result<Self> {
        (self.links, self.sharing) = (access.links(), access.sharing());
        self.links.load(&self.store)?;
        if self.has_admins() {
            self.sharing.load(&self.store)?;
        }
        Ok(self)
    }

    /// Without them, nothing that only admins can change applies.
    pub fn has_admins(&self) -> bool {
        self.queue.is_some()
    }

    fn use_limits(&self, limits: admin::Limits) {
        if let Some(queue) = &self.queue {
            queue.set_slots(admin::slots(&limits, &self.limits, Time::now().hour()));
            *self.team_limits.lock().unwrap_or_else(PoisonError::into_inner) = limits;
        }
    }

    pub fn change_limits(&self, setting: &admin::Setting) -> Result<()> {
        let mut searches = self.searches(); // one change at a time
        self.store.change_setting(admin::SETTING, setting)?;
        self.use_limits(setting.limits.clone());
        self.begin_waiting(&mut searches);
        Ok(())
    }

    /// Follow the hours for frozen data. Called every minute.
    fn check_hours(&self) {
        let mut searches = self.searches(); // one change at a time
        let limits = self.team_limits.lock().unwrap_or_else(PoisonError::into_inner).clone();
        self.use_limits(limits);
        self.begin_waiting(&mut searches);
    }

    pub fn begin_waiting(&self, searches: &mut BTreeMap<String, Entry>) {
        admin::begin_waiting(&self.team_limits.lock().unwrap_or_else(PoisonError::into_inner), searches);
    }

    /// What everyone together asks of the cluster, and how much of it is for frozen data
    pub fn load(&self) -> (Load, usize) {
        self.queue.as_ref().map(Member::total).unwrap_or_default()
    }

    pub fn searches(&self) -> MutexGuard<'_, BTreeMap<String, Entry>> {
        self.searches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn find<'a>(&self, searches: &'a mut BTreeMap<String, Entry>, id: &str) -> Reply<&'a mut Entry> {
        searches.get_mut(id).ok_or_else(gone)
    }

    /// Find a search to change it, which only its owner may do. It runs with their
    /// access, so someone else's could add results they aren't allowed to see.
    pub fn find_own<'a>(
        &self,
        searches: &'a mut BTreeMap<String, Entry>,
        id: &str,
        caller: &Caller,
        action: Action,
    ) -> Reply<&'a mut Entry> {
        let entry = self.find(searches, id)?;
        // With a name that changed they can stop it, but starting it would add results
        // that whoever has the old name could read
        let theirs = if action == Action::StartSearch {
            caller.trusts(&entry.scope.owner)
        } else {
            caller.owns(&entry.scope.owner)
        };
        if !theirs {
            let old_name = caller.owns(&entry.scope.owner);
            self.audit.try_write(&caller.who, action, Outcome::Failure, entry.audit_details(id));
            let owner = entry.owner_name().unwrap_or("someone without sign-in".into());
            let why = if old_name {
                format!("this search is under your old name, {owner}: make a copy to run it with your access")
            } else {
                format!("this search belongs to {owner}: make your own copy to run it yourself")
            };
            return Err(failure(StatusCode::FORBIDDEN, why));
        }
        Ok(entry)
    }

    /// Everything that returns matches or events must call this first. It also
    /// writes the audit log.
    pub async fn check_access(&self, id: &str, caller: &Caller, action: Action) -> Reply<()> {
        let (can_read, details) = self.can_read(id, caller).await?;
        if can_read {
            return self.record(caller, action, details);
        }
        self.audit.try_write(&caller.who, action, Outcome::Failure, details);
        Err(failure(StatusCode::FORBIDDEN, NO_ACCESS))
    }

    /// Whether they may see the results of a search, and which one it is for the audit log
    pub async fn can_read(&self, id: &str, caller: &Caller) -> Reply<(bool, Value)> {
        self.learn(id, caller).await?;
        let mut searches = self.searches();
        let entry = self.find(&mut searches, id)?;
        Ok((entry.can_read(caller), entry.audit_details(id)))
    }

    /// Write a line to the audit log. If that fails, whatever it is about must not happen.
    pub fn record(&self, caller: &Caller, action: Action, details: Value) -> Reply<()> {
        self.audit.write(&caller.who, action, Outcome::Success, details).map_err(|error| {
            eprintln!("Could not write to the audit log: {error}");
            failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the server can't write its audit log, so this is not allowed. Its disk may be full",
            )
        })
    }

    /// Write down whose results are about to be shown in the history of an IOC.
    fn record_shown(&self, caller: &Caller, shown: history::Shown) -> Reply<()> {
        shown.iter().try_for_each(|(id, owner)| self.record(caller, Action::OpenHistory, audit_details(id, owner)))
    }

    /// Read a search if needed, and find out whether the analyst can read its data.
    pub async fn learn(&self, id: &str, analyst: &Analyst) -> Reply<()> {
        self.open_search(id).await?;
        let sources = {
            let mut searches = self.searches();
            let entry = self.find(&mut searches, id)?;
            if analyst.needs_check(&entry.scope.owner) { entry.data().names } else { BTreeSet::new() }
        };
        analyst.learn(sources).await;
        Ok(())
    }

    /// The same for these sources, and for all the searches that `history` doesn't know
    /// everything about yet.
    pub async fn learn_live(&self, mut sources: BTreeSet<String>, analyst: &Analyst) {
        let unsure = |entry: &&Entry| entry.is_live() && analyst.needs_check(&entry.scope.owner);
        sources.extend(self.searches().values().filter(unsure).flat_map(|entry| entry.data().names));
        analyst.learn(sources).await;
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether the results folder and the database can be written
    pub async fn can_save(self: &Arc<Self>) -> bool {
        let server = self.clone();
        let check = move || -> anyhow::Result<()> {
            let path = server.dir.join("ready.tmp");
            // A full disk can still have room for a few bytes
            std::fs::write(&path, [0; CHUNK])?;
            std::fs::remove_file(&path)?;
            server.store.change_setting("ready", &(Time::now().millis() / 1000))
        };
        let _one_at_a_time = self.checking.lock().await;
        matches!(tokio::task::spawn_blocking(check).await, Ok(Ok(())))
    }

    pub fn disk_is_low(&self) -> bool {
        // If the free space can't be read, `/ready` still finds a disk that is full
        self.min_free > 0 && monitor::disk(self).is_ok_and(|(free, _)| free < self.min_free)
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Refuse to start anything while stopping, or when the disk is nearly full.
    pub fn check_new_work(&self) -> Reply<()> {
        if self.is_stopping() {
            return Err(failure(StatusCode::SERVICE_UNAVAILABLE, "the server is stopping: try again in a minute"));
        }
        if self.disk_is_low() {
            let error = "the server's disk is nearly full, so it starts no searches: ask whoever runs it to free space";
            return Err(failure(StatusCode::INSUFFICIENT_STORAGE, error));
        }
        Ok(())
    }

    pub fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.ndjson"))
    }

    /// The tiers still to search that the analyst must choose about
    fn needs_choice(&self, ready: &Ready) -> Vec<String> {
        let left = ready.left();
        self.confirm.iter().filter(|tier| left.iter().any(|row| row.is_on(tier))).cloned().collect()
    }

    /// Some searches as this analyst may see them, and the `next` of the page after
    pub async fn summaries(
        self: &Arc<Self>,
        mut listing: Listing,
        analyst: &Arc<Analyst>,
    ) -> Reply<(Vec<Value>, Option<String>)> {
        let (this, live, caller) = (self.clone(), self.live(), analyst.clone());
        self.look(&mut listing, &live, analyst).await?;
        let list = blocking(move || {
            this.read_unread()?;
            let mut list = history::list(&this.store, &listing, &live, &caller)?;
            for line in &mut list.lines {
                let (stopped_by, low_priority) = this.notices(&line.id)?;
                line.record["stopped_by"] = json!(stopped_by.filter(|_| line.record["state"] == State::Stopped.name()));
                line.record["low_priority"] = json!(low_priority);
                line.record["templates"] = json!(templates::used_by(&this.store, &line.id)?);
            }
            Ok(list)
        })
        .await?;
        let mut sources = list.sources().names();
        {
            let searches = self.searches();
            let listed = list.lines.iter().filter_map(|line| searches.get(&line.id));
            let unsure = listed.filter(|entry| entry.is_live() && analyst.needs_check(&entry.scope.owner));
            sources.extend(unsure.flat_map(|entry| entry.data().names));
        }
        analyst.learn(sources).await;
        let searches = self.searches();
        let shown = list.lines.iter().map(|line| {
            if let Some(entry) = searches.get(&line.id).filter(|entry| entry.is_live()) {
                let mut record = entry.summary(&line.id, analyst);
                record["tiers"] = line.record["tiers"].clone(); // of what it did before
                return record;
            }
            let can_read = list.can_read(analyst, line);
            let mut record = line.record.clone();
            record["yours"] = json!(analyst.owns(&line.owner));
            record["can_start"] = json!(analyst.trusts(&line.owner));
            record["can_read"] = json!(can_read);
            if !can_read {
                record["message"] = Value::Null; // can hold names of data
                record["matches"] = Value::Null;
            }
            record
        });
        Ok((shown.collect(), list.next.clone()))
    }

    fn file_name(&self, id: &str) -> Reply<String> {
        Ok(names::file_name(self.store.read(|db| names::read(db, id))?.as_deref(), id))
    }

    fn plan_record(&self, ready: &Ready) -> Value {
        let rows = &ready.plan.rows;
        let mut plan = plan::summary(&ready.plan);
        let time = |time: Option<Time>| time.map(|time| iso(time.millis()));
        plan["first_event"] = json!(time(rows.iter().map(|row| row.first).min()));
        plan["no_data_before"] = json!(time(search::no_data_before(rows, ready.scope.start)));
        plan["quiet"] = Quiet::find(&ready.plan, ready.scope.start, ready.scope.end).record();
        plan["needs_choice"] = json!(self.needs_choice(ready));
        plan["fields"] = ready.survey.record();
        if ready.reuse.is_some() {
            plan["earlier"] = ready.reuse_record();
            plan["left"] = plan::summary(&Plan { rows: ready.left(), ..Default::default() });
        }
        plan
    }

    /// Run a search in the background, until it ends or is stopped. Without
    /// choices, only plan it. With them it waits for its turn first, so call
    /// `begin_waiting` afterwards. The caller has checked that it isn't running.
    /// The task keeps the analyst's access until it ends, even if they sign out.
    pub fn run(self: &Arc<Self>, analyst: &Caller, id: &str, entry: &mut Entry, choices: Option<Choices>) {
        let (stop, stopped) = oneshot::channel();
        entry.stop = Some(stop);
        entry.user = analyst.user.clone();
        entry.state = State::Planning;
        entry.message = None;
        let turn = choices.is_some().then(|| {
            let (begin, turn) = oneshot::channel();
            entry.waiting = Some((Instant::now(), begin));
            entry.state = State::Waiting;
            turn
        });
        let ready = entry.ready.take();

        let (server, id, elastic, caller) = (self.clone(), id.to_string(), analyst.elastic.share(), analyst.clone());
        restart::note(self, &id, Some(&choices));
        let was_started = choices.is_some();
        if was_started {
            notify::started(self, &id);
        }
        let watch = elastic.queue.watch();
        watch.set_low(entry.low_priority.is_some());
        entry.watch = Some(watch);
        let refused = match analyst.owner {
            Some(_) if elastic.auth.is_api_key() => "Elasticsearch no longer accepts the API key this search was using",
            Some(_) => {
                "Elasticsearch no longer accepts the sign-in this search was using: sign out and in, then start it again"
            }
            None => "Elasticsearch does not accept ELASTIC_API_KEY",
        };
        tokio::spawn(async move {
            let work = async {
                if let Some(turn) = turn {
                    turn.await.context("the search lost its turn")?;
                }
                let ready = ready.filter(|(planned, _)| planned.elapsed() < PLAN_LIFETIME);
                server.work(&caller, &elastic, &id, ready.map(|(_, ready)| ready), choices).await
            };
            let work = AssertUnwindSafe(work).catch_unwind();
            // Whichever finishes first wins, and the other is dropped. A dropped
            // search closes its connections, so Elasticsearch cancels the requests.
            let (state, message) = tokio::select! {
                biased;
                // Going on would fail every search, and could lock the account
                () = elastic.refused.notified() => (State::Failed, Some(refused.into())),
                result = work => match result {
                    Ok(Ok(end)) => end,
                    Ok(Err(error)) => (State::Failed, Some(format!("{error:#}"))),
                    Err(_) => (State::Failed, Some("lauger hit a bug; see the server's output".into())),
                },
                Ok(()) = stopped => (State::Stopped, None),
            };
            if let (State::Failed, Some(message)) = (state, &message)
                && let Err(error) = journal::save_failure(&server.path(&id), message)
            {
                eprintln!("Could not save why {id} failed: {error:#}");
            }
            if state != State::Ready {
                let (server, id) = (server.clone(), id.clone());
                let _ = tokio::task::spawn_blocking(move || server.remember(&id)).await;
            }
            let stopping = server.stopping.load(Ordering::SeqCst);
            let mut searches = server.searches();
            // One that the server's own stop cut off stays on the list
            if !(stopping && state == State::Stopped) {
                restart::note(&server, &id, None);
            }
            if !(stopping && state == State::Stopped) {
                notify::ended(&server, &id, state, was_started);
            }
            if let Some(entry) = searches.get_mut(&id) {
                entry.state = state;
                entry.message = message;
                entry.used = Instant::now();
                (entry.stop, entry.waiting, entry.watch) = (None, None, None);
                entry.has_turn = false;
                if was_started && !(stopping && state == State::Stopped) {
                    webhook::tell(&server, &id, entry);
                }
            }
            if !stopping {
                server.begin_waiting(&mut searches);
            }
        });
    }

    /// The results file of the search that another follows, if this analyst may still see
    /// what it found. Asked each time, because its results are copied when the search runs.
    async fn earlier(&self, id: &str, analyst: &Analyst) -> Result<PathBuf> {
        let there = self.learn(id, analyst).await.is_ok();
        let searches = self.searches();
        let entry = searches.get(id).filter(|_| there).context("it could not be read")?;
        ensure!(entry.can_read(analyst), "you no longer have read access to all of its data");
        Ok(self.path(id))
    }

    async fn work(
        &self,
        analyst: &Analyst,
        elastic: &Elastic,
        id: &str,
        ready: Option<Ready>,
        choices: Option<Choices>,
    ) -> Result<(State, Option<String>)> {
        let path = self.path(id);
        // A file from the command line can name one by its path, which means nothing here
        let named = self.searches().get(id).and_then(|entry| entry.scope.earlier.clone()).filter(|name| is_id(name));
        let earlier = match named {
            Some(name) => Some(self.earlier(&name, analyst).await),
            None => None,
        };
        // If the plan counts on results that can't be used any more, plan again
        let ready = match ready.filter(|_| !matches!(earlier, Some(Err(_)))) {
            Some(ready) => ready,
            None => {
                let path = path.clone();
                // Files can be large, so read them where waiting is allowed
                let (scope, journal) = tokio::task::spawn_blocking(move || search::read_results(&path)).await??;
                search::prepare(elastic, scope, journal, &self.limits, earlier).await?
            }
        };

        let missing: Vec<String> = match &choices {
            Some(choices) => self.needs_choice(&ready).into_iter().filter(|tier| !choices.contains_key(tier)).collect(),
            None => Vec::new(),
        };
        let plan = self.plan_record(&ready);
        let progress = {
            let mut searches = self.searches();
            let entry = searches.get_mut(id).context("the search is gone")?;
            entry.plan = plan;
            if choices.is_none() || !missing.is_empty() || ready.is_empty() {
                let message = if !missing.is_empty() {
                    Some(format!("some data is on {}: choose to search or exclude it", missing.join("/")))
                } else {
                    choices.map(|_| "there is no data in this time range, so there is nothing to search".into())
                };
                entry.ready = Some((Instant::now(), ready));
                return Ok((State::Ready, message));
            }
            entry.state = State::Searching;
            entry.report.clone()
        };

        let choices = choices.unwrap_or_default();
        let mut exclude: Vec<String> =
            choices.iter().filter(|(_, choice)| **choice == Choice::Exclude).map(|(tier, _)| tier.clone()).collect();
        // Nothing in the plan is on these, but leave them alone in every other search too
        exclude.extend(self.confirm.iter().filter(|tier| !choices.contains_key(*tier)).cloned());
        let tiers = Tiers { exclude: &exclude, ..Default::default() };
        let repeats = ready.scope.earlier.is_some();
        let finished = tokio::select! {
            finished = search::search(elastic, ready, &path, &self.limits, tiers, Some(progress.clone()), |_, _| {}) => finished?,
            never = notify::watch(self, id, &progress, repeats) => match never {},
        };
        let state = state_of(&finished.report);
        *progress.lock().unwrap_or_else(PoisonError::into_inner) = finished.report;
        Ok((state, None))
    }
}

fn state_of(report: &Value) -> State {
    if report["coverage"] == "complete" { State::Complete } else { State::Partial }
}

/// Read back a search from an earlier run of the server.
fn load(path: &Path) -> Result<Entry> {
    let (scope, state, message, report) = read_end(path)?;
    Ok(Entry { state, message, report: Arc::new(Mutex::new(report)), ..Entry::new(scope) })
}

/// What a results file says about its search: what was asked for, how it ended, why
/// if it failed, and its report.
pub fn read_end(path: &Path) -> Result<(Scope, State, Option<String>, Value)> {
    let mut file = File::open(path)?;
    let mut line = Vec::new();
    BufReader::new(&file).read_until(b'\n', &mut line)?;
    let scope = Scope::read(&serde_json::from_slice(&line).context("no search in its first line")?)?;

    // A finished search has its report on the last line. Most are short, and files are not.
    let length = file.metadata()?.len();
    let (mut size, mut end) = (CHUNK as u64, Vec::new());
    loop {
        file.seek(SeekFrom::Start(length.saturating_sub(size)))?;
        end.clear();
        (&file).take(size).read_to_end(&mut end)?;
        if end.iter().rev().skip(1).any(|&byte| byte == b'\n') || size >= length.min(MAX_REPORT) {
            break;
        }
        size *= 4;
    }
    let last = end.strip_suffix(b"\n").and_then(|end| end.rsplit(|&byte| byte == b'\n').next());
    let last: Value = last.and_then(|line| serde_json::from_slice(line).ok()).unwrap_or_default();
    let finished = last["type"] == "report";
    let mut report =
        if finished { last["report"].clone() } else { search::cut_off_report(&scope, search::read_results(path)?.1) };
    search::mark_outdated(&mut report);
    search::mark_left_out(&mut report); // files from before this was noted don't say
    let state = match last["type"].as_str() {
        Some("report") => state_of(&report),
        Some("failed") => State::Failed,
        _ => State::Stopped,
    };
    let message = last["message"].as_str().map(String::from);
    Ok((scope, state, message, report))
}

/// Whether this can be the id of a search. It becomes part of a path.
fn is_id(id: &str) -> bool {
    id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

impl Entry {
    /// Whether it knows more than its file
    fn is_live(&self) -> bool {
        self.state.is_active() || self.state == State::Ready
    }

    fn new(scope: Scope) -> Self {
        Self {
            scope,
            user: String::new(),
            state: State::Planning,
            message: None,
            ready: None,
            plan: Value::Null,
            report: Progress::default(),
            used: Instant::now(),
            stop: None,
            waiting: None,
            has_turn: false,
            watch: None,
            stopped_by: None,
            low_priority: None,
            templates: Vec::new(),
            name: None,
        }
    }

    /// It is this search's turn.
    pub fn begin(&mut self) {
        if let Some((_, turn)) = self.waiting.take() {
            self.has_turn = true;
            self.state = State::Planning;
            self.message = None;
            let _ = turn.send(()); // an error means it was just stopped
        }
    }

    /// An older lauger missed something, so this one can't carry on with it.
    pub fn is_outdated(&self) -> bool {
        self.report.lock().unwrap_or_else(PoisonError::into_inner)["outdated"] == json!(true)
    }

    /// Only these can be stopped.
    pub fn check_active(&self) -> Reply<()> {
        if self.state.is_active() {
            return Ok(());
        }
        Err(failure(StatusCode::CONFLICT, format!("the search is {}", self.state.name())))
    }

    /// Finished work is kept. The state changes a moment later.
    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(()); // an error means it has just finished
        }
    }

    /// Its events were removed from its file. A plan that was made before counts on the
    /// old file, so make it again.
    pub fn replace_report(&mut self, report: Value) {
        self.report = Arc::new(Mutex::new(report));
        self.ready = None;
    }

    /// Saved events that have expired, of one IOC or of all
    fn events_removed(&self, ioc: Option<&str>) -> u64 {
        let report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let results = report["results"].as_array().into_iter().flatten();
        let wanted = results.filter(|result| ioc.is_none_or(|ioc| result["ioc"] == ioc));
        wanted.filter_map(|result| result["events_removed"].as_u64()).sum()
    }

    /// For a CSV file: one line for each IOC with events that have expired
    fn removed_lines(&self, ioc: Option<&str>) -> Vec<Value> {
        let report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let day: String = report["events_removed_at"].as_str().unwrap_or_default().chars().take(10).collect();
        let results = report["results"].as_array().into_iter().flatten();
        let wanted = results.filter(|result| ioc.is_none_or(|ioc| result["ioc"] == ioc));
        wanted
            .filter_map(|result| {
                let count = result["events_removed"].as_u64().filter(|count| *count > 0)?;
                let text = format!("NOT IN THIS FILE: {count} saved events, which expired and were removed by {day}");
                Some(json!({
                    "ioc": result["ioc"], "ioc_type": result["ioc_type"], "comment": result["comment"], "event": text
                }))
            })
            .collect()
    }

    /// If it can do nothing until frozen data may be searched again, the hour of that
    pub fn rests_until(&self) -> Option<u32> {
        self.watch.as_ref()?.rests_until()
    }

    /// One part of the report
    pub fn report_part(&self, part: &str) -> Value {
        self.report.lock().unwrap_or_else(PoisonError::into_inner)[part].clone()
    }

    /// Whether only tiers are missing that the analyst left out by choice
    pub fn left_out_only(&self) -> bool {
        !self.report_part("left_out").is_null()
    }

    pub fn tiers_searched(&self) -> Vec<String> {
        search::tiers_searched(&self.report.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn progress(&self) -> Value {
        self.report.lock().unwrap_or_else(PoisonError::into_inner)["progress"].clone()
    }

    /// The data it has touched. Unknown before the first search, and in files
    /// from older versions.
    fn data(&self) -> Data {
        Data::of(&self.report.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// An IOC that matched, with the times of its first and last match
    pub fn match_of(&self, ioc: &str, ioc_type: &str) -> Option<(&Ioc, Time, Time)> {
        let report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let row = report["results"].as_array()?.iter().find(|row| row["ioc"] == ioc && row["ioc_type"] == ioc_type)?;
        let time = |name: &str| Time::parse(row[name].as_str()?).ok();
        let ioc = self.scope.iocs.iter().find(|one| one.value == ioc && one.group.kind.name() == ioc_type)?;
        Some((ioc, time("first_match")?, time("last_match")?))
    }

    /// The fields found in the data, or null if it was never planned
    pub fn survey(&self) -> Value {
        match &self.plan["fields"] {
            Value::Null => self.report.lock().unwrap_or_else(PoisonError::into_inner)["fields"].clone(),
            planned => planned.clone(),
        }
    }

    fn can_read(&self, analyst: &Analyst) -> bool {
        analyst.can_read(&self.scope.owner, &self.data())
    }

    /// Which search it is, for the audit log
    pub fn audit_details(&self, id: &str) -> Value {
        audit_details(id, &self.scope.owner)
    }

    fn owner_name(&self) -> Option<String> {
        owner_name(self.scope.owner.as_deref()?)
    }

    pub fn summary(&self, id: &str, analyst: &Analyst) -> Value {
        let can_read = self.can_read(analyst);
        let can_start = analyst.trusts(&self.scope.owner) && !self.is_outdated();
        let report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        let count = |results: &Vec<Value>| results.iter().filter(|record| record["result"] == "match").count();
        // None if nothing was searched, because 0 would look like nothing was found
        let matches = report["results"].as_array().filter(|_| can_read).map(count);
        json!({
            "id": id, "created": metrics::created(id).map(|time| iso(time.millis())),
            "state": self.state.name(), "coverage": report["coverage"],
            "owner": self.owner_name(), "yours": analyst.owns(&self.scope.owner), "can_read": can_read,
            "can_start": can_start,
            // Can hold names of data
            "message": self.message.as_ref().filter(|_| can_read),
            "stopped_by": self.stopped_by.as_ref().filter(|_| self.state == State::Stopped),
            "low_priority": self.low_priority, "rests_until": self.rests_until(),
            "name": self.name, "first_ioc": self.scope.iocs.first().map(|ioc| &ioc.value),
            "left_out": report["left_out"],
            "target": self.scope.target, "targets": self.scope.targets, "templates": self.templates,
            "not_chosen": self.scope.not_chosen(),
            "from": iso(self.scope.start.millis()), "to": iso(self.scope.end.millis()),
            "search_message": self.scope.search_message, "earlier": self.scope.earlier, "filters": self.scope.filters, "fields": self.scope.rules,
            "ioc_count": self.scope.iocs.len(), "matches": matches
        })
    }

    fn record(&self, id: &str, analyst: &Analyst) -> Value {
        let mut record = self.summary(id, analyst);
        record["iocs"] = ioc_records(&self.scope.iocs);
        let mut report = self.report.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if record["can_read"] == json!(true) {
            record["plan"] = self.plan.clone();
            if let Some(report) = report.as_object_mut() {
                // Long, and only for the check above
                report.remove("sources");
                report.remove("unconfirmed_sources");
            }
        } else {
            record["plan"] = Value::Null;
            if let Some(report) = report.as_object_mut() {
                let shown = ["coverage", "progress", "tiers", "not_searched_count"];
                report.retain(|name, _| shown.contains(&name.as_str()));
            }
        }
        record["report"] = report;
        record
    }
}

pub fn audit_details(id: &str, owner: &Option<String>) -> Value {
    json!({ "search": { "id": id, "owner": owner } })
}

fn ioc_records(iocs: &[Ioc]) -> Value {
    iocs.iter().map(ioc_record).collect()
}

fn ioc_record(ioc: &Ioc) -> Value {
    json!({
        "ioc": ioc.value, "ioc_type": ioc.group.kind.name(),
        "fields": ioc.group.fields, "automatic_fields": ioc.group.is_automatic(), "comment": ioc.comment
    })
}

// Request handlers

async fn targets(Extension(analyst): Extension<Arc<Analyst>>) -> Reply<Json<Value>> {
    let elastic = analyst.elastic.share();
    let (here, elsewhere) =
        tokio::join!(elastic.get("_resolve/index/*?expand_wildcards=open"), remote::suggestions(&elastic));
    match here {
        Ok(mut reply) => {
            for (list, more) in elsewhere {
                reply[list].as_array_mut().into_iter().for_each(|list| list.extend(more.clone()));
            }
            Ok(Json(group_targets(&reply)))
        }
        // An admin of lauger may have no access to any data
        Err(error) if error.downcast_ref::<HttpError>().is_some_and(|error| error.status == 403) => {
            Ok(Json(group_targets(&Value::Null)))
        }
        Err(error) => Err(failure(StatusCode::BAD_GATEWAY, format!("{error:#}"))),
    }
}

/// Totals of all the saved searches. What was found counts only where the analyst can
/// read the data, and that is all this asks Elasticsearch.
async fn show_metrics(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    query: Result<Query<Period>, QueryRejection>,
) -> Reply<Json<Value>> {
    let days = query?.0.days()?;
    let setting: Setting = server.store.setting(metrics::SETTING).map_err(broken)?;
    let (this, caller) = (server.clone(), analyst.clone());
    let (totals, sources) = blocking(move || {
        this.read_unread()?;
        let totals = Totals::new(Time::now().date(), days);
        let sources = history::sources_to_check(&this.store, &totals, &caller)?;
        Ok((totals, sources))
    })
    .await?;
    analyst.learn(sources.names()).await;
    let reply = blocking(move || {
        let mut totals = totals;
        let different = history::add_up(&server.store, &mut totals, &analyst, &sources, &server.links)?;
        Ok(totals.record(&setting, &different))
    });
    Ok(Json(reply.await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSetting {
    minutes_per_query: u32,
}

async fn change_metrics(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<NewSetting>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(NewSetting { minutes_per_query }) = body?;
    if !(1..=60).contains(&minutes_per_query) {
        return Err(bad("minutes per query must be from 1 to 60"));
    }
    let setting = Setting { minutes_per_query, set_by: caller.name.clone() };
    server.store.write(|db| {
        store::save_setting(db, metrics::SETTING, &setting)
            .map_err(|error| broken(error.context("could not save it")))?;
        let details = json!({ "setting": { "minutes_per_query": minutes_per_query } });
        server.record(&caller, Action::ChangeSetting, details)
    })?;
    Ok(Json(json!(setting)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    target: String,
    /// The data for each type of IOC, if they don't share the same
    #[serde(default)]
    targets: BTreeMap<Class, String>,
    #[serde(default)]
    fields: Rules,
}

/// The fields that can be searched, which of them lauger would search for each
/// class of IOC, and others that may be worth adding
async fn fields(
    Extension(analyst): Extension<Arc<Analyst>>,
    body: Result<Json<Target>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Target { target, targets, fields: rules }) = body?;
    let target = parse_target(&target).map_err(bad)?;
    targets.values().try_for_each(|target| parse_target(target).map(|_| ())).map_err(bad)?;
    rules.check().map_err(bad)?;
    let found = fields::look_up(&analyst.elastic.share(), &target, &targets, &rules).await;
    let (all, used, suggested) = found.map_err(|error| failure(StatusCode::BAD_GATEWAY, format!("{error:#}")))?;
    let types: BTreeMap<&String, &str> = all
        .iter()
        .map(|(name, types)| (name, if types.len() > 1 { "mixed" } else { types.first().map_or("", String::as_str) }))
        .collect();
    Ok(Json(json!({
        "fields": types,
        "used": fields::suggestions(&used), "suggested": fields::suggestions(&suggested)
    })))
}

/// Data streams, and the standalone indices grouped into patterns.
fn group_targets(reply: &Value) -> Value {
    let list = |name: &str| reply[name].as_array().cloned().unwrap_or_default();
    // Names that start with a dot are Elastic's own
    let streams: Vec<Value> = list("data_streams")
        .iter()
        .map(|stream| stream["name"].clone())
        .filter(|name| name.as_str().is_some_and(|name| !remote::split(name).1.starts_with('.')))
        .collect();
    let mut patterns: BTreeMap<String, usize> = BTreeMap::new();
    for index in list("indices") {
        if let (Some(name), None) = (index["name"].as_str(), index["data_stream"].as_str()) {
            *patterns.entry(pattern(&search::original_name(name))).or_default() += 1;
        }
    }
    let patterns: Vec<Value> =
        patterns.iter().map(|(pattern, indices)| json!({ "pattern": pattern, "indices": indices })).collect();
    json!({ "data_streams": streams, "patterns": patterns })
}

/// "logs-2026.07.01" becomes "logs-*". Names with no number at the end stay.
pub fn pattern(name: &str) -> String {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || ".-_".contains(c));
    let end = &name[base.len()..];
    if base.is_empty() || !end.contains(|c: char| c.is_ascii_digit()) {
        return name.to_string();
    }
    let separator = end.split(|c: char| c.is_ascii_digit()).next().unwrap_or_default();
    format!("{base}{separator}*")
}

/// An IOC list, as text with one IOC per line or as rows of a table
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum List {
    Text(String),
    Rows(Vec<ioc::Row>),
}

impl List {
    pub fn check(self) -> Vec<ioc::Checked> {
        match self {
            List::Text(text) => ioc::check(&ioc::read_text(&text)),
            List::Rows(rows) => ioc::check(&rows),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IocList {
    iocs: List,
}

async fn check_iocs(
    Shared(server): Shared<Arc<Server>>,
    body: Result<Json<IocList>, JsonRejection>,
) -> Reply<Json<Value>> {
    let checked = body?.0.iocs.check();
    let rejected = rejected_records(&checked);
    let common = common_values::List::load(&server.store)?;
    let lines: Vec<Value> = checked
        .iter()
        .filter_map(|row| {
            let ioc = row.ioc.as_ref().ok()?;
            let mut record = ioc_record(ioc);
            record["line"] = json!(row.line);
            record["common"] = common.found_by(ioc);
            Some(record)
        })
        .collect();
    let iocs = ioc::merge(checked.into_iter().filter_map(|row| row.ioc.ok()));
    Ok(Json(json!({ "iocs": ioc_records(&iocs), "lines": lines, "rejected": rejected })))
}

pub fn rejected_records(checked: &[ioc::Checked]) -> Vec<Value> {
    checked
        .iter()
        .filter_map(|row| {
            let error = row.ioc.as_ref().err()?;
            Some(json!({ "line": row.line, "text": row.text, "reason": error.to_string() }))
        })
        .collect()
}

// Earlier searches of an IOC

/// Do something with files or the database where waiting is allowed.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Reply<T> {
    tokio::task::spawn_blocking(work).await.map_err(broken)?.map_err(broken)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WantedList {
    iocs: Vec<history::Wanted>,
}

/// Who already searched for these IOCs, in short
async fn many_histories(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<WantedList>, JsonRejection>,
) -> Reply<Json<Value>> {
    let wanted = body?.0.iocs;
    let live = server.live();
    let (this, states, analyst) = (server.clone(), live.clone(), caller.clone());
    let found = blocking(move || {
        this.read_unread()?;
        history::find(&this.store, wanted, &states, &analyst)
    })
    .await?;
    caller.learn(found.sources().names()).await;
    let (this, who) = (server.clone(), caller.clone());
    let (reply, shown) = blocking(move || found.record(&this.store, &who, &live)).await?;
    server.record_shown(&caller, shown)?;
    Ok(Json(reply))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OneIoc {
    ioc: String,
    ioc_type: String,
    before: Option<String>,
    limit: Option<usize>,
}

/// Every search of one IOC, newest first
async fn ioc_history(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    query: Result<Query<OneIoc>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(OneIoc { ioc, ioc_type, before, limit }) = query?;
    let (limit, before) = page_of(limit, before)?;
    let live = server.live();
    let (this, analyst) = (server.clone(), caller.clone());
    let page = blocking(move || {
        this.read_unread()?;
        history::page(&this.store, &history::Wanted { ioc, ioc_type }, before, limit, &analyst)
    })
    .await?;
    caller.learn(page.sources().names()).await;
    let (reply, shown) = page.record(&caller, &live).map_err(broken)?;
    server.record_shown(&caller, shown)?;
    Ok(Json(reply))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NewSearch {
    /// What people call it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Can be empty with templates
    #[serde(default)]
    target: String,
    /// More data and fields, from these
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    templates: Vec<templates::Wanted>,
    iocs: List,
    last: Option<String>,
    from: Option<String>,
    to: Option<String>,
    #[serde(default)]
    search_message: bool,
    #[serde(default)]
    filters: Vec<Filter>,
    /// Which fields hold IPs, domains and hashes, besides lauger's own
    #[serde(default)]
    fields: Rules,
    /// Start it as soon as it is planned, unless there is something to choose first
    #[serde(default)]
    start: bool,
}

/// What the database says about a search, because its results file doesn't
struct Labels {
    name: Option<String>,
    templates: Vec<templates::Used>,
}

impl NewSearch {
    fn range(&self) -> Result<(Time, Time)> {
        let time = |text: &str| -> Result<Time> {
            Time::parse(text).with_context(|| format!("{text:?} is not a time such as 2026-07-01T00:00:00Z"))
        };
        match (&self.last, &self.from) {
            (Some(last), None) => {
                ensure!(self.to.is_none(), "use either \"last\", or \"from\" and \"to\"");
                Ok(last_days(parse_days(last).map_err(anyhow::Error::msg)?, Time::now()))
            }
            (None, Some(from)) => {
                let (from, to) = (time(from)?, self.to.as_deref().map_or(Ok(Time::now()), time)?);
                ensure!(from < to, "\"from\" must be before \"to\"");
                Ok((from, to))
            }
            _ => anyhow::bail!("use either \"last\", or \"from\" and \"to\""),
        }
    }
}

async fn create(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Result<Json<NewSearch>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let Json(new) = body?;
    let repeat = Repeat::new(&headers, &caller.owner, &new)?;
    if let Some(id) = server.made_before(&repeat)? {
        // Whatever became of its templates since
        return Ok((StatusCode::OK, server.show(&id, &caller).await?));
    }
    server.check_new_work()?;
    let (start, end) = new.range().map_err(|error| bad(format!("{error:#}")))?;
    let name = names::clean(new.name.as_deref().unwrap_or_default()).map_err(bad)?;
    let checked = new.iocs.check();
    let rejected = rejected_records(&checked);
    if !rejected.is_empty() {
        let error = format!("{} lines of the IOC list were not understood", rejected.len());
        return Err(Failure(StatusCode::BAD_REQUEST, json!({ "error": error, "rejected": rejected })));
    }
    let iocs = ioc::merge(checked.into_iter().filter_map(|row| row.ioc.ok()));
    if iocs.is_empty() {
        return Err(bad("the IOC list is empty"));
    }
    let asked = search::classes_of(&iocs);
    let (Chosen { target, targets, rules }, templates) =
        templates::for_search(&server.store, &new.templates, &new.target, &new.fields, &asked)?;
    new.filters.iter().try_for_each(Filter::check).map_err(bad)?;
    let scope = Scope {
        target,
        targets,
        start,
        end,
        iocs,
        rules,
        filters: new.filters,
        search_message: new.search_message,
        earlier: None,
        owner: caller.owner.clone(),
    };
    server.make(&caller, scope, Labels { name, templates }, repeat, new.start).await
}

impl Server {
    /// Save a new search and plan it, or show the one that an earlier try made. With
    /// `at_once`, it then goes on by itself, unless there is a tier to choose about or no data.
    async fn make(
        self: &Arc<Self>,
        caller: &Caller,
        scope: Scope,
        labels: Labels,
        repeat: Option<Repeat>,
        at_once: bool,
    ) -> Reply<(StatusCode, Json<Value>)> {
        match self.make_once(caller, scope, labels, repeat, at_once)? {
            (_, Some(record)) => Ok((StatusCode::CREATED, Json(record))),
            (id, None) => Ok((StatusCode::OK, self.show(&id, caller).await?)),
        }
    }

    /// The search that an earlier try of the same request made
    fn made_before(&self, repeat: &Option<Repeat>) -> Reply<Option<String>> {
        let Some(repeat) = repeat else { return Ok(None) };
        Ok(repeat.earlier(&self.store)?.filter(|id| self.path(id).exists()))
    }

    /// Returns the new search, or only its id if it is not new.
    fn make_once(
        self: &Arc<Self>,
        caller: &Caller,
        scope: Scope,
        labels: Labels,
        repeat: Option<Repeat>,
        at_once: bool,
    ) -> Reply<(String, Option<Value>)> {
        // Held until the end, so that two tries at once can't make two
        let mut searches = self.searches();
        if let Some(id) = self.made_before(&repeat)? {
            return Ok((id, None));
        }
        // A plan of a large cluster takes megabytes, and an old one is never used
        for entry in searches.values_mut() {
            entry.ready.take_if(|(planned, _)| planned.elapsed() >= PLAN_LIFETIME);
        }
        let mut time = Time::now();
        let id = loop {
            let id = time.format("%Y%m%dT%H%M%S%3fZ");
            if !searches.contains_key(&id) && !self.path(&id).exists() {
                break id;
            }
            time = time.plus(1);
        };
        if let Some(repeat) = &repeat {
            repeat.save(&self.store, &id)?;
        }
        // From here on, a restart can't make it disappear
        let path = self.path(&id);
        search::create_results(&path, &scope).map_err(|error| {
            failure(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save the search: {error:#}"))
        })?;
        let Labels { name, templates } = labels;
        let entry = Entry { name, templates, ..Entry::new(scope) };
        let mut details = entry.audit_details(&id);
        let Scope { target, start, end, iocs, filters, search_message, earlier, .. } = &entry.scope;
        // The results file has the IOCs and filters
        details["search"]["target"] = json!(target);
        details["search"]["from"] = json!(iso(start.millis()));
        details["search"]["to"] = json!(iso(end.millis()));
        details["search"]["iocs"] = json!(iocs.len());
        details["search"]["filters"] = json!(filters.len());
        details["search"]["search_message"] = json!(search_message);
        if let Some(earlier) = earlier {
            details["search"]["earlier"] = json!(earlier);
        }
        if !entry.templates.is_empty() {
            details["search"]["templates"] = entry.templates.iter().map(|used| json!(used.id)).collect();
        }
        if let Some(name) = &entry.name {
            details["search"]["name"] = json!(name);
        }
        let save_used = |db: &rusqlite::Transaction| {
            names::save(db, &id, entry.name.as_deref())?;
            templates::save_used(db, &id, &caller.owner, &entry.templates)
        };
        // A search that is not in the index would be missing from the list
        let saved = history::save(&self.store, &id, &path)
            .map_err(|error| broken(error.context("could not save the search")))
            .and_then(|()| Ok(self.store.write(save_used)?))
            .and_then(|()| self.record(caller, Action::CreateSearch, details))
            .and_then(|()| {
                let mut details = entry.audit_details(&id);
                details["search"]["excluded_tiers"] = json!([]);
                if at_once { self.record(caller, Action::StartSearch, details) } else { Ok(()) }
            });
        if let Err(refused) = saved {
            let _ = std::fs::remove_file(&path);
            if let Err(error) = history::forget(&self.store, &HashSet::from([id.as_str()])) {
                eprintln!("Could not forget {id}, which was not made: {error:#}");
            }
            if let Err(error) = self.store.write(|db| {
                names::save(db, &id, None)?;
                templates::forget_used(db, &id)
            }) {
                eprintln!("Could not forget the name and templates of {id}, which was not made: {error}");
            }
            return Err(refused);
        }
        let entry = searches.entry(id.clone()).or_insert(entry);
        self.run(caller, &id, entry, at_once.then(Choices::new));
        self.begin_waiting(&mut searches);
        let record = self.find(&mut searches, &id)?.record(&id, caller);
        Ok((id, Some(record)))
    }

    async fn show(&self, id: &str, caller: &Caller) -> Reply<Json<Value>> {
        self.learn(id, caller).await?;
        let mut searches = self.searches();
        let entry = self.find(&mut searches, id)?;
        let mut record = entry.record(id, caller);
        let limits = self.team_limits.lock().unwrap_or_else(PoisonError::into_inner);
        record["frozen_hours"] = json!(limits.frozen_hours);
        record["reminder"] = reminders::of(self, caller, id).map_err(broken)?;
        if entry.state == State::Ready {
            // The last chance to notice, because the search can be very heavy
            let list = common_values::List::load(&self.store)?;
            let common = entry.scope.iocs.iter().map(|ioc| (ioc, list.found_by(ioc)));
            let common = common.filter(|(_, found)| !found.is_null());
            record["common"] = common.map(|(ioc, found)| json!({ "ioc": ioc.value, "common": found })).collect();
        }
        if !record["report"]["results"].is_null() {
            record["kibana"] = json!(kibana::setting(self)?.is_some());
            self.record(caller, Action::OpenResults, entry.audit_details(id))?;
            record["expiry"] = expiry::of_search(self, id).map_err(broken)?;
        }
        Ok(Json(record))
    }
}

/// Search for the same again, up to now, without the data that has not changed since. Whoever
/// can read the results of someone else's search can carry on with it like this. The new
/// search is theirs, and runs with their access.
///
/// It needs no body, but some scripts send one. If it wasn't read, the connection could
/// close, and the script's next request would fail.
async fn again(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
    _: Bytes,
) -> Reply<(StatusCode, Json<Value>)> {
    let repeat = Repeat::new(&headers, &caller.owner, &("again", &id))?;
    let find = || {
        let mut searches = server.searches();
        let entry = server.find(&mut searches, &id)?;
        if !matches!(entry.state, State::Stopped | State::Partial | State::Complete | State::Failed) {
            return Err(failure(StatusCode::CONFLICT, format!("the search is {}", entry.state.name())));
        }
        // It runs with the access of whoever asks, so it can't stay under an old name
        let scope = Scope { owner: caller.owner.clone(), ..entry.scope.follow(&id, Time::now()) };
        let labels = Labels { name: entry.name.clone(), templates: entry.templates.clone() };
        Ok((scope, labels, caller.trusts(&entry.scope.owner)))
    };
    server.open_search(&id).await?;
    let (scope, labels, trusted) = find()?;
    if !trusted {
        // Its results go into the new search
        server.check_access(&id, &caller, Action::TakeOver).await?;
    }
    let (status, made) = server.make(&caller, scope, labels, repeat, false).await?;
    if let Some(new) = made["id"].as_str() {
        reminders::carried_on(&server, &caller, &id, new);
    }
    Ok((status, made))
}

pub fn page_size(limit: Option<usize>) -> Reply<usize> {
    let limit = limit.unwrap_or(50);
    if (1..=200).contains(&limit) { Ok(limit) } else { Err(bad("\"limit\" must be between 1 and 200")) }
}

/// Read the `limit` and `before` of a page of searches.
fn page_of(limit: Option<usize>, before: Option<String>) -> Reply<(usize, Option<history::Before>)> {
    let limit = page_size(limit)?;
    let wrong = || bad("\"before\" must be the \"next\" of another page");
    Ok((limit, before.map(|text| history::parse_before(&text).ok_or_else(wrong)).transpose()?))
}

async fn list(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    asked: Result<Query<columns::Asked>, QueryRejection>,
) -> Reply<Json<Value>> {
    let listing = asked?.0.listing(&server, &analyst)?;
    let (shown, next) = server.summaries(listing, &analyst).await?;
    let searches = server.searches();
    // The page may not hold all of these
    let states = searches.values().filter(|entry| analyst.owns(&entry.scope.owner)).map(|entry| entry.state);
    let active: Vec<State> = states.filter(|state| state.is_active()).collect();
    let waiting = active.iter().filter(|state| **state == State::Waiting).count();
    Ok(Json(json!({
        "searches": shown, "next": next,
        "yours": { "active": active.len(), "waiting": waiting }
    })))
}

async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
) -> Reply<Json<Value>> {
    server.show(&id, &caller).await
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    Search,
    Exclude,
}

/// What to do with each tier
pub type Choices = BTreeMap<String, Choice>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    #[serde(default)]
    tiers: Choices,
}

async fn start(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    body: Result<Json<Start>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let choices = body?.0.tiers;
    server.check_new_work()?;
    if let Some(tier) = choices.keys().find(|tier| !["hot", "warm", "cold", "frozen"].contains(&tier.as_str())) {
        return Err(bad(format!("{tier:?} is not a tier: use hot, warm, cold or frozen")));
    }
    server.learn(&id, &caller).await?;
    let mut searches = server.searches();
    let entry = server.find_own(&mut searches, &id, &caller, Action::StartSearch)?;
    if entry.state.is_active() || entry.state == State::Complete {
        return Err(failure(StatusCode::CONFLICT, format!("the search is {}", entry.state.name())));
    }
    if entry.is_outdated() {
        return Err(failure(StatusCode::CONFLICT, search::OUTDATED));
    }
    let needed = entry.plan["needs_choice"].as_array().map_or(&[][..], |tiers| tiers);
    if let Some(tier) = needed.iter().filter_map(Value::as_str).find(|tier| !choices.contains_key(*tier)) {
        return Err(failure(StatusCode::CONFLICT, format!("choose to search or exclude the {tier} tier")));
    }
    let mut details = entry.audit_details(&id);
    let excluded = choices.iter().filter(|(_, choice)| **choice == Choice::Exclude);
    details["search"]["excluded_tiers"] = json!(excluded.map(|(tier, _)| tier).collect::<Vec<_>>());
    server.record(&caller, Action::StartSearch, details)?;
    if entry.stopped_by.take().is_some() {
        admin::save(&server.store, &id, admin::Kind::Stopped, None).map_err(broken)?;
    }
    server.run(&caller, &id, entry, Some(choices));
    server.begin_waiting(&mut searches);
    Ok((StatusCode::ACCEPTED, Json(server.find(&mut searches, &id)?.record(&id, &caller))))
}

async fn stop(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    _: Bytes, // as in `again`
) -> Reply<(StatusCode, Json<Value>)> {
    server.open_search(&id).await?;
    {
        let mut searches = server.searches();
        let entry = server.find_own(&mut searches, &id, &caller, Action::StopSearch)?;
        entry.check_active()?;
        // Never keep a heavy search running just because the disk is full
        server.audit.try_write(&caller.who, Action::StopSearch, Outcome::Success, entry.audit_details(&id));
        entry.stop();
    }
    // Only now, because Elasticsearch may be slow to answer
    server.learn(&id, &caller).await?;
    Ok((StatusCode::ACCEPTED, Json(server.find(&mut server.searches(), &id)?.record(&id, &caller))))
}

// Saved events

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    ioc: Option<String>,
    filters: Option<String>,
    #[serde(default)]
    after: u64,
    limit: Option<usize>,
}

/// Which saved events to show. All of them, if nothing is set
#[derive(Default)]
pub struct Wanted {
    ioc: Option<String>,
    filters: Vec<Filter>,
}

impl Wanted {
    /// The filters are the same JSON as in a new search.
    fn new(ioc: Option<String>, filters: Option<String>) -> Reply<Self> {
        let filters: Vec<Filter> = match filters {
            Some(text) => serde_json::from_str(&text).map_err(|error| bad(format!("bad filters: {error}")))?,
            None => Vec::new(),
        };
        filters.iter().try_for_each(Filter::check).map_err(bad)?;
        Ok(Self { ioc, filters })
    }

    fn accepts(&self, record: &Value) -> bool {
        self.ioc.as_ref().is_none_or(|ioc| record["ioc"] == *ioc)
            && self.filters.iter().all(|filter| filter.accepts(&record["event"]))
    }
}

/// The results file, or None if the search has not searched anything yet
pub async fn find_file(server: &Server, id: &str, caller: &Caller, action: Action) -> Reply<Option<PathBuf>> {
    server.check_access(id, caller, action).await?;
    let path = server.path(id);
    Ok(path.exists().then_some(path))
}

async fn events(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    page: Result<Query<Page>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(page) = page?;
    let limit = page.limit.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(bad("\"limit\" must be between 1 and 1000"));
    }
    let wanted = Wanted::new(page.ioc, page.filters)?;
    let Some(path) = find_file(&server, &id, &caller, Action::OpenEvents).await? else {
        return Ok(Json(json!({ "events": [], "next": null, "events_removed": 0 })));
    };
    let removed = server.find(&mut server.searches(), &id)?.events_removed(wanted.ioc.as_deref());
    let read = move || {
        let mut events = Vec::new();
        let next = read_events(&path, page.after, &wanted, |mut record| {
            if events.len() == limit {
                return false;
            }
            if let Some(record) = record.as_object_mut() {
                record.remove("type");
            }
            events.push(record);
            true
        })?;
        Ok::<_, anyhow::Error>(json!({ "events": events, "next": next, "events_removed": removed }))
    };
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(page)) => Ok(Json(page)),
        Ok(Err(error)) => Err(bad(format!("could not read events from there: {error:#}"))),
        Err(error) => Err(failure(StatusCode::INTERNAL_SERVER_ERROR, error)),
    }
}

/// Give each saved event from a position in the file onwards to `take`, until
/// it returns false. Returns the position of the event it refused, if any.
pub fn read_events(
    path: &Path,
    from: u64,
    wanted: &Wanted,
    mut take: impl FnMut(Value) -> bool,
) -> Result<Option<u64>> {
    let mut file = File::open(path)?;
    if from > 0 {
        // Without this, a list that goes on after events expired could end too early
        let mut before = [0];
        ensure!(from < file.metadata()?.len(), "some events were removed meanwhile, so open them again");
        file.seek(SeekFrom::Start(from - 1))?;
        file.read_exact(&mut before)?;
        ensure!(before == *b"\n", "not the start of a record: if events were removed meanwhile, open them again");
    }
    let mut file = BufReader::new(file);
    let mut position = from;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = file.read_until(b'\n', &mut line)? as u64;
        if !line.ends_with(b"\n") {
            return Ok(None); // the end, or a line that is still being written
        }
        // Records are written with their keys in order, so "type" comes last.
        // Checking that first saves reading the other records.
        if line.ends_with(b"\"type\":\"event\"}\n") {
            let record: Value = serde_json::from_slice(&line).context("not the start of a record")?;
            if wanted.accepts(&record) && !take(record) {
                return Ok(Some(position));
            }
        }
        position += read;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Only {
    ioc: Option<String>,
    filters: Option<String>,
}

/// Saved events over time, in at most this many steps
const STEPS: i64 = 60;

async fn timeline(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    only: Result<Query<Only>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(only) = only?;
    let wanted = Wanted::new(only.ioc, only.filters)?;
    let path = find_file(&server, &id, &caller, Action::OpenEvents).await?;
    let (from, to, removed) = {
        let mut searches = server.searches();
        let entry = server.find(&mut searches, &id)?;
        let removed = entry.events_removed(wanted.ioc.as_deref());
        (entry.scope.start.millis(), entry.scope.end.millis(), removed)
    };
    let step = step(to - from);
    let first = from.div_euclid(step);
    let read = move || {
        let mut counts = vec![0_u64; ((to - 1).div_euclid(step) - first + 1).max(1) as usize];
        let (mut events, mut unplaced) = (0_u64, 0_u64);
        if let Some(path) = path {
            read_events(&path, 0, &wanted, |record| {
                events += 1;
                let time = event_time(&record["event"]["@timestamp"]);
                let place = time.and_then(|time| usize::try_from(time.div_euclid(step) - first).ok());
                match place.and_then(|place| counts.get_mut(place)) {
                    Some(count) => *count += 1,
                    None => unplaced += 1,
                }
                true
            })?;
        }
        Ok::<_, anyhow::Error>(json!({
            "from": iso(first * step), "step_ms": step, "counts": counts, "events": events, "unplaced": unplaced,
            "events_removed": removed
        }))
    };
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(timeline)) => Ok(Json(timeline)),
        Ok(Err(error)) => Err(failure(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))),
        Err(error) => Err(failure(StatusCode::INTERNAL_SERVER_ERROR, error)),
    }
}

/// A round length of time that cuts a range into few enough steps
pub fn step(length: i64) -> i64 {
    const MINUTE: i64 = 60_000;
    let round = [1, 5, 15, 60, 180, 720, 1_440].map(|minutes| minutes * MINUTE);
    let day = 1_440 * MINUTE;
    round.into_iter().find(|step| length / step <= STEPS).unwrap_or_else(|| (length / STEPS / day + 1) * day)
}

/// Some sources log a date, others milliseconds since 1970
pub fn event_time(value: &Value) -> Option<i64> {
    let millis = value.as_i64().or_else(|| value.as_str()?.parse().ok());
    millis.or_else(|| Some(Time::parse(value.as_str()?).ok()?.millis()))
}

/// The search as one Elasticsearch request
async fn whole_query(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    UrlPath(id): UrlPath<String>,
) -> Reply<Json<Value>> {
    server.learn(&id, &analyst).await?;
    let mut searches = server.searches();
    let entry = server.find(&mut searches, &id)?;
    let scope = &entry.scope;
    // The fields found are part of the data, like the results
    let survey = if entry.can_read(&analyst) { entry.survey() } else { Value::Null };
    Ok(Json(json!({ "request": format!("GET {}/_search", scope.target), "body": search::whole_query(scope, &survey) })))
}

async fn events_csv(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
    only: Result<Query<Only>, QueryRejection>,
) -> Reply<Response> {
    let Query(only) = only?;
    let wanted = Wanted::new(only.ioc, only.filters)?;
    let path = find_file(&server, &id, &caller, Action::ExportEvents).await?;
    let (comments, removed): (HashMap<String, String>, Vec<Value>) = {
        let mut searches = server.searches();
        let entry = server.find(&mut searches, &id)?;
        let comments = entry.scope.iocs.iter().map(|ioc| (ioc.value.clone(), ioc.comment.clone())).collect();
        (comments, entry.removed_lines(wanted.ioc.as_deref()))
    };
    Ok(download(&format!("{}.csv", server.file_name(&id)?), "text/csv; charset=utf-8", move |send| {
        let mut text = String::from("timestamp,ioc,ioc_type,comment,matched_fields,index,id,event\r\n");
        // An empty file would look as if nothing had matched
        removed.iter().for_each(|line| text.push_str(&csv_line(line)));
        let mut open = true;
        if let Some(path) = path {
            read_events(&path, 0, &wanted, |mut record| {
                record["comment"] = json!(record["ioc"].as_str().and_then(|ioc| comments.get(ioc)));
                let fields = record["fields"].as_array().into_iter().flatten().filter_map(Value::as_str);
                record["fields"] = json!(fields.collect::<Vec<_>>().join(" "));
                text.push_str(&csv_line(&record));
                if text.len() >= CHUNK {
                    open = send(std::mem::take(&mut text).into_bytes());
                }
                open
            })?;
        }
        send(text.into_bytes());
        Ok(())
    }))
}

fn csv_line(record: &Value) -> String {
    let event = &record["event"];
    // Some sources send "@timestamp" as one key and others as a number
    let columns = ["ioc", "ioc_type", "comment", "fields", "index", "id", "event"].map(|column| &record[column]);
    let cells: Vec<String> = std::iter::once(&event["@timestamp"]).chain(columns).map(csv_cell).collect();
    format!("{}\r\n", cells.join(","))
}

pub fn csv_cell(value: &Value) -> String {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => without_formulas(text, |c| format!("'{c}")),
        // In JSON there is a way to write these that means the same
        Value::Array(_) | Value::Object(_) => {
            without_formulas(&value.to_string(), |c| format!("\\u{:04x}", u32::from(c)))
        }
        value => value.to_string(),
    };
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// Events can hold an attacker's text, and spreadsheets run cells that start with one of
/// these characters as formulas. In many countries they also start a new cell at
/// every semicolon. `escape` writes such a character so that it is only text.
fn without_formulas(text: &str, escape: impl Fn(char) -> String) -> String {
    let mut safe = String::with_capacity(text.len());
    let mut cell_starts = true;
    for c in text.chars() {
        if cell_starts && "=+-@＝＋－＠".contains(c) {
            safe += &escape(c);
        } else {
            safe.push(c);
        }
        cell_starts = ";\t\r\n".contains(c) || (cell_starts && " \"".contains(c));
    }
    safe
}

async fn results_file(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<String>,
) -> Reply<Response> {
    let path = find_file(&server, &id, &caller, Action::ExportFile)
        .await?
        .ok_or_else(|| failure(StatusCode::CONFLICT, "the search has not searched anything yet"))?;
    Ok(download(&format!("{}.ndjson", server.file_name(&id)?), "application/x-ndjson", move |send| {
        let mut file = File::open(path)?;
        loop {
            let mut chunk = vec![0; CHUNK];
            let read = file.read(&mut chunk)?;
            chunk.truncate(read);
            if read == 0 || !send(chunk) {
                return Ok(());
            }
        }
    }))
}

/// Send a file while it is being made, so it never has to fit in memory.
/// `make` gets a function that sends some bytes, and returns false once the
/// analyst has gone. If `make` fails, the download breaks off with an error.
fn download<F>(name: &str, kind: &'static str, make: F) -> Response
where
    F: FnOnce(&dyn Fn(Vec<u8>) -> bool) -> Result<()> + Send + 'static,
{
    let (sender, receiver) = mpsc::channel::<Result<Vec<u8>, std::io::Error>>(4);
    tokio::task::spawn_blocking(move || {
        if let Err(error) = make(&|bytes| sender.blocking_send(Ok(bytes)).is_ok()) {
            eprintln!("Download failed: {error:#}");
            let _ = sender.blocking_send(Err(std::io::Error::other("download failed")));
        }
    });
    let chunks =
        stream::unfold(receiver, |mut receiver| async move { receiver.recv().await.map(|chunk| (chunk, receiver)) });
    let headers = [
        (header::CONTENT_TYPE, kind.to_string()),
        (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
    ];
    (headers, Body::from_stream(chunks)).into_response()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::fake::{fake, fake_with_auth};
    use crate::store::TestDir;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const HOUR: i64 = 3_600_000;

    /// Two indices, "day" on hot and "partial-old" on frozen. Each has one
    /// event, matching the first IOC.
    fn answer(path: &str, body: &Value) -> Value {
        let settings = json!({ "settings": { "index.number_of_shards": "1" } });
        let all = ["day", "partial-old"];
        let names: Vec<&str> = path[1..].split('/').next().unwrap().split(',').filter(|n| all.contains(n)).collect();
        if path.contains("_settings") {
            return json!({ "day": settings, "partial-old": settings });
        }
        if path.contains("_field_caps") {
            return json!({ "indices": names, "fields": { "source.ip": { "ip": { "searchable": true } } } });
        }
        if path.contains("_msearch") {
            let time = json!({ "value": HOUR });
            let reply = json!({
                "status": 200, "timed_out": false, "_shards": { "total": 1, "successful": 1, "failed": 0 },
                "hits": { "total": { "value": 1 } }, "aggregations": { "first": time, "last": time }
            });
            return json!({ "responses": vec![reply; body.as_array().unwrap().len() / 2] });
        }
        if path.contains("_search_shards") {
            let shards: Vec<Value> =
                names.iter().map(|name| json!([{ "primary": true, "index": name, "node": name }])).collect();
            let nodes = json!({
                "day": { "roles": ["data_hot"] }, "partial-old": { "roles": ["data_frozen"] }
            });
            return json!({ "nodes": nodes, "shards": shards });
        }
        if path.contains("_stats") {
            let size =
                json!({ "primaries": { "store": { "total_data_set_size_in_bytes": 10 }, "docs": { "count": 1 } } });
            let indices: Value = names.iter().map(|name| (name.to_string(), size.clone())).collect();
            return json!({ "_shards": { "failed": 0 }, "indices": indices });
        }
        if path.contains("_privileges") {
            return json!({ "indices": [{ "names": ["*"], "privileges": ["read"] }] });
        }
        // The search for events without a date finds nothing
        let undated = !body["query"]["bool"]["must_not"].is_null();
        let count = if undated { 0 } else { names.len() };
        let time = json!({ "value": HOUR });
        let hit = json!({ "_index": names[0], "_id": "1", "matched_queries": ["source.ip"], "_source": { "@timestamp": "t", "note": "say \"hi\"" } });
        json!({
            "timed_out": false,
            "_shards": { "total": 1, "successful": 1, "failed": 0 },
            "hits": { "total": { "value": count }, "hits": [hit] },
            "aggregations": {
                "iocs": { "buckets": {
                    "0": { "doc_count": 1, "first": time, "last": time }, "1": { "doc_count": 0 }
                }}
            }
        })
    }

    pub struct Test {
        pub url: String,
        pub dir: PathBuf,
        pub client: reqwest::Client,
    }

    impl Drop for Test {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn listen(elastic: Elastic, dir: &Path) -> String {
        listen_with(Access::local(elastic), dir).await
    }

    async fn listen_with(access: Access, dir: &Path) -> String {
        let limits = Limits { parallel: 4, frozen: 4, timeout: 60 };
        let server = Server::open(dir.to_path_buf(), limits, vec!["frozen".into()]).unwrap();
        serve(Arc::new(server.with_admins(access.admin_queue()).unwrap().with_shared(&access).unwrap()), access).await
    }

    async fn serve(server: impl Into<Arc<Server>>, access: Access) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api", listener.local_addr().unwrap());
        let app = router(server.into(), Arc::new(access)).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    impl Test {
        pub async fn new(name: &str, elastic: Elastic) -> Self {
            let dir = std::env::temp_dir().join(format!("lauger-test-{}-{name}", std::process::id()));
            Self { url: listen(elastic, &dir).await, dir, client: reqwest::Client::new() }
        }

        /// Another server that carries on from the same files, as after a crash. It
        /// gets a copy, because only one server can use a folder.
        pub async fn restarted(&self, access: Access) -> Self {
            self.restarted_without(access, &[]).await
        }

        /// The same after some of the files were lost
        async fn restarted_without(&self, access: Access, lost: &[&str]) -> Self {
            static COPIES: AtomicUsize = AtomicUsize::new(0);
            let name = format!("{}-{}", self.dir.display(), COPIES.fetch_add(1, Ordering::Relaxed));
            let dir = PathBuf::from(name);
            let _ = std::fs::remove_dir_all(&dir); // left by an earlier run
            std::fs::create_dir(&dir).unwrap();
            for file in std::fs::read_dir(&self.dir).unwrap() {
                let file = file.unwrap();
                // The audit log starts again
                if file.path().is_dir() || lost.iter().any(|name| file.file_name() == *name) {
                    continue;
                }
                std::fs::copy(file.path(), dir.join(file.file_name())).unwrap();
            }
            Self { url: listen_with(access, &dir).await, dir, client: self.client.clone() }
        }

        pub async fn get(&self, path: &str) -> Value {
            self.client.get(format!("{}/{path}", self.url)).send().await.unwrap().json().await.unwrap()
        }

        pub async fn text(&self, path: &str) -> String {
            self.client.get(format!("{}/{path}", self.url)).send().await.unwrap().text().await.unwrap()
        }

        pub async fn post(&self, path: &str, body: Value) -> (u16, Value) {
            let reply = self.client.post(format!("{}/{path}", self.url)).json(&body).send().await.unwrap();
            (reply.status().as_u16(), reply.json().await.unwrap())
        }

        pub async fn create(&self) -> String {
            let body =
                json!({ "target": "logs", "iocs": "198.51.100.1\n198.51.100.2", "from": "1970-01-01T00:00:00Z" });
            let (status, search) = self.post("searches", body).await;
            assert_eq!(status, 201, "{search}");
            format!("searches/{}", search["id"].as_str().unwrap())
        }

        /// Wait for a search to get to a state.
        pub async fn wait(&self, search: &str, state: &str) -> Value {
            for _ in 0..500 {
                let record = self.get(search).await;
                if record["state"] == state {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("never {state}: {}", self.get(search).await);
        }
    }

    #[tokio::test]
    async fn frozen_waits_for_a_choice_and_can_be_added_later() {
        let test = Test::new("frozen", fake(|path, body| (200, answer(path, body))).await).await;
        let search = test.create().await;
        let planned = test.wait(&search, "ready").await;
        assert_eq!(planned["plan"]["needs_choice"], json!(["frozen"]));
        assert_eq!(planned["plan"]["total"]["indices"], 2);
        assert_eq!(planned["report"], Value::Null);
        assert_eq!(test.post(&format!("{search}/start"), json!({})).await.0, 409);
        assert_eq!(test.post(&format!("{search}/start"), json!({ "tiers": { "icy": "search" } })).await.0, 400);

        test.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "exclude" } })).await;
        let report = test.wait(&search, "partial").await["report"].clone();
        assert_eq!(report["results"][0]["result"], "match");
        assert_eq!(report["results"][0]["events_minimum"], true);
        assert_eq!(report["results"][1]["result"], "partial");
        assert_eq!(report["not_searched"][0]["reason"], "excluded");
        assert_eq!(
            report["tiers"],
            json!([
                { "tier": "frozen", "indices": 1, "searched": 0, "partial": 0, "excluded": 1 },
                { "tier": "hot", "indices": 1, "searched": 1, "partial": 0, "excluded": 0 }
            ])
        );

        test.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = test.wait(&search, "complete").await;
        assert_eq!(done["report"]["results"][0]["events"], 2);
        assert_eq!(done["report"]["results"][1]["result"], "no match");
        assert_eq!(done["report"]["progress"], json!({ "done": 2, "total": 2 }));
        assert_eq!(test.post(&format!("{search}/start"), json!({})).await.0, 409);

        // Another server reads the same report back from the folder
        let again = test.restarted(Access::local(fake(|_, _| (500, Value::Null)).await)).await.get(&search).await;
        assert_eq!((&again["state"], &again["report"]), (&done["state"], &done["report"]));
    }

    #[tokio::test]
    async fn a_new_search_can_start_by_itself() {
        let test = Test::with_sign_in("at-once", elastic_with_users(Arc::default()).await).await;
        let bob = test.browser("bob").await;
        let create = async |target: &str, start: bool| {
            let body =
                json!({ "target": target, "iocs": "198.51.100.1", "from": "1970-01-01T00:00:00Z", "start": start });
            let (status, search) = bob.post("searches", body).await;
            assert_eq!(status, 201, "{search}");
            format!("searches/{}", search["id"].as_str().unwrap())
        };
        let mut seen = test.audited().len();
        // Frozen data always needs a choice first
        let search = create("logs", true).await;
        assert_eq!(test.new_actions(&mut seen), ["bob create-search success", "bob start-search success"]);
        let asked = bob.wait(&search, "ready").await;
        assert_eq!(asked["plan"]["needs_choice"], json!(["frozen"]));
        assert!(asked["message"].as_str().unwrap().contains("choose to search or exclude it"), "{asked}");
        assert_eq!(asked["report"], Value::Null, "nothing may be searched yet");
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        bob.wait(&search, "complete").await;
    }

    /// If no tier needs a choice, nothing is left to ask, and without any data there is nothing to say.
    #[tokio::test]
    async fn a_search_that_starts_by_itself_says_nothing_about_no_data() {
        for (events, state) in [(1, "complete"), (0, "ready")] {
            let elastic = fake(move |path, body| {
                let mut reply = answer(path, body);
                if path.contains("_msearch") {
                    for part in reply["responses"].as_array_mut().unwrap() {
                        part["hits"]["total"]["value"] = json!(events);
                    }
                }
                (200, reply)
            })
            .await;
            let dir = std::env::temp_dir().join(format!("lauger-test-{}-at-once-{state}", std::process::id()));
            let server = Server::open(dir.clone(), Limits { parallel: 4, frozen: 4, timeout: 60 }, Vec::new()).unwrap();
            let url = serve(server, Access::local(elastic)).await;
            let test = Test { url, dir, client: reqwest::Client::new() };
            let body =
                json!({ "target": "logs", "iocs": "198.51.100.2", "from": "1970-01-01T00:00:00Z", "start": true });
            let search = format!("searches/{}", test.post("searches", body).await.1["id"].as_str().unwrap());
            let record = test.wait(&search, state).await;
            assert_eq!(record["report"].is_null(), state == "ready", "{record}");
        }
    }

    #[tokio::test]
    async fn admins_put_links_in_the_menu_of_everyone() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let test = Test::with_server("team_links", with_admins(elastic), |_| ()).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await); // eve is an admin
        let link = |name: &str, address: &str| json!({ "name": name, "address": address });
        assert_eq!(bob.get("team-links").await, json!({ "links": [] }));
        assert_eq!(eve.post("admin/team-links", link("Kibana", "javascript:alert(1)")).await.0, 400);
        for (name, address) in [("Kibana", "https://old.example"), ("Wiki", "https://wiki.example/lauger")] {
            assert_eq!(eve.post("admin/team-links", link(name, address)).await.0, 200);
        }
        // Changing one leaves it in its place
        assert_eq!(eve.post("admin/team-links", link("Kibana", "https://kibana.example/")).await.0, 200);
        let expected = [link("Kibana", "https://kibana.example/"), link("Wiki", "https://wiki.example/lauger")];
        assert_eq!(bob.get("team-links").await, json!({ "links": expected }));
        assert_eq!(eve.get("admin").await["team_links"][0]["by"], "eve");
        for status in [200, 404] {
            assert_eq!(eve.post("admin/team-links/remove", json!({ "name": "Kibana" })).await.0, status);
        }
        assert_eq!(bob.get("team-links").await, json!({ "links": expected[1..] }));
        for n in 2..=20 {
            let more = eve.post("admin/team-links", link(&format!("Link {n}"), "https://a.example")).await;
            assert_eq!(more.0, 200);
        }
        assert_eq!(eve.post("admin/team-links", link("Too many", "https://a.example")).await.0, 400);
        assert_eq!(eve.post("admin/team-links", link("Wiki", "https://b.example")).await.0, 200);
    }

    #[tokio::test]
    async fn a_match_opens_in_kibana_for_who_can_read_it() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let test = Test::with_server("kibana", with_admins(elastic), |_| ()).await;
        let (ann, eve) = (test.browser("ann").await, test.browser("eve").await); // eve is an admin
        let search = ann.create().await;
        ann.wait(&search, "ready").await;
        ann.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        assert_eq!(ann.wait(&search, "complete").await["kibana"], false);
        let link = |ioc: &str| format!("{search}/kibana?ioc={ioc}&ioc_type=ip");
        assert_eq!(ann.status(&link("198.51.100.1")).await, 404, "no address yet");

        let set = |address: Value| json!({ "address": address });
        assert_eq!(eve.post("admin/kibana", set(json!("javascript:alert(1)"))).await.0, 400);
        assert_eq!(ann.post("admin/kibana", set(json!("https://evil.example"))).await.0, 403);
        let copied = "https://kibana.example/s/soc/app/discover#/?_a=()";
        assert_eq!(eve.post("admin/kibana", set(json!(copied))).await.0, 200);
        assert_eq!(eve.get("admin").await["kibana"]["address"], "https://kibana.example/s/soc");
        assert_eq!(ann.get(&search).await["kibana"], true);
        let address = ann.get(&link("198.51.100.1")).await["address"].as_str().unwrap().to_string();
        assert!(address.starts_with("https://kibana.example/s/soc/app/r?l=DISCOVER_APP_LOCATOR&v="), "{address}");
        assert_eq!(ann.status(&link("192.0.2.200")).await, 404, "not in this search");
        let around = |field: &str, time: &str| format!("{search}/kibana/around?field={field}&value=pc-1&time={time}");
        assert_eq!(ann.status(&around("host.name", "2026-07-01T00:00:00Z")).await, 200);
        assert_eq!(ann.status(&around("message", "2026-07-01T00:00:00Z")).await, 400);
        assert_eq!(ann.status(&around("host.name", "yesterday")).await, 400);
        assert_eq!(eve.status(&around("host.name", "2026-07-01T00:00:00Z")).await, 403);
        // She sees neither the frozen data nor what was found in it
        assert_eq!(eve.status(&link("198.51.100.1")).await, 403);

        assert_eq!(eve.post("admin/kibana", set(Value::Null)).await.0, 200);
        assert_eq!(eve.get("admin").await["kibana"], Value::Null);
        assert_eq!(ann.get(&search).await["kibana"], false);
    }

    #[tokio::test]
    async fn common_values_only_warn() {
        let test = Test::with_sign_in("common", elastic_with_users(Arc::default()).await).await;
        let (ann, eve) = (test.browser("ann").await, test.browser("eve").await);
        let list = json!({ "iocs": "198.51.100.1\n8.8.8.8\nhost.corp.example\n10.0.0.0/8" });
        let warned = async || -> Vec<Value> {
            let (_, reply) = ann.post("iocs", list.clone()).await;
            assert_eq!((&reply["iocs"].as_array().unwrap().len(), &reply["rejected"]), (&4, &json!([])));
            reply["lines"].as_array().unwrap().iter().map(|line| line["common"]["what"].clone()).collect()
        };
        assert_eq!(warned().await, [json!(null), json!("Google public DNS"), json!(null), json!("Private addresses")]);

        // Admins keep the list
        assert_eq!(eve.post("admin/common-values", json!({ "value": "nonsense", "what": "x" })).await.0, 400);
        assert_eq!(eve.post("admin/common-values", json!({ "value": "10.0.0.1", "what": "" })).await.0, 400);
        for what in ["us", "Our own domain"] {
            let (status, saved) =
                eve.post("admin/common-values", json!({ "value": "*.Corp.example", "what": what })).await;
            assert_eq!((status, &saved["value"], &saved["by"]), (200, &json!("*.corp.example"), &json!("eve")));
        }
        assert_eq!(eve.get("admin").await["common_values"][0]["what"], "Our own domain");
        assert_eq!(eve.post("admin/common-values/remove", json!({ "value": "8.8.8.8" })).await.0, 200);
        assert_eq!(eve.post("admin/common-values/remove", json!({ "value": "8.8.8.8" })).await.0, 404);
        assert_eq!(warned().await, [json!(null), json!(null), json!("Our own domain"), json!("Private addresses")]);

        // The IOC is searched and reported like any other
        assert_eq!(eve.post("admin/common-values", json!({ "value": "198.51.100.1", "what": "A test" })).await.0, 200);
        let search = ann.create().await;
        let planned = ann.wait(&search, "ready").await;
        let expected = json!({ "ioc": "198.51.100.1", "common": { "value": "198.51.100.1", "what": "A test" } });
        assert_eq!(planned["common"], json!([expected]));
        ann.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = ann.wait(&search, "complete").await;
        assert_eq!((&done["report"]["results"][0]["result"], &done["common"]), (&json!("match"), &Value::Null));
    }

    #[tokio::test]
    async fn events_come_in_pages_and_as_csv() {
        let test = Test::new("events", fake(|path, body| (200, answer(path, body))).await).await;
        let search = test.create().await;
        test.wait(&search, "ready").await;
        assert_eq!(
            test.get(&format!("{search}/events")).await,
            json!({ "events": [], "next": null, "events_removed": 0 })
        );
        test.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        test.wait(&search, "complete").await;

        let first = test.get(&format!("{search}/events?limit=1")).await;
        assert_eq!(first["events"].as_array().unwrap().len(), 1);
        let second = test.get(&format!("{search}/events?limit=1&after={}", first["next"])).await;
        assert_ne!(first["events"], second["events"]);
        assert_eq!(second["next"], Value::Null);
        let other = test.get(&format!("{search}/events?ioc=198.51.100.2")).await;
        assert_eq!(other["events"], json!([]));

        // [{"field":"note","operator":"is","values":["x"]}], as part of a URL
        let filters = "%5B%7B%22field%22:%22note%22,%22operator%22:%22is%22,%22values%22:%5B%22x%22%5D%7D%5D";
        assert_eq!(test.get(&format!("{search}/events?filters={filters}")).await["events"], json!([]));
        let timeline = test.get(&format!("{search}/timeline")).await;
        assert_eq!((&timeline["events"], &timeline["unplaced"]), (&json!(2), &json!(2)));
        assert_eq!(test.get(&format!("{search}/query")).await["body"]["size"], 100);
        let csv = test.text(&format!("{search}/events.csv")).await;
        assert_eq!(csv.lines().count(), 3);
        assert!(
            csv.contains(
                r#""t","198.51.100.1","ip","","source.ip","day","1","{""@timestamp"":""t"",""note"":""say \""hi\""""}""#
            ),
            "{csv}"
        );
        let file = test.text(&format!("{search}/file")).await;
        assert!(file.lines().last().unwrap().contains("\"type\":\"report\""));
    }

    /// A search of the frozen index never finishes while `stuck` is set.
    async fn elastic_that_sticks(stuck: Arc<AtomicBool>) -> Elastic {
        let elastic = fake(move |path, body| {
            if path == "/partial-old/_search" && stuck.load(Ordering::Relaxed) {
                return (429, Value::Null);
            }
            (200, answer(path, body))
        })
        .await;
        Elastic { first_wait: Duration::from_secs(60), ..elastic }
    }

    /// Start a search, and wait until only the stuck index is left.
    async fn start_and_stick(test: &Test) -> String {
        let search = test.create().await;
        test.wait(&search, "ready").await;
        test.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        while test.get(&search).await["report"]["progress"]["done"] != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        search
    }

    #[tokio::test]
    async fn searches_cut_off_by_a_crash_can_all_be_carried_on_with() {
        let stuck = Arc::new(AtomicBool::new(true));
        let test = Test::new("crash", elastic_that_sticks(stuck.clone()).await).await;
        // One that its owner stopped is not offered again
        let stopped = start_and_stick(&test).await;
        test.post(&format!("{stopped}/stop"), json!({})).await;
        test.wait(&stopped, "stopped").await;
        let cut = start_and_stick(&test).await;

        // As after a crash: the files of a server whose search was still running
        let again = test.restarted(Access::local(elastic_that_sticks(Arc::default()).await)).await;
        let listed = again.get("interrupted").await["searches"].clone();
        assert_eq!(
            listed,
            json!([{ "id": cut.trim_start_matches("searches/"), "target": "logs", "name": null, "first_ioc": "198.51.100.1" }])
        );
        assert_eq!(again.post("interrupted", json!({ "action": "resume" })).await.0, 200);
        // With the choice about frozen data that was made before
        again.wait(&cut, "complete").await;
        assert!(again.audited().iter().any(|line| line["event"]["action"] == "start-search"));
        assert_eq!(again.get("interrupted").await["searches"], json!([]));
    }

    #[tokio::test]
    async fn after_a_crash_only_your_own_files_are_read() {
        let access = with_admins(elastic_with_users(Arc::default()).await);
        let (test, server) = Test::and_server("cut-off-access", access, |_| {}).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        let id = search.trim_start_matches("searches/");
        restart::note(&server, id, Some(&None));
        server.searches().clear();
        assert_eq!(ann.get("interrupted").await["searches"], json!([]));
        assert!(server.searches().is_empty(), "a colleague's file was read");
        assert_eq!(bob.get("interrupted").await["searches"][0]["id"], id);
    }

    #[tokio::test]
    async fn a_server_told_to_stop_takes_no_new_work_and_keeps_the_list() {
        let stuck = Arc::new(AtomicBool::new(true));
        let dir = std::env::temp_dir().join(format!("lauger-test-{}-shutdown", std::process::id()));
        let limits = Limits { parallel: 4, frozen: 4, timeout: 60 };
        let server = Arc::new(Server::open(dir.clone(), limits, vec!["frozen".into()]).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api", listener.local_addr().unwrap());
        let access = Access::local(elastic_that_sticks(stuck).await);
        let app = router(server.clone(), Arc::new(access)).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let test = Test { url, dir, client: reqwest::Client::new() };
        let search = start_and_stick(&test).await;

        restart::shut_down(&server).await;
        assert_eq!(test.get(&search).await["state"], "stopped");
        let body = json!({ "target": "logs", "iocs": "198.51.100.1", "from": "1970-01-01T00:00:00Z" });
        assert_eq!(test.post("searches", body).await.0, 503);
        assert_eq!(test.post(&format!("{search}/start"), json!({})).await.0, 503);
        assert_eq!(test.get("interrupted").await["searches"].as_array().unwrap().len(), 1);
        assert_eq!(test.post("interrupted", json!({ "action": "dismiss" })).await.0, 200);
        assert_eq!(test.get("interrupted").await["searches"], json!([]));
    }

    #[tokio::test]
    async fn a_nearly_full_disk_stops_new_searches_and_counters_name_nothing() {
        let dir = std::env::temp_dir().join(format!("lauger-test-{}-disk", std::process::id()));
        let open = |dir: &Path| {
            let limits = Limits { parallel: 4, frozen: 4, timeout: 60 };
            Server::open(dir.to_path_buf(), limits, vec!["frozen".into()]).unwrap()
        };
        let elastic = fake(|path, body| (200, answer(path, body))).await;
        let test = Test { url: serve(open(&dir), Access::local(elastic)).await, dir, client: reqwest::Client::new() };
        let search = test.create().await;
        test.wait(&search, "ready").await;

        let other = TestDir::new("full");
        let mut full = open(&other.0);
        full.min_free = u64::MAX;
        let full = Arc::new(full);
        assert_eq!(full.check_new_work().unwrap_err().0, StatusCode::INSUFFICIENT_STORAGE);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = monitor::router(full.clone()).merge(monitor::checks(full));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let page = |path: &'static str| reqwest::get(format!("{url}/{path}"));
        assert_eq!(page("ready").await.unwrap().status(), 200, "results can still be read");
        let text = page("metrics").await.unwrap().text().await.unwrap();
        for line in [
            "lauger_disk_low 1",
            "lauger_unused_seconds 0",
            "lauger_requests_total{data=\"other\"} ",
            "lauger_active_searches{state=\"searching\"} 0",
        ] {
            assert!(text.contains(line), "no {line} in {text}");
        }
        for name in ["198.51.100", "logs", "partial-old", "source.ip"] {
            assert!(!text.contains(name), "{name} is in {text}");
        }
    }

    #[tokio::test]
    async fn stopped_searches_keep_their_work_and_resume() {
        let stuck = Arc::new(AtomicBool::new(true));
        let flag = stuck.clone();
        let elastic = fake(move |path, body| {
            // Busy until told otherwise, so the frozen index never finishes
            if path == "/partial-old/_search" && flag.load(Ordering::Relaxed) {
                return (429, Value::Null);
            }
            (200, answer(path, body))
        })
        .await;
        let elastic = Elastic { first_wait: Duration::from_secs(60), ..elastic };
        let test = Test::new("stop", elastic).await;
        let search = test.create().await;
        test.wait(&search, "ready").await;
        test.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        while test.get(&search).await["report"]["progress"]["done"] != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let running = test.get(&search).await;
        assert_eq!((&running["matches"], &running["report"]["results"][1]["result"]), (&json!(1), &json!("partial")));
        assert_eq!(test.post(&format!("{search}/start"), json!({})).await.0, 409);
        assert_eq!(test.post(&format!("{search}/stop"), json!({})).await.0, 202);
        test.wait(&search, "stopped").await;

        // A new server finds it stopped, with the match so far, and carries on
        stuck.store(false, Ordering::Relaxed);
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let elastic = fake(move |path, body| {
            if path == "/day/_search" {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            (200, answer(path, body))
        })
        .await;
        let again = test.restarted(Access::local(elastic)).await;
        let stopped = again.get(&search).await;
        assert_eq!((&stopped["state"], &stopped["matches"]), (&json!("stopped"), &json!(1)));
        assert_eq!(stopped["report"]["progress"], json!({ "done": 1, "total": 2 }));

        // It has no plan yet, so it asks about frozen before going on
        assert_eq!(again.post(&format!("{search}/start"), json!({})).await.0, 202);
        assert!(again.wait(&search, "ready").await["message"].as_str().unwrap().contains("frozen"));
        again.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = again.wait(&search, "complete").await;
        assert_eq!(done["report"]["results"][0]["events"], 2);
        assert_eq!(calls.load(Ordering::Relaxed), 0, "finished work was searched again");
    }

    #[tokio::test]
    async fn searches_that_found_out_nothing_stay_listed_and_never_show_0() {
        let working = Arc::new(AtomicBool::new(false));
        let flag = working.clone();
        let elastic = fake(
            move |path, body| {
                if flag.load(Ordering::Relaxed) { (200, answer(path, body)) } else { (400, Value::Null) }
            },
        )
        .await;
        let test = Test::new("unsearched", elastic.share()).await;
        let failed = test.create().await;
        let message = test.wait(&failed, "failed").await["message"].clone();
        working.store(true, Ordering::Relaxed);
        let planned = test.create().await;
        test.wait(&planned, "ready").await;

        // After a restart they are still there
        let again = test.restarted(Access::local(elastic)).await;
        for server in [&test, &again] {
            let list = server.get("searches").await;
            assert_eq!(list["searches"].as_array().unwrap().len(), 2);
            for search in list["searches"].as_array().unwrap() {
                assert_eq!((&search["matches"], &search["coverage"]), (&Value::Null, &Value::Null));
                assert!(search["created"].as_str().unwrap().starts_with("20"));
            }
        }
        let read = again.get(&failed).await;
        assert_eq!((&read["state"], &read["message"], &read["report"]), (&json!("failed"), &message, &Value::Null));
        assert_eq!(again.get(&planned).await["state"], "stopped");

        // The list comes in pages
        let first = again.get("searches?limit=1").await;
        let second = again.get(&format!("searches?limit=1&before={}", first["next"].as_str().unwrap())).await;
        let ids = [&first, &second].map(|page| format!("searches/{}", page["searches"][0]["id"].as_str().unwrap()));
        assert_eq!((ids, &second["next"]), ([planned.clone(), failed.clone()], &Value::Null));
        assert_eq!(first["yours"], json!({ "active": 0, "waiting": 0 }));
        for query in ["limit=0", "limit=201", "before=x", "other=1"] {
            assert_eq!(again.status(&format!("searches?{query}")).await, 400, "{query}");
        }
        assert_eq!(again.status("searches/..%2Flauger").await, 404);

        // They can still be started
        for search in [&failed, &planned] {
            again.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
            let done = again.wait(search, "complete").await;
            assert_eq!((&done["matches"], &done["message"]), (&json!(1), &Value::Null));
        }
        let found =
            async |text: &str| again.get(&format!("searches?ioc={text}")).await["searches"].as_array().unwrap().len();
        assert_eq!((found("198.51.100%5B.%5D2").await, found("192.0.2.1").await), (2, 0));
    }

    #[tokio::test]
    async fn a_body_that_is_not_needed_keeps_the_connection_open() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let test = Test::new("body", fake(|path, body| (200, answer(path, body))).await).await;
        let address = test.url.strip_prefix("http://").unwrap().strip_suffix("/api").unwrap();
        for action in ["again", "stop"] {
            let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
            for _ in 0..2 {
                let headers = format!(
                    "POST /api/searches/20260101T000000000Z/{action} HTTP/1.1\r\nHost: {address}\r\n\
                     Content-Type: application/json\r\nContent-Length: 2\r\n\r\n"
                );
                connection.write_all(headers.as_bytes()).await.unwrap();
                // Many clients send the body on its own
                tokio::time::sleep(Duration::from_millis(100)).await;
                connection.write_all(b"{}").await.unwrap();
                let mut reply = [0; 4096];
                let size = connection.read(&mut reply).await.unwrap();
                assert!(reply[..size].starts_with(b"HTTP/1.1 404"), "{action}: {:?}", str::from_utf8(&reply[..size]));
            }
        }
    }

    /// A results file can be gigabytes, and many searches can end at once.
    #[tokio::test]
    #[expect(clippy::await_holding_lock, reason = "that pages don't wait for it is what this tests")]
    async fn pages_do_not_wait_while_a_results_file_is_read() {
        let access = Access::local(fake(|path, body| (200, answer(path, body))).await);
        let (test, server) = Test::and_server("reading", access, |_| {}).await;
        let search = test.create().await;
        test.wait(&search, "ready").await;
        let file_is_read = server.reading.lock().unwrap();
        for page in ["searches", "notifications", "metrics", "investigations", "history?ioc=198.51.100.1&ioc_type=ip"] {
            let reply = tokio::time::timeout(Duration::from_secs(20), test.status(page)).await;
            assert_eq!(reply.unwrap_or_else(|_| panic!("{page} waited")), 200, "{page}");
        }
        drop(file_is_read);

        // One that could not be read is tried again before anything is said about it
        server.unread().insert(search.trim_start_matches("searches/").into());
        assert_eq!(test.status("searches").await, 200);
        assert!(server.unread().is_empty());
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_written_is_not_ready() {
        let dir = std::env::temp_dir().join(format!("lauger-test-{}-ready", std::process::id()));
        let limits = Limits { parallel: 4, frozen: 4, timeout: 60 };
        let mut server = Server::open(dir.clone(), limits, vec!["frozen".into()]).unwrap();
        // Windows can't remove a folder with open files, such as the lock. So the
        // results go in one below it.
        let results = dir.join("results");
        std::fs::create_dir(&results).unwrap();
        server.dir = results.clone();
        let access = Access::local(fake(|_, _| (500, Value::Null)).await);
        let test = Test { url: serve(server, access).await, dir, client: reqwest::Client::new() };
        let url = test.url.replace("/api", "/ready");
        let status = async || test.client.get(&url).send().await.unwrap().status().as_u16();
        assert_eq!(status().await, 200);
        std::fs::remove_dir(&results).unwrap();
        assert_eq!(status().await, 503);
        let body = json!({ "target": "logs", "iocs": "198.51.100.1", "last": "7d" });
        assert_eq!(test.post("searches", body).await.0, 500);
        assert_eq!(test.get("searches").await["searches"], json!([]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn searches_share_one_limit() {
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let highest = most.clone();
        let elastic = fake(move |path, body| {
            most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            now.fetch_sub(1, Ordering::SeqCst);
            (200, answer(path, body))
        })
        .await;
        let elastic = Elastic { queue: crate::queue::Queue::start(2, 2), ..elastic };
        let test = Test::new("limit", elastic).await;
        let mut searches = Vec::new();
        for _ in 0..6 {
            searches.push(test.create().await);
        }
        for search in &searches {
            test.wait(search, "ready").await;
        }
        assert_eq!(highest.load(Ordering::SeqCst), 2);
        assert_eq!(test.get("searches").await["searches"].as_array().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn bad_requests_are_explained() {
        let test = Test::new("bad", fake(|_, _| (500, Value::Null)).await).await;
        let search = |change: Value| {
            let mut body = json!({ "target": "logs", "iocs": "198.51.100.1", "last": "7d" });
            body.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            body
        };
        for change in [
            json!({ "target": "a/_doc" }),
            json!({ "iocs": "# nothing" }),
            json!({ "last": "7" }),
            json!({ "from": "2026-01-01T00:00:00Z" }),
            json!({ "last": null }),
            json!({ "surprise": 1 }),
        ] {
            let (status, reply) = test.post("searches", search(change.clone())).await;
            assert_eq!(status, 400, "{change}");
            assert!(reply["error"].is_string());
        }
        let (_, reply) = test.post("searches", search(json!({ "iocs": "198.51.100.1\nnonsense" }))).await;
        assert_eq!(reply["rejected"][0]["line"], 2);

        let rows = json!([
            { "ioc": "bad[.]example", "type": "domain+subdomains", "fields": ["url.domain"], "comment": "C2" },
            { "ioc": "" },
            { "ioc": "nonsense" }
        ]);
        let (_, reply) = test.post("iocs", json!({ "iocs": rows })).await;
        assert_eq!(
            reply["lines"],
            json!([{
                "line": 1, "ioc": "*.bad.example", "ioc_type": "domain+subdomains",
                "fields": ["url.domain"], "automatic_fields": false, "comment": "C2", "common": null
            }])
        );
        assert_eq!(reply["rejected"][0]["line"], 3);
        assert_eq!(test.post("searches/none/start", json!({})).await.0, 404);
        assert_eq!(
            test.get("searches/none").await,
            json!({ "error": "no such search: its owner may have deleted it" })
        );
    }

    #[tokio::test]
    async fn other_websites_are_refused() {
        let test = Test::new("origin", fake(|_, _| (500, Value::Null)).await).await;
        // Without sign-in the search would run with the server's key instead
        let reply = test.client.get(format!("{}/v1/searches", test.url)).header("authorization", "ApiKey YTE6eA==");
        assert_eq!(reply.send().await.unwrap().status(), 400);
        let url = format!("{}/searches", test.url);
        let host = test.url.trim_start_matches("http://").trim_end_matches("/api").to_string();
        for (name, value, status) in [
            ("origin", "http://evil.example".to_string(), 403),
            ("origin", "null".to_string(), 403),
            ("host", "evil.example".to_string(), 403),
            ("origin", format!("http://{host}"), 200),
        ] {
            let reply = test.client.get(&url).header(name, &value).send().await.unwrap();
            assert_eq!(reply.status().as_u16(), status, "{name}: {value}");
        }
    }

    /// A server with sign-in, where Elasticsearch knows ann, bob and eve. `locked`
    /// turns bob away.
    pub async fn elastic_with_users(locked: Arc<AtomicBool>) -> Elastic {
        elastic_with(locked, Arc::default()).await
    }

    /// While `busy`, searches of the frozen index never finish.
    pub async fn elastic_with(locked: Arc<AtomicBool>, busy: Arc<AtomicBool>) -> Elastic {
        let elastic = fake_with_auth(move |auth, path, body| {
            if path == "/partial-old/_search" && busy.load(Ordering::Relaxed) {
                return (429, Value::Null);
            }
            user_answer(auth, path, body, locked.load(Ordering::Relaxed))
        })
        .await;
        Elastic { first_wait: Duration::from_secs(60), ..elastic }
    }

    /// eve is an admin of lauger, but can read only one of the two indices.
    pub fn with_admins(elastic: Elastic) -> Access {
        Access::sign_in(elastic, false, None, None).unwrap().with_admins(Some("lauger_admin".into()))
    }

    fn user_answer(auth: &str, path: &str, body: &Value, locked: bool) -> (u16, Value) {
        let user = match auth {
            "Basic Ym9iOnB3" if !locked => "bob", // password "pw"
            "Basic ZXZlOnB3" => "eve",
            "Basic YW5uOnB3" => "ann",
            _ => return (401, Value::Null),
        };
        if path == "/_security/_authenticate" {
            let realm = json!({ "name": "native1" });
            let roles = if user == "eve" { json!(["analyst", "lauger_admin"]) } else { json!(["analyst"]) };
            return (
                200,
                json!({
                    "username": user, "roles": roles, "authentication_type": "realm", "authentication_realm": realm
                }),
            );
        }
        // ann can read all the data, bob and eve only one index
        if path == "/_security/user/_has_privileges" {
            let names = body["index"][0]["names"].as_array().unwrap();
            let can = |name: &str| json!({ "read": user == "ann" || name == "day" });
            let index: Value =
                names.iter().map(|name| (name.as_str().unwrap().to_string(), can(name.as_str().unwrap()))).collect();
            return (200, json!({ "index": index }));
        }
        if path == "/_security/user/_privileges" {
            return (200, json!({ "indices": [{ "names": ["*"], "privileges": ["read"] }] }));
        }
        (200, answer(path, body))
    }

    impl Test {
        pub async fn with_sign_in(name: &str, elastic: Elastic) -> Self {
            let dir = std::env::temp_dir().join(format!("lauger-test-{}-{name}", std::process::id()));
            Self { url: listen_with(with_admins(elastic), &dir).await, dir, client: reqwest::Client::new() }
        }

        /// The same, after a change to the server
        pub async fn with_server(name: &str, access: Access, change: impl FnOnce(&mut Server)) -> Self {
            Self::and_server(name, access, change).await.0
        }

        /// Also gives the server itself, to do what it does by itself after some time.
        pub async fn and_server(name: &str, access: Access, change: impl FnOnce(&mut Server)) -> (Self, Arc<Server>) {
            let dir = std::env::temp_dir().join(format!("lauger-test-{}-{name}", std::process::id()));
            let limits = Limits { parallel: 4, frozen: 4, timeout: 60 };
            let server = Server::open(dir.clone(), limits, vec!["frozen".into()]).unwrap();
            let mut server = server.with_admins(access.admin_queue()).unwrap().with_shared(&access).unwrap();
            change(&mut server);
            let server = Arc::new(server);
            let url = serve(server.clone(), access).await;
            (Self { url, dir, client: reqwest::Client::new() }, server)
        }

        /// As the page does, which has an address
        pub async fn post_from(&self, origin: &str, path: &str, body: Value) -> (u16, Value) {
            let request = self.client.post(format!("{}/{path}", self.url)).header("origin", origin);
            let reply = request.json(&body).send().await.unwrap();
            (reply.status().as_u16(), reply.json().await.unwrap())
        }

        /// Make a search and start it, frozen data included.
        pub async fn begin(&self) -> String {
            let search = self.create().await;
            self.wait(&search, "ready").await;
            let (status, reply) =
                self.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
            assert_eq!(status, 202, "{reply}");
            search
        }

        /// The same server in a browser of its own, signed in.
        pub async fn browser(&self, user: &str) -> Self {
            let reply = self
                .client
                .post(format!("{}/sign-in", self.url))
                .json(&json!({ "username": user, "password": "pw" }))
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), 200);
            let cookie = reply.headers()["set-cookie"].to_str().unwrap().to_string();
            assert!(cookie.contains("HttpOnly; SameSite=Strict"), "{cookie}");
            assert_eq!(reply.headers()["cache-control"], "no-store");
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("cookie", cookie.split(';').next().unwrap().parse().unwrap());
            let client = reqwest::Client::builder().default_headers(headers).build().unwrap();
            Self { url: self.url.clone(), dir: PathBuf::new(), client }
        }

        pub async fn status(&self, path: &str) -> u16 {
            self.client.get(format!("{}/{path}", self.url)).send().await.unwrap().status().as_u16()
        }
    }

    /// The same Elasticsearch with API keys: a1 of ann, and b1 and b2 of bob. `revoked`
    /// turns the keys away.
    async fn elastic_with_keys(revoked: Arc<AtomicBool>, busy: Arc<AtomicBool>) -> Elastic {
        let elastic = fake_with_auth(move |auth, path, body| {
            if path == "/partial-old/_search" && busy.load(Ordering::Relaxed) {
                return (429, Value::Null);
            }
            let (id, user, password) = match auth {
                "ApiKey YTE6eA==" => ("a1", "ann", "Basic YW5uOnB3"),
                "ApiKey YjE6eA==" => ("b1", "bob", "Basic Ym9iOnB3"),
                "ApiKey YjI6eA==" => ("b2", "bob", "Basic Ym9iOnB3"),
                _ => return user_answer(auth, path, body, false),
            };
            if revoked.load(Ordering::Relaxed) {
                return (401, Value::Null);
            }
            if path == "/_security/_authenticate" {
                let key = json!({ "id": id, "name": "nightly" });
                let kind = "api_key";
                return (200, json!({ "username": user, "roles": [], "authentication_type": kind, "api_key": key }));
            }
            user_answer(password, path, body, false)
        })
        .await;
        Elastic { first_wait: Duration::from_secs(60), ..elastic }
    }

    impl Test {
        /// A script that sends this key, and only uses what API.md promises
        fn script(&self, key: &str) -> Self {
            let value = format!("ApiKey {key}").parse().unwrap();
            let headers = axum::http::HeaderMap::from_iter([(header::AUTHORIZATION, value)]);
            let client = reqwest::Client::builder().default_headers(headers).build().unwrap();
            Self { url: format!("{}/v1", self.url), dir: PathBuf::new(), client }
        }

        /// Make a search with an `Idempotency-Key`.
        async fn post_once(&self, path: &str, key: &str, body: &Value) -> (u16, Value) {
            let request = self.client.post(format!("{}/{path}", self.url)).header("Idempotency-Key", key);
            let reply = request.json(body).send().await.unwrap();
            (reply.status().as_u16(), reply.json().await.unwrap())
        }
    }

    #[tokio::test]
    async fn scripts_search_with_a_key_and_no_session() {
        let revoked = Arc::new(AtomicBool::new(false));
        let test = Test::with_sign_in("script", elastic_with_keys(revoked.clone(), Arc::default()).await).await;
        let mut seen = 0;
        let script = test.script("YTE6eA==");
        let search = script.create().await;
        let planned = script.wait(&search, "ready").await;
        assert_eq!((&planned["owner"], &planned["yours"]), (&json!("API key a1"), &json!(true)));
        // Frozen data needs a choice from scripts too
        assert_eq!(script.post(&format!("{search}/start"), json!({})).await.0, 409);
        script.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        assert_eq!(script.wait(&search, "complete").await["matches"], 1);
        assert_eq!(script.status(&format!("{search}/events.csv")).await, 200);
        let who = "ann (API key nightly)";
        let expected = ["use-api-key", "create-search", "start-search", "open-results", "export-events"];
        assert_eq!(test.new_actions(&mut seen), expected.map(|action| format!("{who} {action} success")));
        let line = test.audited().pop().unwrap();
        assert_eq!(line["user"]["id"], "_es_api_key/a1");

        // The key is not its user, and sees no more than it can read itself
        let other = test.script("YjE6eA==");
        assert_eq!(other.get(&search).await["can_read"], false);
        assert_eq!(other.status(&format!("{search}/events")).await, 403);
        assert_eq!(other.post(&format!("{search}/start"), json!({})).await.0, 403);
        assert_eq!(test.browser("ann").await.get(&search).await["yours"], false);
        assert_eq!(script.get("session").await["user"], who);
        assert_eq!(
            test.client
                .get(format!("{}/admin", test.url))
                .header("authorization", "ApiKey YTE6eA==")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // Another website can't use it, and a wrong key is not replaced by a session
        let ask = |test: &Test, key: &str| {
            test.client.get(format!("{}/v1/searches", test.url)).header("authorization", format!("ApiKey {key}"))
        };
        for (name, value) in [("origin", "https://evil.example"), ("host", "evil.example")] {
            assert_eq!(ask(&test, "YTE6eA==").header(name, value).send().await.unwrap().status(), 403, "{name}");
        }
        let bob = test.browser("bob").await;
        test.new_actions(&mut seen);
        for wrong in ["bm86eA==", "", "a\"b"] {
            assert_eq!(ask(&bob, wrong).send().await.unwrap().status(), 401, "{wrong:?}");
        }
        assert_eq!(test.new_actions(&mut seen), ["? use-api-key failure"]);
        assert_eq!(
            bob.client
                .get(format!("{}/session", test.url))
                .header("authorization", "ApiKey no")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // A search ends as soon as its key is revoked
        let search = script.create().await;
        script.wait(&search, "ready").await;
        revoked.store(true, Ordering::Relaxed);
        script.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let failed = script.wait(&search, "failed").await;
        assert!(failed["message"].as_str().unwrap().contains("no longer accepts the API key"), "{failed}");

        // The key is in none of the files
        let mut folders = vec![test.dir.clone()];
        while let Some(folder) = folders.pop() {
            for file in std::fs::read_dir(folder).unwrap() {
                let path = file.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                    continue;
                }
                let name = path.file_name().unwrap().to_str().unwrap();
                // Locked on Windows. They hold positions and locks, no content.
                if cfg!(windows) && (name.ends_with(".lock") || name.ends_with("-shm")) {
                    continue;
                }
                let bytes = std::fs::read(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
                for secret in ["YTE6eA", "a1:x"] {
                    let found = bytes.windows(secret.len()).any(|part| part == secret.as_bytes());
                    assert!(!found, "{}", path.display());
                }
            }
        }
    }

    #[tokio::test]
    async fn more_keys_give_nobody_a_larger_share() {
        let busy = Arc::new(AtomicBool::new(true));
        let test = Test::with_sign_in("shares", elastic_with_keys(Arc::default(), busy.clone()).await).await;
        assert_eq!(test.browser("eve").await.post("admin/limits", json!({ "searches_each": 1 })).await.0, 200);
        let (one, two, ann) = (test.script("YjE6eA=="), test.script("YjI6eA=="), test.script("YTE6eA=="));
        let first = one.begin().await;
        one.wait(&first, "searching").await;
        for bobs in [&two, &test.browser("bob").await] {
            let search = bobs.begin().await;
            assert_eq!(bobs.get(&search).await["state"], "waiting");
        }
        let other = ann.begin().await;
        ann.wait(&other, "searching").await;
    }

    #[tokio::test]
    async fn a_repeated_request_makes_one_search() {
        let test = Test::with_sign_in("repeats", elastic_with_keys(Arc::default(), Arc::default()).await).await;
        let (script, other) = (test.script("YTE6eA=="), test.script("YjE6eA=="));
        let body = json!({ "target": "logs", "iocs": "198.51.100.1", "from": "1970-01-01T00:00:00Z" });
        let tries = (0..5).map(|_| script.post_once("searches", "alert-7", &body));
        let mut replies = futures::future::join_all(tries).await;
        replies.sort_by_key(|(status, _)| *status);
        let statuses: Vec<u16> = replies.iter().map(|(status, _)| *status).collect();
        assert_eq!(statuses, [200, 200, 200, 200, 201]);
        let id = replies[4].1["id"].clone();
        assert!(replies.iter().all(|(_, search)| search["id"] == id));

        // Another key, another request or another script
        assert_ne!(script.post_once("searches", "alert-8", &body).await.1["id"], id);
        assert_ne!(other.post_once("searches", "alert-7", &body).await.1["id"], id);
        let changed = json!({ "target": "logs", "iocs": "198.51.100.2", "from": "1970-01-01T00:00:00Z" });
        assert_eq!(script.post_once("searches", "alert-7", &changed).await.0, 409);
        for bad in ["", &"x".repeat(201)] {
            assert_eq!(script.post_once("searches", bad, &body).await.0, 400);
        }
        assert_eq!(script.get("searches").await["searches"].as_array().unwrap().len(), 3);

        // It outlasts a restart, and shows results like any other request
        let search = format!("searches/{}", id.as_str().unwrap());
        script.wait(&search, "ready").await;
        script.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        script.wait(&search, "complete").await;
        let again = test.restarted(with_admins(elastic_with_keys(Arc::default(), Arc::default()).await)).await;
        let script = again.script("YTE6eA==");
        let (status, same) = script.post_once("searches", "alert-7", &body).await;
        assert_eq!((status, &same["id"], &same["matches"]), (200, &id, &json!(1)));
        let mut seen = 0;
        let who = "ann (API key nightly)";
        assert_eq!(
            again.new_actions(&mut seen),
            ["use-api-key", "open-results"].map(|action| format!("{who} {action} success"))
        );

        // Searching again is the same
        let first = script.post_once(&format!("{search}/again"), "week-2", &json!({})).await;
        let second = script.post_once(&format!("{search}/again"), "week-2", &json!({})).await;
        assert_eq!((first.0, second.0, &first.1["id"]), (201, 200, &second.1["id"]));

        // A search that was never finished making, or is gone, is made again
        std::fs::remove_file(again.dir.join(format!("{}.ndjson", second.1["id"].as_str().unwrap()))).unwrap();
        assert_eq!(script.post_once(&format!("{search}/again"), "week-2", &json!({})).await.0, 201);
    }

    #[tokio::test]
    async fn a_search_can_be_taken_over_with_access_to_its_data() {
        let busy = Arc::new(AtomicBool::new(true));
        let test = Test::with_sign_in("taken", elastic_with(Arc::default(), busy.clone()).await).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let search = bob.begin().await;
        while bob.get(&search).await["matches"] != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(ann.post(&format!("{search}/again"), json!({})).await.0, 409, "still running");
        bob.post(&format!("{search}/stop"), json!({})).await;
        bob.wait(&search, "stopped").await;
        busy.store(false, Ordering::Relaxed);
        // eve can't read all of the data
        assert_eq!(eve.post(&format!("{search}/again"), json!({})).await.0, 403);

        let (status, taken) = ann.post(&format!("{search}/again"), json!({})).await;
        assert_eq!((status, &taken["owner"], &taken["yours"]), (201, &json!("ann"), &json!(true)));
        let id = search.strip_prefix("searches/").unwrap();
        let mine = format!("searches/{}", taken["id"].as_str().unwrap());
        assert_eq!(taken["earlier"], id);
        let plan = ann.wait(&mine, "ready").await["plan"].clone();
        assert_eq!((&plan["earlier"]["owner"], &plan["earlier"]["problem"]), (&json!("bob"), &Value::Null), "{plan}");
        ann.post(&format!("{mine}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = ann.wait(&mine, "complete").await;
        assert_eq!(done["report"]["earlier"]["owner"], "bob");
        // The first one stays as it was
        let first = bob.get(&search).await;
        assert_eq!((&first["state"], &first["yours"]), (&json!("stopped"), &json!(true)));

        // Someone who lost their access since they took it over gets nothing from it
        let text = std::fs::read_to_string(test.dir.join(format!("{id}.ndjson"))).unwrap();
        let mut scope: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        (scope["owner"], scope["earlier"]) = (json!("native1/eve"), json!(id));
        std::fs::write(test.dir.join("20260101T000000000Z.ndjson"), format!("{scope}\n")).unwrap();
        let hers = "searches/20260101T000000000Z";
        assert_eq!(eve.get(hers).await["yours"], true);
        eve.post(&format!("{hers}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = eve.wait(hers, "complete").await;
        let problem = done["report"]["earlier"]["problem"].as_str().unwrap();
        assert!(problem.contains("no longer have read access"), "{problem}");
        assert_eq!(done["report"]["earlier"]["indices"], 0);
    }

    #[tokio::test]
    async fn a_linked_name_gives_no_access_to_results() {
        let access = with_admins(elastic_with_users(Arc::default()).await);
        let test = Test::with_sign_in("names", elastic_with_users(Arc::default()).await).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        let new = json!({ "name": "daily", "type": "ip", "target": "logs" });
        let (status, template) = bob.post("templates", new.clone()).await;
        assert_eq!(status, 201, "{template}");
        let template = format!("templates/{}", template["id"]);
        assert_eq!(eve.get("admin").await["owners"], json!(["native1/bob"]));

        let link = |old: &str, new: &str| json!({ "old": old, "new": new, "reason": "moved to SSO" });
        assert_eq!(bob.post("admin/names", link("native1/ann", "native1/bob")).await.0, 403);
        for bad in [
            link("native1/bob", "native1/bob"),
            link("bob", "native1/ann"),
            json!({ "old": "a/b", "new": "a/c", "reason": "" }),
        ] {
            assert_eq!(eve.post("admin/names", bad.clone()).await.0, 400, "{bad}");
        }

        // An admin who links a name to themselves can manage its searches, but sees no more
        assert_eq!(eve.post("admin/names", link("native1/bob", "native1/eve")).await.0, 200);
        assert_eq!(eve.post("admin/names", link("native1/bob", "native1/ann")).await.0, 400);
        let shown = eve.get(&search).await;
        assert_eq!(
            (&shown["yours"], &shown["can_start"], &shown["can_read"], &shown["matches"]),
            (&json!(true), &json!(false), &json!(false), &Value::Null)
        );
        for path in ["events", "timeline", "events.csv", "file"] {
            assert_eq!(eve.status(&format!("{search}/{path}")).await, 403, "{path}");
        }
        let found = eve.get("history?ioc=198.51.100.1&ioc_type=ip").await;
        assert_eq!((&found["searches"][0]["yours"], &found["searches"][0]["can_read"]), (&json!(true), &json!(false)));
        assert!(!found.to_string().contains("\"matches\":1"), "{found}");
        assert_eq!(eve.post(&format!("{search}/stop"), json!({})).await.0, 409, "allowed, but it has finished");
        // Not even by adding results of their own
        assert_eq!(eve.post(&format!("{search}/start"), json!({})).await.0, 403);
        // The old name is checked as well, and bob can't read all of it
        let shown = bob.get(&search).await;
        assert_eq!((&shown["yours"], &shown["can_read"]), (&json!(false), &json!(false)));
        assert_eq!(bob.status(&format!("{search}/events")).await, 403);
        assert_eq!(bob.post(&format!("{search}/start"), json!({})).await.0, 403);
        assert_eq!(bob.post(&template, new.clone()).await.0, 403);

        // The right link, which outlasts a restart
        assert_eq!(eve.post("admin/names/remove", json!({ "old": "native1/bob" })).await.0, 200);
        assert_eq!(eve.post("admin/names/remove", json!({ "old": "native1/bob" })).await.0, 404);
        assert_eq!(bob.get(&search).await["can_start"], true);
        assert_eq!(eve.get(&search).await["yours"], false);
        assert_eq!(eve.post("admin/names", link("native1/bob", "native1/ann")).await.0, 200);
        let again = test.restarted(access).await;
        let (again_ann, again_eve) = (again.browser("ann").await, again.browser("eve").await);
        for ann in [&ann, &again_ann] {
            let shown = ann.get(&search).await;
            assert_eq!(
                (&shown["yours"], &shown["can_read"], &shown["matches"]),
                (&json!(true), &json!(true), &json!(1))
            );
            let (status, changed) = ann.post(&template, new.clone()).await;
            assert_eq!((status, &changed["yours"], &changed["owner"]), (200, &json!(true), &json!("bob")));
            let mine = ann.get("searches?mine=true").await["searches"].clone();
            assert_eq!(mine.as_array().unwrap().len(), 1);
            assert_eq!((&mine[0]["yours"], &mine[0]["can_start"]), (&json!(true), &json!(false)));
        }
        assert_eq!(again_eve.get("admin").await["names"][0]["reason"], "moved to SSO");
    }

    #[tokio::test]
    async fn searches_are_shared_but_results_need_access() {
        let test = Test::with_sign_in("owners", elastic_with_users(Arc::default()).await).await;
        let nobody = json!({ "sign_in": true, "user": null, "id": null, "admin": false, "sso": [], "version": null });
        assert_eq!(test.get("session").await, nobody);
        // Also a reply that refuses says which page is the newest, so that an open tab
        // notices an update before anyone signs in on it
        let origin = test.url.strip_suffix("/api").unwrap();
        let page = test.client.get(origin).send().await.unwrap().text().await.unwrap();
        let refused = test.client.get(format!("{}/searches", test.url)).send().await.unwrap();
        let id = refused.headers()["x-lauger-page"].to_str().unwrap();
        assert!(refused.status() == 401 && page.contains(&format!("data-page=\"{id}\"")), "{id}");
        for path in
            ["targets", "searches", "searches/x", "searches/x/events", "searches/x/events.csv", "searches/x/file"]
        {
            assert_eq!(test.status(path).await, 401, "{path}");
        }
        for path in ["searches", "iocs", "searches/x/start", "searches/x/stop"] {
            assert_eq!(test.post(path, json!({})).await.0, 401, "{path}");
        }

        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        assert_eq!(bob.get("session").await["user"], "bob");
        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        bob.wait(&search, "complete").await;
        let ann = test.browser("ann").await;
        for path in ["events", "timeline", "events.csv", "file"] {
            assert_eq!(bob.status(&format!("{search}/{path}")).await, 200, "{path}");
            assert_eq!(ann.status(&format!("{search}/{path}")).await, 200, "{path}");
            assert_eq!(eve.status(&format!("{search}/{path}")).await, 403, "{path}");
        }
        for path in ["start", "stop"] {
            assert_eq!(ann.post(&format!("{search}/{path}"), json!({})).await.0, 403, "{path}");
        }
        let (seen, hidden) = (ann.get(&search).await, eve.get(&search).await);
        assert_eq!((&seen["owner"], &seen["yours"], &seen["can_read"]), (&json!("bob"), &json!(false), &json!(true)));
        assert_eq!((&seen["matches"], &seen["report"]["results"][0]["result"]), (&json!(1), &json!("match")));
        assert_eq!(hidden["iocs"][0]["ioc"], "198.51.100.1");
        assert_eq!(
            (&hidden["can_read"], &hidden["matches"], &hidden["plan"]),
            (&json!(false), &Value::Null, &Value::Null)
        );
        let shown: Vec<&String> = hidden["report"].as_object().unwrap().keys().collect();
        assert_eq!(shown, ["coverage", "not_searched_count", "progress", "tiers"]);
        assert_eq!(eve.get("searches").await["searches"][0]["matches"], Value::Null);
        assert_eq!(ann.get("searches").await["searches"][0]["matches"], 1);
        assert_eq!(ann.get("searches?mine=true").await["searches"], json!([]));
        assert_eq!(bob.get("searches?mine=true").await["searches"][0]["yours"], true);
        assert_eq!(bob.get(&search).await["yours"], true);

        // Nothing secret reaches the disk, and a new server knows the owner
        let file = bob.text(&format!("{search}/file")).await;
        assert!(file.contains("native1/bob") && !file.contains("Basic") && !file.contains("Ym9iOnB3"));
        let access = Access::sign_in(elastic_with_users(Arc::default()).await, false, None, None).unwrap();
        let again = test.restarted(access).await;
        let old_session = Test { url: again.url.clone(), dir: PathBuf::new(), client: bob.client.clone() };
        assert_eq!(old_session.status(&search).await, 401);
        assert_eq!(again.browser("bob").await.status(&search).await, 200);
        assert_eq!(again.browser("eve").await.get("searches").await, eve.get("searches").await);
        assert_eq!(again.browser("ann").await.get("searches").await, ann.get("searches").await);
        assert_eq!(again.browser("ann").await.get(&search).await["report"], seen["report"]);
        assert_eq!(again.browser("eve").await.get(&search).await["can_read"], false);
        // Without sign-in, the key in .env must not add to someone's search
        let local = test.restarted(Access::local(fake(|_, _| (500, Value::Null)).await)).await;
        assert_eq!(local.post(&format!("{search}/start"), json!({})).await.0, 403);
        assert_eq!(local.status(&format!("{search}/file")).await, 403);
    }

    #[tokio::test]
    async fn owners_lose_results_with_their_access() {
        // What Elasticsearch says about bob: 0 is no answer, 1 is yes and 2 is no
        let says = Arc::new(AtomicUsize::new(1));
        let elastic = async || {
            let says = says.clone();
            fake_with_auth(move |auth, path, body| {
                if path != "/_security/user/_has_privileges" || auth != "Basic Ym9iOnB3" {
                    return user_answer(auth, path, body, false);
                }
                let read = match says.load(Ordering::Relaxed) {
                    0 => return (500, Value::Null),
                    says => json!({ "read": says == 1 }),
                };
                (200, json!({ "index": { "day": { "read": true }, "old": read } }))
            })
            .await
        };
        let test = Test::with_sign_in("lost-access", elastic().await).await;
        let bob = test.browser("bob").await;
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        assert_eq!(bob.get(&search).await["report"]["unconfirmed_sources"], Value::Null);
        let new = json!({ "title": "A", "searches": [search.trim_start_matches("searches/")] });
        let (status, made) = bob.post("investigations", new).await;
        assert_eq!(status, 201, "{made}");
        let report = format!("investigations/{}/report", made["id"]);

        for (now, status) in [(1, 200), (0, 200), (2, 403)] {
            says.store(now, Ordering::Relaxed);
            // The first asks again after signing in, and the second after a restart
            let access = Access::sign_in(elastic().await, false, None, None).unwrap();
            let restarted = test.restarted(access).await;
            for bob in [test.browser("bob").await, restarted.browser("bob").await] {
                for path in ["events", "timeline", "events.csv", "file"] {
                    assert_eq!(bob.status(&format!("{search}/{path}")).await, status, "{now} {path}");
                }
                let can_read = json!(status == 200);
                let shown = bob.get(&search).await;
                assert_eq!((&shown["yours"], &shown["can_read"]), (&json!(true), &can_read));
                assert_eq!(shown["report"]["results"].is_null(), status == 403);
                let listed = &bob.get("searches").await["searches"][0];
                assert_eq!((&listed["can_read"], listed["matches"].is_null()), (&can_read, status == 403));
                let history = bob.get("history?ioc=198.51.100.1&ioc_type=ip").await;
                assert_eq!(history["searches"][0]["can_read"], can_read);
                assert_eq!(bob.get(&report).await.to_string().contains("\"match\""), status == 200);
                assert_eq!(bob.get("metrics").await["found"]["hidden_searches"] == json!(0), status == 200);
            }
        }
    }

    #[tokio::test]
    async fn an_older_lauger_did_not_rule_out_domains() {
        let test = Test::new("older", fake(|path, body| (200, answer(path, body))).await).await;
        let body = json!({ "target": "logs", "iocs": "198.51.100.1\n198.51.100.2", "from": "1970-01-01T00:00:00Z" });
        let (_, search) = test.post("searches", body).await;
        let id = search["id"].as_str().unwrap();
        let search = format!("searches/{id}");
        test.wait(&search, "ready").await;
        test.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        test.wait(&search, "complete").await;

        // The same file as if it was for a domain, now and from before lauger looked for a dot at the end
        let now = std::fs::read_to_string(test.dir.join(format!("{id}.ndjson"))).unwrap();
        let now = now.replace("198.51.100.2", "*.bad.example");
        let mut lines: Vec<Value> = now.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let ip = lines[0]["iocs"][1][0].as_str().unwrap().to_string();
        let domain = ip.replace("ip", "domain+subdomains");
        lines[0]["iocs"][1][0] = json!(domain);
        for line in &mut lines {
            if line["type"] == "searched" {
                line["ioc_types"] = json!([ip, domain]);
            }
            if line["type"] == "report" {
                line["report"]["results"][1]["ioc_type"] = json!("domain+subdomains");
            }
        }
        let write = |id: &str, lines: &[Value]| {
            let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
            std::fs::write(test.dir.join(format!("{id}.ndjson")), text).unwrap();
        };
        let (new, old, cut) = ("20260101T000000000Z", "20260102T000000000Z", "20260103T000000000Z");
        write(new, &lines);
        for line in &mut lines {
            line.as_object_mut().unwrap().remove("searches_like");
            if line["type"] == "report" {
                line["report"].as_object_mut().unwrap().remove("searches_like");
            }
        }
        write(old, &lines);
        lines.pop();
        write(cut, &lines);

        let test = test.restarted(Access::local(fake(|path, body| (200, answer(path, body))).await)).await;
        let shown = test.get(&format!("searches/{new}")).await;
        assert_eq!(
            (&shown["state"], &shown["report"]["results"][1]["result"]),
            (&json!("complete"), &json!("no match"))
        );
        let shown = test.get(&format!("searches/{old}")).await;
        assert_eq!((&shown["state"], &shown["can_start"]), (&json!("partial"), &json!(false)), "{shown}");
        let results = &shown["report"]["results"];
        let first = (&results[0]["result"], &results[0]["coverage"], &results[0]["events_minimum"]);
        assert_eq!(first, (&json!("match"), &json!("partial"), &json!(true)));
        assert_eq!((&results[1]["result"], &results[1]["reasons"]), (&json!("partial"), &json!(["older version"])));
        for id in [old, cut] {
            let (status, reply) = test.post(&format!("searches/{id}/start"), json!({})).await;
            assert!(status == 409 && reply["error"].as_str().unwrap().contains("missed some ways"), "{reply}");
        }
        let history = test.get("history?ioc=*.bad.example&ioc_type=domain%2Bsubdomains").await;
        let known: Vec<_> = history["searches"].as_array().unwrap().iter().map(|look| &look["result"]).collect();
        assert_eq!(known, ["partial", "partial", "no match"], "{history}");
        // Together, only the new one counts
        for (searches, result) in [(vec![old], "partial"), (vec![old, new], "no match")] {
            let (_, made) = test.post("investigations", json!({ "title": "A", "searches": searches })).await;
            let report = test.get(&format!("investigations/{}/report", made["id"])).await;
            let rows = report["results"].as_array().unwrap();
            let row = rows.iter().find(|row| row["ioc"] == "*.bad.example").unwrap();
            assert_eq!(row["result"], result, "{row}");
        }
    }

    #[tokio::test]
    async fn events_of_a_search_that_was_cut_off_need_access_too() {
        let test = Test::with_sign_in("cut-off", elastic_with_users(Arc::default()).await).await;
        let bob = test.browser("bob").await;
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        // The server died just after it saved an event of the index that eve can't read
        let file = test.dir.join(format!("{}.ndjson", search.trim_start_matches("searches/")));
        let text = std::fs::read_to_string(&file).unwrap();
        let end = text.find("\"index\":\"partial-old\"").unwrap();
        let end = end + text[end..].find('\n').unwrap() + 1;
        assert!(!text[..end].contains("\"type\":\"report\""));
        std::fs::write(&file, &text[..end]).unwrap();
        let access = Access::sign_in(elastic_with_users(Arc::default()).await, false, None, None).unwrap();
        let again = test.restarted(access).await;
        for (user, status) in [("bob", 200), ("ann", 200), ("eve", 403)] {
            let user = again.browser(user).await;
            for path in ["events", "timeline", "events.csv", "file"] {
                assert_eq!(user.status(&format!("{search}/{path}")).await, status, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn admins_manage_searches_but_see_no_more_results() {
        let busy = Arc::new(AtomicBool::new(true));
        let test = Test::with_sign_in("admins", elastic_with(Arc::default(), busy.clone()).await).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        assert_eq!(
            (&bob.get("session").await["admin"], &eve.get("session").await["admin"]),
            (&json!(false), &json!(true))
        );
        let search = bob.begin().await;
        while bob.get(&search).await["matches"] != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Only admins get in
        assert_eq!((test.status("admin").await, bob.status("admin").await), (401, 403));
        let (stop, priority) = (format!("admin/{search}/stop"), format!("admin/{search}/priority"));
        for (path, body) in [
            (stop.as_str(), json!({ "reason": "x" })),
            (&priority, json!({ "low": true, "reason": "x" })),
            ("admin/limits", json!({})),
        ] {
            assert_eq!(bob.post(path, body).await.0, 403, "{path}");
        }

        // They see the load, but not what was found
        let page = eve.get("admin").await;
        let shown = &page["searches"][0];
        assert_eq!(
            (&shown["owner"], &shown["state"], &shown["matches"]),
            (&json!("bob"), &json!("searching"), &Value::Null)
        );
        assert_eq!((&shown["progress"], &shown["load"]["seconds"]), (&json!({ "done": 1, "total": 2 }), &json!(0)));
        assert_eq!(page["most"], json!({ "requests": 4, "frozen_requests": 4 }));
        assert!(!page.to_string().contains("198.51.100"));
        assert_eq!(eve.status(&format!("{search}/events")).await, 403);
        assert_eq!(eve.post(&format!("{search}/stop"), json!({})).await.0, 403);

        // Others are always told why
        for reason in ["", "  ", "two\nlines", &"x".repeat(301)] {
            assert_eq!(eve.post(&stop, json!({ "reason": reason })).await.0, 400, "{reason:?}");
            assert_eq!(eve.post(&priority, json!({ "low": true, "reason": reason })).await.0, 400, "{reason:?}");
        }
        assert_eq!(eve.post(&priority, json!({ "low": true, "reason": "very large" })).await.0, 200);
        assert_eq!(bob.get(&search).await["low_priority"]["reason"], "very large");
        assert_eq!(eve.post(&stop, json!({ "reason": " cluster upgrade " })).await.0, 202);
        let stopped = bob.wait(&search, "stopped").await;
        assert_eq!(
            (&stopped["stopped_by"]["by"], &stopped["stopped_by"]["reason"]),
            (&json!("eve"), &json!("cluster upgrade"))
        );
        assert_eq!((&stopped["matches"], &stopped["coverage"]), (&json!(1), &json!("partial")));
        assert_eq!(eve.post(&stop, json!({ "reason": "again" })).await.0, 409);
        assert_eq!(eve.get("admin").await["searches"], json!([]));

        // Its owner still knows after a restart, and can carry on
        busy.store(false, Ordering::Relaxed);
        let again = test.restarted(with_admins(elastic_with_users(Arc::default()).await)).await;
        let (bob, eve) = (again.browser("bob").await, again.browser("eve").await);
        let after = bob.get(&search).await;
        assert_eq!((&after["stopped_by"], &after["low_priority"]), (&stopped["stopped_by"], &stopped["low_priority"]));
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let done = bob.wait(&search, "complete").await;
        assert_eq!((&done["stopped_by"], &done["low_priority"]["by"]), (&Value::Null, &json!("eve")));
        assert_eq!(eve.post(&priority, json!({ "low": false })).await.1["low_priority"], Value::Null);
        assert_eq!(eve.get(&search).await["matches"], Value::Null);
    }

    #[tokio::test]
    async fn searches_wait_for_the_limits() {
        let busy = Arc::new(AtomicBool::new(true));
        let test = Test::with_sign_in("limits", elastic_with(Arc::default(), busy.clone()).await).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        for bad in [
            json!({ "requests": 5 }),
            json!({ "searches": 0 }),
            json!({ "frozen_hours": { "from": 6, "to": 6 } }),
            json!({ "paused": "" }),
            json!({ "sarches": 1 }),
        ] {
            assert_eq!(eve.post("admin/limits", bad.clone()).await.0, 400, "{bad}");
        }
        assert_eq!(eve.post("admin/limits", json!({ "searches_each": 1, "searches": 2 })).await.0, 200);

        let state = async |search: &str| bob.get(search).await["state"].clone();
        let first = bob.begin().await;
        let second = bob.begin().await;
        let waiting = bob.get(&second).await;
        assert_eq!(waiting["state"], "waiting");
        assert!(waiting["message"].as_str().unwrap().contains("Each analyst may run 1"), "{waiting}");
        assert_eq!(bob.post(&format!("{second}/start"), json!({})).await.0, 409);
        // Someone else does not have to wait for bob, until the team's limit
        let other = ann.begin().await;
        ann.wait(&other, "searching").await;
        assert!(bob.get(&second).await["message"].as_str().unwrap().contains("whole team may run 2"));

        // One that waits can be stopped
        let third = bob.begin().await;
        assert_eq!(bob.post(&format!("{third}/stop"), json!({})).await.0, 202);
        bob.wait(&third, "stopped").await;
        assert_eq!(state(&second).await, "waiting");
        // The next one begins by itself
        bob.post(&format!("{first}/stop"), json!({})).await;
        bob.wait(&second, "searching").await;

        // Pausing
        assert_eq!(eve.post("admin/limits", json!({ "paused": "upgrade at noon" })).await.0, 200);
        assert_eq!(state(&second).await, "searching", "running ones go on");
        let fourth = bob.begin().await;
        let paused = bob.get(&fourth).await;
        assert_eq!(
            (&paused["state"], &paused["message"]),
            (&json!("waiting"), &json!("An admin has paused new searches: upgrade at noon"))
        );

        // The limits outlast a restart, but don't bind a server without admins
        busy.store(false, Ordering::Relaxed);
        let again = test.restarted(with_admins(elastic_with_users(Arc::default()).await)).await;
        assert_eq!(again.browser("eve").await.get("admin").await["limits"]["paused"], "upgrade at noon");
        let search = again.browser("bob").await.begin().await;
        assert_eq!(again.browser("bob").await.get(&search).await["state"], "waiting");
        let access = Access::sign_in(elastic_with_users(Arc::default()).await, false, None, None).unwrap();
        let restarted = test.restarted(access).await;
        let without = restarted.browser("bob").await;
        let search = without.begin().await;
        without.wait(&search, "complete").await;

        assert_eq!(eve.post("admin/limits", json!({})).await.0, 200);
        bob.wait(&fourth, "searching").await;

        // Without an audit log, as on a full disk, an admin can only stop searches
        std::fs::rename(test.dir.join("audit"), test.dir.join("aside")).unwrap();
        assert_eq!(eve.post("admin/limits", json!({ "searches": 1 })).await.0, 500);
        assert_eq!(eve.get("admin").await["limits"]["searches"], Value::Null);
        let low = json!({ "low": true, "reason": "x" });
        assert_eq!(eve.post(&format!("admin/{fourth}/priority"), low).await.0, 500);
        assert_eq!(eve.post(&format!("admin/{fourth}/stop"), json!({ "reason": "disk full" })).await.0, 202);
        while state(&fourth).await == "searching" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        bob.post(&format!("{second}/stop"), json!({})).await;
    }

    #[tokio::test]
    async fn frozen_data_waits_for_its_hours() {
        let test = Test::with_sign_in("hours", elastic_with_users(Arc::default()).await).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let from = (Time::now().hour() + 2) % 24;
        let hours = json!({ "from": from, "to": (from + 1) % 24 });
        let limits = json!({ "frozen_hours": hours, "searches_each": 1 });
        assert_eq!(eve.post("admin/limits", limits).await.0, 200);

        // Everything but frozen data is searched
        let first = bob.begin().await;
        let rests = loop {
            let seen = bob.get(&first).await;
            // What it has done can be shared a moment later
            if seen["rests_until"] == from && seen["report"]["progress"]["done"] == 1 {
                break seen;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!((&rests["state"], &rests["matches"]), (&json!("searching"), &json!(1)));
        assert_eq!(rests["frozen_hours"], hours);
        assert_eq!(rests["report"]["results"][1]["result"], "partial", "never no match");
        // It does not keep others from running, and can be stopped
        let second = bob.begin().await;
        while bob.get(&second).await["rests_until"] != from {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(bob.post(&format!("{second}/stop"), json!({})).await.0, 202);
        bob.wait(&second, "stopped").await;

        assert_eq!(eve.post("admin/limits", json!({})).await.0, 200);
        let done = bob.wait(&first, "complete").await;
        assert_eq!((&done["rests_until"], &done["frozen_hours"]), (&Value::Null, &Value::Null));
    }

    #[tokio::test]
    async fn earlier_searches_of_an_ioc_say_what_they_covered() {
        let test = Test::with_sign_in("history", elastic_with_users(Arc::default()).await).await;
        assert_eq!(test.status("history?ioc=198.51.100.1&ioc_type=ip").await, 401);
        assert_eq!(test.post("history", json!({ "iocs": [] })).await.0, 401);
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let asked = json!({ "iocs": [
            { "ioc": "198.51.100.1", "ioc_type": "ip" }, { "ioc": "198.51.100.2", "ioc_type": "ip" },
            { "ioc": "192.0.2.1", "ioc_type": "ip" }, { "ioc": "nonsense", "ioc_type": "nonsense" }
        ] });
        let ask = async |who: &Test| who.post("history", asked.clone()).await.1["iocs"].clone();
        assert_eq!(ask(&bob).await, json!([]));

        // A planned search has not looked at anything
        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        assert_eq!(ask(&eve).await, json!([]));
        let listed = eve.get("history?ioc=198.51.100.1&ioc_type=ip").await;
        assert_eq!(
            (&listed["searches"][0]["state"], &listed["searches"][0]["searched"]),
            (&json!("ready"), &json!(false))
        );

        // Without the frozen index it is partial
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "exclude" } })).await;
        bob.wait(&search, "partial").await;
        let seen = ask(&ann).await;
        assert_eq!(seen.as_array().unwrap().len(), 2);
        let latest = &seen[0]["latest"];
        assert_eq!(
            (&seen[0]["searches"], &seen[0]["running"], &seen[0]["latest_match"]["id"]),
            (&json!(1), &Value::Null, &latest["id"])
        );
        assert_eq!(
            (&latest["owner"], &latest["result"], &latest["events"], &latest["events_minimum"]),
            (&json!("bob"), &json!("match"), &json!(1), &json!(true))
        );
        assert_eq!(
            latest["indices"],
            json!({ "total": 2, "searched": 1, "partial": 0, "unmapped": 0, "not_searched": 1 })
        );
        assert_eq!((&latest["coverage"], &latest["reasons"]), (&json!("partial"), &json!(["excluded"])));
        let second = &seen[1];
        assert_eq!(
            (&second["latest"]["result"], &second["latest_match"], &second["hidden_results"]),
            (&json!("partial"), &Value::Null, &json!(false))
        );

        // Then the rest is searched too, and it is still one search
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        bob.wait(&search, "complete").await;
        let seen = ask(&ann).await;
        assert_eq!(
            (&seen[0]["searches"], &seen[0]["latest"]["events"], &seen[1]["latest"]["result"]),
            (&json!(1), &json!(2), &json!("no match"))
        );
        assert_eq!(seen[1]["latest"]["indices"]["searched"], 2);

        // eve can't read all of the data. She sees the search, and that results are
        // hidden, in the same way for the IOC that matched and the one that didn't.
        let hidden = ask(&eve).await;
        for place in [0, 1] {
            let mut open = seen[place].clone();
            for field in
                ["result", "events", "events_minimum", "first_match", "last_match", "reasons", "no_data_before"]
            {
                open["latest"][field] = Value::Null;
            }
            open["latest"]["can_read"] = json!(false);
            open["latest_match"] = Value::Null;
            open["hidden_results"] = json!(true);
            assert_eq!(hidden[place], open);
        }

        // A server that lost its database, or kept it, says the same
        for lose in [false, true] {
            let access = Access::sign_in(elastic_with_users(Arc::default()).await, false, None, None).unwrap();
            let lost: &[&str] = if lose { &["lauger.db", "lauger.db-wal", "lauger.db-shm"] } else { &[] };
            let again = test.restarted_without(access, lost).await;
            assert_eq!(ask(&again.browser("ann").await).await, seen);
            assert_eq!(ask(&again.browser("eve").await).await, hidden);
        }
    }

    #[tokio::test]
    async fn metrics_count_the_team_but_hide_what_was_found() {
        let test = Test::with_sign_in("metrics", elastic_with_users(Arc::default()).await).await;
        assert_eq!(test.status("metrics").await, 401);
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        assert_eq!(bob.get("metrics").await["searches"], 0); // only planned
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "exclude" } })).await;
        bob.wait(&search, "partial").await;
        assert_eq!(bob.get("metrics").await["searched"]["events"], 1);
        // Searching the rest adds only the rest
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        bob.wait(&search, "complete").await;

        let (seen, hidden) = (bob.get("metrics?days=30").await, eve.get("metrics?days=30").await);
        let searched = json!({
            "iocs": 2, "different_iocs": 2, "events": 2, "bytes": 20, "indices": 2, "tiers": [
                { "tier": "frozen", "indices": 1, "events": 1, "bytes": 10 },
                { "tier": "hot", "indices": 1, "events": 1, "bytes": 10 }
            ]
        });
        assert_eq!((&seen["searches"], &seen["searched"]), (&json!(1), &searched));
        assert_eq!((&hidden["searches"], &hidden["searched"]), (&json!(1), &searched));
        assert_eq!(seen["found"], json!({ "iocs": 1, "events": 2, "searches": 1, "hidden_searches": 0 }));
        assert_eq!(hidden["found"], json!({ "iocs": 0, "events": 0, "searches": 0, "hidden_searches": 1 }));

        assert_eq!(seen["saved"]["setting"], json!({ "minutes_per_query": 2, "set_by": null }));
        assert_eq!(eve.post("metrics", json!({ "minutes_per_query": 0 })).await.0, 400);
        assert_eq!(eve.post("metrics", json!({ "minutes_per_query": 7 })).await.0, 200);
        assert_eq!(bob.get("metrics").await["saved"]["setting"], json!({ "minutes_per_query": 7, "set_by": "eve" }));
        assert_eq!(bob.status("metrics?days=0").await, 400);

        // Another server reads the same back from the folder
        let access = Access::sign_in(elastic_with_users(Arc::default()).await, false, None, None).unwrap();
        let again = test.restarted(access).await;
        let read = again.browser("bob").await.get("metrics?days=30").await;
        assert_eq!((&read["searched"], &read["saved"]["setting"]["minutes_per_query"]), (&searched, &json!(7)));
        // What was found too, for whoever can read the data, without opening anything first
        let ann = again.browser("ann").await.get("metrics").await;
        assert_eq!((&read["found"], &ann["found"]), (&seen["found"], &seen["found"]));
        assert_eq!(again.browser("eve").await.get("metrics").await["found"], hidden["found"]);
    }

    /// Every request the server answers, and what it writes in the audit log
    const AUDITED: [(&str, &str); 112] = [
        ("GET /api/preferences", ""),
        ("POST /api/preferences", ""),
        ("GET /api/searches/{id}/affected", "open-events"),
        ("GET /api/investigations/{id}/affected", "open-report"),
        ("GET /api/session", ""),
        ("POST /api/sign-in", "sign-in"),
        ("POST /api/sign-out", "sign-out"),
        // Coming back from the identity provider is the sign-in
        ("POST /api/sso", ""),
        ("GET /sso/oidc", "sign-in"),
        ("POST /sso/saml", "sign-in"),
        // Names of data that the analyst can see in Elasticsearch
        ("GET /api/targets", ""),
        ("POST /api/fields", ""),
        // Only reads what the analyst sent
        ("POST /api/iocs", ""),
        ("POST /api/import", ""),
        ("GET /api/templates", ""),
        ("GET /api/templates/{id}", ""),
        ("GET /api/checklists", ""),
        ("POST /api/checklists", "change-checklist"),
        ("POST /api/checklists/{id}", "change-checklist"),
        ("POST /api/checklists/{id}/delete", "change-checklist"),
        ("POST /api/investigations/{id}/checklist", "change-investigation"),
        ("POST /api/investigations/{id}/marks/several", "change-investigation"),
        ("GET /api/ioc-lists", ""),
        ("GET /api/ioc-lists/{id}", ""),
        ("POST /api/ioc-lists", "change-ioc-list"),
        ("POST /api/ioc-lists/{id}", "change-ioc-list"),
        ("POST /api/ioc-lists/{id}/delete", "change-ioc-list"),
        ("POST /api/templates", "create-template"),
        // Names of data and fields, like `fields`
        ("POST /api/templates/check", ""),
        ("POST /api/templates/{id}", "change-template"),
        ("POST /api/templates/{id}/delete", "delete-template"),
        // Only totals
        ("GET /api/metrics", ""),
        ("POST /api/metrics", "change-setting"),
        // Only for those who see their colleagues there
        ("GET /api/metrics/people", "open-people-metrics"),
        ("POST /api/admin/metrics/people", "change-setting"),
        // Once for each search whose results are shown
        ("POST /api/history", "open-history"),
        ("GET /api/history", "open-history"),
        // Only how many IOCs matched
        ("GET /api/searches", ""),
        // Which searches the list has, and whose they are
        ("GET /api/searches/ids", ""),
        ("GET /api/searches/analysts", ""),
        ("POST /api/searches", "create-search"),
        ("POST /api/searches/{id}/start", "start-search"),
        ("POST /api/searches/{id}/again", "create-search"),
        ("POST /api/searches/{id}/stop", "stop-search"),
        ("POST /api/searches/{id}/name", "name-search"),
        ("POST /api/searches/{id}/delete", "delete-search"),
        // Once for each search
        ("POST /api/searches/delete", "delete-search"),
        // Only which of them could be deleted
        ("POST /api/searches/delete/check", ""),
        // Only once there are results
        ("GET /api/searches/{id}", "open-results"),
        ("GET /api/searches/{id}/events", "open-events"),
        ("GET /api/searches/{id}/timeline", "open-events"),
        // What was asked for, which everyone sees anyway
        ("GET /api/searches/{id}/query", ""),
        ("GET /api/searches/{id}/kibana", "open-in-kibana"),
        ("GET /api/searches/{id}/kibana/around", "open-in-kibana"),
        ("GET /api/investigations/{id}/related", ""),
        ("GET /api/searches/{id}/events.csv", "export-events"),
        ("GET /api/searches/{id}/file", "export-file"),
        // What the team wrote, and which searches there are
        ("GET /api/investigations", ""),
        ("POST /api/investigations", "create-investigation"),
        // With the notes, which can tell of results
        ("GET /api/investigations/{id}", "open-investigation"),
        ("POST /api/investigations/{id}", "change-investigation"),
        ("POST /api/investigations/{id}/searches", "change-investigation"),
        ("POST /api/investigations/{id}/notes", "change-investigation"),
        ("GET /api/investigations/{id}/notes/{note}", "open-investigation"),
        ("POST /api/investigations/{id}/notes/{note}", "change-investigation"),
        // It also opens the report
        ("POST /api/investigations/{id}/marks", "change-investigation"),
        ("POST /api/investigations/{id}/steps", "change-investigation"),
        ("POST /api/investigations/{id}/steps/{step}", "change-investigation"),
        ("POST /api/investigations/{id}/timeline", "change-investigation"),
        ("POST /api/investigations/{id}/timeline/{entry}", "change-investigation"),
        ("GET /api/investigations/{id}/report", "open-report"),
        ("GET /api/investigations/{id}/report.html", "export-report"),
        ("GET /api/investigations/{id}/report.csv", "export-report"),
        // Who uses lauger, and what they have open. Only a new picture changes something
        ("GET /api/people", ""),
        ("POST /api/people/around", ""),
        ("GET /api/people/pictures/{name}", ""),
        ("POST /api/people/picture", "change-picture"),
        ("POST /api/people/profile", "change-profile"),
        ("POST /api/admin/people/remove-picture", "change-picture"),
        ("GET /api/admin/sign-ins", ""),
        ("POST /api/admin/sign-ins/end", "end-sessions"),
        // The list of searches again, and how busy they are
        ("GET /api/admin", ""),
        ("GET /api/admin/clusters", ""),
        ("GET /api/admin/audit", "open-audit-log"),
        // Which searches are past a limit. How much they hold needs access to their data
        ("GET /api/admin/expiry", ""),
        ("POST /api/admin/expiry", "change-expiry"),
        ("POST /api/searches/{id}/keep", "keep-events"),
        ("POST /api/investigations/{id}/keep", "keep-events"),
        ("POST /api/admin/limits", "change-limits"),
        ("POST /api/admin/webhook", "change-webhook"),
        ("POST /api/admin/kibana", "change-kibana"),
        ("POST /api/admin/sharing", "change-sharing"),
        ("POST /api/admin/message", "change-message"),
        ("POST /api/admin/names", "link-user-name"),
        ("POST /api/admin/names/remove", "unlink-user-name"),
        ("POST /api/admin/common-values", "change-common-values"),
        ("POST /api/admin/common-values/remove", "change-common-values"),
        // Which links the menu has
        ("GET /api/team-links", ""),
        ("POST /api/admin/team-links", "change-team-links"),
        ("POST /api/admin/team-links/remove", "change-team-links"),
        ("POST /api/admin/updates", "change-updates"),
        ("POST /api/admin/updates/check", "check-for-updates"),
        ("POST /api/admin/updates/now", "ask-for-update"),
        ("POST /api/admin/searches/{id}/priority", "change-priority"),
        ("POST /api/admin/searches/{id}/stop", "admin-stop-search"),
        // Like the list of searches, and which of these someone has read or follows
        ("GET /api/notifications", ""),
        ("POST /api/notifications/read", ""),
        ("POST /api/searches/{id}/follow", ""),
        // Only what someone wants to be reminded of
        ("POST /api/searches/{id}/reminder", ""),
        // The same lists of searches and investigations
        ("GET /api/home", ""),
        // Which of the caller's own searches a restart cut off
        ("GET /api/interrupted", ""),
        // Carrying on with them. Taking them off the list starts nothing
        ("POST /api/interrupted", "start-search"),
    ];

    /// What scripts can rely on, as API.md promises. Never take one away or rename it.
    const STABLE: &[&str] = &[
        "GET /api/v1/session",
        "GET /api/v1/targets",
        "POST /api/v1/fields",
        "GET /api/v1/templates",
        "POST /api/v1/iocs",
        "POST /api/v1/import",
        "GET /api/v1/history",
        "POST /api/v1/history",
        "GET /api/v1/searches",
        "POST /api/v1/searches",
        "GET /api/v1/searches/{id}",
        "POST /api/v1/searches/{id}/start",
        "POST /api/v1/searches/{id}/stop",
        "POST /api/v1/searches/{id}/again",
        "GET /api/v1/searches/{id}/events",
        "GET /api/v1/searches/{id}/events.csv",
        "GET /api/v1/searches/{id}/file",
        "GET /api/v1/searches/{id}/query",
        "GET /api/v1/searches/{id}/timeline",
    ];

    /// One pixel, as a PNG file
    const PICTURE: &str =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

    /// The requests in the program's source, except for the page's own files
    fn requests() -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let mark = [".route", "("].concat();
        for file in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for route in text.split(&mark).skip(1) {
                let route = route.trim_start();
                let Some((route, rest)) = route.strip_prefix('"').and_then(|route| route.split_once('"')) else {
                    continue;
                };
                // Those in `stable` are written without what comes before them
                let nested = path.ends_with("api.rs") && !["/api", "/sso"].iter().any(|start| route.starts_with(start));
                let path = if nested { format!("/api/v1{route}") } else { route.to_string() };
                if !["/api", "/sso"].iter().any(|start| path.starts_with(start)) {
                    continue;
                }
                let handlers = rest.split([';', '\n']).next().unwrap();
                for method in ["get", "post", "put", "patch", "delete"] {
                    if [" ", "."].iter().any(|before| handlers.contains(&format!("{before}{method}("))) {
                        found.insert(format!("{} {path}", method.to_uppercase()));
                    }
                }
            }
        }
        found
    }

    impl Test {
        /// The audit log without the lines that say the server started
        pub fn audited(&self) -> Vec<Value> {
            let mut files: Vec<PathBuf> =
                std::fs::read_dir(self.dir.join("audit")).unwrap().map(|file| file.unwrap().path()).collect();
            files.sort();
            let text: String = files.iter().map(|path| std::fs::read_to_string(path).unwrap()).collect();
            let lines = text.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
            lines.filter(|line| line["event"]["action"] != "start-server").collect()
        }

        /// Wait without opening the results, which would be written down
        pub async fn wait_quietly(&self, state: &str) {
            for _ in 0..500 {
                if self.get("searches").await["searches"][0]["state"] == state {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("never {state}");
        }

        /// The actions written since the last call, with who and the outcome
        fn new_actions(&self, seen: &mut usize) -> Vec<String> {
            let lines = self.audited();
            let new = lines[*seen..].iter().map(|line| {
                let text = |value: &Value| value.as_str().unwrap_or("?").to_string();
                [&line["user"]["name"], &line["event"]["action"], &line["event"]["outcome"]].map(text).join(" ")
            });
            let new = new.collect();
            *seen = lines.len();
            new
        }
    }

    #[tokio::test]
    async fn every_request_that_matters_is_in_the_audit_log() {
        let known: BTreeSet<String> = AUDITED.iter().map(|(request, _)| request.to_string()).collect();
        let missing = "decide what each new request writes in the audit log, add it to AUDITED, and call it below";
        let (stable, others): (BTreeSet<String>, _) =
            requests().into_iter().partition(|name| name.contains("/api/v1/"));
        assert_eq!(stable, STABLE.iter().map(|name| name.to_string()).collect());
        // They do the same without the version
        let all: BTreeSet<String> = stable.iter().map(|name| name.replace("/v1/", "/")).chain(others).collect();
        assert_eq!(all, known, "{missing}");

        let stuck = Arc::new(AtomicBool::new(true));
        let flag = stuck.clone();
        let elastic = crate::fake::fake_with_auth(move |auth, path, body| {
            if path.ends_with("/_search") && flag.load(Ordering::Relaxed) {
                return (429, Value::Null);
            }
            if path.starts_with("/_resolve") {
                return (200, json!({}));
            }
            user_answer(auth, path, body, false)
        })
        .await;
        let elastic = Elastic { first_wait: Duration::from_secs(60), ..elastic };
        let updates_itself = |server: &mut Server| {
            server.updater = server.dir().join("state.json");
            std::fs::write(&server.updater, r#"{ "settings": {} }"#).unwrap();
        };
        let test = Test::with_server("audit", with_admins(elastic), updates_itself).await;
        let mut seen = 0;
        let mut called: BTreeSet<&str> = BTreeSet::from(["POST /api/sso", "GET /sso/oidc", "POST /sso/saml"]); // in the test for single sign-on

        let refused = json!({ "username": "Hunter2-typed-in-the-wrong-box", "password": "wrong-password" });
        assert_eq!(test.post("sign-in", refused).await.0, 401);
        assert_eq!(test.new_actions(&mut seen), ["? sign-in failure"]);
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        assert_eq!(test.new_actions(&mut seen), ["bob sign-in success", "eve sign-in success"]);
        called.insert("POST /api/sign-in");

        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        called.insert("POST /api/searches");
        assert_eq!(test.new_actions(&mut seen), ["bob create-search success"]);
        let go = json!({ "tiers": { "frozen": "search" } });
        let setup: [(&'static str, Value); 3] = [("start", go.clone()), ("stop", json!({})), ("start", go)];
        for (what, body) in setup {
            assert_eq!(bob.post(&format!("{search}/{what}"), body).await.0, 202);
            assert_eq!(test.new_actions(&mut seen), [format!("bob {what}-search success")]);
            if what == "stop" {
                bob.wait_quietly("stopped").await;
                stuck.store(false, Ordering::Relaxed);
            }
        }
        called.extend(["POST /api/searches/{id}/start", "POST /api/searches/{id}/stop"]);
        bob.wait_quietly("complete").await;
        assert_eq!(test.new_actions(&mut seen), [""; 0]);

        // The rest, in order. The template has id 1.
        let template = json!({ "name": "Web", "type": "ip", "target": "logs" });
        let id = search.strip_prefix("searches/").unwrap();
        let mark = json!({ "ioc": "198.51.100.1", "ioc_type": "ip", "mark": "expected", "reason": "say why" });
        let soon = iso(Time::now().plus_days(9).millis());
        let keep = json!({ "until": soon, "reason": "say why" });
        let calls = [
            ("GET /api/session", Value::Null),
            ("GET /api/targets", Value::Null),
            ("POST /api/fields", json!({ "target": "logs" })),
            ("POST /api/iocs", json!({ "iocs": "198.51.100.1" })),
            ("POST /api/import", json!({ "text": "ioc\n198.51.100.1\n" })),
            ("GET /api/metrics", Value::Null),
            ("POST /api/metrics", json!({ "minutes_per_query": 3 })),
            ("POST /api/ioc-lists", json!({ "name": "C2", "iocs": "198.51.100.1" })),
            ("GET /api/ioc-lists", Value::Null),
            ("GET /api/ioc-lists/{id}", Value::Null),
            ("POST /api/ioc-lists/{id}", json!({ "name": "C2", "iocs": "198.51.100.2", "version": 1 })),
            ("POST /api/ioc-lists/{id}/delete", json!({})),
            ("POST /api/templates", template.clone()),
            ("GET /api/templates", Value::Null),
            ("GET /api/templates/{id}", Value::Null),
            ("POST /api/templates/check", json!({ "target": "day" })),
            ("POST /api/templates/{id}", template),
            ("POST /api/templates/{id}/delete", json!({})),
            ("GET /api/searches", Value::Null),
            ("GET /api/searches/ids", Value::Null),
            ("GET /api/searches/analysts", Value::Null),
            ("POST /api/searches/delete/check", json!({ "ids": [id] })),
            ("POST /api/history", json!({ "iocs": [{ "ioc": "198.51.100.1", "ioc_type": "ip" }] })),
            ("GET /api/notifications", Value::Null),
            ("GET /api/home", Value::Null),
            ("GET /api/team-links", Value::Null),
            ("GET /api/people", Value::Null),
            ("POST /api/people/around", json!({ "active": true, "at": null })),
            ("POST /api/people/picture", json!({ "picture": PICTURE })),
            ("POST /api/people/profile", json!({ "role": "say", "contact": "", "time_zone": null })),
            ("GET /api/preferences", Value::Null),
            ("POST /api/preferences", json!({ "time_zone": "Asia/Tokyo" })),
            ("POST /api/notifications/read", json!({ "ids": [1] })),
            ("POST /api/searches/{id}/follow", json!({ "follow": true })),
            ("POST /api/searches/{id}/reminder", json!({ "days": 7 })),
            ("GET /api/searches/{id}/events", Value::Null),
            ("GET /api/searches/{id}/query", Value::Null),
            ("GET /api/searches/{id}/events.csv", Value::Null),
            ("GET /api/searches/{id}/file", Value::Null),
            ("GET /api/searches/{id}", Value::Null),
            ("POST /api/investigations", json!({ "title": "say so" })),
            ("GET /api/investigations", Value::Null),
            ("GET /api/investigations/{id}", Value::Null),
            ("POST /api/investigations/{id}", json!({ "version": 1, "summary": "say more" })),
            ("POST /api/investigations/{id}/searches", json!({ "add": [id] })),
            ("POST /api/investigations/{id}/notes", json!({ "text": "say 198.51.100.1" })),
            ("POST /api/investigations/{id}/notes/{note}", json!({ "version": 1, "text": "say it" })),
            ("POST /api/investigations/{id}/steps", json!({ "text": "say 198.51.100.1" })),
            ("POST /api/investigations/{id}/steps/{step}", json!({ "version": 1, "text": "say it", "done": true })),
            ("POST /api/investigations/{id}/timeline", json!({ "time": "2026-07-01T00:00:00Z", "text": "say when" })),
            (
                "POST /api/investigations/{id}/timeline/{entry}",
                json!({ "version": 1, "time": "2026-07-01T00:00:00Z", "text": "say who" }),
            ),
            ("GET /api/investigations/{id}/related", Value::Null),
            ("POST /api/checklists", json!({ "name": "Phishing", "steps": ["say why"] })),
            ("GET /api/checklists", Value::Null),
            ("POST /api/investigations/{id}/checklist", json!({ "checklist": 1 })),
            ("POST /api/checklists/{id}", json!({ "name": "Phishing", "steps": ["say more"], "version": 1 })),
            ("POST /api/checklists/{id}/delete", json!({})),
            ("GET /api/investigations/{id}/report", Value::Null),
            ("POST /api/investigations/{id}/marks", mark),
            (
                "POST /api/investigations/{id}/marks/several",
                json!({ "iocs": [{ "ioc": "198.51.100.1", "ioc_type": "ip", "replaces": 1 }], "mark": null }),
            ),
            ("GET /api/investigations/{id}/report.html", Value::Null),
            ("GET /api/investigations/{id}/report.csv", Value::Null),
            ("POST /api/searches/{id}/keep", json!({ "until": null })),
            ("POST /api/investigations/{id}/keep", keep),
        ];
        // ann hasn't opened anything yet
        let ann = test.browser("ann").await;
        let own = ann.create().await;
        ann.wait(&own, "ready").await;
        test.new_actions(&mut seen);
        for (request, body) in calls {
            let (method, path) = request.split_once(" /api/").unwrap();
            let path = path
                .replace("{note}", "1")
                .replace("{step}", "1")
                .replace("{entry}", "1")
                .replace("{id}", if path.starts_with("searches") { id } else { "1" });
            if method == "GET" {
                assert_eq!(ann.status(&path).await, 200, "{request}");
            } else {
                assert!(ann.post(&path, body).await.0 < 300, "{request}");
            }
            let action = AUDITED.iter().find(|(known, _)| *known == request).unwrap().1;
            let expected: Vec<String> =
                (!action.is_empty()).then(|| format!("ann {action} success")).into_iter().collect();
            assert_eq!(test.new_actions(&mut seen), expected, "{request}");
            called.insert(request);
        }

        let people = ann.get("people").await;
        let picture = people["people"].as_array().unwrap().iter().find_map(|one| one["picture"].as_str()).unwrap();
        assert_eq!(ann.status(&format!("people/pictures/{picture}")).await, 200);
        assert_eq!(test.new_actions(&mut seen), [""; 0]);
        called.insert("GET /api/people/pictures/{name}");

        // What only admins do. eve is one, and ann is refused.
        stuck.store(true, Ordering::Relaxed);
        let choice = json!({ "tiers": { "frozen": "search" } });
        assert_eq!(ann.post(&format!("{own}/start"), choice).await.0, 202);
        test.new_actions(&mut seen);
        for (request, body) in [
            ("GET /api/admin", Value::Null),
            ("GET /api/admin/clusters", Value::Null),
            ("GET /api/admin/expiry", Value::Null),
            ("POST /api/admin/expiry", json!({ "days": 90, "seen": 0 })),
            ("POST /api/admin/limits", json!({ "searches_each": 3 })),
            ("POST /api/admin/webhook", json!({ "address": null })),
            ("POST /api/admin/message", json!({ "text": "Slow today" })),
            ("POST /api/admin/kibana", json!({ "address": "https://kibana.example.com/s/soc" })),
            ("POST /api/admin/sharing", json!({ "clusters": false, "lists": true, "timelines": true })),
            ("POST /api/admin/metrics/people", json!({ "access": "admins" })),
            ("POST /api/admin/names", json!({ "old": "old/ann", "new": "native1/ann", "reason": "moved" })),
            ("POST /api/admin/names/remove", json!({ "old": "old/ann" })),
            ("POST /api/admin/common-values", json!({ "value": "*.corp.example", "what": "our own" })),
            ("POST /api/admin/common-values/remove", json!({ "value": "*.corp.example" })),
            ("POST /api/admin/team-links", json!({ "name": "Kibana", "address": "https://kibana.example.com" })),
            ("POST /api/admin/team-links/remove", json!({ "name": "Kibana" })),
            ("POST /api/admin/updates", json!({ "automatic": false, "hours": null })),
            ("POST /api/admin/updates/check", json!({})),
            ("POST /api/admin/updates/now", json!({})),
            ("GET /api/admin/sign-ins", Value::Null),
            ("POST /api/admin/people/remove-picture", json!({ "id": "native1/ann" })),
            ("POST /api/admin/searches/{id}/priority", json!({ "low": true, "reason": "large" })),
            ("POST /api/admin/searches/{id}/stop", json!({ "reason": "upgrade" })),
        ] {
            let (method, path) = request.split_once(" /api/").unwrap();
            let path = path.replace("searches/{id}", &own);
            let action = AUDITED.iter().find(|(known, _)| *known == request).unwrap().1;
            if method == "GET" {
                assert_eq!((ann.status(&path).await, eve.status(&path).await), (403, 200));
                assert_eq!(test.new_actions(&mut seen), [""; 0]);
            } else {
                assert_eq!(ann.post(&path, body.clone()).await.0, 403, "{request}");
                assert!(eve.post(&path, body).await.0 < 300, "{request}");
                assert_eq!(
                    test.new_actions(&mut seen),
                    [format!("ann {action} failure"), format!("eve {action} success")]
                );
            }
            called.insert(request);
        }
        let request = format!("{search}/kibana?ioc=198.51.100.1&ioc_type=ip");
        assert_eq!((ann.status(&request).await, eve.status(&request).await), (200, 403));
        assert_eq!(test.new_actions(&mut seen), ["ann open-in-kibana success", "eve open-in-kibana failure"]);
        called.insert("GET /api/searches/{id}/kibana");
        let request = format!("{search}/kibana/around?field=host.name&value=pc-1&time=2026-07-01T00:00:00Z");
        assert_eq!((ann.status(&request).await, eve.status(&request).await), (200, 403));
        assert_eq!(test.new_actions(&mut seen), ["ann open-in-kibana success", "eve open-in-kibana failure"]);
        called.insert("GET /api/searches/{id}/kibana/around");
        for who in [&ann, &eve, &eve] {
            assert_eq!(who.status("metrics/people?days=30").await, 200);
        }
        assert_eq!(test.new_actions(&mut seen), ["eve open-people-metrics success"]);
        called.insert("GET /api/metrics/people");
        // Reading the log is in the log too, once for each filter
        let request = "admin/audit?user=ann&before=5";
        assert_eq!((ann.status(request).await, eve.status(request).await), (403, 200));
        assert_eq!(eve.status("admin/audit?user=ann").await, 200);
        assert_eq!(test.new_actions(&mut seen), ["ann open-audit-log failure", "eve open-audit-log success"]);
        assert_eq!(eve.status("admin/audit?to=2026-13-01").await, 400);
        assert_eq!(eve.status("admin/audit?usr=ann").await, 400);
        let log = eve.get("admin/audit?user=ann&action=start-search").await;
        assert_eq!(log["entries"][0]["user"], "native1/ann");
        assert_eq!(log["entries"][0]["details"]["search"]["owner"], "native1/ann");
        assert_eq!((&log["next"], &log["damaged"], log.to_string().contains("hash")), (&Value::Null, &json!(0), false));
        test.new_actions(&mut seen);
        called.insert("GET /api/admin/audit");
        let line = test.audited().into_iter().rfind(|line| line["event"]["action"] == "admin-stop-search").unwrap();
        assert_eq!(
            (&line["lauger"]["reason"], &line["lauger"]["search"]["owner"]),
            (&json!("upgrade"), &json!("native1/ann"))
        );
        stuck.store(false, Ordering::Relaxed);

        // Looking at events in another way counts once. bob is new to them.
        for path in ["affected", "timeline", "events", "events?limit=1"] {
            assert_eq!(bob.status(&format!("{search}/{path}")).await, 200);
        }
        assert_eq!(test.new_actions(&mut seen), ["bob open-events success"]);
        called.insert("GET /api/searches/{id}/timeline");
        called.insert("GET /api/searches/{id}/affected");
        assert_eq!(bob.status("investigations/1/affected").await, 200);
        assert_eq!(test.new_actions(&mut seen), ["bob open-report success"]);
        called.insert("GET /api/investigations/{id}/affected");
        let history = "history?ioc=198.51.100.1&ioc_type=ip";
        for _ in 0..2 {
            assert_eq!(bob.status(history).await, 200);
        }
        assert_eq!(test.new_actions(&mut seen), ["bob open-history success"]);
        called.insert("GET /api/history");
        for _ in 0..2 {
            assert_eq!(bob.status("investigations/1/notes/1").await, 200);
        }
        assert_eq!(test.new_actions(&mut seen), ["bob open-investigation success"]);
        called.insert("GET /api/investigations/{id}/notes/{note}");

        // Searching again uses what the search found, so others need access to it
        assert_eq!(bob.post(&format!("{search}/again"), json!({})).await.0, 201);
        let line = test.audited().pop().unwrap();
        assert_eq!(line["lauger"]["search"]["earlier"], id);
        assert_eq!(eve.post(&format!("{search}/again"), json!({})).await.0, 403);
        assert_eq!(ann.post(&format!("{search}/again"), json!({})).await.0, 201);
        let expected = [
            "bob create-search success",
            "eve take-over-search failure",
            "ann take-over-search success",
            "ann create-search success",
        ];
        assert_eq!(test.new_actions(&mut seen), expected);
        called.insert("POST /api/searches/{id}/again");

        // ann's own, which the admin stopped
        for (who, status) in [(&bob, 403), (&ann, 200)] {
            assert_eq!(who.post(&format!("{own}/name"), json!({ "name": "Beacons" })).await.0, status);
        }
        assert_eq!(test.new_actions(&mut seen), ["bob name-search failure", "ann name-search success"]);
        called.insert("POST /api/searches/{id}/name");
        for (who, status) in [(&bob, 403), (&ann, 200)] {
            assert_eq!(who.post(&format!("{own}/delete"), json!({})).await.0, status);
        }
        assert_eq!(test.new_actions(&mut seen), ["bob delete-search failure", "ann delete-search success"]);
        called.insert("POST /api/searches/{id}/delete");
        for (who, outcome) in [(&bob, "failure"), (&ann, "success")] {
            let planned = ann.create().await;
            ann.wait(&planned, "ready").await;
            test.new_actions(&mut seen);
            let ids = json!({ "ids": [planned.strip_prefix("searches/").unwrap()] });
            assert_eq!(who.post("searches/delete", ids).await.0, 200);
            assert_eq!(test.new_actions(&mut seen).len(), 1, "{outcome}");
            assert!(test.audited().pop().unwrap()["event"]["outcome"] == outcome);
        }
        called.insert("POST /api/searches/delete");

        // Refusals
        for path in ["events", "timeline", "events.csv", "file"] {
            assert_eq!(eve.status(&format!("{search}/{path}")).await, 403);
        }
        for path in ["start", "stop"] {
            assert_eq!(eve.post(&format!("{search}/{path}"), json!({})).await.0, 403);
        }
        let refused = ["open-events", "export-events", "export-file", "start-search", "stop-search"];
        assert_eq!(test.new_actions(&mut seen), refused.map(|action| format!("eve {action} failure")));
        // She sees that there is a search, but no results
        eve.get(&search).await;
        assert_eq!(eve.get(history).await["searches"][0]["can_read"], false);
        assert_eq!(test.new_actions(&mut seen), [""; 0]);

        // With nothing cut off by a restart, these start nothing
        assert_eq!(bob.status("interrupted").await, 200);
        assert_eq!(bob.post("interrupted", json!({ "action": "resume" })).await.0, 200);
        assert_eq!(test.new_actions(&mut seen), [""; 0]);
        called.extend(["GET /api/interrupted", "POST /api/interrupted"]);

        assert_eq!(bob.post("sign-out", json!({})).await.0, 200);
        assert_eq!(test.new_actions(&mut seen), ["bob sign-out success"]);
        called.insert("POST /api/sign-out");
        let whose = json!({ "id": "native1/ann", "reason": "lost laptop" });
        assert_eq!(ann.post("admin/sign-ins/end", whose.clone()).await.0, 403);
        assert_eq!(eve.post("admin/sign-ins/end", whose).await.0, 200);
        assert_eq!(test.new_actions(&mut seen), ["ann end-sessions failure", "eve end-sessions success"]);
        called.insert("POST /api/admin/sign-ins/end");
        assert_eq!(called, AUDITED.iter().map(|(request, _)| *request).collect(), "{missing}");

        // Everything has an address, and nothing secret or from an event is there
        let lines = test.audited();
        assert!(lines.iter().all(|line| line["source"]["ip"] == "127.0.0.1"));
        let text = json!(lines).to_string();
        for secret in ["Hunter2", "wrong-password", "Basic", "Ym9iOnB3", "say ", "198.51.100"] {
            assert!(!text.contains(secret), "{secret}");
        }
        assert!(crate::audit::check(&test.dir.join("audit")).is_ok());
    }

    #[tokio::test]
    async fn without_an_audit_log_nothing_leaves_the_server() {
        let test = Test::with_sign_in("unaudited", elastic_with_users(Arc::default()).await).await;
        let bob = test.browser("bob").await;
        let search = bob.create().await;
        bob.wait(&search, "ready").await;
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "exclude" } })).await;
        bob.wait(&search, "partial").await;
        assert_eq!(bob.status(&format!("{search}/events")).await, 200);

        // As if the disk was full
        let audit = test.dir.join("audit");
        std::fs::rename(&audit, test.dir.join("aside")).unwrap();
        for path in ["events.csv", "file"] {
            assert_eq!(bob.status(&format!("{search}/{path}")).await, 500, "{path}");
        }
        assert_eq!(bob.status("history?ioc=198.51.100.1&ioc_type=ip").await, 500);
        assert_eq!(bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await.0, 500);
        assert_eq!(bob.get(&search).await["state"], "partial");
        let body = json!({ "target": "logs", "iocs": "198.51.100.1", "last": "7d" });
        assert_eq!(bob.post("searches", body).await.0, 500);
        assert_eq!(bob.get("searches").await["searches"].as_array().unwrap().len(), 1);
        assert_eq!(bob.post("templates", json!({ "name": "Web", "type": "ip", "target": "logs" })).await.0, 500);
        assert_eq!(bob.get("templates").await, json!({ "templates": [] }));
        assert_eq!(bob.post("metrics", json!({ "minutes_per_query": 7 })).await.0, 500);
        assert_ne!(bob.get("metrics").await["minutes_per_query"], 7);
        let saved = std::fs::read_dir(&test.dir)
            .unwrap()
            .filter(|file| file.as_ref().unwrap().path().extension().is_some_and(|extension| extension == "ndjson"));
        assert_eq!(saved.count(), 1, "a refused search must not come back after a restart");
        let sign_in = json!({ "username": "ann", "password": "pw" });
        assert_eq!(test.post("sign-in", sign_in).await.0, 500);
        // Signing out always works
        assert_eq!(bob.post("sign-out", json!({})).await.0, 200);
        assert_eq!(bob.status("searches").await, 401);
    }

    #[tokio::test]
    async fn searches_outlive_the_session_but_not_the_access() {
        let locked = Arc::new(AtomicBool::new(false));
        let test = Test::with_sign_in("outlive", elastic_with_users(locked.clone()).await).await;
        let bob = test.browser("bob").await;
        let search = bob.create().await;
        assert_eq!(bob.post("sign-out", json!({})).await.0, 200);
        assert_eq!(bob.status(&search).await, 401);
        let bob = test.browser("bob").await;
        bob.wait(&search, "ready").await;

        locked.store(true, Ordering::Relaxed);
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        let failed = bob.wait(&search, "failed").await;
        assert!(failed["message"].as_str().unwrap().contains("no longer accepts"), "{failed}");
        locked.store(false, Ordering::Relaxed);
        bob.post(&format!("{search}/start"), json!({ "tiers": { "frozen": "search" } })).await;
        bob.wait(&search, "complete").await;
    }

    #[tokio::test]
    async fn single_sign_on_starts_a_session() {
        let elastic = fake_with_auth(|auth, path, body| {
            let service = "Basic bGF1Z2VyOnB3"; // lauger, "pw"
            let tokens = json!({ "access_token": "a", "refresh_token": "r", "expires_in": 1200 });
            match (path, auth) {
                ("/_security/saml/prepare", a) if a == service => {
                    (200, json!({ "redirect": "https://idp.example/saml", "id": "id1", "realm": body["realm"] }))
                }
                ("/_security/saml/authenticate", a) if a == service && body["content"] == "good+/=" => {
                    assert_eq!(body["ids"], json!(["id1"]));
                    (200, tokens)
                }
                ("/_security/oidc/prepare", a) if a == service => {
                    (200, json!({ "redirect": "https://idp.example/oidc", "state": "s1", "nonce": "n1" }))
                }
                ("/_security/oidc/authenticate", a) if a == service => {
                    let uri = body["redirect_uri"].as_str().unwrap();
                    assert!(
                        uri.starts_with("http://127.0.0.1:") && uri.ends_with("/sso/oidc?code=c&state=s1"),
                        "{uri}"
                    );
                    assert_eq!((&body["state"], &body["nonce"]), (&json!("s1"), &json!("n1")));
                    (200, tokens)
                }
                ("/_security/_authenticate", "Bearer a") => (
                    200,
                    json!({
                        "username": "bob", "authentication_type": "token", "authentication_realm": { "name": "okta" }
                    }),
                ),
                _ => (401, Value::Null),
            }
        })
        .await;
        let realms = ["saml:okta=Company", "oidc:other"].map(|realm| crate::sso::parse_realm(realm).unwrap());
        let account = Credentials::Password { username: "lauger".into(), password: "pw".into() };
        let access = Access::sign_in(elastic, false, None, Some((realms.to_vec(), account))).unwrap();
        let dir = std::env::temp_dir().join(format!("lauger-test-{}-sso", std::process::id()));
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let test = Test { url: listen_with(access, &dir).await, dir, client };
        let site = test.url.trim_end_matches("/api").to_string();
        assert_eq!(test.get("session").await["sso"][0], json!({ "name": "okta", "label": "Company" }));

        let begin = async |realm: &str| {
            let url = format!("{}/sso", test.url);
            let reply = test.client.post(url).json(&json!({ "name": realm })).send().await.unwrap();
            let cookie = reply.headers()["set-cookie"].to_str().unwrap().to_string();
            assert!(cookie.contains("; Secure; "), "{cookie}");
            cookie.split(';').next().unwrap().to_string()
        };
        // As the identity provider's page sends it, from another website
        let saml = async |cookie: &str, response: &str| {
            let request = test.client.post(format!("{site}/sso/saml")).header("origin", "https://idp.example");
            let body = format!("SAMLResponse={}", response.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"));
            let request = request.header("cookie", cookie).header("content-type", "application/x-www-form-urlencoded");
            let reply = request.body(body).send().await.unwrap();
            let cookies = reply.headers().get_all("set-cookie").iter().map(|c| c.to_str().unwrap().to_string());
            let session = cookies.into_iter().find(|cookie| cookie.starts_with("lauger="));
            (reply.headers()["location"].to_str().unwrap().to_string(), session)
        };
        let begun = begin("okta").await;
        assert_eq!(saml("", "good+/=").await, ("/?sso=again".into(), None), "another browser");
        let (location, session) = saml(&begun, "good+/=").await;
        assert_eq!(location, "/");
        let session = session.unwrap();
        let request =
            test.client.get(format!("{}/session", test.url)).header("cookie", session.split(';').next().unwrap());
        assert_eq!(request.send().await.unwrap().json::<Value>().await.unwrap()["user"], "bob");
        assert_eq!(saml(&begun, "good+/=").await.0, "/?sso=again", "used twice");
        assert_eq!(saml(&begin("okta").await, "bad").await, ("/?sso=failed".into(), None));
        assert_eq!(saml(&begin("other").await, "good+/=").await.0, "/?sso=again", "the wrong kind");

        // The token is for realm okta, not the one that was asked for
        let request = test.client.get(format!("{site}/sso/oidc?code=c&state=s1"));
        let reply = request.header("cookie", begin("other").await).send().await.unwrap();
        assert_eq!(reply.headers()["location"], "/?sso=failed");
        let actions = ["bob sign-in success", "? sign-in failure", "? sign-in failure"];
        assert_eq!(test.new_actions(&mut 0), actions);
    }

    #[tokio::test]
    async fn only_the_proxy_gets_in() {
        let networks = |text: &str| vec![crate::auth::parse_network(text).unwrap()];
        for (n, (network, proto, host, status)) in [
            ("127.0.0.0/8", "https", "lauger.example", 200),
            ("127.0.0.0/8", "http", "lauger.example", 403),
            ("127.0.0.0/8", "https", "evil.example", 403),
            ("10.0.0.0/8", "https", "lauger.example", 403),
        ]
        .into_iter()
        .enumerate()
        {
            let proxy = auth::Proxy::new("https://lauger.example", networks(network)).unwrap();
            let elastic = elastic_with_users(Arc::default()).await;
            let access = Access::sign_in(elastic, false, Some(proxy), None).unwrap();
            let dir = std::env::temp_dir().join(format!("lauger-test-{}-proxy{n}", std::process::id()));
            let test = Test { url: listen_with(access, &dir).await, dir, client: reqwest::Client::new() };
            let request = test.client.post(format!("{}/sign-in", test.url)).header("host", host);
            let request = request.header("x-forwarded-proto", proto).header("origin", "https://lauger.example");
            let reply = request.json(&json!({ "username": "bob", "password": "pw" })).send().await.unwrap();
            assert_eq!(reply.status().as_u16(), status, "{network} {proto} {host}");
            if status == 200 {
                let cookie = reply.headers()["set-cookie"].to_str().unwrap();
                assert!(cookie.starts_with("__Host-lauger=") && cookie.ends_with("; Secure"), "{cookie}");
            }
            assert_eq!(test.client.get(test.url.replace("/api", "/health")).send().await.unwrap().status(), 200);
        }
    }

    #[tokio::test]
    async fn guessing_passwords_is_cut_off() {
        let test = Test::with_sign_in("guess", elastic_with_users(Arc::default()).await).await;
        let guess = |password: &str| json!({ "username": "bob", "password": password });
        for _ in 0..4 {
            assert_eq!(test.post("sign-in", guess("wrong")).await.0, 401);
        }
        assert_eq!(test.post("sign-in", guess("pw")).await.0, 429);
        test.browser("eve").await;
        let (status, reply) = test.post("sign-in", json!({ "username": "bob", "password": 12345 })).await;
        assert_eq!(status, 400);
        assert!(!reply.to_string().contains("12345"));
    }

    #[test]
    fn standalone_indices_are_grouped() {
        let reply = json!({
            "data_streams": [{ "name": "logs-a" }, { "name": ".monitoring" }],
            "indices": [
                { "name": ".ds-logs-a-000001", "data_stream": "logs-a" },
                { "name": "web-2026.07.01" }, { "name": "partial-web-2026.06.01" }, { "name": "plain" }
            ]
        });
        assert_eq!(
            group_targets(&reply),
            json!({
                "data_streams": ["logs-a"],
                "patterns": [{ "pattern": "plain", "indices": 1 }, { "pattern": "web-*", "indices": 2 }]
            })
        );
    }

    #[test]
    fn timelines_have_round_steps() {
        let day = 86_400_000;
        assert_eq!(step(3_600_000), 60_000);
        assert_eq!(step(7 * day), 3 * 3_600_000);
        assert_eq!(step(30 * day), day / 2);
        assert_eq!(step(180 * day), 4 * day);
        assert_eq!(event_time(&json!("1970-01-01T00:00:01Z")), Some(1_000));
        assert_eq!(event_time(&json!("5000")), Some(5_000));
        assert_eq!(event_time(&json!("yesterday")), None);
    }

    #[test]
    fn formulas_in_events_are_defused() {
        let line = csv_line(&json!({ "event": { "@timestamp": "=1+1" }, "ioc": "a.example" }));
        assert!(line.starts_with("\"'=1+1\",\"a.example\",\"\""));
        for (text, cell) in [
            ("a;=1+1", "a;'=1+1"),
            ("a; \"@x", "a; \"\"'@x"),
            ("a\n-1", "a\n'-1"),
            ("\t＝x", "\t'＝x"),
            ("Mozilla/5.0 (Windows; x=1)", "Mozilla/5.0 (Windows; x=1)"),
        ] {
            assert_eq!(csv_cell(&json!(text)), format!("\"{cell}\""));
        }
        assert_eq!(csv_cell(&json!(-5)), "\"-5\"");
        // An event stays the same JSON
        let event = json!({ "agent": "a;=1+1", "count": -1 });
        let cell = csv_cell(&event);
        assert!(!cell.contains(";="), "{cell}");
        let json = cell[1..cell.len() - 1].replace("\"\"", "\"");
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), event);
    }
}
