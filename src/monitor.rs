//! What a monitoring system and a load balancer can ask: whether lauger runs, whether
//! it can save searches, and counters in Prometheus' text format. Nothing here names
//! an IOC, an index, a search or an analyst, because `/ready` needs no sign-in and the
//! counters are on a port without one.

use crate::HttpError;
use crate::api::{Server, State};
use crate::time::Time;
use anyhow::Result;
use axum::extract::State as Shared;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Router, response::Response};
use serde_json::{Map, Value, json};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The first time is when the server starts to listen, see `checks`
static STARTED: LazyLock<Time> = LazyLock::new(Time::now);

/// Counted for the whole program, since it started
static COUNTS: Counts = Counts::new();

struct Counts {
    /// Requests to Elasticsearch, for frozen data and for the rest
    requests: [AtomicU64; 2],
    request_millis: [AtomicU64; 2],
    running: AtomicU64,
    waiting: AtomicU64,
    queue_millis: AtomicU64,
    /// By the names in `ERRORS`
    errors: [AtomicU64; 5],
    retries: AtomicU64,
    retry_millis: AtomicU64,
    /// The last request got no answer at all
    unreachable: AtomicBool,
}

const DATA: [&str; 2] = ["other", "frozen"];
const ERRORS: [&str; 5] = ["busy", "timeout", "unauthorized", "unreachable", "other"];

impl Counts {
    const fn new() -> Self {
        Self {
            requests: [const { AtomicU64::new(0) }; 2],
            request_millis: [const { AtomicU64::new(0) }; 2],
            running: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            queue_millis: AtomicU64::new(0),
            errors: [const { AtomicU64::new(0) }; 5],
            retries: AtomicU64::new(0),
            retry_millis: AtomicU64::new(0),
            unreachable: AtomicBool::new(false),
        }
    }
}

fn millis(time: Duration) -> u64 {
    time.as_millis().try_into().unwrap_or(u64::MAX)
}

/// Keep this while a request waits for its turn.
pub struct Waiting(Instant);

/// Keep this while a request runs. Both count down when dropped, so a request that
/// is cancelled is not counted forever.
pub struct Running {
    data: usize,
    since: Instant,
}

pub fn waiting() -> Waiting {
    COUNTS.waiting.fetch_add(1, Relaxed);
    Waiting(Instant::now())
}

impl Waiting {
    /// The request got its turn.
    pub fn run(self, frozen: bool) -> Running {
        COUNTS.queue_millis.fetch_add(millis(self.0.elapsed()), Relaxed);
        let data = usize::from(frozen);
        COUNTS.requests[data].fetch_add(1, Relaxed);
        COUNTS.running.fetch_add(1, Relaxed);
        Running { data, since: Instant::now() }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        COUNTS.waiting.fetch_sub(1, Relaxed);
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        COUNTS.request_millis[self.data].fetch_add(millis(self.since.elapsed()), Relaxed);
        COUNTS.running.fetch_sub(1, Relaxed);
    }
}

/// How a request ended.
pub fn answered<T>(result: &Result<T>) {
    let Err(error) = result else {
        COUNTS.unreachable.store(false, Relaxed);
        return;
    };
    let kind = if let Some(error) = error.downcast_ref::<HttpError>() {
        COUNTS.unreachable.store(false, Relaxed);
        match error.status {
            429 => "busy",
            504 => "timeout",
            401 | 403 => "unauthorized",
            _ => "other",
        }
    } else {
        match error.downcast_ref::<reqwest::Error>() {
            Some(error) if error.is_timeout() => "timeout",
            Some(_) => {
                COUNTS.unreachable.store(true, Relaxed);
                "unreachable"
            }
            None => "other",
        }
    };
    failed(kind);
}

/// Elasticsearch answered, but had not finished the search in time.
pub fn timed_out() {
    failed("timeout");
}

fn failed(kind: &str) {
    if let Some(place) = ERRORS.iter().position(|name| *name == kind) {
        COUNTS.errors[place].fetch_add(1, Relaxed);
    }
}

/// A request will be tried again after this wait.
pub fn retrying(wait: Duration) {
    COUNTS.retries.fetch_add(1, Relaxed);
    COUNTS.retry_millis.fetch_add(millis(wait), Relaxed);
}

/// Bytes free for lauger on the disk that holds the folder, and the disk's size
pub fn disk(server: &Server) -> std::io::Result<(u64, u64)> {
    Ok((fs4::available_space(server.dir())?, fs4::total_space(server.dir())?))
}

/// For the page for admins. What failed is counted since the program started.
pub fn health(server: &Server) -> Result<Value> {
    let count = |value: &AtomicU64| value.load(Relaxed);
    let failed: Map<String, Value> =
        ERRORS.iter().zip(&COUNTS.errors).map(|(kind, value)| (kind.to_string(), json!(count(value)))).collect();
    let month_ago = Time::now().minus_days(30).millis();
    let (searches, bytes, recent): (i64, i64, i64) = server.store.read(|db| {
        let find = "SELECT count(*), coalesce(sum(size), 0), coalesce(sum(size) FILTER (WHERE created >= ?1), 0)
                    FROM past_search";
        db.query_row(find, [month_ago], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
    })?;
    let disk = disk(server).ok();
    Ok(json!({
        "since": STARTED.iso(), "requests": COUNTS.requests.iter().map(count).sum::<u64>(), "failed": failed,
        "elasticsearch": !COUNTS.unreachable.load(Relaxed),
        "disk": disk.map(|(free, size)| json!({ "free": free, "size": size, "low": server.disk_is_low() })),
        "saved": { "searches": searches, "bytes": bytes, "bytes_last_30_days": recent }
    }))
}

/// When someone last used the page or the API. An update waits for a quiet moment.
static USED: Mutex<Option<Instant>> = Mutex::new(None);

pub fn used() {
    *USED.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
}

/// The pages a monitoring system reads, for a port of their own
pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/metrics", get(metrics)).with_state(server)
}

/// `/health` says that the program runs, and `/ready` that searches can be saved.
pub fn checks(server: Arc<Server>) -> Router {
    LazyLock::force(&STARTED);
    Router::new().route("/health", get(|| async { "ok" })).route("/ready", get(ready)).with_state(server)
}

/// Whether searches can be saved. If only Elasticsearch is down, the page is still
/// useful, so that says so but doesn't fail: a load balancer would take the page away.
async fn ready(Shared(server): Shared<Arc<Server>>) -> (StatusCode, &'static str) {
    if !server.can_save().await {
        return (StatusCode::SERVICE_UNAVAILABLE, "the results folder or its database can't be written");
    }
    if COUNTS.unreachable.load(Relaxed) {
        return (StatusCode::OK, "ok, but Elasticsearch did not answer the last request");
    }
    (StatusCode::OK, "ok")
}

async fn metrics(Shared(server): Shared<Arc<Server>>) -> Response {
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text(&server)).into_response()
}

fn text(server: &Server) -> String {
    let mut text = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, values: &[(String, f64)]| {
        let _ = writeln!(text, "# HELP lauger_{name} {help}\n# TYPE lauger_{name} {kind}");
        for (labels, value) in values {
            let _ = writeln!(text, "lauger_{name}{labels} {value}");
        }
    };
    let one = |value: u64| [(String::new(), value as f64)];
    let count = |value: &AtomicU64| value.load(Relaxed);
    let seconds = |value: &AtomicU64| value.load(Relaxed) as f64 / 1000.0;
    let data = |value: fn(usize) -> f64| {
        DATA.iter().enumerate().map(|(i, name)| (format!("{{data=\"{name}\"}}"), value(i))).collect::<Vec<_>>()
    };

    metric(
        "requests_total",
        "counter",
        "Requests sent to Elasticsearch",
        &data(|i| COUNTS.requests[i].load(Relaxed) as f64),
    );
    metric(
        "request_seconds_total",
        "counter",
        "Time those requests took",
        &data(|i| COUNTS.request_millis[i].load(Relaxed) as f64 / 1000.0),
    );
    metric("requests_running", "gauge", "Requests running now", &one(count(&COUNTS.running)));
    metric("requests_waiting", "gauge", "Requests waiting for a turn", &one(count(&COUNTS.waiting)));
    metric(
        "queue_seconds_total",
        "counter",
        "Time requests waited for a turn",
        &[(String::new(), seconds(&COUNTS.queue_millis))],
    );
    let errors: Vec<_> = ERRORS
        .iter()
        .zip(&COUNTS.errors)
        .map(|(kind, value)| (format!("{{kind=\"{kind}\"}}"), count(value) as f64))
        .collect();
    metric("request_errors_total", "counter", "Requests and searches that failed", &errors);
    metric("retries_total", "counter", "Requests tried again", &one(count(&COUNTS.retries)));
    metric(
        "retry_wait_seconds_total",
        "counter",
        "Time waited before trying again",
        &[(String::new(), seconds(&COUNTS.retry_millis))],
    );
    metric(
        "elasticsearch_unreachable",
        "gauge",
        "1 if the last request got no answer",
        &one(u64::from(COUNTS.unreachable.load(Relaxed))),
    );

    let searches = server.searches();
    // Finished ones are not all in memory, so only those at work are counted
    let states: Vec<_> = [State::Planning, State::Waiting, State::Searching]
        .iter()
        .map(|state| {
            let number = searches.values().filter(|entry| entry.state == *state).count();
            (format!("{{state=\"{}\"}}", state.name()), number as f64)
        })
        .collect();
    drop(searches);
    metric("active_searches", "gauge", "Searches at work, by state", &states);
    let used = *USED.lock().unwrap_or_else(PoisonError::into_inner);
    let unused: Vec<_> = used.iter().map(|used| (String::new(), used.elapsed().as_secs() as f64)).collect();
    metric("unused_seconds", "gauge", "Time since someone last used the page or the API", &unused);
    if let Ok((free, total)) = disk(server) {
        metric("disk_free_bytes", "gauge", "Free space where results are saved", &one(free));
        metric("disk_size_bytes", "gauge", "Size of that disk", &one(total));
    }
    let low = u64::from(server.disk_is_low());
    metric("disk_low", "gauge", "1 if new searches are refused to save space", &one(low));
    metric("build_info", "gauge", "The version that runs", &[(format!("{{version=\"{}\"}}", crate::VERSION), 1.0)]);
    text
}
