mod admin;
mod affected;
mod api;
mod audit;
mod auth;
mod backup;
mod checklists;
mod columns;
mod combined;
mod common_values;
mod deletion;
#[cfg(test)]
mod demo;
mod expiry;
#[cfg(test)]
mod fake;
mod fields;
mod filter;
mod given;
mod history;
mod home;
mod import;
mod investigations;
mod ioc;
mod journal;
mod keys;
mod kibana;
mod links;
mod lists;
mod message;
mod metrics;
mod monitor;
mod names;
mod nodes;
mod notify;
mod pace;
mod page;
mod people;
mod plan;
mod preferences;
mod profiles;
mod queue;
mod quiet;
mod related;
mod reminders;
mod remote;
mod repeats;
mod report;
mod request;
mod restart;
mod reuse;
#[cfg(test)]
mod scale;
mod search;
mod sharing;
mod signed_in;
#[cfg(test)]
mod sim;
mod sso;
mod steps;
mod store;
mod team_links;
mod templates;
mod time;
mod timeline;
mod unseen;
mod updates;
mod webhook;

use crate::fields::{CLASSES, Class, Rules};
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use queue::{Member, Queue};
use reqwest::{Client, RequestBuilder};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// Large searches come and go. The usual allocator of Linux keeps their memory for itself.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// The build that GitHub made, such as "build-57", or the package's version for any other.
/// `.github/workflows/checks.yml` sets this, and `deploy/lauger-update` compares it.
const VERSION: &str = match option_env!("LAUGER_VERSION") {
    Some(build) => build,
    None => env!("CARGO_PKG_VERSION"),
};

/// IOC searches over long time ranges in Elasticsearch.
#[derive(Parser)]
#[command(version = VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug, PartialEq)]
enum Command {
    /// Show which indices a search would cover, and which tier each one is on
    Plan {
        /// Data stream or index pattern (quote patterns: "logs-*")
        #[arg(value_parser = parse_target, required_unless_present = "template")]
        target: Option<String>,
        #[command(flatten)]
        templates: TemplateArgs,
        /// How far back to look, in days, such as 365d. Starts at midnight UTC
        #[arg(long, value_name = "DAYS", value_parser = parse_days)]
        last: i64,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Search for IOCs, and report anything that was not searched
    Search {
        /// Data stream or index pattern (quote patterns: "logs-*")
        #[arg(value_parser = parse_target, required_unless_present_any = ["resume", "again", "template"])]
        target: Option<String>,
        #[command(flatten)]
        templates: TemplateArgs,
        /// File of IPs, IP ranges, domains, file hashes, email addresses and file names, one per line
        #[arg(long, value_name = "FILE", required_unless_present_any = ["resume", "again"])]
        iocs: Option<PathBuf>,
        /// How far back to look, in days, such as 180d. Starts at midnight UTC
        #[arg(long, value_name = "DAYS", value_parser = parse_days, required_unless_present_any = ["resume", "again"])]
        last: Option<i64>,
        /// Carry on with a stopped or partial search, using its results file
        #[arg(long, value_name = "FILE",
              conflicts_with_all = ["again", "target", "template", "iocs", "last", "out", "search_message", "fields", "leave_out"])]
        resume: Option<PathBuf>,
        /// Do an earlier search again, up to now. Data that has not changed since is not searched again
        #[arg(long, value_name = "FILE",
              conflicts_with_all = ["target", "template", "iocs", "last", "search_message", "fields", "leave_out"])]
        again: Option<PathBuf>,
        /// Where to save matching events [default: lauger-search-<time>.ndjson]
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        #[command(flatten)]
        limits: LimitArgs,
        /// Tiers to ask about before searching, such as cold,frozen
        #[arg(long, value_name = "TIERS", value_delimiter = ',', default_value = "frozen",
              value_parser = ["hot", "warm", "cold", "frozen", "none"])]
        confirm: Vec<String>,
        /// Also search the raw message text (very heavy)
        #[arg(long)]
        search_message: bool,
        #[command(flatten)]
        rules: RuleArgs,
        /// Search those tiers without asking first
        #[arg(long, conflicts_with = "no")]
        yes: bool,
        /// Exclude those tiers without asking
        #[arg(long)]
        no: bool,
    },
    /// Turn a CSV, MISP or STIX file into an IOC list, to check and then search
    Import(import::Args),
    /// Show which fields hold each type of IOC, and others that may
    Fields {
        /// Data stream or index pattern, such as logs-firewall.default
        #[arg(value_parser = parse_target, required_unless_present = "template")]
        target: Option<String>,
        #[command(flatten)]
        templates: TemplateArgs,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// Check that nobody changed the audit log of a server (see AUDIT.md)
    Audit {
        /// The server's folder for results files
        #[arg(long, value_name = "FOLDER", default_value = "searches")]
        dir: PathBuf,
    },
    /// Run the web page and API, on this computer only unless told otherwise (see API.md)
    Serve {
        /// Address to listen on. Others than this computer need sign-in and HTTPS.
        #[arg(long, value_name = "ADDRESS", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        listen: IpAddr,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Analysts sign in with their own Elasticsearch access. Everyone sees every search, but results need read access to its data
        #[arg(long)]
        sign_in: bool,
        /// HTTPS certificate, with its chain (PEM)
        #[arg(long, value_name = "FILE", requires_all = ["tls_key", "sign_in"])]
        tls_cert: Option<PathBuf>,
        /// Private key of the certificate (PEM)
        #[arg(long, value_name = "FILE", requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Address analysts open when a load balancer or proxy handles HTTPS
        #[arg(long, value_name = "URL", requires_all = ["proxy", "sign_in"])]
        public_url: Option<String>,
        /// Where that proxy's connections come from, such as 10.0.0.0/16
        #[arg(long, value_name = "NETWORKS", value_delimiter = ',', requires = "public_url",
              value_parser = auth::parse_network)]
        proxy: Vec<ipnet::IpNet>,
        /// Realm in Elasticsearch for single sign-on: saml:<realm> or oidc:<realm>,
        /// and =<label> to name its button. Can be repeated.
        #[arg(long, value_name = "REALM", requires = "sign_in", value_parser = sso::parse_realm)]
        sso: Vec<sso::Realm>,
        /// Elasticsearch role whose users are lauger's admins: they can stop any search and set limits
        #[arg(long, value_name = "ROLE", requires = "sign_in", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        admin_role: Option<String>,
        /// Site of a chat, such as https://chat.example.com, where an admin may let lauger
        /// send a message when a search ends. Can be repeated.
        #[arg(long, value_name = "URL", requires = "admin_role", value_parser = webhook::parse_site)]
        webhook_site: Vec<String>,
        /// Folder for results files
        #[arg(long, value_name = "FOLDER", default_value = "searches")]
        dir: PathBuf,
        /// Shared by all searches
        #[command(flatten)]
        limits: LimitArgs,
        /// Tiers that analysts must choose to search or exclude, such as cold,frozen
        #[arg(long, value_name = "TIERS", value_delimiter = ',', default_value = "frozen",
              value_parser = ["hot", "warm", "cold", "frozen", "none"])]
        confirm: Vec<String>,
        /// Also serve counters for a monitoring system at this address, as /metrics. It has no sign-in
        #[arg(long, value_name = "ADDRESS:PORT")]
        monitor: Option<SocketAddr>,
        /// Refuse new searches when the disk has less free space than this
        #[arg(long, value_name = "MB", default_value_t = 1024)]
        min_free: u64,
    },
    /// Copy the server's folder to a new one, with every search, template and setting. The server can keep running
    Backup {
        /// Folder for the copy, which must be new or empty
        folder: PathBuf,
        /// The server's folder for results files
        #[arg(long, value_name = "FOLDER", default_value = "searches")]
        dir: PathBuf,
    },
    /// Check a backup, and copy it to a new folder for the server
    Restore {
        /// Folder with the backup
        folder: PathBuf,
        /// The server's folder for results files, which must be new or empty
        #[arg(long, value_name = "FOLDER", default_value = "searches")]
        dir: PathBuf,
    },
}

/// Templates that were made on the web page
#[derive(clap::Args, Debug, PartialEq)]
struct TemplateArgs {
    /// Use the data and fields of a template from the web page. Can be repeated
    #[arg(long, value_name = "NAME")]
    template: Vec<String>,
    /// The server's folder, which has the templates
    #[arg(long, value_name = "FOLDER", default_value = "searches")]
    dir: PathBuf,
}

impl TemplateArgs {
    fn read(&self) -> Result<Vec<templates::Content>> {
        templates::from_folder(&self.dir, &self.template)
    }

    /// The data and fields to search, with what the other options add
    fn combine(&self, target: Option<&str>, rules: &Rules) -> Result<templates::Chosen> {
        let all = self.read()?;
        templates::combine(&all.iter().collect::<Vec<_>>(), target.unwrap_or_default(), rules, &fields::CLASSES.into())
    }
}

/// Which fields to search, besides the ones lauger finds
#[derive(clap::Args, Debug, PartialEq)]
struct RuleArgs {
    /// More fields to search for ip, domain or hash IOCs, such as ip=station,*_peer. Can be repeated.
    #[arg(long, value_name = "TYPE=FIELDS", value_parser = parse_rule)]
    fields: Vec<(Class, Vec<String>)>,
    /// Fields not to search, such as ip=nat_ip. Can be repeated.
    #[arg(long, value_name = "TYPE=FIELDS", value_parser = parse_rule)]
    leave_out: Vec<(Class, Vec<String>)>,
}

impl RuleArgs {
    fn rules(self) -> Result<Rules> {
        let mut rules = Rules::default();
        for (class, names) in self.fields {
            rules.of_mut(class).add.extend(names);
        }
        for (class, names) in self.leave_out {
            rules.of_mut(class).leave_out.extend(names);
        }
        rules.check()?;
        Ok(rules)
    }
}

/// Turn "ip=a,b" into a class and its fields.
fn parse_rule(text: &str) -> Result<(Class, Vec<String>), String> {
    let parts = text.split_once('=');
    let class = parts.and_then(|(class, _)| CLASSES.into_iter().find(|known| known.name() == class));
    let (Some(class), Some((_, names))) = (class, parts) else {
        return Err("use ip=, domain= or hash= and then field names, such as ip=station,*_peer".into());
    };
    let names: Vec<String> = names.split(',').map(|name| name.trim().to_string()).collect();
    names.iter().try_for_each(|name| fields::check_pattern(name)).map_err(|error| error.to_string())?;
    Ok((class, names))
}

/// How hard to lean on the cluster
#[derive(clap::Args, Debug, PartialEq)]
struct LimitArgs {
    /// How many requests to run at once [default: 1, or 8 for serve]
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=64))]
    parallel: Option<u8>,
    /// How many of those may search frozen data [default: half]
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=64))]
    parallel_frozen: Option<u8>,
    /// Seconds to wait for one search before cutting it in half
    #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=170))]
    timeout: u64,
}

impl LimitArgs {
    fn limits(&self, parallel: u8) -> plan::Limits {
        let parallel = self.parallel.unwrap_or(parallel);
        let frozen = self.parallel_frozen.unwrap_or(parallel.div_ceil(2));
        plan::Limits { parallel: parallel.into(), frozen: frozen.into(), timeout: self.timeout }
    }
}

/// Turn "365d" into 365.
fn parse_days(text: &str) -> Result<i64, String> {
    let days =
        text.strip_suffix('d').and_then(|number| number.parse().ok()).ok_or("use a number of days, such as 365d")?;
    if !(1..=36_500).contains(&days) {
        return Err("must be between 1d and 36500d".into());
    }
    Ok(days)
}

/// The target becomes part of a URL, so refuse anything that could change
/// which Elasticsearch API gets called.
fn parse_target(text: &str) -> Result<String, String> {
    // With "..", the request would go to another path
    let is_bad = |name: &str| name.is_empty() || name.starts_with('_') || name == "." || name == "..";
    // Another cluster can come first, as in "east:logs-*"
    if text.split(',').any(|part| part.splitn(2, ':').any(is_bad)) {
        return Err("use a data stream or index pattern".into());
    }
    if text.split(',').any(|part| part.matches(':').count() > 1) {
        return Err("use one \":\", between a cluster and an index pattern".into());
    }
    match text.chars().find(|c| c.is_whitespace() || "/\\?#%<>|\"".contains(*c)) {
        Some(c) => Err(format!("{c:?} is not allowed in an index pattern")),
        None => Ok(text.to_string()),
    }
}

/// An error reply from Elasticsearch
#[derive(Debug)]
struct HttpError {
    status: u16,
    /// Elasticsearch's name for the error, such as "index_closed_exception"
    kind: String,
    reason: String,
}

impl HttpError {
    fn new(status: u16, body: &Value) -> Self {
        let error = &body["error"];
        // A proxy in front of Elasticsearch may not say why
        let mut reason = error["reason"].as_str().unwrap_or("no details").to_string();
        // On its own this says only "all shards failed"
        if error["type"] == "search_phase_execution_exception"
            && let Some(cause) = error["root_cause"][0]["reason"].as_str()
        {
            reason = format!("{reason}: {cause}");
        }
        Self { status, kind: error["type"].as_str().unwrap_or_default().into(), reason }
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Elasticsearch returned {}: {}", self.status, self.reason)
    }
}

impl std::error::Error for HttpError {}

/// Waits between tries double from one second: 1, 2, 4, 8, 16, 32
const MAX_RETRIES: u32 = 6;
/// Fewer for trouble with one index, because a large cluster always has some
const MAX_INDEX_RETRIES: u32 = 3;
/// How often to check on an unreachable cluster before giving up, a minute apart
const MAX_CHECKS: u32 = 20;

/// A small Elasticsearch client. lauger only reads, so it has no write methods.
struct Elastic {
    client: Client,
    url: String,
    auth: sso::Auth,
    first_wait: Duration,
    /// Set when retries ran out, so that later requests fail fast until one works
    down: AtomicBool,
    /// Limits how many requests run at once, and shares them out between searches
    queue: Member,
    /// Told when Elasticsearch stops accepting the credentials
    refused: Notify,
}

impl Elastic {
    fn from_env(limits: &plan::Limits) -> Result<Self> {
        let elastic = Self::without_key(limits)?;
        let key = std::env::var("ELASTIC_API_KEY")
            .context("ELASTIC_API_KEY is not set. Put it in a file named .env in this folder")?;
        Ok(elastic.with_auth(format!("ApiKey {key}")))
    }

    /// For a server where analysts bring their own credentials.
    fn without_key(limits: &plan::Limits) -> Result<Self> {
        match dotenvy::dotenv() {
            Err(error) if !error.not_found() => return Err(error).context("could not load .env"),
            _ => {} // without a file, the settings can come from the environment
        }
        let url = std::env::var("ELASTIC_URL")
            .context("ELASTIC_URL is not set. Put it in a file named .env in this folder, or in the environment")?;
        let client = Client::builder()
            // Longer than the search's own timeout, so Elasticsearch answers first
            .timeout(Duration::from_secs(180))
            // Credentials must not follow a redirect to somewhere else
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let queue = Queue::start(limits.parallel, limits.frozen);
        Ok(Self::new(client, &url, String::new(), Duration::from_secs(1), queue))
    }

    fn new(client: Client, url: &str, auth: String, first_wait: Duration, queue: Member) -> Self {
        let url = url.trim_end_matches('/').to_string();
        Self { client, url, auth: auth.into(), first_wait, down: AtomicBool::new(false), queue, refused: Notify::new() }
    }

    /// A client for another search, sharing the same limit.
    fn share(&self) -> Self {
        self.with_auth(self.auth.clone())
    }

    /// The same, but with someone else's credentials.
    fn with_auth(&self, auth: impl Into<sso::Auth>) -> Self {
        Self {
            client: self.client.clone(),
            url: self.url.clone(),
            auth: auth.into(),
            first_wait: self.first_wait,
            down: AtomicBool::new(false),
            queue: self.queue.join(),
            refused: Notify::new(),
        }
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.send(self.client.get(format!("{}/{path}", self.url)), false).await
    }

    /// Without trying again if the cluster is busy.
    async fn get_once(&self, path: &str) -> Result<Value> {
        self.send_once(self.client.get(format!("{}/{path}", self.url)), false).await
    }

    /// For Elasticsearch's sign-in and access checks, which are not searches.
    async fn post_once(&self, path: &str, body: &Value) -> Result<Value> {
        self.send_once(self.client.post(format!("{}/{path}", self.url)).json(body), false).await
    }

    /// Search an index, or only one of its shards.
    async fn search<T: DeserializeOwned>(&self, target: &str, shard: Option<usize>, query: &Value) -> Result<T> {
        let only = shard.map_or(String::new(), |shard| format!("?preference=_shards:{shard}"));
        let url = format!("{}/{target}/_search{only}", self.url);
        let request = self.client.post(url).json(query);
        // Whoever asked can cut the search up, which helps more than waiting
        self.send_while(request, target.contains("partial-"), |error| is_busy(error) && !is_too_heavy(error)).await
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.send(self.client.post(format!("{}/{path}", self.url)).json(body), false).await
    }

    /// The fields of some indices, from their mappings. The names go in the body,
    /// because there can be too many for an address.
    async fn field_caps(&self, target: &str, options: &str, body: &Value) -> Result<Value> {
        self.post(&format!("{target}/_field_caps?{options}"), body).await
    }

    /// Many small searches in one request, each with its own index and reply.
    async fn search_many(&self, searches: &[(&str, Value)]) -> Result<Vec<Result<Value>>> {
        let body: String =
            searches.iter().map(|(index, query)| format!("{}\n{query}\n", json!({ "index": index }))).collect();
        let request = self
            .client
            .post(format!("{}/_msearch?max_concurrent_searches=4", self.url))
            .header("Content-Type", "application/x-ndjson")
            .body(body);
        let mut reply: Value = self.send(request, false).await?;
        let Value::Array(replies) = reply["responses"].take() else {
            bail!("unreadable reply from Elasticsearch");
        };
        ensure!(replies.len() == searches.len(), "{} replies to {} searches", replies.len(), searches.len());
        Ok(replies
            .into_iter()
            .map(|reply| match reply["status"].as_u64() {
                Some(200) => remote::skipped(&reply["_clusters"]).map_or(Ok(reply), Err),
                status => Err(HttpError::new(status.unwrap_or_default() as u16, &reply).into()),
            })
            .collect())
    }

    /// Send a request, waiting and trying again if the cluster is busy or
    /// unreachable. This is safe because lauger's requests only read.
    async fn send<T: DeserializeOwned>(&self, request: RequestBuilder, frozen: bool) -> Result<T> {
        self.send_while(request, frozen, is_busy).await
    }

    async fn send_while<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        frozen: bool,
        try_again: impl Fn(&anyhow::Error) -> bool,
    ) -> Result<T> {
        let mut tries = 0;
        loop {
            let request = request.try_clone().context("request can't be repeated")?;
            match self.send_once(request, frozen).await {
                Err(error) if try_again(&error) => {
                    if !self.wait(tries, &error).await {
                        return Err(error);
                    }
                    tries += 1;
                }
                reply => {
                    self.down.store(false, Ordering::Relaxed);
                    return reply;
                }
            }
        }
    }

    /// Wait before another try. Returns false if there have been enough.
    async fn wait(&self, tries: u32, error: &anyhow::Error) -> bool {
        if is_one_index(error) {
            if tries >= MAX_INDEX_RETRIES {
                return false;
            }
        } else if tries >= MAX_RETRIES || self.down.load(Ordering::Relaxed) {
            self.down.store(true, Ordering::Relaxed);
            return false;
        }
        let wait = self.first_wait * 2_u32.pow(tries);
        eprintln!("{error:#}; trying again in {}s", wait.as_secs());
        monitor::retrying(wait);
        tokio::time::sleep(wait).await;
        true
    }

    /// If the cluster stopped answering, give it time to come back.
    async fn wait_until_up(&self) {
        for _ in 0..MAX_CHECKS {
            if !self.down.load(Ordering::Relaxed) {
                return;
            }
            eprintln!("Elasticsearch is busy or unreachable, checking again in a minute");
            tokio::time::sleep(self.first_wait * 60).await;
            let _ = self.get("").await; // any answer at all clears "down"
        }
    }

    async fn send_once<T: DeserializeOwned>(&self, request: RequestBuilder, frozen: bool) -> Result<T> {
        let waiting = monitor::waiting();
        let _slot = self.queue.slot(frozen).await; // given back when this function ends
        let _running = waiting.run(frozen);
        let again = request.try_clone().filter(|_| self.auth.can_renew());
        let mut result = self.send_as(request, None).await;
        if let (Err((error, Some(refused))), Some(again)) = (&result, again)
            && is_unauthorized(error)
        {
            result = self.send_as(again, Some(refused)).await; // with a new token
        }
        let result = result.map_err(|(error, _)| {
            if is_unauthorized(&error) {
                self.refused.notify_one();
            }
            error
        });
        monitor::answered(&result);
        result
    }

    /// An error comes with the credentials that were used. `refused` are ones
    /// that no longer work.
    async fn send_as<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        refused: Option<&str>,
    ) -> Result<T, (anyhow::Error, Option<String>)> {
        let auth = self.auth.header(refused).await.map_err(|error| (error, None))?;
        self.exchange(request, &auth).await.map_err(|error| (error, Some(auth)))
    }

    async fn exchange<T: DeserializeOwned>(&self, request: RequestBuilder, auth: &str) -> Result<T> {
        // without_url keeps the cluster address out of error messages
        let request = request.header("Authorization", auth).build()?;
        let elsewhere = request.url().path().contains(':');
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|e| e.without_url())
            .context("request to Elasticsearch failed")?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| e.without_url())
            .with_context(|| format!("the reply from Elasticsearch was cut off (HTTP {status})"))?;
        if !status.is_success() {
            let body = serde_json::from_slice(&body).unwrap_or_default();
            return Err(HttpError::new(status.as_u16(), &body).into());
        }
        // A search can hold many events, so read all of it only once
        if elsewhere && let Some(error) = remote::skipped(&serde_json::from_slice::<Clusters>(&body)?._clusters) {
            return Err(error);
        }
        serde_json::from_slice(&body).context("unreadable reply from Elasticsearch")
    }
}

/// The part of a reply that says which clusters answered
#[derive(serde::Deserialize)]
struct Clusters {
    #[serde(default)]
    _clusters: Value,
}

fn is_unauthorized(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpError>().is_some_and(|error| error.status == 401)
}

/// Could the same request work a little later? Timeouts are not included,
/// because those need a smaller search.
fn is_busy(error: &anyhow::Error) -> bool {
    if let Some(error) = error.downcast_ref::<HttpError>() {
        return error.status == 429 || (error.status >= 500 && error.status != 504);
    }
    error.downcast_ref::<reqwest::Error>().is_some_and(|e| !e.is_timeout() && !e.is_builder())
}

/// Did the search need more memory than a node could spare, or more clauses than
/// Elasticsearch accepts? Looking for fewer IOCs at once needs less of both.
fn is_too_heavy(error: &anyhow::Error) -> bool {
    let is_heavy =
        |reason: &str| reason.contains("Data too large") || (reason.contains("too many") && reason.contains("clauses"));
    error.downcast_ref::<HttpError>().is_some_and(|error| is_heavy(&error.reason))
        || error.downcast_ref::<request::ShardsFailed>().is_some_and(|error| is_heavy(&error.to_string()))
}

/// Is the trouble with one index, while the cluster itself is fine?
fn is_one_index(error: &anyhow::Error) -> bool {
    error.is::<request::ShardsFailed>()
        || is_too_heavy(error)
        || error.downcast_ref::<HttpError>().is_some_and(|error| {
            error.status != 429
                && ["search_phase_execution_exception", "no_shard_available_action_exception"]
                    .contains(&error.kind.as_str())
        })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Audit { dir } => audit::run(&dir),
        Command::Plan { target, templates, last, limits } => {
            let target = templates.combine(target.as_deref(), &Rules::default())?.target;
            let limits = limits.limits(1);
            let elastic = Elastic::from_env(&limits)?;
            plan::run(&elastic, &target, last, &limits)
                .await
                .context("PLAN INCOMPLETE: do not treat this target as covered")
        }
        Command::Fields { target, templates, rules } => {
            let chosen = templates.combine(target.as_deref(), &rules.rules()?)?;
            let elastic = Elastic::from_env(&plan::Limits { parallel: 1, frozen: 1, timeout: 60 })?;
            fields::print_target(&elastic, &chosen).await
        }
        Command::Search {
            resume,
            again,
            target,
            templates,
            iocs,
            last,
            out,
            limits,
            confirm,
            search_message,
            rules,
            yes,
            no,
        } => {
            let (rules, templates) = (rules.rules()?, templates.read()?);
            let limits = limits.limits(1);
            let elastic = Elastic::from_env(&limits)?;
            let options = search::Options {
                resume,
                again,
                target,
                templates,
                iocs,
                days: last,
                out,
                limits,
                confirm,
                search_message,
                rules,
                yes,
                no,
            };
            search::run(&elastic, &options).await.context("SEARCH INCOMPLETE: only \"match\" results can be relied on")
        }
        Command::Backup { folder, dir } => backup::backup(&dir, &folder),
        Command::Restore { folder, dir } => backup::restore(&folder, &dir),
        Command::Import(args) => import::run(&args),
        Command::Serve {
            listen,
            port,
            sign_in,
            tls_cert,
            tls_key,
            public_url,
            proxy,
            sso,
            admin_role,
            webhook_site,
            dir,
            limits,
            confirm,
            monitor,
            min_free,
        } => {
            let limits = limits.limits(8);
            let web = auth::Web {
                listen: SocketAddr::new(listen, port),
                sign_in,
                tls: tls_cert.zip(tls_key),
                proxy: public_url.map(|url| auth::Proxy::new(&url, proxy)).transpose()?,
                admin_role,
            };
            let elastic = if sign_in { Elastic::without_key(&limits) } else { Elastic::from_env(&limits) }?;
            let sso = if sso.is_empty() {
                None
            } else {
                let setting = |name| std::env::var(name).with_context(|| format!("--sso needs {name}"));
                let account = auth::Credentials::Password {
                    username: setting("ELASTIC_SSO_USER")?,
                    password: setting("ELASTIC_SSO_PASSWORD")?,
                };
                Some((sso, account))
            };
            let watching =
                api::Watching { monitor, min_free: min_free.saturating_mul(1 << 20), webhook_sites: webhook_site };
            api::serve(elastic, web, sso, dir, limits, confirm, watching).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn parse(args: &[&str]) -> Result<Command, clap::Error> {
        Cli::try_parse_from(args).map(|cli| cli.command)
    }

    #[tokio::test]
    async fn busy_clusters_are_tried_again() {
        let calls = AtomicU32::new(0);
        let elastic = fake::fake(move |_, _| match calls.fetch_add(1, Ordering::Relaxed) {
            0 => (429, Value::Null),
            1 => (503, Value::Null),
            _ => (200, serde_json::json!({ "ok": true })),
        })
        .await;
        assert_eq!(elastic.get("x").await.unwrap()["ok"], true);
    }

    #[tokio::test]
    async fn retries_end_and_bad_requests_get_none() {
        let calls = std::sync::Arc::new(AtomicU32::new(0));
        let counter = calls.clone();
        let elastic = fake::fake(move |path, _| {
            counter.fetch_add(1, Ordering::Relaxed);
            (if path == "/bad" { 400 } else { 429 }, Value::Null)
        })
        .await;
        assert!(elastic.get("bad").await.is_err());
        assert_eq!(calls.swap(0, Ordering::Relaxed), 1);
        assert!(elastic.get("busy").await.is_err());
        assert_eq!(calls.swap(0, Ordering::Relaxed), MAX_RETRIES + 1);
        // Still down, so the next request doesn't wait
        assert!(elastic.get("busy").await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn one_bad_index_does_not_make_the_cluster_look_down() {
        let elastic = fake::fake(|_, _| {
            (503, json!({ "error": { "type": "search_phase_execution_exception", "reason": "all shards failed" } }))
        })
        .await;
        assert!(elastic.get("red").await.is_err());
        assert!(!elastic.down.load(Ordering::Relaxed));
    }

    #[test]
    fn limits_have_defaults() {
        let args = |parallel, parallel_frozen| LimitArgs { parallel, parallel_frozen, timeout: 60 };
        let numbers = |limits: plan::Limits| (limits.parallel, limits.frozen);
        assert_eq!(numbers(args(None, None).limits(8)), (8, 4));
        assert_eq!(numbers(args(None, None).limits(1)), (1, 1));
        assert_eq!(numbers(args(Some(6), Some(1)).limits(8)), (6, 1));
    }

    #[test]
    fn plan_accepts_streams_and_patterns() {
        for target in ["logs-lauger.fake-default", "lauger-fakedata-*", "a-*,-a-old"] {
            let command = parse(&["lauger", "plan", target, "--last", "365d"]).unwrap();
            let limits = LimitArgs { parallel: None, parallel_frozen: None, timeout: 60 };
            let templates = TemplateArgs { template: Vec::new(), dir: "searches".into() };
            assert_eq!(command, Command::Plan { target: Some(target.into()), templates, last: 365, limits });
        }
    }

    #[test]
    fn plan_needs_a_target_and_a_range() {
        assert!(parse(&["lauger", "plan", "logs-*"]).is_err());
        assert!(parse(&["lauger", "plan", "--last", "7d"]).is_err());
    }

    #[test]
    fn search_needs_a_search_or_a_file_to_resume() {
        let search = ["lauger", "search", "logs-*", "--iocs", "i.txt", "--last", "7d"];
        assert!(parse(&search).is_ok());
        assert!(parse(&search[..5]).is_err());
        assert!(parse(&["lauger", "search", "--template", "DNS", "--iocs", "i.txt", "--last", "7d"]).is_ok());
        assert!(parse(&["lauger", "search", "--resume", "r.ndjson", "--template", "DNS"]).is_err());
        assert!(parse(&["lauger", "search", "--resume", "r.ndjson"]).is_ok());
        assert!(parse(&["lauger", "search", "--resume", "r.ndjson", "--last", "7d"]).is_err());
        assert!(parse(&["lauger", "search", "--again", "r.ndjson", "--out", "new.ndjson"]).is_ok());
        assert!(parse(&["lauger", "search", "--again", "r.ndjson", "--resume", "r.ndjson"]).is_err());
    }

    #[test]
    fn https_needs_a_certificate_a_key_and_sign_in() {
        let all = ["lauger", "serve", "--sign-in", "--tls-cert", "c.pem", "--tls-key", "k.pem"];
        assert!(parse(&all).is_ok());
        assert!(parse(&all[..5]).is_err());
        assert!(parse(&["lauger", "serve", "--tls-key", "k.pem"]).is_err());
        assert!(parse(&["lauger", "serve", "--tls-cert", "c.pem", "--tls-key", "k.pem"]).is_err());
    }

    #[test]
    fn bad_ranges_are_rejected() {
        for bad in ["365", "d", "0d", "-5d", "1.5d", "12h", "99999d"] {
            assert!(parse_days(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn targets_that_change_the_url_are_rejected() {
        for bad in [
            "", "_all", "a/_doc", "a?x=1", "a#b", "a%2Fb", "a:b:c", "a::b", ":a", "a:", "a:_all", "a:..", "a b", "..",
            ".", "a,..", "a,", "a,_all",
        ] {
            assert!(parse_target(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(parse_target("logs-*,other:logs-*,-other:logs-old").is_ok());
    }
}
