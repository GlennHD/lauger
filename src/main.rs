mod api;
mod auth;
#[cfg(test)]
mod fake;
mod filter;
mod hunt;
mod ioc;
mod journal;
mod page;
mod plan;
mod search;
mod sso;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use reqwest::{Client, RequestBuilder};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

/// IOC threat hunting over long time ranges in Elasticsearch.
#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug, PartialEq)]
enum Command {
    /// Show which indices a hunt would cover, and which tier each one is on
    Plan {
        /// Data stream or index pattern (quote patterns: "logs-*")
        #[arg(value_parser = parse_target)]
        target: String,
        /// How far back to look, in days, such as 365d
        #[arg(long, value_name = "DAYS", value_parser = parse_days)]
        last: i64,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Search for IOCs, and report anything that was not searched
    Hunt {
        /// Data stream or index pattern (quote patterns: "logs-*")
        #[arg(value_parser = parse_target, required_unless_present = "resume")]
        target: Option<String>,
        /// File of IPs, IP ranges, domains and file hashes, one per line
        #[arg(long, value_name = "FILE", required_unless_present = "resume")]
        iocs: Option<PathBuf>,
        /// How far back to look, in days, such as 180d
        #[arg(long, value_name = "DAYS", value_parser = parse_days, required_unless_present = "resume")]
        last: Option<i64>,
        /// Carry on with a stopped or partial hunt, using its results file
        #[arg(long, value_name = "FILE",
              conflicts_with_all = ["target", "iocs", "last", "out", "search_message"])]
        resume: Option<PathBuf>,
        /// Where to save matching events [default: lauger-hunt-<time>.ndjson]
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
        /// Search those tiers without asking first
        #[arg(long, conflicts_with = "no")]
        yes: bool,
        /// Exclude those tiers without asking
        #[arg(long)]
        no: bool,
    },
    /// Run the web page and API, on this computer only unless told otherwise (see API.md)
    Serve {
        /// Address to listen on. Others than this computer need sign-in and HTTPS.
        #[arg(long, value_name = "ADDRESS", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        listen: IpAddr,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Hunters sign in with their own Elasticsearch access, and see only their own hunts
        #[arg(long)]
        sign_in: bool,
        /// HTTPS certificate, with its chain (PEM)
        #[arg(long, value_name = "FILE", requires_all = ["tls_key", "sign_in"])]
        tls_cert: Option<PathBuf>,
        /// Private key of the certificate (PEM)
        #[arg(long, value_name = "FILE", requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Address hunters open when a load balancer or proxy handles HTTPS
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
        /// Folder for results files
        #[arg(long, value_name = "FOLDER", default_value = "hunts")]
        dir: PathBuf,
        /// Shared by all hunts
        #[command(flatten)]
        limits: LimitArgs,
        /// Tiers that hunters must choose to search or exclude, such as cold,frozen
        #[arg(long, value_name = "TIERS", value_delimiter = ',', default_value = "frozen",
              value_parser = ["hot", "warm", "cold", "frozen", "none"])]
        confirm: Vec<String>,
    },
}

/// How hard to lean on the cluster
#[derive(clap::Args, Debug, PartialEq)]
struct LimitArgs {
    /// How many searches to run at once
    #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=32))]
    parallel: u8,
    /// Seconds to wait for one search before cutting it in half
    #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=170))]
    timeout: u64,
}

impl From<LimitArgs> for plan::Limits {
    fn from(args: LimitArgs) -> Self {
        Self { parallel: args.parallel.into(), timeout: args.timeout }
    }
}

/// Turn "365d" into 365.
fn parse_days(text: &str) -> Result<i64, String> {
    let days = text
        .strip_suffix('d')
        .and_then(|number| number.parse().ok())
        .ok_or("use a number of days, such as 365d")?;
    if !(1..=36_500).contains(&days) {
        return Err("must be between 1d and 36500d".into());
    }
    Ok(days)
}

/// The target becomes part of a URL, so refuse anything that could change
/// which Elasticsearch API gets called.
fn parse_target(text: &str) -> Result<String, String> {
    if text.is_empty() || text.starts_with('_') {
        return Err("use a data stream or index pattern".into());
    }
    match text.chars().find(|c| c.is_whitespace() || "/\\?#%:<>|\"".contains(*c)) {
        Some(c) => Err(format!("{c:?} is not allowed in an index pattern")),
        None => Ok(text.to_string()),
    }
}

/// An error reply from Elasticsearch
#[derive(Debug)]
struct HttpError {
    status: u16,
    reason: String,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Elasticsearch returned {}: {}", self.status, self.reason)
    }
}

impl std::error::Error for HttpError {}

/// Waits between tries double from one second: 1, 2, 4, 8, 16, 32
const MAX_RETRIES: u32 = 6;

/// A small Elasticsearch client. lauger only reads, so it has no write methods.
struct Elastic {
    client: Client,
    url: String,
    auth: sso::Auth,
    first_wait: Duration,
    /// Set when retries ran out, so that later requests fail fast until one works
    down: AtomicBool,
    /// Limits how many requests run at once. Those waiting are served in order,
    /// so hunts that share it take turns.
    slots: Arc<Semaphore>,
    /// Told when Elasticsearch stops accepting the credentials
    refused: Notify,
}

impl Elastic {
    fn from_env(parallel: usize) -> Result<Self> {
        let elastic = Self::without_key(parallel)?;
        let key = std::env::var("ELASTIC_API_KEY").context("ELASTIC_API_KEY not set")?;
        Ok(elastic.with_auth(format!("ApiKey {key}")))
    }

    /// For a server where hunters bring their own credentials.
    fn without_key(parallel: usize) -> Result<Self> {
        match dotenvy::dotenv() {
            Err(error) if !error.not_found() => return Err(error).context("could not load .env"),
            _ => {} // without a file, the settings can come from the environment
        }
        let url = std::env::var("ELASTIC_URL").context("ELASTIC_URL not set")?;
        let client = Client::builder()
            // Longer than the search's own timeout, so Elasticsearch answers first
            .timeout(Duration::from_secs(180))
            // Credentials must not follow a redirect to somewhere else
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self::new(client, &url, String::new(), Duration::from_secs(1), parallel))
    }

    fn new(client: Client, url: &str, auth: String, first_wait: Duration, parallel: usize) -> Self {
        let url = url.trim_end_matches('/').to_string();
        let slots = Arc::new(Semaphore::new(parallel));
        Self { client, url, auth: auth.into(), first_wait, down: AtomicBool::new(false), slots, refused: Notify::new() }
    }

    /// A client for another hunt, sharing the same limit.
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
            slots: self.slots.clone(),
            refused: Notify::new(),
        }
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.send(self.client.get(format!("{}/{path}", self.url))).await
    }

    /// Without trying again if the cluster is busy.
    async fn get_once(&self, path: &str) -> Result<Value> {
        self.send_once(self.client.get(format!("{}/{path}", self.url))).await
    }

    /// For Elasticsearch's sign-in and access checks, which are not searches.
    async fn post_once(&self, path: &str, body: &Value) -> Result<Value> {
        self.send_once(self.client.post(format!("{}/{path}", self.url)).json(body)).await
    }

    /// Search an index, or only one of its shards.
    async fn search(&self, target: &str, shard: Option<usize>, query: &Value) -> Result<Value> {
        let only = shard.map_or(String::new(), |shard| format!("?preference=_shards:{shard}"));
        let url = format!("{}/{target}/_search{only}", self.url);
        self.send(self.client.post(url).json(query)).await
    }

    /// Send a request, waiting and trying again if the cluster is busy or
    /// unreachable. This is safe because lauger's requests only read.
    async fn send(&self, request: RequestBuilder) -> Result<Value> {
        let mut tries = 0;
        loop {
            let request = request.try_clone().context("request can't be repeated")?;
            match self.send_once(request).await {
                Err(error) if is_busy(&error) => {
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
        if tries >= MAX_RETRIES || self.down.load(Ordering::Relaxed) {
            self.down.store(true, Ordering::Relaxed);
            return false;
        }
        let wait = self.first_wait * 2_u32.pow(tries);
        eprintln!("{error:#}; trying again in {}s", wait.as_secs());
        tokio::time::sleep(wait).await;
        true
    }

    async fn send_once(&self, request: RequestBuilder) -> Result<Value> {
        let _slot = self.slots.acquire().await?; // given back when this function ends
        let again = request.try_clone().filter(|_| self.auth.can_renew());
        let mut result = self.send_as(request, None).await;
        if let (Err((error, Some(refused))), Some(again)) = (&result, again)
            && is_unauthorized(error)
        {
            result = self.send_as(again, Some(refused)).await; // with a new token
        }
        result.map_err(|(error, _)| {
            if is_unauthorized(&error) {
                self.refused.notify_one();
            }
            error
        })
    }

    /// An error comes with the credentials that were used. `refused` are ones
    /// that no longer work.
    async fn send_as(&self, request: RequestBuilder, refused: Option<&str>) -> Result<Value, (anyhow::Error, Option<String>)> {
        let auth = self.auth.header(refused).await.map_err(|error| (error, None))?;
        self.exchange(request, &auth).await.map_err(|error| (error, Some(auth)))
    }

    async fn exchange(&self, request: RequestBuilder, auth: &str) -> Result<Value> {
        // without_url keeps the cluster address out of error messages
        let response = request
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| e.without_url())
            .context("request to Elasticsearch failed")?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| e.without_url())
            .with_context(|| format!("the reply from Elasticsearch was cut off (HTTP {status})"))?;
        let body: Result<Value, _> = serde_json::from_slice(&body);
        if !status.is_success() {
            // A proxy in front of Elasticsearch may not answer in JSON
            let reason = body.map_or("no details".into(), |body| body["error"]["reason"].to_string());
            return Err(HttpError { status: status.as_u16(), reason }.into());
        }
        body.context("unreadable reply from Elasticsearch")
    }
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Plan { target, last, limits } => {
            let limits = plan::Limits::from(limits);
            let elastic = Elastic::from_env(limits.parallel)?;
            plan::run(&elastic, &target, last, &limits)
                .await
                .context("PLAN INCOMPLETE: do not treat this target as covered")
        }
        Command::Hunt { resume, target, iocs, last, out, limits, confirm, search_message, yes, no } => {
            let limits = plan::Limits::from(limits);
            let elastic = Elastic::from_env(limits.parallel)?;
            let options = hunt::Options {
                resume,
                target,
                iocs,
                days: last,
                out,
                limits,
                confirm,
                search_message,
                yes,
                no,
            };
            hunt::run(&elastic, &options)
                .await
                .context("HUNT INCOMPLETE: only \"match\" results can be relied on")
        }
        Command::Serve { listen, port, sign_in, tls_cert, tls_key, public_url, proxy, sso, dir, limits, confirm } => {
            let limits = plan::Limits::from(limits);
            let web = auth::Web {
                listen: SocketAddr::new(listen, port),
                sign_in,
                tls: tls_cert.zip(tls_key),
                proxy: public_url.map(|url| auth::Proxy::new(&url, proxy)).transpose()?,
            };
            let elastic =
                if sign_in { Elastic::without_key(limits.parallel) } else { Elastic::from_env(limits.parallel) }?;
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
            api::serve(elastic, web, sso, dir, limits, confirm).await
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

    #[test]
    fn plan_accepts_streams_and_patterns() {
        for target in ["logs-lauger.fake-default", "lauger-fakedata-*", "a-*,-a-old"] {
            let command = parse(&["lauger", "plan", target, "--last", "365d"]).unwrap();
            let limits = LimitArgs { parallel: 1, timeout: 60 };
            assert_eq!(command, Command::Plan { target: target.into(), last: 365, limits });
        }
    }

    #[test]
    fn plan_needs_a_target_and_a_range() {
        assert!(parse(&["lauger", "plan", "logs-*"]).is_err());
        assert!(parse(&["lauger", "plan", "--last", "7d"]).is_err());
    }

    #[test]
    fn hunt_needs_a_search_or_a_file_to_resume() {
        let search = ["lauger", "hunt", "logs-*", "--iocs", "i.txt", "--last", "7d"];
        assert!(parse(&search).is_ok());
        assert!(parse(&search[..5]).is_err());
        assert!(parse(&["lauger", "hunt", "--resume", "r.ndjson"]).is_ok());
        assert!(parse(&["lauger", "hunt", "--resume", "r.ndjson", "--last", "7d"]).is_err());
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
        for bad in ["", "_all", "a/_doc", "a?x=1", "a#b", "a%2Fb", "other:logs-*", "a b"] {
            assert!(parse_target(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
