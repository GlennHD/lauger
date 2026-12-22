#[cfg(test)]
mod fake;
mod hunt;
mod ioc;
mod plan;
mod search;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use reqwest::{Client, RequestBuilder};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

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
    /// Search for IOCs, and report anything that could not be searched
    Hunt {
        /// Data stream or index pattern (quote patterns: "logs-*")
        #[arg(value_parser = parse_target)]
        target: String,
        /// File of IPs, IP ranges, domains and file hashes, one per line
        #[arg(long, value_name = "FILE")]
        iocs: PathBuf,
        /// How far back to look, in days, such as 180d
        #[arg(long, value_name = "DAYS", value_parser = parse_days)]
        last: i64,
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
        /// Leave those tiers out without asking, and report them as not searched
        #[arg(long)]
        no: bool,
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

/// A small Elasticsearch client. lauger only reads, so it has no write methods.
struct Elastic {
    client: Client,
    url: String,
    auth: String,
}

impl Elastic {
    fn from_env() -> Result<Self> {
        dotenvy::dotenv().context("could not load .env")?;
        let url = std::env::var("ELASTIC_URL").context("ELASTIC_URL not set")?;
        let key = std::env::var("ELASTIC_API_KEY").context("ELASTIC_API_KEY not set")?;
        Ok(Self {
            // Longer than the search's own timeout, so Elasticsearch answers first
            client: Client::builder().timeout(Duration::from_secs(180)).build()?,
            url: url.trim_end_matches('/').to_string(),
            auth: format!("ApiKey {key}"),
        })
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.send(self.client.get(format!("{}/{path}", self.url))).await
    }

    async fn search(&self, target: &str, query: &Value) -> Result<Value> {
        let url = format!("{}/{target}/_search", self.url);
        self.send(self.client.post(url).json(query)).await
    }

    async fn send(&self, request: RequestBuilder) -> Result<Value> {
        // without_url keeps the cluster address out of error messages
        let response = request
            .header("Authorization", &self.auth)
            .send()
            .await
            .map_err(|e| e.without_url())
            .context("request to Elasticsearch failed")?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|e| e.without_url())
            .with_context(|| format!("unreadable reply from Elasticsearch (HTTP {status})"))?;
        if !status.is_success() {
            let reason = body["error"]["reason"].to_string();
            return Err(HttpError { status: status.as_u16(), reason }.into());
        }
        Ok(body)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let elastic = Elastic::from_env()?;
    match cli.command {
        Command::Plan { target, last, limits } => {
            let limits = plan::Limits { parallel: limits.parallel.into(), timeout: limits.timeout };
            plan::run(&elastic, &target, last, &limits)
                .await
                .context("PLAN INCOMPLETE: do not treat this target as covered")
        }
        Command::Hunt { target, iocs, last, out, limits, confirm, search_message, yes, no } => {
            let options = hunt::Options {
                target,
                iocs,
                days: last,
                out,
                parallel: limits.parallel.into(),
                timeout: limits.timeout,
                confirm,
                search_message,
                yes,
                no,
            };
            hunt::run(&elastic, &options)
                .await
                .context("HUNT INCOMPLETE: do not treat missing IOCs as absent")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, clap::Error> {
        Cli::try_parse_from(args).map(|cli| cli.command)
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
