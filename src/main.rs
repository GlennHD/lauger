mod plan;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use reqwest::{Client, RequestBuilder};
use serde_json::Value;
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
    },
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
            bail!("Elasticsearch returned {status}: {}", body["error"]["reason"]);
        }
        Ok(body)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let elastic = Elastic::from_env()?;
    match cli.command {
        Command::Plan { target, last } => plan::run(&elastic, &target, last)
            .await
            .context("PLAN INCOMPLETE: do not treat this target as covered"),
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
            assert_eq!(command, Command::Plan { target: target.into(), last: 365 });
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
