use anyhow::{bail, Context, Result};
use chrono::{Duration, NaiveDate};
use serde_json::{json, Value};

const DAYS: i64 = 180;
const EVENTS_PER_DAY: i64 = 200;

// (days ago, destination IP): the answer key
const PLANTED: [(i64, &str); 4] = [
    (3, "203.0.113.7"),
    (45, "203.0.113.7"),
    (120, "198.51.100.23"),
    (170, "203.0.113.99"),
];

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().context("could not load .env")?;
    let url = std::env::var("ELASTIC_URL").context("ELASTIC_URL not set")?;
    let url = url.trim_end_matches('/');
    let key = std::env::var("ELASTIC_API_KEY").context("ELASTIC_API_KEY not set")?;
    let auth = format!("ApiKey {key}");
    let client = reqwest::Client::new();

    // Fixed end date, so reruns produce the same data
    let end = NaiveDate::from_ymd_opt(2026, 12, 21).context("bad date")?;

    for days_ago in 0..DAYS {
        let day = end - Duration::days(days_ago);
        let index = format!("lauger-fakedata-{}", day.format("%Y.%m.%d"));

        // Create the index with proper IP and keyword field types
        let mappings = json!({ "mappings": { "properties": {
            "@timestamp": { "type": "date" },
            "source": { "properties": { "ip": { "type": "ip" } } },
            "destination": { "properties": { "ip": { "type": "ip" } } },
            "host": { "properties": { "name": { "type": "keyword" } } }
        }}});
        let res = client
            .put(format!("{url}/{index}"))
            .header("Authorization", &auth)
            .json(&mappings)
            .send()
            .await?;
        if !res.status().is_success() {
            let status = res.status();
            let text = res.text().await?;
            if !text.contains("resource_already_exists_exception") {
                bail!("creating {index} failed: {status} {text}");
            }
        }

        // One bulk request per day: an action line, then a document line
        let mut body = String::new();
        for n in 0..EVENTS_PER_DAY {
            let planted = PLANTED.iter().find(|(d, _)| *d == days_ago && n == 0);
            let dest = match planted {
                Some((_, ip)) => ip.to_string(),
                None => format!("192.0.2.{}", (n * 7 + days_ago) % 254 + 1),
            };
            let secs = n * 86_400 / EVENTS_PER_DAY;
            let doc = json!({
                "@timestamp": format!("{day}T{:02}:{:02}:00Z", secs / 3600, secs % 3600 / 60),
                "source": { "ip": format!("10.0.{}.{}", n % 4, n % 50 + 1) },
                "destination": { "ip": dest },
                "host": { "name": format!("lab-host-{:02}", n % 20) }
            });
            // Fixed IDs mean a rerun overwrites instead of duplicating
            let action = json!({ "index": { "_id": format!("{day}-{n}") } });
            body.push_str(&format!("{action}\n{doc}\n"));
        }

        let reply: Value = client
            .post(format!("{url}/{index}/_bulk"))
            .header("Authorization", &auth)
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if reply["errors"] != json!(false) {
            bail!("some documents failed in {index}: {reply}");
        }
        println!("{index}: {EVENTS_PER_DAY} events");
    }

    println!("\nAnswer key:");
    for (days_ago, ip) in PLANTED {
        println!("  {ip} on {}", end - Duration::days(days_ago));
    }
    println!("  198.51.100.200 should never be found");
    Ok(())
}
