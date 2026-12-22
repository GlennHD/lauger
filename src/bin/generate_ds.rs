use anyhow::{bail, Context, Result};
use chrono::{Duration, NaiveDate};
use serde_json::{json, Value};

const STREAM: &str = "logs-lauger.fake-default";
const DAYS: i64 = 180;
const EVENTS_PER_DAY: i64 = 200;
const DAYS_PER_BACKING_INDEX: i64 = 7;

// (days ago, destination IP): the same answer key as generate.rs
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

    // Refuse to run twice: a second run would duplicate events
    let res = client
        .get(format!("{url}/_data_stream/{STREAM}"))
        .header("Authorization", &auth)
        .send()
        .await?;
    if res.status().is_success() {
        bail!("{STREAM} already exists. Delete it first: DELETE _data_stream/{STREAM}");
    }
    if res.status().as_u16() != 404 {
        bail!("could not check {STREAM}: {} {}", res.status(), res.text().await?);
    }

    // Stop if the template is missing, so we don't create the wrong kind of stream
    let res = client
        .post(format!("{url}/_index_template/_simulate_index/{STREAM}"))
        .header("Authorization", &auth)
        .send()
        .await?;
    if res.status().is_success() {
        let sim: Value = res.json().await?;
        if sim["template"]["settings"]["index"]["lifecycle"]["name"] != json!("lauger-ds-ilm") {
            bail!("the lauger-ds index template is not in place yet");
        }
    } else {
        println!("Note: key cannot check the template; make sure you created it.");
    }

    let end = NaiveDate::from_ymd_opt(2026, 12, 21).context("bad date")?;

    // Oldest first, so each backing index holds one slice of time
    for (written, days_ago) in (0..DAYS).rev().enumerate() {
        let day = end - Duration::days(days_ago);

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
            // Data streams only accept "create"
            body.push_str(&format!("{}\n{doc}\n", json!({ "create": {} })));
        }

        let reply: Value = client
            .post(format!("{url}/{STREAM}/_bulk"))
            .header("Authorization", &auth)
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if reply["errors"] != json!(false) {
            bail!("some documents failed on {day}: {reply}");
        }
        println!("{day}: {EVENTS_PER_DAY} events");

        // Start a new backing index after each week, except after the last day
        if (written as i64 + 1) % DAYS_PER_BACKING_INDEX == 0 && days_ago > 0 {
            client
                .post(format!("{url}/{STREAM}/_rollover"))
                .header("Authorization", &auth)
                .send()
                .await?
                .error_for_status()
                .context("rollover failed (does the key have `manage`?)")?;
            println!("  rolled over");
        }
    }

    println!("\nAnswer key:");
    for (days_ago, ip) in PLANTED {
        println!("  {ip} on {}", end - Duration::days(days_ago));
    }
    println!("  198.51.100.200 should never be found");
    Ok(())
}
