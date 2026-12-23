//! Not a test: a small simulated cluster with made-up logs, for the pictures in the
//! documentation. `docs/record/record.mjs` runs it.

use crate::sim::{self, DAY, HOUR, Hit, Index, World};
use crate::time::Time;
use serde_json::{Value, json};
use std::time::Duration;

/// Days that each index covers
const COVERS: i64 = 3;
const INDICES: i64 = 60;

/// Name, millions of events in each index, and fields
const LOGS: [(&str, u64, &[&str]); 5] = [
    ("logs-firewall.traffic-prod", 410, &["source.ip", "destination.ip", "observer.ip"]),
    ("logs-dns.queries-prod", 260, &["source.ip", "dns.question.name", "dns.resolved_ip:ip"]),
    ("logs-proxy.web-prod", 190, &["source.ip", "destination.ip", "url.domain"]),
    ("logs-endpoint.files-prod", 75, &["host.ip", "file.hash.sha256"]),
    ("vpn", 12, &["client_ip:ip", "gateway_ip:ip"]),
];

/// How many days ago each IOC was seen, in which logs and which field. A name that
/// starts with "*." is found by a search for the domain below it.
const SEEN: [(&str, usize, &str, &[i64]); 6] = [
    ("192.0.2.77", 0, "destination.ip", &[2, 3, 9, 16, 17, 17, 24, 41, 58, 97, 118, 119, 151]),
    ("192.0.2.77", 1, "dns.resolved_ip", &[3, 17, 119]),
    ("192.0.2.77", 2, "destination.ip", &[17, 58, 118]),
    ("*.login.bad.example", 1, "dns.question.name", &[3, 17, 17, 119, 120]),
    ("*.login.bad.example", 2, "url.domain", &[17, 119]),
    ("44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f", 3, "file.hash.sha256", &[119]),
];

fn source(index: &Index, hit: &Hit) -> Value {
    let place = hit.time / HOUR % 40 + 10;
    let value = hit.ioc.replace("*.", "cdn.");
    let time = Time::from_millis(hit.time).unwrap().iso();
    let host = json!({ "name": format!("pc-{place:03}") });
    let client = json!({ "ip": format!("10.20.4.{place}") });
    match hit.field {
        Some("dns.question.name") => json!({ "@timestamp": time, "source": client, "host": host, "dns": {
            "question": { "name": value, "type": "A" }, "resolved_ip": "192.0.2.77" } }),
        Some("dns.resolved_ip") => json!({ "@timestamp": time, "source": client, "host": host, "dns": {
            "question": { "name": "cdn.login.bad.example", "type": "A" }, "resolved_ip": value } }),
        Some("url.domain") => json!({ "@timestamp": time, "source": client, "host": host,
            "url": { "domain": value, "path": "/sign-in" }, "http": { "response": { "status_code": 200 } } }),
        Some("file.hash.sha256") => json!({ "@timestamp": time, "host": host,
            "file": { "name": "invoice.scr", "hash": { "sha256": value } } }),
        _ => json!({ "@timestamp": time, "source": client, "host": host,
            "destination": { "ip": value, "port": 443 },
            "event": { "action": if index.original.contains("proxy") { "allowed" } else { "connection-allowed" } } }),
    }
}

fn indices(end: i64) -> Vec<Index> {
    let mut indices = Vec::new();
    for (n, (name, millions, fields)) in LOGS.iter().enumerate() {
        for age in 0..INDICES {
            let tier = match age {
                0 => "hot",
                1..=3 => "warm",
                4..=14 => "cold",
                _ => "frozen",
            };
            let (first, last) = (end - (age + 1) * COVERS * DAY, end - age * COVERS * DAY);
            let day = Time::from_millis(first).unwrap().iso()[..10].replace('-', ".");
            let name = match name.starts_with("logs-") {
                true => format!(".ds-{name}-{day}-{:06}", INDICES - age),
                false => format!("{name}-{day}"),
            };
            let mut index = Index::new(&name, tier, first, last - 1);
            index.events = millions * 1_000_000 + (first / DAY % 17) as u64 * 1_234_567;
            index.fields = fields.to_vec();
            for (ioc, logs, field, days) in SEEN {
                for (i, day) in days.iter().enumerate() {
                    let time = end - day * DAY + (i as i64 * 5 % 9 + 1) * HOUR + i as i64 * 437_000;
                    if logs == n && (first..last).contains(&time) {
                        index.hits.push(Hit { time, ioc: ioc.into(), shard: 0, field: Some(field) });
                    }
                }
            }
            indices.push(index);
        }
    }
    indices
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn demo_server() {
    let indices = indices(Time::now().millis());
    let world = World {
        indices,
        streams: true,
        source: Some(source),
        // Slow enough to see the page while it searches
        frozen_delay: Duration::from_millis(100),
        forget: true,
        ..Default::default()
    };
    let (_sim, elastic) = sim::start(world).await;
    println!("{}", elastic.url);
    std::future::pending::<()>().await;
}
