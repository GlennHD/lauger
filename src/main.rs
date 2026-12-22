use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

const STREAM: &str = "logs-lauger.fake-default";

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().context("could not load .env")?;
    let url = std::env::var("ELASTIC_URL").context("ELASTIC_URL not set")?;
    let key = std::env::var("ELASTIC_API_KEY").context("ELASTIC_API_KEY not set")?;
    let url = url.trim_end_matches('/');
    let auth = format!("ApiKey {key}");
    let client = reqwest::Client::new();

    // 1. Which backing indices exist?
    let stream: Value = client
        .get(format!("{url}/_data_stream/{STREAM}"))
        .header("Authorization", &auth)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    // 2. What is the oldest and newest event in each?
    let query = json!({
        "size": 0,
        "aggs": { "by_index": {
            "terms": { "field": "_index", "size": 1000 },
            "aggs": {
                "first": { "min": { "field": "@timestamp" } },
                "last":  { "max": { "field": "@timestamp" } }
            }
        }}
    });
    let result: Value = client
        .post(format!("{url}/{STREAM}/_search"))
        .header("Authorization", &auth)
        .json(&query)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    // Never report from a partial answer
    if result["timed_out"] != json!(false) || result["_shards"]["failed"] != json!(0) {
        bail!("search was incomplete: {}", result["_shards"]);
    }

    let indices = stream["data_streams"][0]["indices"]
        .as_array()
        .context("no indices in response")?;
    let buckets = result["aggregations"]["by_index"]["buckets"]
        .as_array()
        .context("no buckets in response")?;

    for index in indices {
        let name = index["index_name"].as_str().context("missing index_name")?;
        match buckets.iter().find(|b| b["key"] == name) {
            Some(b) => {
                let first = b["first"]["value_as_string"].as_str().unwrap_or("?");
                let last = b["last"]["value_as_string"].as_str().unwrap_or("?");
                println!("{name}  {first} -> {last}  ({} events)", b["doc_count"]);
            }
            None => println!("{name}  (no events)"),
        }
    }
    println!("{} backing indices", indices.len());

    Ok(())
}