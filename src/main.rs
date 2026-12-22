use anyhow::{Context, Result};
use serde_json::Value;

const STREAM: &str = "logs-lauger.fake-default";

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().context("could not load .env")?;
    let url = std::env::var("ELASTIC_URL").context("ELASTIC_URL not set")?;
    let key = std::env::var("ELASTIC_API_KEY").context("ELASTIC_API_KEY not set")?;
    let url = url.trim_end_matches('/');

    let info: Value = reqwest::Client::new()
        .get(format!("{url}/_data_stream/{STREAM}"))
        .header("Authorization", format!("ApiKey {key}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let indices = info["data_streams"][0]["indices"]
        .as_array()
        .context("no indices in response")?;

    for index in indices {
        let name = index["index_name"].as_str().context("missing index_name")?;
        println!("{name}");
    }
    println!("{} backing indices", indices.len());

    Ok(())
}