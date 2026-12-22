use anyhow::{Context, Result};
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().context("could not load .env")?;
    let url = std::env::var("ELASTIC_URL").context("ELASTIC_URL not set")?;
    let key = std::env::var("ELASTIC_API_KEY").context("ELASTIC_API_KEY not set")?;

    let info: Value = reqwest::Client::new()
        .get(&url)
        .header("Authorization", format!("ApiKey {key}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    println!("Cluster: {}", info["cluster_name"]);
    println!("Version: {}", info["version"]["number"]);
    Ok(())
}