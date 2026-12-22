//! Searches that are only trusted if they covered everything asked for, and
//! the ways to cut one into smaller pieces.

use crate::{Elastic, HttpError};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

/// Slices are not cut smaller than this
pub const MIN_SLICE_MS: i64 = 60_000;
/// Elasticsearch refuses request lines over 4,096 bytes
const MAX_NAMES_LENGTH: usize = 2_800;

/// A span of time in milliseconds since 1970. `to` is not included.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Slice {
    pub from: i64,
    pub to: i64,
}

/// A query for the events in it
pub fn range(slice: Slice) -> Value {
    json!({ "range": { "@timestamp": {
        "gte": slice.from, "lt": slice.to, "format": "epoch_millis"
    }}})
}

#[derive(Debug)]
struct SearchTimedOut;

impl std::fmt::Display for SearchTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the search timed out")
    }
}

impl std::error::Error for SearchTimedOut {}

/// Some shards answered and some did not
#[derive(Debug)]
pub struct ShardsFailed {
    message: String,
    /// The query itself is at fault, so trying again won't help
    pub permanent: bool,
}

impl std::fmt::Display for ShardsFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ShardsFailed {}

/// Run a search and refuse the reply if any of the data was skipped.
pub async fn complete(
    elastic: &Elastic,
    index: &str,
    shard: Option<usize>,
    mut body: Value,
    timeout: u64,
) -> Result<Value> {
    body["timeout"] = json!(format!("{timeout}s"));
    let reply: Value = elastic.search(index, shard, &body).await?;
    check_complete(&reply)?;
    // Asking for a shard that doesn't exist is not an error in Elasticsearch
    ensure!(
        shard.is_none() || reply["_shards"]["total"] == json!(1),
        "shard {} was not found",
        shard.unwrap_or_default()
    );
    Ok(reply)
}

pub fn check_complete(result: &Value) -> Result<()> {
    if result["timed_out"] == json!(true) {
        crate::monitor::timed_out();
        return Err(SearchTimedOut.into());
    }
    ensure!(result["timed_out"] == json!(false), "unexpected search reply");
    let shards = &result["_shards"];
    // A shard with no live copy can be missing from "successful" without
    // being counted as "failed", so check both.
    if shards["failed"] == json!(0)
        && shards["total"].as_u64().is_some_and(|total| total > 0)
        && shards["successful"] == shards["total"]
    {
        return Ok(());
    }
    let failures = shards["failures"].as_array().map_or(&[][..], |failures| failures);
    let mut message = format!(
        "only {} of {} shards were searched ({} failed)",
        shards["successful"], shards["total"], shards["failed"]
    );
    if let Some(reason) = failures.first().and_then(|failure| failure["reason"]["reason"].as_str()) {
        message.push_str(&format!(": {reason}"));
    }
    let permanent = !failures.is_empty()
        && failures.iter().all(|failure| {
            ["illegal_argument_exception", "query_shard_exception"]
                .contains(&failure["reason"]["type"].as_str().unwrap_or_default())
        });
    Err(ShardsFailed { message, permanent }.into())
}

pub fn is_timeout(error: &anyhow::Error) -> bool {
    error.is::<SearchTimedOut>()
        || error.downcast_ref::<reqwest::Error>().is_some_and(|e| e.is_timeout())
        || error.downcast_ref::<HttpError>().is_some_and(|e| e.status == 504)
}

pub fn halve(slice: Slice) -> Option<(Slice, Slice)> {
    let length = slice.to - slice.from;
    if length < 2 * MIN_SLICE_MS {
        return None;
    }
    let middle = slice.from + length / 2;
    Some((Slice { to: middle, ..slice }, Slice { from: middle, ..slice }))
}

/// min and max aggregations return milliseconds since 1970 as a float.
pub fn millis(agg: &Value) -> Result<i64> {
    Ok(agg["value"].as_f64().context("no @timestamp in search reply")? as i64)
}

/// Group index names so that each group fits in one request.
pub fn groups(names: impl IntoIterator<Item = String>) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut length = 0;
    for name in names {
        length += name.len() + 1;
        match groups.last_mut() {
            Some(group) if length <= MAX_NAMES_LENGTH => group.push(name),
            _ => {
                length = name.len() + 1;
                groups.push(vec![name]);
            }
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halves_cover_the_whole_slice() {
        let (older, newer) = halve(Slice { from: 0, to: 3_600_001 }).unwrap();
        assert_eq!((older.from, older.to, newer.to), (0, newer.from, 3_600_001));
        assert!(halve(Slice { from: 0, to: MIN_SLICE_MS }).is_none());
    }

    #[test]
    fn groups_keep_every_name_and_stay_short() {
        let names: Vec<String> = (0..500).map(|n| format!("logs-example-{n:06}")).collect();
        let groups = groups(names.clone());
        assert!(groups.len() > 1);
        assert!(groups.iter().all(|group| group.join(",").len() <= MAX_NAMES_LENGTH));
        assert_eq!(groups.concat(), names);
    }
}
