//! The `plan` command: which indices a hunt would cover, and where they live.

use crate::Elastic;
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ATTEMPTS: u32 = 3;

/// One index that has events in the time range.
#[derive(Debug)]
struct Row {
    name: String,
    requested: String,
    actual: String,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    events: u64,
    shards: usize,
}

#[derive(Debug)]
struct Plan {
    rows: Vec<Row>,
    /// Indices that were searched and had nothing in the time range
    empty: usize,
}

pub async fn run(elastic: &Elastic, target: &str, days: i64) -> Result<()> {
    // Fixed once, so a retry covers exactly the same range
    let end = Utc::now();
    let start = end - TimeDelta::days(days);

    let plan = fetch(elastic, target, start, end).await?;
    println!("Plan for {target}, {} to {}\n", show(start), show(end));
    print(&plan);
    Ok(())
}

/// ILM can rename an index at any moment. List the indices before and after
/// the search, and only trust the answer if both lists match.
async fn fetch(
    elastic: &Elastic,
    target: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<Plan> {
    // Elasticsearch follows aliases here and replies with current index names,
    // so restored- and partial- indices are found under their old names.
    let settings_path =
        format!("{target}/_settings?flat_settings=true&expand_wildcards=open,closed");

    for attempt in 1..=MAX_ATTEMPTS {
        let before = elastic.get(&settings_path).await?;
        let count = before.as_object().map_or(0, |indices| indices.len());
        ensure!(count > 0, "no indices match {target}");

        let shards = elastic.get(&format!("{target}/_search_shards")).await?;
        let result = elastic.search(target, &query(start, end, count)).await?;
        let after = elastic.get(&settings_path).await?;

        if index_names(&before) == index_names(&after) {
            return build(&before, &shards, &result);
        }
        eprintln!("Indices changed during the search (attempt {attempt} of {MAX_ATTEMPTS})");
    }
    bail!("the list of indices kept changing, probably because ILM is moving them; try again")
}

fn index_names(settings: &Value) -> BTreeSet<&String> {
    settings.as_object().into_iter().flat_map(|indices| indices.keys()).collect()
}

fn query(start: DateTime<Utc>, end: DateTime<Utc>, index_count: usize) -> Value {
    json!({
        "size": 0,
        "timeout": "120s",
        "track_total_hits": true,
        "query": { "range": { "@timestamp": {
            "gte": start.to_rfc3339_opts(SecondsFormat::Millis, true),
            "lte": end.to_rfc3339_opts(SecondsFormat::Millis, true),
            "format": "strict_date_optional_time"
        }}},
        "aggs": { "by_index": {
            "terms": { "field": "_index", "size": index_count },
            "aggs": {
                "first": { "min": { "field": "@timestamp" } },
                "last":  { "max": { "field": "@timestamp" } }
            }
        }}
    })
}

/// Combine the three replies, refusing if anything was not searched.
fn build(settings: &Value, shards: &Value, result: &Value) -> Result<Plan> {
    check_complete(result)?;
    let mut tiers = tiers_by_index(shards)?;
    let buckets = result["aggregations"]["by_index"]["buckets"]
        .as_array()
        .context("no buckets in search reply")?;

    let mut rows = Vec::new();
    let mut empty = 0;
    for (name, index) in settings.as_object().context("no index settings in reply")? {
        let settings = &index["settings"];
        let shard_count: usize = settings["index.number_of_shards"]
            .as_str()
            .and_then(|n| n.parse().ok())
            .with_context(|| format!("no shard count for {name}"))?;

        // One entry per primary shard. Closed indices have none.
        let shard_tiers = tiers.remove(name).unwrap_or_default();
        ensure!(
            shard_tiers.len() == shard_count,
            "{name} was not fully searched: {} of {shard_count} shards available (is it closed?)",
            shard_tiers.len()
        );

        let Some(bucket) = buckets.iter().find(|b| b["key"] == name.as_str()) else {
            empty += 1;
            continue;
        };
        let distinct: BTreeSet<String> = shard_tiers.into_iter().collect();
        rows.push(Row {
            name: name.clone(),
            requested: requested_tier(
                settings["index.routing.allocation.include._tier_preference"].as_str(),
            ),
            actual: distinct.into_iter().collect::<Vec<_>>().join("+"),
            first: timestamp(&bucket["first"])?,
            last: timestamp(&bucket["last"])?,
            events: bucket["doc_count"].as_u64().context("no event count")?,
            shards: shard_count,
        });
    }

    // Every event must belong to an index we listed
    let listed: u64 = rows.iter().map(|row| row.events).sum();
    let total = result["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
    ensure!(listed == total, "the search found {total} events but only {listed} are accounted for");

    rows.sort_by(|a, b| (a.first, &a.name).cmp(&(b.first, &b.name)));
    Ok(Plan { rows, empty })
}

fn check_complete(result: &Value) -> Result<()> {
    ensure!(result["timed_out"] == json!(false), "the search timed out");
    let shards = &result["_shards"];
    // A shard with no live copy can be missing from "successful" without
    // being counted as "failed", so check both.
    ensure!(
        shards["failed"] == json!(0)
            && shards["total"].is_u64()
            && shards["successful"] == shards["total"],
        "only {} of {} shards were searched ({} failed)",
        shards["successful"],
        shards["total"],
        shards["failed"]
    );
    Ok(())
}

/// Map each index name to the tier of the node holding each of its primaries.
fn tiers_by_index(reply: &Value) -> Result<BTreeMap<String, Vec<String>>> {
    let mut tiers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Each group holds all the copies (primary and replicas) of one shard
    for group in reply["shards"].as_array().context("no shards in reply")? {
        let copies = group.as_array().context("unexpected shard list")?;
        let Some(copy) = copies.iter().find(|c| c["primary"] == json!(true)) else {
            continue; // build() notices the missing shard
        };
        let index = copy["index"].as_str().context("shard without an index")?;
        let node = copy["node"].as_str().context("shard without a node")?;
        let roles: Vec<&str> = reply["nodes"][node]["roles"]
            .as_array()
            .with_context(|| format!("no roles for the node holding {index}"))?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        tiers.entry(index.to_string()).or_default().push(node_tier(&roles));
    }
    Ok(tiers)
}

/// "data_cold,data_warm" becomes "cold,warm": first choice, then fallbacks.
fn requested_tier(preference: Option<&str>) -> String {
    match preference {
        Some(tiers) if !tiers.is_empty() => tiers.replace("data_", ""),
        _ => "none".to_string(),
    }
}

/// Work out a node's tier from its roles. Hot nodes often hold the content
/// tier too, so "content" is only used when there is no temperature role.
fn node_tier(roles: &[&str]) -> String {
    if roles.contains(&"data") {
        return "all".to_string(); // the generic role covers every tier
    }
    let found: Vec<&str> = ["hot", "warm", "cold", "frozen"]
        .into_iter()
        .filter(|tier| roles.contains(&format!("data_{tier}").as_str()))
        .collect();
    if !found.is_empty() {
        found.join("/")
    } else if roles.contains(&"data_content") {
        "content".to_string()
    } else {
        "unknown".to_string()
    }
}

/// min and max aggregations return milliseconds since 1970 as a float.
fn timestamp(agg: &Value) -> Result<DateTime<Utc>> {
    agg["value"]
        .as_f64()
        .and_then(|ms| DateTime::from_timestamp_millis(ms as i64))
        .context("no @timestamp in search reply")
}

fn show(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%MZ").to_string()
}

fn print(plan: &Plan) {
    println!(
        "{:<14} {:<8} {:<17}  {:<17} {:>10} {:>6}  INDEX",
        "REQUESTED", "ACTUAL", "FIRST EVENT", "LAST EVENT", "EVENTS", "SHARDS"
    );
    // tier -> (indices, shards, events)
    let mut totals: BTreeMap<&str, (usize, usize, u64)> = BTreeMap::new();
    for row in &plan.rows {
        println!(
            "{:<14} {:<8} {:<17}  {:<17} {:>10} {:>6}  {}",
            row.requested,
            row.actual,
            show(row.first),
            show(row.last),
            row.events,
            row.shards,
            row.name
        );
        let total = totals.entry(&row.actual).or_default();
        total.0 += 1;
        total.1 += row.shards;
        total.2 += row.events;
    }

    println!("\nTotals by actual tier");
    println!("{:<10} {:>8} {:>8} {:>12}", "TIER", "INDICES", "SHARDS", "EVENTS");
    let mut all = (0, 0, 0);
    for (tier, (indices, shards, events)) in totals {
        println!("{tier:<10} {indices:>8} {shards:>8} {events:>12}");
        all = (all.0 + indices, all.1 + shards, all.2 + events);
    }
    println!("{:<10} {:>8} {:>8} {:>12}", "total", all.0, all.1, all.2);
    if plan.empty > 0 {
        println!("\n{} more indices were searched and had no events in this range.", plan.empty);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: &str = "lauger-fakedata-2026.07.01";

    fn settings(names: &[&str], tier: &str) -> Value {
        let index = json!({ "settings": {
            "index.number_of_shards": "1",
            "index.routing.allocation.include._tier_preference": tier
        }});
        names.iter().map(|name| (name.to_string(), index.clone())).collect()
    }

    fn shards(names: &[&str], role: &str) -> Value {
        let groups: Vec<Value> = names
            .iter()
            .map(|name| json!([{ "primary": true, "node": "n1", "index": name }]))
            .collect();
        json!({ "nodes": { "n1": { "roles": [role] } }, "shards": groups })
    }

    /// A complete reply with 200 events in each named index
    fn result(names: &[&str]) -> Value {
        let buckets: Vec<Value> = names
            .iter()
            .map(|name| json!({
                "key": name, "doc_count": 200,
                "first": { "value": 1.7828640e12 }, "last": { "value": 1.7829499e12 }
            }))
            .collect();
        json!({
            "timed_out": false,
            "_shards": { "total": 1, "successful": 1, "skipped": 0, "failed": 0 },
            "hits": { "total": { "value": 200 * names.len() } },
            "aggregations": { "by_index": { "buckets": buckets } }
        })
    }

    #[test]
    fn node_tier_comes_from_roles() {
        assert_eq!(node_tier(&["data_content", "data_hot", "ingest", "master"]), "hot");
        assert_eq!(node_tier(&["data_warm"]), "warm");
        assert_eq!(node_tier(&["data_cold"]), "cold");
        assert_eq!(node_tier(&["data_frozen"]), "frozen");
        assert_eq!(node_tier(&["data_content"]), "content");
        assert_eq!(node_tier(&["data_cold", "data_warm"]), "warm/cold");
        assert_eq!(node_tier(&["data", "master"]), "all");
        assert_eq!(node_tier(&["master", "voting_only"]), "unknown");
    }

    #[test]
    fn requested_tier_keeps_the_fallback_order() {
        assert_eq!(requested_tier(Some("data_cold,data_warm,data_hot")), "cold,warm,hot");
        assert_eq!(requested_tier(Some("data_content")), "content");
        assert_eq!(requested_tier(None), "none");
    }

    #[test]
    fn renamed_indices_keep_their_real_name_and_tier() {
        for (prefix, tier) in [("restored-", "cold"), ("partial-", "frozen")] {
            let name = format!("{prefix}{DAY}");
            let role = format!("data_{tier}");
            let names = [name.as_str()];
            let plan =
                build(&settings(&names, &role), &shards(&names, &role), &result(&names)).unwrap();
            assert_eq!(plan.rows[0].name, name);
            assert_eq!(plan.rows[0].actual, tier);
            assert_eq!(plan.rows[0].events, 200);
        }
    }

    #[test]
    fn requested_and_actual_tier_can_differ() {
        let plan =
            build(&settings(&[DAY], "data_warm,data_hot"), &shards(&[DAY], "data_hot"), &result(&[DAY]))
                .unwrap();
        assert_eq!(plan.rows[0].requested, "warm,hot");
        assert_eq!(plan.rows[0].actual, "hot");
    }

    #[test]
    fn searched_but_empty_indices_are_counted() {
        let names = [DAY, "quiet"];
        let plan =
            build(&settings(&names, "data_hot"), &shards(&names, "data_hot"), &result(&[DAY]))
                .unwrap();
        assert_eq!((plan.rows.len(), plan.empty), (1, 1));
    }

    #[test]
    fn timeouts_and_missing_shards_are_incomplete() {
        let mut timed_out = result(&[DAY]);
        timed_out["timed_out"] = json!(true);
        let mut failed = result(&[DAY]);
        failed["_shards"]["failed"] = json!(1);
        let mut missing = result(&[DAY]);
        missing["_shards"]["successful"] = json!(0);
        for bad in [timed_out, failed, missing, json!({})] {
            assert!(build(&settings(&[DAY], "data_hot"), &shards(&[DAY], "data_hot"), &bad).is_err());
        }
    }

    #[test]
    fn unsearched_or_unlisted_indices_are_incomplete() {
        // "closed" is listed but has no searchable shards
        let listed = settings(&[DAY, "closed"], "data_hot");
        assert!(build(&listed, &shards(&[DAY], "data_hot"), &result(&[DAY])).is_err());

        // The search saw an index that is not in the list
        let found = result(&[DAY, "surprise"]);
        assert!(build(&settings(&[DAY], "data_hot"), &shards(&[DAY], "data_hot"), &found).is_err());
    }
}
