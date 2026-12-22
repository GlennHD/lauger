//! The `plan` command: which indices a hunt would cover, and where they live.

use crate::Elastic;
use crate::search::{self, Slice, halve, is_timeout};
use anyhow::{Context, Error, Result, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use futures::{StreamExt, stream};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ROUNDS: u32 = 10;

/// One index that has events in the time range.
#[derive(Debug, Clone)]
pub struct Row {
    pub name: String,
    pub requested: String,
    pub actual: String,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    pub events: u64,
    pub shards: usize,
    /// Size of the primary shards, including data kept only in a snapshot
    pub bytes: u64,
}

impl Row {
    /// Cheaper tiers sort first.
    pub fn cost(&self) -> usize {
        ["frozen", "cold", "warm"].iter().position(|tier| self.is_on(tier)).map_or(0, |i| 3 - i)
    }

    /// Is any of this index on the given tier?
    pub fn is_on(&self, tier: &str) -> bool {
        is_on(&self.name, &self.actual, tier)
    }
}

/// An index that was searched and had nothing in the time range
#[derive(Debug, Clone)]
pub struct Empty {
    pub name: String,
    actual: String,
}

impl Empty {
    pub fn is_on(&self, tier: &str) -> bool {
        is_on(&self.name, &self.actual, tier)
    }
}

fn is_on(name: &str, actual: &str, tier: &str) -> bool {
    actual.split(['+', '/']).any(|actual| actual == tier)
        || (tier == "frozen" && name.starts_with("partial-"))
}

/// How hard to lean on the cluster
#[derive(Debug, Clone)]
pub struct Limits {
    /// Searches running at once
    pub parallel: usize,
    /// Seconds before a search is cut in half
    pub timeout: u64,
}

/// The events one index has in the time range
#[derive(Debug, PartialEq)]
struct Events {
    count: u64,
    first: i64,
    last: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub rows: Vec<Row>,
    pub empty: Vec<Empty>,
}

pub async fn run(elastic: &Elastic, target: &str, days: i64, limits: &Limits) -> Result<()> {
    // Fixed once, so a retry covers exactly the same range
    let end = Utc::now();
    let start = end - TimeDelta::days(days);

    let plan = fetch(elastic, target, start, end, limits).await?;
    println!("Plan for {target}, {} to {}\n", show(start), show(end));
    print(&plan);
    Ok(())
}

/// List the indices in the target now, with the settings a plan needs.
pub async fn list(elastic: &Elastic, target: &str) -> Result<Map<String, Value>> {
    // Elasticsearch follows aliases here and replies with current index names,
    // so restored- and partial- indices are found under their old names.
    let mut all = Map::new();
    for target in split_target(target) {
        let path = format!(
            "{target}/_settings/index.number_of_shards,index.routing.allocation.include._tier_preference\
             ?flat_settings=true&expand_wildcards=open,closed"
        );
        match elastic.get(&path).await? {
            Value::Object(indices) => all.extend(indices),
            _ => bail!("no index list in reply"),
        }
    }
    Ok(all)
}

/// Split a long target so that each part fits in a request. Every part keeps
/// all the exclusions, such as "-logs-old".
fn split_target(target: &str) -> Vec<String> {
    let (excluded, wanted): (Vec<&str>, Vec<&str>) = target.split(',').partition(|name| name.starts_with('-'));
    search::groups(wanted.into_iter().map(String::from))
        .into_iter()
        .map(|group| group.iter().map(String::as_str).chain(excluded.iter().copied()).collect::<Vec<_>>().join(","))
        .collect()
}

/// Look up the indices in small groups. ILM can rename, create or delete an
/// index at any moment, so list them again after each round and look up
/// whatever is new, until the list and the answers match.
pub async fn fetch(
    elastic: &Elastic,
    target: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limits: &Limits,
) -> Result<Plan> {
    let whole = Slice { from: start.timestamp_millis(), to: end.timestamp_millis() + 1 };
    let mut plan = Plan::default();
    let mut failures: Vec<(Vec<String>, Error)> = Vec::new();

    for round in 1..=MAX_ROUNDS {
        let listed = list(elastic, target).await?;
        ensure!(!listed.is_empty(), "no indices match {target}");

        // A failure is only forgiven if one of its indices has since moved
        for (names, error) in failures.drain(..) {
            if names.iter().all(|name| listed.contains_key(name)) {
                return Err(error);
            }
        }
        plan.rows.retain(|row| listed.contains_key(&row.name));
        plan.empty.retain(|index| listed.contains_key(&index.name));
        let known: BTreeSet<&str> = plan
            .rows
            .iter()
            .map(|row| row.name.as_str())
            .chain(plan.empty.iter().map(|index| index.name.as_str()))
            .collect();
        let pending: Vec<String> =
            listed.keys().filter(|name| !known.contains(name.as_str())).cloned().collect();
        if pending.is_empty() {
            plan.rows.sort_by(|a, b| (a.first, &a.name).cmp(&(b.first, &b.name)));
            return Ok(plan);
        }
        if round > 1 {
            eprintln!("Indices changed, looking up {} more", pending.len());
        }

        let total = pending.len();
        let mut done = 0;
        let mut replies = stream::iter(search::groups(pending))
            .map(|names| {
                let listed = &listed;
                async move {
                    let part = look_up(elastic, listed, &names, whole, limits.timeout).await;
                    (names, part)
                }
            })
            .buffer_unordered(limits.parallel);
        while let Some((names, part)) = replies.next().await {
            done += names.len();
            if total > names.len() {
                eprintln!("Looked up {done} of {total} indices");
            }
            match part {
                Ok(part) => {
                    plan.rows.extend(part.rows);
                    plan.empty.extend(part.empty);
                }
                Err(error) => failures.push((names, error)),
            }
        }
    }
    bail!("the list of indices kept changing, probably because ILM is moving them; try again")
}

/// Plan one group of indices.
async fn look_up(
    elastic: &Elastic,
    listed: &Map<String, Value>,
    names: &[String],
    whole: Slice,
    timeout: u64,
) -> Result<Plan> {
    let target = names.join(",");
    let shards = elastic.get(&format!("{target}/_search_shards")).await?;
    let stats = elastic.get(&format!("{target}/_stats/store")).await?;
    let events = count_events(elastic, names, whole, timeout).await?;
    let settings: Vec<(&String, &Value)> =
        names.iter().filter_map(|name| listed.get_key_value(name)).collect();
    build(&settings, &shards, &stats, &events)
}

/// Count each index's events. A search that times out is cut in half: first
/// into fewer indices, then into less time.
async fn count_events(
    elastic: &Elastic,
    names: &[String],
    whole: Slice,
    timeout: u64,
) -> Result<BTreeMap<String, Events>> {
    let mut all: BTreeMap<String, Events> = BTreeMap::new();
    let mut queue = vec![(names, whole)];
    while let Some((names, slice)) = queue.pop() {
        let reply = search::complete(elastic, &names.join(","), None, query(slice, names.len()), timeout).await;
        match reply {
            Ok(reply) => {
                for (name, new) in events_by_index(&reply)? {
                    all.entry(name)
                        .and_modify(|events| {
                            events.count += new.count;
                            events.first = events.first.min(new.first);
                            events.last = events.last.max(new.last);
                        })
                        .or_insert(new);
                }
            }
            Err(error) if is_timeout(&error) => {
                if names.len() > 1 {
                    let (left, right) = names.split_at(names.len() / 2);
                    queue.extend([(left, slice), (right, slice)]);
                } else if let Some((older, newer)) = halve(slice) {
                    queue.extend([(names, older), (names, newer)]);
                } else {
                    return Err(error.context(format!("{} is too slow to plan", names.join(","))));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(all)
}

fn query(slice: Slice, index_count: usize) -> Value {
    json!({
        "size": 0,
        "track_total_hits": true,
        "query": { "range": { "@timestamp": {
            "gte": slice.from, "lt": slice.to, "format": "epoch_millis"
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

fn events_by_index(reply: &Value) -> Result<BTreeMap<String, Events>> {
    let buckets = reply["aggregations"]["by_index"]["buckets"]
        .as_array()
        .context("no buckets in search reply")?;
    let mut events = BTreeMap::new();
    for bucket in buckets {
        events.insert(
            bucket["key"].as_str().context("bucket without an index")?.to_string(),
            Events {
                count: bucket["doc_count"].as_u64().context("no event count")?,
                first: search::millis(&bucket["first"])?,
                last: search::millis(&bucket["last"])?,
            },
        );
    }
    // Every event must belong to an index we were told about
    let listed: u64 = events.values().map(|events| events.count).sum();
    let total = reply["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
    ensure!(listed == total, "the search found {total} events but only {listed} are accounted for");
    Ok(events)
}

/// Combine what is known about a group, refusing if anything was not searched.
fn build(
    settings: &[(&String, &Value)],
    shards: &Value,
    stats: &Value,
    events: &BTreeMap<String, Events>,
) -> Result<Plan> {
    if let Some(name) = events.keys().find(|name| !settings.iter().any(|(listed, _)| listed == name)) {
        bail!("the search found events in {name}, which was not listed");
    }
    ensure!(stats["_shards"]["failed"] == json!(0), "some shards did not report their size");
    let mut tiers = tiers_by_index(shards)?;

    let mut plan = Plan::default();
    for &(name, index) in settings {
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

        let distinct: BTreeSet<String> = shard_tiers.into_iter().collect();
        let actual = distinct.into_iter().collect::<Vec<_>>().join("+");
        let Some(events) = events.get(name) else {
            plan.empty.push(Empty { name: name.clone(), actual });
            continue;
        };
        plan.rows.push(Row {
            name: name.clone(),
            requested: requested_tier(
                settings["index.routing.allocation.include._tier_preference"].as_str(),
            ),
            actual,
            first: date(events.first)?,
            last: date(events.last)?,
            events: events.count,
            shards: shard_count,
            bytes: data_size(&stats["indices"][name])
                .with_context(|| format!("no data size for {name}"))?,
        });
    }

    Ok(plan)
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

/// Frozen indices keep almost nothing on local disk, so "size_in_bytes" would
/// be close to zero. The total data set size also counts the snapshot data
/// that a search may have to fetch.
fn data_size(index: &Value) -> Option<u64> {
    index["primaries"]["store"]["total_data_set_size_in_bytes"].as_u64()
}

/// 1536 becomes "1.5 KB", counting in 1024s like Kibana does.
pub fn show_size(bytes: u64) -> String {
    let mut size = bytes as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if size < 1024.0 {
            return format!("{size:.1} {unit}");
        }
        size /= 1024.0;
    }
    format!("{size:.1} TB")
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

fn date(millis: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(millis).context("an @timestamp is out of range")
}

pub fn show(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%MZ").to_string()
}

/// Sums for one tier, or for all of them.
#[derive(Default)]
struct Total {
    indices: usize,
    shards: usize,
    events: u64,
    bytes: u64,
}

impl Total {
    fn add(&mut self, row: &Row) {
        self.indices += 1;
        self.shards += row.shards;
        self.events += row.events;
        self.bytes += row.bytes;
    }

    fn record(&self) -> Value {
        json!({
            "indices": self.indices, "shards": self.shards, "events": self.events, "bytes": self.bytes
        })
    }

    fn print(&self, label: &str) {
        println!(
            "{label:<10} {:>8} {:>8} {:>12} {:>10}",
            self.indices,
            self.shards,
            self.events,
            show_size(self.bytes)
        );
    }
}

fn print(plan: &Plan) {
    println!(
        "{:<14} {:<8} {:<17}  {:<17} {:>10} {:>6} {:>10}  INDEX",
        "REQUESTED", "ACTUAL", "FIRST EVENT", "LAST EVENT", "EVENTS", "SHARDS", "SIZE"
    );
    for row in &plan.rows {
        println!(
            "{:<14} {:<8} {:<17}  {:<17} {:>10} {:>6} {:>10}  {}",
            row.requested,
            row.actual,
            show(row.first),
            show(row.last),
            row.events,
            row.shards,
            show_size(row.bytes),
            row.name
        );
    }
    println!();
    print_totals(plan);
}

/// Totals by actual tier, and for all of them
fn totals(plan: &Plan) -> (BTreeMap<&str, Total>, Total) {
    let mut tiers: BTreeMap<&str, Total> = BTreeMap::new();
    let mut all = Total::default();
    for row in &plan.rows {
        tiers.entry(&row.actual).or_default().add(row);
        all.add(row);
    }
    (tiers, all)
}

/// The totals as JSON, for the web API.
pub fn summary(plan: &Plan) -> Value {
    let (tiers, all) = totals(plan);
    let tiers: Vec<Value> = tiers
        .iter()
        .map(|(tier, total)| {
            let mut record = total.record();
            record["tier"] = json!(tier);
            record
        })
        .collect();
    json!({ "tiers": tiers, "total": all.record(), "empty_indices": plan.empty.len() })
}

pub fn print_totals(plan: &Plan) {
    let (tiers, all) = totals(plan);
    println!("Totals by actual tier (size is the whole index, primary shards only)");
    println!("{:<10} {:>8} {:>8} {:>12} {:>10}", "TIER", "INDICES", "SHARDS", "EVENTS", "SIZE");
    for (tier, total) in &tiers {
        total.print(tier);
    }
    all.print("total");
    if !plan.empty.is_empty() {
        println!("\n{} more indices were searched and had no events in this range.", plan.empty.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::fake::fake;
    use std::sync::Mutex;

    /// Like the real build, but from whole replies
    fn build(settings: &Value, shards: &Value, stats: &Value, result: &Value) -> Result<Plan> {
        search::check_complete(result)?;
        let settings: Vec<_> = settings.as_object().unwrap().iter().collect();
        super::build(&settings, shards, stats, &events_by_index(result)?)
    }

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

    /// Like a frozen index: nothing on local disk, 2048 bytes in the snapshot
    fn stats(names: &[&str]) -> Value {
        let store = json!({ "size_in_bytes": 0, "total_data_set_size_in_bytes": 2048 });
        let index = json!({ "primaries": { "store": store } });
        let indices: Value =
            names.iter().map(|name| (name.to_string(), index.clone())).collect();
        json!({ "_shards": { "failed": 0 }, "indices": indices })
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
                build(&settings(&names, &role), &shards(&names, &role), &stats(&names), &result(&names)).unwrap();
            assert_eq!(plan.rows[0].name, name);
            assert_eq!(plan.rows[0].actual, tier);
            assert_eq!(plan.rows[0].events, 200);
            assert_eq!(plan.rows[0].bytes, 2048);
        }
    }

    #[test]
    fn requested_and_actual_tier_can_differ() {
        let plan =
            build(&settings(&[DAY], "data_warm,data_hot"), &shards(&[DAY], "data_hot"), &stats(&[DAY]), &result(&[DAY]))
                .unwrap();
        assert_eq!(plan.rows[0].requested, "warm,hot");
        assert_eq!(plan.rows[0].actual, "hot");
    }

    #[test]
    fn searched_but_empty_indices_are_counted() {
        let names = [DAY, "quiet"];
        let plan =
            build(&settings(&names, "data_hot"), &shards(&names, "data_hot"), &stats(&names), &result(&[DAY]))
                .unwrap();
        assert_eq!((plan.rows.len(), plan.empty.len()), (1, 1));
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
            assert!(build(&settings(&[DAY], "data_hot"), &shards(&[DAY], "data_hot"), &stats(&[DAY]), &bad).is_err());
        }
    }

    #[test]
    fn unsearched_or_unlisted_indices_are_incomplete() {
        // "closed" is listed but has no searchable shards
        let listed = settings(&[DAY, "closed"], "data_hot");
        assert!(build(&listed, &shards(&[DAY], "data_hot"), &stats(&[DAY]), &result(&[DAY])).is_err());

        // The search saw an index that is not in the list
        let found = result(&[DAY, "surprise"]);
        assert!(build(&settings(&[DAY], "data_hot"), &shards(&[DAY], "data_hot"), &stats(&[DAY]), &found).is_err());
    }

    #[test]
    fn missing_sizes_are_incomplete() {
        let absent = json!({ "_shards": { "failed": 0 }, "indices": {} });
        let mut failed = stats(&[DAY]);
        failed["_shards"]["failed"] = json!(1);
        for bad in [absent, failed] {
            let (settings, shards) = (settings(&[DAY], "data_hot"), shards(&[DAY], "data_hot"));
            assert!(build(&settings, &shards, &bad, &result(&[DAY])).is_err());
        }
    }

    fn names(path: &str) -> Vec<&str> {
        path.trim_start_matches('/').split('/').next().unwrap().split(',').collect()
    }

    /// Answers any request for the given indices, which all hold 200 events
    fn answer(path: &str, names: &[&str]) -> Value {
        if path.contains("_settings") {
            settings(names, "data_hot")
        } else if path.contains("_search_shards") {
            shards(names, "data_hot")
        } else if path.contains("_stats") {
            stats(names)
        } else {
            result(names)
        }
    }

    async fn plan(elastic: &Elastic) -> Result<Plan> {
        let end = DateTime::from_timestamp_millis(4 * 3_600_000).unwrap();
        let limits = Limits { parallel: 2, timeout: 60 };
        fetch(elastic, "logs", end - TimeDelta::hours(4), end, &limits).await
    }

    #[test]
    fn long_targets_are_split_and_keep_their_exclusions() {
        assert_eq!(split_target("a-*,-a-old"), ["a-*,-a-old"]);
        let names: Vec<String> = (0..200).map(|n| format!("logs-example.stream-{n:04}")).collect();
        let parts = split_target(&format!("{},-logs-old", names.join(",")));
        assert!(parts.len() > 1);
        assert!(parts.iter().all(|part| part.len() < 3_100 && part.ends_with(",-logs-old")));
        assert_eq!(parts.iter().map(|part| part.split(',').count() - 1).sum::<usize>(), 200);
    }

    #[tokio::test]
    async fn slow_groups_are_cut_by_index_then_by_time() {
        let elastic = fake(|path, body| {
            if path.contains("_settings") {
                return (200, answer(path, &["a", "b", "c"]));
            }
            let mut reply = answer(path, &names(path));
            let range = &body["query"]["range"]["@timestamp"];
            if let (Some(from), Some(to)) = (range["gte"].as_i64(), range["lt"].as_i64()) {
                // Only one index and two hours at a time is fast enough
                reply["timed_out"] = json!(names(path).len() > 1 || to - from > 2 * 3_600_000 + 1);
            }
            (200, reply)
        })
        .await;
        let plan = plan(&elastic).await.unwrap();
        let events: Vec<u64> = plan.rows.iter().map(|row| row.events).collect();
        assert_eq!(events, [400, 400, 400]); // 200 from each half of the range
    }

    #[tokio::test]
    async fn indices_that_move_are_looked_up_again() {
        let lists = Mutex::new(0);
        let elastic = fake(move |path, _| {
            if path.contains("_settings") {
                let mut lists = lists.lock().unwrap();
                *lists += 1;
                let now: &[&str] = if *lists == 1 { &["a", "b"] } else { &["partial-a", "b", "new"] };
                return (200, answer(path, now));
            }
            if names(path).contains(&"a") {
                return (404, json!({ "error": { "reason": "no such index [a]" } }));
            }
            (200, answer(path, &names(path)))
        })
        .await;
        let plan = plan(&elastic).await.unwrap();
        let names: Vec<&str> = plan.rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["b", "new", "partial-a"]);
    }

    #[tokio::test]
    async fn failures_with_no_move_stop_the_plan() {
        let elastic = fake(|path, _| {
            let mut reply = answer(path, &["a"]);
            if path.ends_with("_search") {
                reply["_shards"]["failed"] = json!(1);
            }
            (200, reply)
        })
        .await;
        assert!(plan(&elastic).await.is_err());
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(show_size(0), "0.0 B");
        assert_eq!(show_size(1536), "1.5 KB");
        assert_eq!(show_size(5 * 1024 * 1024 * 1024), "5.0 GB");
        assert_eq!(show_size(2048 * 1024 * 1024 * 1024), "2.0 TB");
    }
}
