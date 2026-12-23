//! The `plan` command: which indices a search would cover, and where they live.

use crate::nodes::{self, Copies};
use crate::quiet::Quiet;
use crate::remote;
use crate::request::{self, Slice, is_timeout};
use crate::reuse::Version;
use crate::time::{Time, last_days};
use crate::{Elastic, is_busy, is_one_index};
use anyhow::{Context, Error, Result, bail, ensure};
use futures::{StreamExt, stream};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_ROUNDS: u32 = 10;
/// Broken indices listed on screen
const FAILED_SHOWN: usize = 10;
/// Tries at looking up an index that has not moved
const MAX_TRIES: u32 = 2;

/// One index that has events in the time range.
#[derive(Debug, Clone)]
pub struct Row {
    pub name: String,
    pub requested: String,
    pub actual: String,
    pub first: Time,
    pub last: Time,
    pub events: u64,
    pub shards: usize,
    /// Where they are
    pub copies: Copies,
    /// Size of the primary shards, including data kept only in a snapshot. None on
    /// another cluster, which doesn't say.
    pub bytes: Option<u64>,
    /// All of its documents, also those outside the range. None if not known.
    pub docs: Option<u64>,
    /// None if Elasticsearch didn't say enough
    pub version: Option<Version>,
}

impl Row {
    /// Its share of the size, going by the number of events in the range
    pub fn bytes_in_range(&self) -> Option<u64> {
        let docs = self.docs.filter(|docs| *docs > 0 && *docs >= self.events)?;
        Some((u128::from(self.bytes?) * u128::from(self.events) / u128::from(docs)) as u64)
    }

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

#[cfg(test)]
impl Empty {
    pub fn new(name: &str) -> Self {
        Self { name: name.into(), actual: "hot".into() }
    }
}

impl Empty {
    pub fn is_on(&self, tier: &str) -> bool {
        is_on(&self.name, &self.actual, tier)
    }
}

fn is_on(name: &str, actual: &str, tier: &str) -> bool {
    actual.split(['+', '/']).any(|actual| actual == tier)
        || (tier == "frozen" && remote::split(name).1.starts_with("partial-"))
}

/// How hard to lean on the cluster
#[derive(Debug, Clone)]
pub struct Limits {
    /// Searches running at once
    pub parallel: usize,
    /// How many of those may search frozen data
    pub frozen: usize,
    /// Seconds before a search is cut in half
    pub timeout: u64,
}

/// The events one index has in the time range
#[derive(Debug, PartialEq)]
struct Events {
    count: u64,
    first: i64,
    last: i64,
    /// Primary shards that were counted
    shards: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub rows: Vec<Row>,
    pub empty: Vec<Empty>,
    /// Indices that could not be looked up. A search can't cover these.
    pub failed: Vec<Failed>,
}

#[derive(Debug, Clone)]
pub struct Failed {
    pub name: String,
    pub reason: String,
    pub timed_out: bool,
    /// None if not known
    pub shards: Option<usize>,
}

pub async fn run(elastic: &Elastic, target: &str, days: i64, limits: &Limits) -> Result<()> {
    // Fixed once, so a retry covers exactly the same range
    let (start, end) = last_days(days, Time::now());

    check_patterns(elastic, target, limits).await?;
    let plan = fetch(elastic, target, start, end, limits).await?;
    println!("Plan for {target}, {} to {}\n", show(start), show(end));
    print(&plan);
    Quiet::find(&plan, start, end).print();
    ensure!(plan.failed.is_empty(), "{} indices could not be looked up", plan.failed.len());
    Ok(())
}

/// The settings of an index that a plan needs
pub struct Settings {
    pub shards: usize,
    tier_preference: Option<String>,
    /// All of them, for `Version`
    all: Value,
}

impl Settings {
    /// Another cluster doesn't say. 0 shards, because counting them takes a search.
    pub fn unknown() -> Self {
        Self { shards: 0, tier_preference: None, all: Value::Null }
    }
}

/// List the indices in the target now.
pub async fn list(elastic: &Elastic, target: &str) -> Result<BTreeMap<String, Settings>> {
    // Elasticsearch follows aliases here and replies with current index names,
    // so restored- and partial- indices are found under their old names.
    let mut all = BTreeMap::new();
    for target in split_target(target) {
        let (elsewhere, here) = remote::parts(&target);
        if let Some(target) = elsewhere {
            all.extend(remote::list(elastic, &target).await?);
        }
        let Some(target) = here else { continue };
        let path = format!(
            "{target}/_settings/index.number_of_shards,index.routing.allocation.include._tier_preference,\
             index.uuid,index.creation_date,index.store.snapshot.snapshot_uuid\
             ?flat_settings=true&expand_wildcards=open,closed"
        );
        let Value::Object(indices) = elastic.get(&path).await? else {
            bail!("no index list in reply");
        };
        for (name, index) in indices {
            let settings = &index["settings"];
            let text = |key: &str| settings[key].as_str();
            let shards = text("index.number_of_shards").and_then(|n| n.parse().ok());
            let shards = shards.with_context(|| format!("no shard count for {name}"))?;
            let tier_preference = text("index.routing.allocation.include._tier_preference").map(String::from);
            all.insert(name, Settings { shards, tier_preference, all: settings.clone() });
        }
    }
    Ok(all)
}

/// Split a long target so that each part fits in a request. Every part keeps
/// all the exclusions, such as "-logs-old".
pub fn split_target(target: &str) -> Vec<String> {
    let (excluded, wanted): (Vec<&str>, Vec<&str>) = target.split(',').partition(|name| name.starts_with('-'));
    request::groups(wanted.into_iter().map(String::from))
        .into_iter()
        .map(|group| group.iter().map(String::as_str).chain(excluded.iter().copied()).collect::<Vec<_>>().join(","))
        .collect()
}

/// Of several patterns, Elasticsearch quietly ignores one that matches nothing, or nothing
/// that this analyst can see. The search would then say "no match" without it.
pub async fn check_patterns(elastic: &Elastic, target: &str, limits: &Limits) -> Result<()> {
    let wanted: Vec<&str> = target.split(',').filter(|name| !name.starts_with('-')).collect();
    if wanted.len() == 1 {
        return Ok(());
    }
    // Only what leaves out a whole cluster counts here, or one that is down would be asked too
    let out: String = target
        .split(',')
        .filter(|name| name.starts_with('-') && name.ends_with(":*"))
        .fold(String::new(), |all, name| format!("{all},{name}"));
    let patterns = wanted.into_iter().filter(|name| name.contains('*'));
    let patterns: Vec<String> =
        patterns.map(|name| if remote::is_remote(name) { format!("{name}{out}") } else { name.into() }).collect();
    let mut checks = stream::iter(patterns)
        .map(|pattern| async move { Ok::<_, Error>((list(elastic, &pattern).await?.is_empty(), pattern)) })
        .buffer_unordered(limits.parallel);
    while let Some(check) = checks.next().await {
        let (is_empty, pattern) = check?;
        let pattern = pattern.split(',').next().unwrap_or_default();
        ensure!(!is_empty, "no indices match {pattern}: check the name and your access to it, or leave it out");
    }
    Ok(())
}

/// Look up the indices in small groups. ILM can rename, create or delete an
/// index at any moment, so list them again after each round and look up
/// whatever is new, until the list and the answers match. A large cluster
/// always has a few broken indices, so those are set apart, not a reason to stop.
pub async fn fetch(elastic: &Elastic, target: &str, start: Time, end: Time, limits: &Limits) -> Result<Plan> {
    let whole = Slice { from: start.millis(), to: end.millis() + 1 };
    let mut plan = Plan::default();
    let mut failures: HashMap<String, (u32, Error)> = HashMap::new();

    for round in 1..=MAX_ROUNDS {
        let listed = list(elastic, target).await?;
        ensure!(!listed.is_empty(), "no indices match {target}");

        // A failure is forgotten if the index has since moved
        failures.retain(|name, _| listed.contains_key(name));
        plan.rows.retain(|row| listed.contains_key(&row.name));
        plan.empty.retain(|index| listed.contains_key(&index.name));
        let known: BTreeSet<&str> = plan
            .rows
            .iter()
            .map(|row| row.name.as_str())
            .chain(plan.empty.iter().map(|index| index.name.as_str()))
            .chain(failures.iter().filter(|(_, (tries, _))| *tries >= MAX_TRIES).map(|(name, _)| name.as_str()))
            .collect();
        let pending: Vec<String> = listed.keys().filter(|name| !known.contains(name.as_str())).cloned().collect();
        if pending.is_empty() {
            if plan.rows.is_empty()
                && plan.empty.is_empty()
                && let Some((_, (_, error))) = failures.drain().next()
            {
                return Err(error);
            }
            plan.failed = failures
                .into_iter()
                .map(|(name, (_, error))| Failed {
                    shards: listed.get(&name).map(|index| index.shards).filter(|shards| *shards > 0),
                    name,
                    timed_out: is_timeout(&error),
                    reason: format!("could not be looked up: {error:#}"),
                })
                .collect();
            plan.failed.sort_by(|a, b| a.name.cmp(&b.name));
            plan.rows.sort_by(|a, b| (a.first, &a.name).cmp(&(b.first, &b.name)));
            return Ok(plan);
        }
        if round > 1 {
            eprintln!("Looking up {} more indices", pending.len());
        }

        let total = pending.len();
        let mut done = 0;
        let (elsewhere, here): (Vec<String>, Vec<String>) =
            pending.into_iter().partition(|name| remote::is_remote(name));
        let groups = request::groups(here).into_iter().chain(request::groups(elsewhere));
        let mut replies = stream::iter(groups)
            .map(|names| look_up(elastic, &listed, names, whole, limits.timeout))
            .buffer_unordered(limits.parallel);
        while let Some(part) = replies.next().await {
            let (part, failed) = part?;
            let count = part.rows.len() + part.empty.len() + failed.len();
            done += count;
            if total > count {
                eprintln!("Looked up {done} of {total} indices");
            }
            plan.rows.extend(part.rows);
            plan.empty.extend(part.empty);
            for (name, error) in failed {
                let tries = failures.get(&name).map_or(0, |(tries, _)| *tries);
                failures.insert(name, (tries + 1, error));
            }
        }
    }
    bail!("the list of indices kept changing, probably because ILM is moving them; try again")
}

/// Plan some indices, together if possible. One bad index makes the requests
/// for the whole group fail, so halve the group until it is on its own.
async fn look_up(
    elastic: &Elastic,
    listed: &BTreeMap<String, Settings>,
    names: Vec<String>,
    whole: Slice,
    timeout: u64,
) -> Result<(Plan, Vec<(String, Error)>)> {
    let (mut plan, mut failed) = (Plan::default(), Vec::new());
    let mut queue = vec![names];
    while let Some(mut names) = queue.pop() {
        match look_up_group(elastic, listed, &names, whole, timeout).await {
            Ok(parts) => {
                for (name, part) in names.into_iter().zip(parts) {
                    match part {
                        Ok(Planned::Row(row)) => plan.rows.push(row),
                        Ok(Planned::Empty(index)) => plan.empty.push(index),
                        Err(error) => failed.push((name, error)),
                    }
                }
            }
            // The cluster itself is in trouble
            Err(error) if is_busy(&error) && !is_one_index(&error) => return Err(error),
            Err(_) if names.len() > 1 => {
                queue.push(names.split_off(names.len() / 2));
                queue.push(names);
            }
            Err(error) => failed.push((names.remove(0), error)),
        }
    }
    Ok((plan, failed))
}

enum Planned {
    Row(Row),
    Empty(Empty),
}

/// Plan one group of indices. The answers are in the same order as the names.
async fn look_up_group(
    elastic: &Elastic,
    listed: &BTreeMap<String, Settings>,
    names: &[String],
    whole: Slice,
    timeout: u64,
) -> Result<Vec<Result<Planned>>> {
    if names.iter().any(|name| remote::is_remote(name)) {
        return look_up_elsewhere(elastic, names, whole, timeout).await;
    }
    let target = names.join(",");
    let shards = elastic.get(&format!("{target}/_search_shards")).await?;
    // This comes before counting. An event that arrives between the two then looks
    // like a change later on, never like something that was counted.
    let stats = elastic
        .get(&format!(
            "{target}/_stats/store,docs?level=shards&filter_path=_shards.failed,indices.*.primaries,\
             indices.*.shards.*.routing.primary,indices.*.shards.*.seq_no"
        ))
        .await?;
    ensure!(stats["_shards"]["failed"] == json!(0), "some shards did not report their size");
    let tiers = tiers_by_index(&shards)?;
    let mut copies = nodes::copies(&shards);
    let events = count_events(elastic, names, whole, timeout).await?;
    Ok(names
        .iter()
        .zip(events)
        .map(|(name, events)| {
            let tiers = tiers.get(name).map_or(&[][..], |tiers| tiers);
            let mut planned = build(name, &listed[name], tiers, &stats["indices"][name], events?)?;
            if let Planned::Row(row) = &mut planned {
                row.copies = copies.remove(name).unwrap_or_default();
            }
            Ok(planned)
        })
        .collect())
}

/// The same for indices on other clusters, which say less
async fn look_up_elsewhere(
    elastic: &Elastic,
    names: &[String],
    whole: Slice,
    timeout: u64,
) -> Result<Vec<Result<Planned>>> {
    let tiers = remote::tiers(elastic, names).await?;
    let events = count_events(elastic, names, whole, timeout).await?;
    let one = |(name, events): (&String, Result<Option<Events>>)| {
        let (name, tier) = (name.clone(), tiers.get(name).copied().unwrap_or("unknown"));
        Ok(match events? {
            None => Planned::Empty(Empty { name, actual: tier.into() }),
            Some(events) => Planned::Row(Row {
                name,
                requested: tier.into(),
                actual: tier.into(),
                first: date(events.first)?,
                last: date(events.last)?,
                events: events.count,
                shards: events.shards,
                copies: Copies::new(),
                bytes: None,
                docs: None,
                version: None,
            }),
        })
    };
    Ok(names.iter().zip(events).map(one).collect())
}

/// Count each index's events and find the first and last, without reading any
/// of them. That matters on the frozen tier, where reading means fetching from
/// a snapshot. A count is free if the whole index is inside the range, and so
/// are the first and last time of a whole index, but not of part of one. For an
/// index that is only partly inside, the edge of the range is used instead.
async fn count_events(
    elastic: &Elastic,
    names: &[String],
    whole: Slice,
    timeout: u64,
) -> Result<Vec<Result<Option<Events>>>> {
    let timeout = format!("{timeout}s");
    let count = json!({
        "size": 0, "track_total_hits": true, "timeout": timeout,
        "query": { "range": { "@timestamp": {
            "gte": whole.from, "lt": whole.to, "format": "epoch_millis"
        }}}
    });
    let times = json!({
        "size": 0, "track_total_hits": false, "timeout": timeout,
        "aggs": {
            "first": { "min": { "field": "@timestamp" } },
            "last":  { "max": { "field": "@timestamp" } }
        }
    });
    let searches: Vec<(&str, Value)> =
        names.iter().flat_map(|name| [(name.as_str(), count.clone()), (name.as_str(), times.clone())]).collect();
    let mut replies = elastic.search_many(&searches).await?.into_iter();
    let mut events = Vec::new();
    while let (Some(count), Some(times)) = (replies.next(), replies.next()) {
        events.push(count.and_then(|count| read_events(&count, &times?, whole)));
    }
    Ok(events)
}

fn read_events(count: &Value, times: &Value, whole: Slice) -> Result<Option<Events>> {
    request::check_complete(count)?;
    request::check_complete(times)?;
    let shards = count["_shards"]["total"].as_u64().unwrap_or(0) as usize;
    let count = count["hits"]["total"]["value"].as_u64().context("no total in search reply")?;
    if count == 0 {
        return Ok(None);
    }
    let first = request::millis(&times["aggregations"]["first"])?.max(whole.from);
    let last = request::millis(&times["aggregations"]["last"])?.min(whole.to - 1);
    ensure!(first <= last, "its first and last event don't fit its event count");
    Ok(Some(Events { count, first, last, shards }))
}

/// Combine what is known about an index, refusing if any of it was not searched.
fn build(name: &str, settings: &Settings, tiers: &[String], stats: &Value, events: Option<Events>) -> Result<Planned> {
    let shards = settings.shards;
    // One entry per primary shard. Closed indices have none.
    ensure!(
        tiers.len() == shards,
        "{name} was not fully searched: {} of {shards} shards available (is it closed?)",
        tiers.len()
    );
    let distinct: BTreeSet<&str> = tiers.iter().map(String::as_str).collect();
    let actual = distinct.into_iter().collect::<Vec<_>>().join("+");
    let Some(events) = events else {
        return Ok(Planned::Empty(Empty { name: name.into(), actual }));
    };
    Ok(Planned::Row(Row {
        name: name.into(),
        requested: requested_tier(settings.tier_preference.as_deref()),
        actual,
        first: date(events.first)?,
        last: date(events.last)?,
        events: events.count,
        shards,
        copies: Copies::new(),
        bytes: Some(data_size(stats).with_context(|| format!("no data size for {name}"))?),
        docs: stats["primaries"]["docs"]["count"].as_u64(),
        version: Version::read(&settings.all, stats, shards),
    }))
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

/// The same for a sum in which some sizes are missing
pub fn show_sizes(bytes: u64, unknown: usize) -> String {
    match (bytes, unknown) {
        (bytes, 0) => show_size(bytes),
        (0, _) => "unknown".into(),
        (bytes, _) => format!("over {}", show_size(bytes)),
    }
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

fn date(millis: i64) -> Result<Time> {
    Time::from_millis(millis).context("an @timestamp is out of range")
}

pub fn show(time: Time) -> String {
    time.format("%Y-%m-%d %H:%MZ")
}

/// Sums for one tier, or for all of them.
#[derive(Default)]
struct Total {
    indices: usize,
    shards: usize,
    events: u64,
    bytes: u64,
    /// Indices whose size is not known
    unsized_indices: usize,
}

impl Total {
    fn add(&mut self, row: &Row) {
        self.indices += 1;
        self.shards += row.shards;
        self.events += row.events;
        self.bytes += row.bytes.unwrap_or(0);
        self.unsized_indices += usize::from(row.bytes.is_none());
    }

    fn record(&self) -> Value {
        json!({
            "indices": self.indices, "shards": self.shards, "events": self.events, "bytes": self.bytes,
            "unsized_indices": self.unsized_indices
        })
    }

    fn print(&self, label: &str) {
        println!(
            "{label:<10} {:>8} {:>8} {:>12} {:>10}",
            self.indices,
            self.shards,
            self.events,
            show_sizes(self.bytes, self.unsized_indices)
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
            row.bytes.map_or("unknown".into(), show_size),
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
    json!({ "tiers": tiers, "total": all.record(), "empty_indices": plan.empty.len(),
            "failed_indices": plan.failed.len() })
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
    if !plan.failed.is_empty() {
        println!("\n{} indices could not be looked up, so they can't be searched:", plan.failed.len());
        for index in plan.failed.iter().take(FAILED_SHOWN) {
            println!("  {}: {}", index.name, index.reason);
        }
        if plan.failed.len() > FAILED_SHOWN {
            println!("  ... and {} more", plan.failed.len() - FAILED_SHOWN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::fake::fake_text;
    use std::sync::Mutex;

    const DAY: &str = "lauger-fakedata-2026.07.01";

    fn settings(names: &[&str], tier: &str) -> Value {
        let index = json!({ "settings": {
            "index.number_of_shards": "1",
            "index.routing.allocation.include._tier_preference": tier
        }});
        names.iter().map(|name| (name.to_string(), index.clone())).collect()
    }

    fn shards(names: &[&str], role: &str) -> Value {
        let groups: Vec<Value> =
            names.iter().map(|name| json!([{ "primary": true, "node": "n1", "index": name }])).collect();
        json!({ "nodes": { "n1": { "roles": [role] } }, "shards": groups })
    }

    /// Like a frozen index: nothing on local disk, 2048 bytes in the snapshot
    fn stats(names: &[&str]) -> Value {
        let store = json!({ "size_in_bytes": 0, "total_data_set_size_in_bytes": 2048 });
        let index = json!({ "primaries": { "store": store } });
        let indices: Value = names.iter().map(|name| (name.to_string(), index.clone())).collect();
        json!({ "_shards": { "failed": 0 }, "indices": indices })
    }

    const FIRST: i64 = 3_600_000;
    const LAST: i64 = 2 * FIRST;

    /// A complete reply for an index with 200 events
    fn result() -> Value {
        json!({
            "status": 200, "timed_out": false,
            "_shards": { "total": 1, "successful": 1, "skipped": 0, "failed": 0 },
            "hits": { "total": { "value": 200 } },
            "aggregations": { "first": { "value": FIRST as f64 }, "last": { "value": LAST as f64 } }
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
    fn only_complete_replies_count() {
        let range = Slice { from: FIRST + 5, to: LAST + 100 };
        // Only part of the index is in the range, so its start is the start of the range
        assert_eq!(
            read_events(&result(), &result(), range).unwrap(),
            Some(Events { count: 200, first: FIRST + 5, last: LAST, shards: 1 })
        );
        let mut empty = result();
        empty["hits"]["total"]["value"] = json!(0);
        assert_eq!(read_events(&empty, &result(), range).unwrap(), None);

        let mut timed_out = result();
        timed_out["timed_out"] = json!(true);
        let mut failed = result();
        failed["_shards"]["failed"] = json!(1);
        let mut missing = result();
        missing["_shards"]["successful"] = json!(0);
        for bad in [timed_out, failed, missing, json!({})] {
            assert!(read_events(&bad, &result(), range).is_err());
            assert!(read_events(&result(), &bad, range).is_err());
        }
    }

    fn names(path: &str) -> Vec<&str> {
        path.trim_start_matches('/').split('/').next().unwrap().split(',').collect()
    }

    /// Answers any request for the given indices, which all hold 200 events.
    /// `role` is the role of the node that holds them.
    fn answer_on(role: &str, path: &str, body: &str, names: &[&str]) -> Value {
        if path.contains("_settings") {
            settings(names, "data_warm,data_hot")
        } else if path.contains("_search_shards") {
            shards(names, role)
        } else if path.contains("_stats") {
            stats(names)
        } else {
            json!({ "responses": vec![result(); body.lines().count() / 2] })
        }
    }

    fn answer(path: &str, body: &str, names: &[&str]) -> Value {
        answer_on("data_hot", path, body, names)
    }

    async fn plan(elastic: &Elastic) -> Result<Plan> {
        let end = Time::from_millis(4 * 3_600_000).unwrap();
        let limits = Limits { parallel: 2, frozen: 1, timeout: 60 };
        fetch(elastic, "logs", Time::from_millis(0).unwrap(), end, &limits).await
    }

    #[tokio::test]
    async fn renamed_indices_keep_their_real_name_and_tier() {
        for (prefix, tier) in [("restored-", "cold"), ("partial-", "frozen"), ("", "hot")] {
            let name = format!("{prefix}{DAY}");
            let listed = name.clone();
            let elastic =
                fake_text(move |_, path, body| (200, answer_on(&format!("data_{tier}"), path, body, &[&listed]))).await;
            let plan = plan(&elastic).await.unwrap();
            let row = &plan.rows[0];
            assert_eq!(
                (row.name.as_str(), row.actual.as_str(), row.requested.as_str()),
                (name.as_str(), tier, "warm,hot")
            );
            assert_eq!((row.events, row.bytes, row.first.millis()), (200, Some(2048), FIRST));
        }
    }

    #[tokio::test]
    async fn every_pattern_must_match_something() {
        // Elasticsearch says nothing about the pattern that matches nothing
        let elastic = fake_text(|_, path, body| {
            let there: Vec<&str> = if path.starts_with("/logs-dns-*/") { vec![] } else { vec!["logs-web-1"] };
            (200, answer(path, body, &there))
        })
        .await;
        let limits = Limits { parallel: 2, frozen: 1, timeout: 60 };
        let check = async |target: &str| check_patterns(&elastic, target, &limits).await;
        let error = check("logs-web-*,logs-dns-*").await.unwrap_err().to_string();
        assert!(error.contains("no indices match logs-dns-*:"), "{error}");
        assert!(check("logs-web-*,logs-app-*,-logs-dns-*").await.is_ok());
    }

    #[tokio::test]
    async fn broken_indices_are_set_apart() {
        // One is closed, one has no size and one times out
        let elastic = fake_text(|_, path, body| {
            let all = ["a", "b", "closed", "sizeless", "slow", "z"];
            if path.contains("_settings") {
                return (200, answer(path, body, &all));
            }
            let asked = names(path);
            if asked.contains(&"closed") {
                return (400, json!({ "error": { "type": "index_closed_exception", "reason": "closed" } }));
            }
            let mut reply = answer(path, body, &asked);
            if path.contains("_stats") && asked.contains(&"sizeless") {
                reply["_shards"]["failed"] = json!(1);
            }
            for (i, line) in body.lines().step_by(2).enumerate() {
                if line.contains("slow") {
                    reply["responses"][i]["timed_out"] = json!(true);
                }
            }
            (200, reply)
        })
        .await;
        let plan = plan(&elastic).await.unwrap();
        assert_eq!(plan.rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(), ["a", "b", "z"]);
        let failed: Vec<_> = plan.failed.iter().map(|index| (index.name.as_str(), index.timed_out)).collect();
        assert_eq!(failed, [("closed", false), ("sizeless", false), ("slow", true)]);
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
    async fn indices_that_move_are_looked_up_again() {
        let lists = Mutex::new(0);
        let elastic = fake_text(move |_, path, body| {
            if path.contains("_settings") {
                let mut lists = lists.lock().unwrap();
                *lists += 1;
                let now: &[&str] = if *lists == 1 { &["a", "b"] } else { &["partial-a", "b", "new"] };
                return (200, answer(path, body, now));
            }
            if names(path).contains(&"a") {
                return (404, json!({ "error": { "reason": "no such index [a]" } }));
            }
            (200, answer(path, body, &names(path)))
        })
        .await;
        let plan = plan(&elastic).await.unwrap();
        let names: Vec<&str> = plan.rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["b", "new", "partial-a"]);
    }

    #[tokio::test]
    async fn a_plan_with_nothing_but_failures_is_an_error() {
        let elastic = fake_text(|_, path, body| {
            let mut reply = answer(path, body, &["a"]);
            if path.contains("_stats") {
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
