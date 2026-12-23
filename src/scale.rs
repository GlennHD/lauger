//! Searches at the size of a real cluster, against the simulated one in sim.rs.

use crate::Elastic;
use crate::auth::Analyst;
use crate::combined::{self, Evidence, Input};
use crate::expiry;
use crate::fields::{CLASSES, Class};
use crate::filter::{Filter, Operator};
use crate::history::{self, Status};
use crate::ioc::{self, Ioc};
use crate::journal::{Journal, Scope};
use crate::plan::{self, Limits};
use crate::search::{self, Ready, Tiers};
use crate::sim::{self, DAY, HOUR, Hit, Index, Move, Trouble, World};
use crate::time::Time;
use futures::{StreamExt, stream};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

const END: i64 = 200 * DAY;

struct Case {
    scope: Scope,
    path: PathBuf,
    limits: Limits,
    /// The results file of the search that this one follows
    earlier: Option<PathBuf>,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn ip(n: usize) -> String {
    format!("198.51.100.{n}")
}

/// Was this index chosen for this type of IOC?
fn in_scope(scope: &Scope, class: Class, index: &Index) -> bool {
    let is_one = |name: &str| index.original.starts_with(name.trim_end_matches('*'));
    scope.target_for(class).is_some_and(|target| target.split(',').any(is_one))
}

/// Choose the data of some sources for each type of IOC, as templates do.
fn choose(scope: &mut Scope, sources: [std::ops::Range<usize>; 3]) {
    let names = |sources: std::ops::Range<usize>| sources.map(|n| format!(".ds-logs-source{n:03}*"));
    let all: std::collections::BTreeSet<String> = sources.iter().cloned().flat_map(names).collect();
    scope.target = all.into_iter().collect::<Vec<_>>().join(",");
    let chosen = CLASSES.into_iter().zip(sources).filter(|(_, sources)| !sources.is_empty());
    scope.targets = chosen.map(|(class, sources)| (class, names(sources).collect::<Vec<_>>().join(","))).collect();
}

fn result<'a>(report: &'a Value, ioc: &str) -> &'a Value {
    report["results"].as_array().unwrap().iter().find(|result| result["ioc"] == ioc).unwrap()
}

/// 100 IOCs of three kinds
fn hundred() -> Vec<Ioc> {
    let list: Vec<String> = (0..40)
        .map(ip)
        .chain((0..40).map(|n| format!("bad{n}.example{}", if n % 2 == 0 { "" } else { ",domain+exact" })))
        .chain((0..20).map(|n| format!("{n:064x}")))
        .collect();
    ioc::parse_list(&list.join("\n")).unwrap()
}

impl Case {
    fn new(name: &str, iocs: Vec<Ioc>, days: i64) -> Self {
        let time = |ms| Time::from_millis(ms).unwrap();
        let path = std::env::temp_dir().join(format!("lauger-scale-{}-{name}.ndjson", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let scope = Scope {
            target: ".ds-logs-*".into(),
            targets: Default::default(),
            start: time(END - days * DAY),
            end: time(END - 1),
            iocs,
            rules: Default::default(),
            filters: Vec::new(),
            search_message: false,
            earlier: None,
            owner: None,
        };
        Self { scope, path, limits: Limits { parallel: 8, frozen: 4, timeout: 60 }, earlier: None }
    }

    /// Search, or carry on if there is a results file.
    async fn search(&self, elastic: &Elastic, exclude: &[&str]) -> anyhow::Result<Value> {
        self.search_ready(elastic, self.plan(elastic).await?, exclude).await
    }

    /// The same search again, up to a later time
    fn follow(&self, name: &str, end: i64) -> Self {
        let end = Time::from_millis(end).unwrap();
        let scope = self.scope.follow("20260101T000000000Z", end);
        let mut case = Self::new(name, Vec::new(), 1);
        (case.scope, case.earlier) = (scope, Some(self.path.clone()));
        case
    }

    async fn plan(&self, elastic: &Elastic) -> anyhow::Result<Ready> {
        let (scope, journal) = if self.path.exists() {
            search::read_results(&self.path)?
        } else {
            (self.scope.clone(), Journal::new(&self.scope))
        };
        search::prepare(elastic, scope, journal, &self.limits, self.earlier.clone().map(Ok)).await
    }

    async fn search_ready(&self, elastic: &Elastic, ready: Ready, exclude: &[&str]) -> anyhow::Result<Value> {
        let exclude: Vec<String> = exclude.iter().map(|tier| tier.to_string()).collect();
        let tiers = Tiers { exclude: &exclude, ..Default::default() };
        let done = search::search(elastic, ready, &self.path, &self.limits, tiers, None, |_, _| {}).await?;
        Ok(done.report)
    }

    fn check(&self, world: &World, report: &Value, all: &[Index]) {
        let (start, end) = (self.scope.start.millis(), self.scope.end.millis());
        // An index that ILM renamed while lauger listed them is searched for every type
        let only = search::read_results(&self.path).unwrap().1.only;
        let has = |class, index: &Index| {
            in_scope(&self.scope, class, index) || only.get(&index.original).is_some_and(|only| only.contains(&class))
        };
        for class in CLASSES {
            let (iocs, results): (Vec<Ioc>, Vec<Value>) = (self.scope.iocs.iter().cloned())
                .zip(report["results"].as_array().unwrap().iter().cloned())
                .filter(|(ioc, _)| Class::of(ioc.group.kind) == class)
                .unzip();
            if self.scope.not_chosen().contains(&class) {
                let honest =
                    |result: &Value| result["result"] == "partial" && result["reasons"] == json!(["not chosen"]);
                assert!(results.iter().all(honest), "something is claimed about {class:?}");
                continue;
            }
            let all: Vec<Index> = all.iter().filter(|index| has(class, index)).cloned().collect();
            let wrong = world.false_claims(&json!({ "results": results }), &all, &iocs, start, end);
            assert!(wrong.is_empty(), "{} false claims, such as {}", wrong.len(), wrong[0]);
        }
        // The metrics must not claim more either, however often it was resumed
        let covered: u64 =
            report["work"]["tiers"].as_array().unwrap().iter().map(|tier| tier["events"].as_u64().unwrap()).sum();
        let there: u64 =
            all.iter().filter(|index| index.last >= start && index.first <= end).map(|index| index.events).sum();
        assert!(covered <= there, "{covered} events covered of {there}");
        self.check_history(world, report, all);
    }

    /// What `history` reads from the results file must not claim more either, even if
    /// the file had been cut off anywhere.
    fn check_history(&self, world: &World, report: &Value, all: &[Index]) {
        let (start, end) = (self.scope.start.millis(), self.scope.end.millis());
        let groups = history::groups(&self.scope);
        let file = std::fs::read(&self.path).unwrap();
        let by_name: HashMap<&str, &Index> = all.iter().map(|index| (index.original.as_str(), index)).collect();
        for part in [1, 2, 3, 4] {
            let finished = part == 4;
            let Some(looked) = history::indices(&file[..file.len() * part / 4], &groups, finished).unwrap() else {
                continue;
            };
            for (name, looked) in &looked {
                let Some(index) = by_name.get(name.as_str()) else {
                    // Deleted while it was being planned
                    let honest = |status: &Status| matches!(status, Status::Missed | Status::Outside);
                    assert!(looked.groups.iter().all(honest), "{name} was deleted");
                    continue;
                };
                for (group, status) in groups.iter().zip(&looked.groups) {
                    let mut iocs = self.scope.iocs.iter().filter(|ioc| ioc.group == *group);
                    let fits = match status {
                        Status::Searched => iocs.all(|ioc| world.was_covered(index, ioc, start, end)),
                        Status::Unmapped => iocs.all(|ioc| index.fields_for(ioc).is_empty()),
                        Status::Partial | Status::Missed => true,
                        Status::Outside => !in_scope(&self.scope, Class::of(group.kind), index),
                    };
                    assert!(fits, "{name} is not {status:?} for {}", group.name());
                }
            }
            for (ioc, result) in self.scope.iocs.iter().zip(report["results"].as_array().unwrap()).filter(|_| finished)
            {
                let place = groups.binary_search(&ioc.group).unwrap();
                let missed =
                    looked.values().any(|looked| matches!(looked.groups[place], Status::Partial | Status::Missed));
                assert!(
                    !missed || result["coverage"] == "partial",
                    "{}: {}, but the index says more was missed",
                    ioc.value,
                    result["coverage"]
                );
                let reasons = result["reasons"].as_array().into_iter().flatten();
                let gaps = reasons
                    .filter(|reason| {
                        !["unmapped", "not checked", "no @timestamp", "not chosen"].contains(&reason.as_str().unwrap())
                    })
                    .count();
                assert!(missed || gaps == 0, "{}: the index does not say what was missed", ioc.value);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn planning_a_big_cluster_reads_no_frozen_events() {
    let (sim, elastic) = sim::start(World { indices: sim::big_cluster(200, 90, END), ..Default::default() }).await;
    let case = Case::new("plan", hundred(), 180);
    let plan = plan::fetch(&elastic, &case.scope.target, case.scope.start, case.scope.end, &case.limits).await.unwrap();
    let world = sim.lock().unwrap();
    println!("plan: {:?}, events read {:?}", world.requests, world.events_read);
    assert_eq!(plan.rows.len(), 18_000);
    assert_eq!(world.events_read.get("frozen"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_big_search_finishes_without_a_request_per_field_lookup() {
    let mut indices = sim::big_cluster(30, 90, END);
    indices[17].hits.push(Hit { time: END - 18 * DAY + HOUR, ioc: ip(3), shard: 0, field: None });
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let case = Case::new("big", hundred(), 180);
    let start = std::time::Instant::now();
    let report = case.search(&elastic, &[]).await.unwrap();
    let world = sim.lock().unwrap();
    println!("search: {:?} in {:?}", world.requests, start.elapsed());
    assert_eq!(report["coverage"], "complete");
    assert!(world.total_requests() < 2_700 * 13 / 10, "{} requests", world.total_requests());
    let indices: u64 =
        report["work"]["tiers"].as_array().unwrap().iter().map(|tier| tier["indices"].as_u64().unwrap()).sum();
    assert_eq!((indices, &report["work"]["queries_avoided"]), (2_700, &json!(0)));
    case.check(&world, &report, &all);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_broken_index_does_not_stop_the_search() {
    let mut indices = sim::big_cluster(20, 30, END);
    indices[100].trouble.push(Trouble::Red);
    indices[200].trouble.push(Trouble::Closed);
    indices[5].hits.push(Hit { time: END - 6 * DAY, ioc: ip(3), shard: 0, field: None });
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let case = Case::new("broken", hundred(), 30);
    let report = case.search(&elastic, &[]).await.unwrap();
    assert_eq!(report["coverage"], "partial");
    assert_eq!(report["not_searched_count"], 2, "{}", report["not_searched"]);
    case.check(&sim.lock().unwrap(), &report, &all);

    for index in &mut sim.lock().unwrap().indices {
        index.trouble.clear();
    }
    let report = case.search(&elastic, &[]).await.unwrap();
    assert_eq!(report["coverage"], "complete");
    case.check(&sim.lock().unwrap(), &report, &all);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_index_does_not_eat_the_night() {
    let mut indices = sim::big_cluster(1, 30, END);
    indices[20].trouble.push(Trouble::Stuck(0, END));
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let case = Case::new("stuck", hundred(), 30);
    let report = case.search(&elastic, &[]).await.unwrap();
    assert_eq!(report["coverage"], "partial");
    let timeouts = sim.lock().unwrap().timeouts;
    println!("{timeouts} timeouts, {} minutes", timeouts * case.limits.timeout as usize / 60);
    assert!(timeouts < 60, "{timeouts} timeouts of a minute each");
}

#[tokio::test(flavor = "multi_thread")]
async fn slice_sizes_are_learned() {
    let mut indices = sim::big_cluster(1, 90, END);
    for index in &mut indices {
        if index.tier == "frozen" {
            index.trouble.push(Trouble::Slow(HOUR));
        }
    }
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let case = Case::new("learned", hundred(), 90);
    let report = case.search(&elastic, &[]).await.unwrap();
    let world = sim.lock().unwrap();
    println!("{} timeouts in {:?}", world.timeouts, world.requests);
    assert_eq!(report["coverage"], "complete");
    case.check(&world, &report, &all);
    assert!(world.timeouts < 400, "{} timeouts", world.timeouts);
    // Data on frozen could be searched an hour at a time, so by hand it takes
    // about one query for each hour
    let hours = 24 * all.iter().filter(|index| index.tier == "frozen").count() as u64;
    let avoided = report["work"]["queries_avoided"].as_u64().unwrap();
    println!("{avoided} queries avoided over {hours} hours");
    assert!(avoided > hours / 8 && avoided < hours, "{avoided} queries avoided over {hours} hours");
}

#[tokio::test(flavor = "multi_thread")]
async fn data_deleted_before_a_resume_is_not_no_match() {
    let indices = sim::big_cluster(3, 40, END);
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let case = Case::new("deleted", hundred(), 40);
    let report = case.search(&elastic, &["frozen"]).await.unwrap();
    case.check(&sim.lock().unwrap(), &report, &all);
    // Overnight, retention deletes an index that was never searched
    sim.lock().unwrap().delete(&all[39].original);
    let report = case.search(&elastic, &[]).await.unwrap();
    case.check(&sim.lock().unwrap(), &report, &all);
    assert_eq!(report["coverage"], "partial");
}

#[tokio::test(flavor = "multi_thread")]
async fn data_that_moves_to_an_excluded_tier_is_left_alone() {
    let indices = sim::big_cluster(4, 30, END);
    let all = indices.clone();
    let moves = all.iter().filter(|index| index.tier == "cold").map(|i| (40, i.original.clone(), Move::Tier("frozen")));
    let (sim, elastic) = sim::start(World { moves: moves.collect(), indices, ..Default::default() }).await;
    let case = Case::new("moves", hundred(), 30);
    let report = case.search(&elastic, &["frozen"]).await.unwrap();
    let world = sim.lock().unwrap();
    assert!(world.moves.is_empty());
    assert_eq!(world.frozen_searches, 0, "frozen was searched after a no");
    assert_eq!(report["coverage"], "partial");
    case.check(&world, &report, &all);
}

/// Firewall logs have no hashes and the others no IPs. With data for each type, nothing is
/// partial because of that, and nothing is looked for where it can't be.
#[tokio::test(flavor = "multi_thread")]
async fn each_type_is_complete_in_its_own_data() {
    let mut indices = sim::big_cluster(3, 5, END);
    for (n, index) in indices.iter_mut().enumerate() {
        index.fields = [vec!["source.ip"], vec!["url.domain"], vec!["file.hash.sha256"]][n / 5].clone();
    }
    indices[2].trouble.push(Trouble::Red); // firewall data, so only IPs are partial
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let mut case = Case::new("types", hundred(), 5);
    choose(&mut case.scope, [0..1, 1..2, 2..3]);
    let report = case.search(&elastic, &[]).await.unwrap();
    case.check(&sim.lock().unwrap(), &report, &all);
    let hash = format!("{:064x}", 1);
    let seen =
        |ioc: &str| (result(&report, ioc)["result"].clone(), result(&report, ioc)["indices_without_fields"].clone());
    assert_eq!(seen(&hash), (json!("no match"), json!(0)));
    assert_eq!(seen(&ip(1)), (json!("partial"), json!(0)));

    // Without data for hashes, they are not "no match", and nothing else is to blame
    let mut case = Case::new("no-type", hundred(), 5);
    choose(&mut case.scope, [0..0, 1..2, 0..0]);
    let report = case.search(&elastic, &[]).await.unwrap();
    case.check(&sim.lock().unwrap(), &report, &all);
    assert_eq!((&report["coverage"], &report["left_out"]), (&json!("partial"), &json!(["IPs", "hashes"])));
    assert_eq!(report["not_chosen"], json!(["ip", "hash"]));
    assert_eq!(report["problem"], "no data was chosen for IPs and hashes");
}

/// Analysts can pick streams one by one, which makes a target too long for one
/// request, and add fields that only some indices have.
#[tokio::test(flavor = "multi_thread")]
async fn long_targets_and_added_fields_work() {
    let mut indices = sim::big_cluster(200, 1, END);
    indices[150].fields.push("custom.ip");
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let mut case = Case::new("long", hundred(), 1);
    let streams: Vec<String> = (0..200).map(|n| format!(".ds-logs-source{n:03}.events-prod-*")).collect();
    case.scope.target = streams.join(",");
    case.scope.iocs[0].group.fields = vec!["custom.ip".into()];
    case.scope.filters = vec![Filter { field: "source.ip".into(), operator: Operator::Exists, values: Vec::new() }];
    let report = case.search(&elastic, &[]).await.unwrap();
    assert_eq!(report["coverage"], "complete", "{}", report["problem"]);
    let world = sim.lock().unwrap();
    assert!(world.longest_path < 4_000, "{} bytes", world.longest_path);
    case.check(&world, &report, &all);
}

/// Every product names its fields in its own way. One search finds them all, and
/// says which indices had none.
#[tokio::test(flavor = "multi_thread")]
async fn each_index_is_searched_by_its_own_fields() {
    let mut indices = sim::big_cluster(40, 5, END);
    for (n, index) in indices.iter_mut().enumerate() {
        let (field, fields) = match n / 5 % 4 {
            0 => ("destination.ip", vec!["source.ip", "destination.ip"]),
            1 => ("dst_ip", vec!["dst_ip:keyword"]),
            2 => ("peer", vec!["peer:ip"]),
            _ => ("station", vec!["station:keyword"]),
        };
        index.fields = fields;
        index.hits.push(Hit { time: index.first + HOUR, ioc: ip(3), shard: 0, field: Some(field) });
    }
    let (_sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let list = ioc::parse_list(&format!("{}\n{}", ip(3), ip(4))).unwrap();
    let mut case = Case::new("own", list.clone(), 5);
    let ready = case.plan(&elastic).await.unwrap();
    let survey = ready.survey.record();
    assert_eq!(
        (&survey["types"][0]["indices_without"], &survey["types"][0]["without_count"]),
        (&json!(50), &json!(10))
    );
    let report = case.search_ready(&elastic, ready, &[]).await.unwrap();
    // Only data with something to look in counts as searched
    let indices = |report: &Value| -> u64 {
        report["work"]["tiers"].as_array().unwrap().iter().map(|tier| tier["indices"].as_u64().unwrap()).sum()
    };
    assert_eq!(indices(&report), 150);
    let found = &report["results"][0];
    assert_eq!(found["matched_fields"], json!({ "destination.ip": 50, "dst_ip": 50, "peer": 50 }));
    assert_eq!((&found["events"], &found["indices_without_fields"]), (&json!(150), &json!(50)));
    assert_eq!(report["results"][1]["result"], "no match");

    // The analysts know what "station" holds
    case = Case::new("own2", list, 5);
    case.scope.rules.ip.add = vec!["stat*".into(), "mistyped".into()];
    let ready = case.plan(&elastic).await.unwrap();
    assert_eq!(ready.survey.record()["missing"], json!(["mistyped"]));
    let report = case.search_ready(&elastic, ready, &[]).await.unwrap();
    assert_eq!(indices(&report), 200);
    assert_eq!(report["coverage"], "complete");
    let found = &report["results"][0];
    assert_eq!((&found["events"], &found["indices_without_fields"]), (&json!(200), &json!(0)));
}

/// A small, repeatable source of random numbers
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % limit
    }
}

/// Everything going wrong at once, many times over. Whatever happens, lauger
/// may only claim what the cluster knows it searched.
#[tokio::test(flavor = "multi_thread")]
async fn no_false_claims_whatever_goes_wrong() {
    // LAUGER_SEEDS=100..200 tries others
    let seeds = std::env::var("LAUGER_SEEDS").unwrap_or("0..16".into());
    let (first, last) = seeds.split_once("..").unwrap();
    stream::iter(first.parse().unwrap()..last.parse().unwrap())
        .for_each_concurrent(8, |seed| async move { tokio::spawn(chaos(seed)).await.unwrap() })
        .await;
}

/// Look for what `move_elsewhere` moved where it is now.
fn follow_elsewhere(scope: &mut Scope) {
    for target in scope.targets.values_mut().chain([&mut scope.target]) {
        *target = target
            .replace(".ds-logs-source001*", "east:.ds-logs-source001*")
            .replace(".ds-logs-source004*", "east:.ds-logs-source004*");
        if target == ".ds-logs-*" {
            target.push_str(",east:.ds-logs-*");
        }
    }
}

/// Move some of the data streams to another cluster.
fn move_elsewhere(indices: &mut [Index]) {
    for index in
        indices.iter_mut().filter(|index| ["source001", "source004"].iter().any(|name| index.original.contains(name)))
    {
        index.original.insert_str(0, "east:");
    }
}

async fn chaos(seed: u64) {
    let mut random = Random(seed);
    let mut indices = sim::big_cluster(6, 40, END);
    if seed.is_multiple_of(2) {
        move_elsewhere(&mut indices);
    }
    let mut moves = Vec::new();
    for index in &mut indices {
        index.shards = 1 + random.below(3);
        if random.below(3) == 0 {
            index.fields.retain(|field| *field != "url.domain");
        }
        // Another product, with its own names for the same things
        let other = random.below(4) == 0;
        if other {
            index.fields.retain(|field| *field != "source.ip" && *field != "destination.ip");
            index.fields.extend([["dst_ip:keyword"], ["peer.ip:ip"], ["dst_ip:ip"]][random.below(3)]);
        }
        if random.below(4) == 0 {
            let domain = random.below(6);
            let domain = format!("{}bad{domain}.example", if domain.is_multiple_of(2) { "*." } else { "" });
            let ioc = [ip(random.below(6)), domain][random.below(2)].clone();
            if ioc.starts_with("198") || index.fields.contains(&"url.domain") {
                let time = index.first + random.below(DAY as usize) as i64;
                let own = index.fields.last().and_then(|field| field.split(':').next());
                let field = if ioc.starts_with("198") && other { own } else { None };
                index.hits.push(Hit { time, ioc, shard: random.below(index.shards), field });
            }
        }
        for (field, ioc) in [("email.from.address", "bad{}@corp.example"), ("file.name", "bad{}.exe")] {
            if random.below(3) == 0 {
                index.fields.push(field);
                if random.below(4) == 0 {
                    let time = index.first + random.below(DAY as usize) as i64;
                    let ioc = ioc.replace("{}", &random.below(4).to_string());
                    index.hits.push(Hit { time, ioc, shard: random.below(index.shards), field: None });
                }
            }
        }
        if random.below(5) == 0 {
            index.fields.push("custom.ip");
            if random.below(3) == 0 {
                let time = index.first + random.below(DAY as usize) as i64;
                index.hits.push(Hit { time, ioc: ip(30 + random.below(3)), shard: 0, field: None });
            }
        }
        match random.below(40) {
            0 => index.trouble.push(Trouble::Slow(HOUR * (1 + random.below(12) as i64))),
            1 => {
                let from = index.first + random.below(20) as i64 * HOUR;
                index.trouble.push(Trouble::Stuck(from, from + HOUR));
            }
            2 => index.trouble.push(Trouble::BadShard(0, random.below(12) as u32)),
            3 => index.trouble.push(Trouble::BadShard(index.shards - 1, u32::MAX)),
            4 => index.trouble.push(Trouble::Red),
            5 => index.trouble.push(Trouble::Closed),
            _ => {}
        }
        if random.below(10) == 0 {
            let next = match index.tier {
                "hot" => Move::Tier("warm"),
                "warm" => Move::Tier("cold"),
                "cold" => Move::Tier("frozen"),
                _ => Move::Delete,
            };
            moves.push((20 + random.below(300), index.original.clone(), next));
        }
    }
    let count = indices.len();
    let world = World { indices, moves, busy_every: 5 + random.below(20), ..Default::default() };
    let (sim, elastic) = sim::start(world).await;
    let mut iocs = hundred();
    let others: Vec<String> = (0..4).map(|n| format!("bad{n}@corp.example\nbad{n}.exe")).collect();
    iocs = ioc::merge(iocs.into_iter().chain(ioc::parse_list(&others.join("\n")).unwrap()));
    for ioc in iocs.iter_mut().filter(|ioc| ioc.value.starts_with("198.51.100.3")) {
        ioc.group.fields = vec!["custom.ip".into()];
    }
    let mut case = Case::new(&format!("chaos{seed}"), iocs, 40);
    match seed % 4 {
        1 => choose(&mut case.scope, [0..4, 2..6, 5..6]),
        2 => choose(&mut case.scope, [1..6, 0..3, 0..0]),
        _ => {}
    }
    if seed.is_multiple_of(2) {
        follow_elsewhere(&mut case.scope);
    }
    let exclude: &[&str] = if seed.is_multiple_of(3) { &["frozen"] } else { &[] };
    let ready = case.plan(&elastic).await.unwrap_or_else(|e| panic!("seed {seed}: {e:#}"));
    // What is deleted before a plan is finished was never in scope
    let all = sim.lock().unwrap().indices.clone();
    let report = case.search_ready(&elastic, ready, exclude).await.unwrap();
    println!("seed {seed}: {}", report["coverage"]);
    case.check(&sim.lock().unwrap(), &report, &all);

    if seed.is_multiple_of(2) {
        expiry::check_file(&case.path);
        case.check_history(&sim.lock().unwrap(), &report, &all);
    }
    // The cluster recovers, and the analyst carries on
    for index in &mut sim.lock().unwrap().indices {
        index.trouble.clear();
    }
    sim.lock().unwrap().busy_every = 0;
    let report = case.search(&elastic, &[]).await.unwrap();
    case.check(&sim.lock().unwrap(), &report, &all);
    let deleted = count > sim.lock().unwrap().indices.len();
    println!("seed {seed}: then {}", report["coverage"]);
    let complete = report["coverage"] == "complete" || report["left_out"].is_array();
    assert!(deleted || complete, "seed {seed}: {}", report["not_searched"]);

    // The same search again and again, while the data goes on changing
    let mut earlier = case;
    for round in 1..=3 {
        {
            let mut world = sim.lock().unwrap();
            for index in world.indices.clone() {
                let hit = Hit {
                    time: index.first + random.below(DAY as usize) as i64,
                    ioc: ip(random.below(6)),
                    shard: random.below(index.shards),
                    field: None,
                };
                if random.below(10) == 0
                    && index.tier != "frozen"
                    && !index.fields_for(&earlier.scope.iocs[0]).is_empty()
                {
                    world.arrive(&index.original, hit);
                }
                if random.below(6) == 0 {
                    let index = world.indices.iter_mut().find(|one| one.original == index.original).unwrap();
                    index.tier = match index.tier {
                        "hot" => "warm",
                        "warm" => "cold",
                        _ => "frozen",
                    };
                }
                if random.below(40) == 0 {
                    let trouble =
                        [Trouble::Red, Trouble::Slow(3 * HOUR), Trouble::BadShard(0, 9)][random.below(3)].clone();
                    world.indices.iter_mut().find(|one| one.original == index.original).unwrap().trouble.push(trouble);
                }
                if random.below(60) == 0 {
                    world.delete(&index.original);
                }
            }
            let first = END + (round - 1) * DAY;
            let name = format!(".ds-logs-source000.events-prod-2026.02.01-{:06}", 40 + round);
            world.indices.push(Index::new(&name, "hot", first, first + DAY - 1));
            world.names.clear();
            world.busy_every = random.below(2) * 15;
        }
        if (seed / 2 + round as u64).is_multiple_of(2) {
            expiry::check_file(&earlier.path);
        }
        let next = earlier.follow(&format!("chaos{seed}-{round}"), END + round * DAY - 1);
        let ready = next.plan(&elastic).await.unwrap_or_else(|e| panic!("seed {seed}: {e:#}"));
        let all = sim.lock().unwrap().indices.clone();
        let mut report = next.search_ready(&elastic, ready, exclude).await.unwrap();
        next.check(&sim.lock().unwrap(), &report, &all);
        sim.lock().unwrap().indices.iter_mut().for_each(|index| index.trouble.clear());
        if random.below(2) == 0 {
            // It crashed somewhere, perhaps while copying
            let length = std::fs::metadata(&next.path).unwrap().len();
            let first = std::fs::read_to_string(&next.path).unwrap().find('\n').unwrap() + 1;
            let keep = first + random.below(length as usize - first);
            std::fs::File::options().write(true).open(&next.path).unwrap().set_len(keep as u64).unwrap();
            report = next.search(&elastic, &[]).await.unwrap();
            next.check(&sim.lock().unwrap(), &report, &all);
            let complete = report["coverage"] == "complete" || report["left_out"].is_array();
            assert!(complete, "seed {seed}: {}", report["not_searched"]);
        }
        println!("seed {seed}: round {round} {}, {} indices reused", report["coverage"], report["earlier"]["indices"]);
        earlier = next;
    }
}

/// A day later, only what is new or has changed is searched, and events that arrived
/// late are found wherever they are.
#[tokio::test(flavor = "multi_thread")]
async fn searching_again_covers_what_is_new_and_nothing_twice() {
    let mut indices = sim::big_cluster(4, 40, END);
    let hit = |index: &Index, ioc| Hit { time: index.first + HOUR, ioc: ip(ioc), shard: 0, field: None };
    let old = hit(&indices[35], 1);
    indices[35].hits.push(old);
    indices[29].copied = true;
    indices[52].copied = true;
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let first = Case::new("first", hundred(), 40);
    let report = first.search(&elastic, &[]).await.unwrap();
    assert_eq!((&report["coverage"], &report["earlier"]), (&json!("complete"), &Value::Null));

    let all = {
        let mut world = sim.lock().unwrap();
        world.frozen_searches = 0;
        let now = world.indices.clone();
        // An event for a day that was searched, one of them just before that index was frozen
        world.arrive(&now[3].original, hit(&now[3], 2));
        world.arrive(&now[69].original, hit(&now[69], 2));
        // One that was written before, but could not be found yet
        world.appear(&now[4].original, hit(&now[4], 3));
        // One that was changed in place, so there are as many as before
        world.indices[2].writes.push(0);
        // Made again under the same name, with as many events
        world.indices[5] = Index::new(&now[5].original, now[5].tier, now[5].first, now[5].last);
        let again = hit(&now[5], 4);
        world.indices[5].hits.push(again);
        world.covered.remove(&now[5].original);
        // Moved by ILM, two of them after a copy was made, but nothing has changed in these
        for (index, tier) in [(6, "cold"), (28, "frozen"), (29, "frozen"), (69, "frozen")] {
            world.indices[index].tier = tier;
        }
        let new = Index::new(".ds-logs-source000.events-prod-2026.01.02-000041", "hot", END, END + DAY - 1);
        world.indices.push(new);
        world.names.clear();
        world.indices.clone()
    };
    let second = first.follow("second", END + DAY - 1);
    let ready = second.plan(&elastic).await.unwrap();
    let left: Vec<String> = ready.left().iter().map(|row| row.name.clone()).collect();
    assert_eq!(left.len(), 6, "{left:?}");
    let report = second.search_ready(&elastic, ready, &[]).await.unwrap();
    let world = sim.lock().unwrap();
    second.check(&world, &report, &all);
    assert_eq!(report["coverage"], "complete");
    let earlier = &report["earlier"];
    let numbers = ["indices", "new", "changed", "unfinished", "gone"].map(|name| earlier[name].as_u64().unwrap());
    assert_eq!(numbers, [155, 1, 5, 0, 0]);
    // Finding an event takes a few requests
    assert!(world.frozen_searches <= 4, "only the index that changed before it was frozen");
    let found = |ioc| (result(&report, &ip(ioc))["events"].clone(), result(&report, &ip(ioc))["new_events"].clone());
    assert_eq!(
        [found(1), found(2), found(3), found(4), found(5)].map(|(all, new)| (all.as_u64(), new.as_u64())),
        [(Some(1), Some(0)), (Some(2), Some(2)), (Some(1), Some(1)), (Some(1), Some(1)), (Some(0), Some(0))]
    );
    // Work counts for the search that did it
    let indices =
        |work: &Value| work.as_array().unwrap().iter().map(|tier| tier["indices"].as_u64().unwrap()).sum::<u64>();
    assert_eq!((indices(&report["work"]["tiers"]), indices(&report["work"]["reused"])), (6, 155));
}

/// Of an index that could not be finished, only what is missing is searched
#[tokio::test(flavor = "multi_thread")]
async fn searching_again_fills_the_gaps() {
    let mut indices = sim::big_cluster(1, 40, END);
    let frozen = indices.iter().position(|index| index.tier == "frozen").unwrap();
    let (name, start) = (indices[frozen].original.clone(), indices[frozen].first);
    indices[frozen].hits.push(Hit { time: start + 20 * HOUR, ioc: ip(1), shard: 0, field: None });
    indices[frozen].trouble.push(Trouble::Stuck(start, start + 1));
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let first = Case::new("gaps1", hundred(), 40);
    assert_eq!(first.search(&elastic, &[]).await.unwrap()["coverage"], "partial");

    let all = {
        let mut world = sim.lock().unwrap();
        world.frozen_searches = 0;
        let index = world.indices.iter_mut().find(|index| index.original == name).unwrap();
        index.trouble.clear();
        index.hits.push(Hit { time: start, ioc: ip(2), shard: 0, field: None });
        world.indices.clone()
    };
    let second = first.follow("gaps2", END);
    let report = second.search(&elastic, &[]).await.unwrap();
    let world = sim.lock().unwrap();
    second.check(&world, &report, &all);
    assert_eq!(report["coverage"], "complete");
    assert_eq!((&report["earlier"]["indices"], &report["earlier"]["unfinished"]), (&json!(39), &json!(1)));
    let events = |ioc| result(&report, &ip(ioc))["events"].clone();
    assert_eq!((events(1), events(2)), (json!(1), json!(1)));
    let file = std::fs::read_to_string(&second.path).unwrap();
    let records = file.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
    let records: Vec<Value> = records.filter(|r| r["type"] == "searched" && r["index"] == *name).collect();
    let (old, new): (Vec<_>, Vec<_>) = records.iter().partition(|record| record["partly_reused"].is_string());
    assert!(!old.is_empty() && !new.is_empty());
    let time = |record: &Value, end: &str| Time::parse(record[end].as_str().unwrap()).unwrap().millis();
    assert!(new.iter().all(|record| time(record, "to") < start + HOUR), "{new:?}");
    assert!(world.frozen_searches <= 4, "one slice, and what it takes to get its event");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_other_access_nothing_is_reused() {
    let (sim, elastic) = sim::start(World { indices: sim::big_cluster(2, 40, END), ..Default::default() }).await;
    let first = Case::new("roles1", hundred(), 40);
    // Without frozen data, which is then missing from the first search
    first.search(&elastic, &["frozen"]).await.unwrap();
    let numbers = async |case: &Case| {
        let ready = case.plan(&elastic).await.unwrap();
        (ready.left().len(), ready.reuse_record())
    };
    let (left, record) = numbers(&first.follow("roles2", END)).await;
    assert_eq!((left, &record["unfinished"], &record["indices"]), (20, &json!(20), &json!(60)));
    let mut other = first.follow("roles3", END);
    other.scope.iocs.pop();
    let (left, record) = numbers(&other).await;
    assert_eq!((left, &record["problem"]), (80, &json!("it did not search for the same")));
    sim.lock().unwrap().roles.push("hunters");
    assert_eq!(numbers(&first.follow("roles4", END)).await.0, 80);

    // Whoever takes it over has other roles, and the server checks what they can read
    let mut taken = first.follow("roles5", END);
    taken.scope.owner = Some("native1/ann".into());
    let (left, record) = numbers(&taken).await;
    assert_eq!((left, &record["unfinished"], &record["indices"]), (20, &json!(20), &json!(60)));
    // They see an event that the first analyst could not, so that index is searched again
    let all = {
        let mut world = sim.lock().unwrap();
        let index = world.indices.iter_mut().find(|index| index.tier == "hot").unwrap();
        index.events += 1;
        world.indices.clone()
    };
    assert_eq!(numbers(&taken).await.0, 21);
    let report = taken.search(&elastic, &[]).await.unwrap();
    taken.check(&sim.lock().unwrap(), &report, &all);
    assert_eq!(report["coverage"], "complete");
}

/// Several searches of an investigation, each with its own IOCs, dates and troubles.
/// Together they may only claim what the cluster knows they searched.
#[tokio::test(flavor = "multi_thread")]
async fn searches_together_claim_no_more_than_they_covered() {
    let seeds = std::env::var("LAUGER_SEEDS").unwrap_or("0..12".into());
    let (first, last) = seeds.split_once("..").unwrap();
    let all: Vec<[usize; 4]> = stream::iter(first.parse().unwrap()..last.parse().unwrap())
        .map(|seed| async move { tokio::spawn(several(seed)).await.unwrap() })
        .buffer_unordered(4)
        .collect()
        .await;
    let total = |n: usize| all.iter().map(|counts| counts[n]).sum::<usize>();
    println!("{} no match, {} match, {} partial, {} no match until", total(0), total(1), total(2), total(3));
    assert!((0..4).all(|n| total(n) > 50), "this tests too little");
}

async fn several(seed: u64) -> [usize; 4] {
    const DAYS: i64 = 40;
    let mut random = Random(seed + 1_000);
    let mut indices = sim::big_cluster(3, DAYS, END);
    move_elsewhere(&mut indices);
    for index in &mut indices {
        if random.below(3) == 0 {
            index.fields.retain(|field| *field != "url.domain");
        }
        if random.below(10) == 0 {
            let time = index.first + random.below(DAY as usize) as i64;
            index.hits.push(Hit { time, ioc: ip(random.below(12)), shard: 0, field: None });
        }
        match random.below(60) {
            0 => index.trouble.push(Trouble::Red),
            1 => index.trouble.push(Trouble::Closed),
            2 => index.trouble.push(Trouble::Stuck(index.first, index.first + HOUR)),
            _ => {}
        }
    }
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, ..Default::default() }).await;
    let iocs = hundred();
    let mut inputs = Vec::new();
    // Two halves that meet somewhere, or almost
    let middle = 5 + random.below(30) as i64;
    for n in 0..5 {
        let (from, to) = match n {
            0 => (DAYS, 0),
            1 => (DAYS, middle),
            2 => (middle + [0, 0, 1][random.below(3)], 0),
            _ => (1 + random.below(DAYS as usize) as i64, 0),
        };
        let some = 3 + random.below(4);
        let own = iocs.iter().enumerate().filter(|(i, _)| n == 0 && i % 5 != 0 || n > 0 && i % 7 < some);
        let mut case = Case::new(&format!("several{seed}-{n}"), own.map(|(_, ioc)| ioc.clone()).collect(), from);
        let hour = (random.below(3) * random.below(24)) as i64 * HOUR / 2;
        case.scope.end = Time::from_millis(END - 1 - to * DAY - if to > 0 { hour } else { 0 }).unwrap();
        case.scope.target =
            [".ds-logs-*,east:.ds-logs-*", ".ds-logs-source000*"][if n < 3 { 0 } else { random.below(2) }].into();
        if n % 2 == 1 && !seed.is_multiple_of(3) {
            choose(&mut case.scope, [0..2, 0..1 + random.below(3), random.below(2)..2]);
            follow_elsewhere(&mut case.scope);
        }
        let exclude: &[&str] = if random.below(5) == 0 { &["frozen"] } else { &[] };
        sim.lock().unwrap().search = n;
        let ready = case.plan(&elastic).await.unwrap();
        case.search_ready(&elastic, ready, exclude).await.unwrap();
        if random.below(2) == 0 {
            sim.lock().unwrap().indices.iter_mut().for_each(|index| index.trouble.clear());
        }
        if random.below(6) == 0 {
            // It was cut off, and the file ends somewhere
            let text = std::fs::read(&case.path).unwrap();
            std::fs::write(&case.path, &text[..text.len() * (1 + random.below(3)) / 4]).unwrap();
        }
        // Made on the last day, or long after
        let id = ["19700720T000000000Z", "19710101T000000000Z"][random.below(2)];
        let evidence = Evidence::read(id, &case.path).unwrap();
        inputs.push(Input::new(n.to_string(), Some(std::sync::Arc::new(evidence)), None, &analyst()));
    }

    let mut world = sim.lock().unwrap();
    let mut counts = [0; 4];
    // Any selection of them, and in any order
    for picked in 1..1 << inputs.len() {
        world.only = picked;
        let some: Vec<Input> = (0..inputs.len())
            .filter(|n| picked >> n & 1 == 1)
            .map(|n| Input { id: inputs[n].id.clone(), part: inputs[n].part, evidence: inputs[n].evidence.clone() })
            .collect();
        let combined = combined::combine(&some, &analyst());
        for row in &combined.rows {
            let ioc = iocs.iter().find(|ioc| ioc.value == row.ioc && ioc.group.kind == row.kind).unwrap();
            counts[["no match", "match", "partial", "no match until"]
                .iter()
                .position(|name| *name == row.result)
                .unwrap()] += 1;
            let mut planted = 0;
            for index in &all {
                let class = Class::of(ioc.group.kind);
                let pieces = combined.scope.get(&index.original).into_iter().flatten();
                for piece in pieces.filter(|piece| piece.is_for(class)) {
                    let hits = index.hits.iter().filter(|hit| hit.ioc == row.ioc);
                    planted += hits.filter(|hit| (piece.from..piece.to).contains(&hit.time)).count();
                    if row.complete {
                        let covered = world.was_covered(index, ioc, piece.from, piece.to - 1);
                        assert!(covered, "seed {seed}, {picked:b}: {} is complete without {}", row.ioc, index.original);
                    }
                    if let Some(until) = row.until.filter(|until| piece.from < *until) {
                        let to = piece.to.min(until);
                        let covered = world.was_covered(index, ioc, piece.from, to - 1);
                        assert!(
                            covered,
                            "seed {seed}, {picked:b}: {} until {until} without {}",
                            row.ioc, index.original
                        );
                        let was_there =
                            index.hits.iter().any(|hit| hit.ioc == row.ioc && (piece.from..to).contains(&hit.time));
                        assert!(!was_there, "seed {seed}, {picked:b}: {} was there before {until}", row.ioc);
                    }
                }
            }
            assert!(row.result != "no match" || planted == 0, "seed {seed}, {picked:b}: {} was there", row.ioc);
        }
    }
    counts
}

fn analyst() -> Analyst {
    let queue = crate::queue::Queue::start(1, 1);
    Analyst::new(
        None,
        None,
        false,
        Elastic::new(reqwest::Client::new(), "http://127.0.0.1:1", String::new(), Duration::ZERO, queue),
    )
}

/// A search that only needs hot data must not wait behind many that are busy
/// with slow frozen data.
#[tokio::test(flavor = "multi_thread")]
async fn quick_searches_do_not_wait_for_frozen_ones() {
    // Frozen data never answers here, so a quick search that waits for any of it
    // never ends. That makes this a matter of order, not of how fast the computer is.
    let frozen_delay = Duration::from_secs(24 * 60 * 60);
    let mut indices = sim::big_cluster(4, 90, END);
    indices[90].hits.push(Hit { time: END - HOUR, ioc: ip(3), shard: 0, field: None });
    let (_sim, elastic) = sim::start(World { indices, frozen_delay, ..Default::default() }).await;
    let mut others = Vec::new();
    for n in 0..39 {
        let elastic = elastic.share();
        others.push(tokio::spawn(async move {
            let mut case = Case::new(&format!("frozen{n}"), hundred(), 90);
            case.scope.end = Time::from_millis(END - 31 * DAY).unwrap();
            case.search(&elastic, &[]).await
        }));
    }
    // Start the quick one only when the others are all held up: 4 of them in the
    // frozen slots, and the rest waiting for one.
    let held_up = async {
        while elastic.queue.members_waiting() < 35 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let hang = Duration::from_secs(300); // only so that a failure ends
    tokio::time::timeout(hang, held_up).await.expect("the frozen searches never queued up");
    let case = Case::new("quick", hundred(), 7);
    let quick = elastic.share();
    let report = tokio::time::timeout(hang, case.search(&quick, &[])).await;
    let report = report.expect("the quick search waited for frozen data").unwrap();
    assert_eq!(result(&report, &ip(3))["result"], "match");
    others.iter().for_each(|other| other.abort());
}

/// Events of a noisy IOC are saved without holding them all in memory.
#[tokio::test(flavor = "multi_thread")]
async fn noisy_iocs_are_cut_to_fit_in_memory() {
    let mut indices = sim::big_cluster(1, 2, END);
    for n in 0..12_000 {
        indices[0].hits.push(Hit { time: END - DAY + n * 7_000, ioc: ip(3), shard: 0, field: None });
    }
    let all = indices.clone();
    let (sim, elastic) = sim::start(World { indices, event_size: 8_000, ..Default::default() }).await;
    let case = Case::new("noisy", hundred(), 2);
    let report = case.search(&elastic, &[]).await.unwrap();
    let world = sim.lock().unwrap();
    println!("largest reply: {} MB", world.largest_reply >> 20);
    assert!(world.largest_reply < 40 << 20, "{} bytes", world.largest_reply);
    let result = result(&report, &ip(3));
    assert_eq!((&result["events"], &result["events_saved"]), (&json!(12_000), &json!(10_000)));
    case.check(&world, &report, &all);
}

/// Not a test: a large simulated cluster, for trying lauger by hand. Run it with
/// cargo test big_cluster_server -- --ignored --nocapture
/// and start lauger with ELASTIC_URL set to the address it prints.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn big_cluster_server() {
    // LAUGER_STREAMS=3 makes a small one, as the browser test does
    let streams = std::env::var("LAUGER_STREAMS").map_or(200, |text| text.parse().unwrap());
    let mut indices = sim::big_cluster(streams, 90, Time::now().millis());
    for (n, index) in indices.iter_mut().enumerate() {
        // Products that name their fields in their own way
        let (field, fields) = match n / 90 % 5 {
            1 => ("dst_ip", vec!["src_ip:keyword", "dst_ip:keyword", "url_domain", "file_md5"]),
            2 => (
                "winlog.event_data.DestinationIp",
                vec!["winlog.event_data.DestinationIp", "host.ip", "file.hash.sha256"],
            ),
            3 => ("peer.address", vec!["peer.address:ip", "client_address", "tls.server_name", "observer.ip"]),
            4 => ("", vec!["user.name", "email.subject", "base_station"]),
            _ => ("destination.ip", index.fields.clone()),
        };
        index.fields = fields;
        if n % 700 == 3 && !field.is_empty() {
            index.hits.push(Hit { time: index.first + HOUR, ioc: ip(n % 7), shard: 0, field: Some(field) });
        }
        match n % 3_000 {
            100 => index.trouble.push(Trouble::Red),
            200 => index.trouble.push(Trouble::BadShard(0, u32::MAX)),
            _ => {}
        }
    }
    let frozen_delay = Duration::from_millis(20);
    let (_sim, elastic) = sim::start(World { indices, frozen_delay, forget: true, ..Default::default() }).await;
    println!("{}", elastic.url);
    std::future::pending::<()>().await;
}

/// Not a test: the cluster for `lab/load.py`, which runs a real server against it. It
/// counts requests, breaks when told, and checks results files against what it knows.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn load_server() {
    let number = |name: &str, usual: usize| std::env::var(name).map_or(usual, |text| text.parse().unwrap());
    let end = Time::now().millis();
    let mut indices = sim::big_cluster(number("LAUGER_STREAMS", 200), 90, end);
    let mut random = Random(7);
    for (n, index) in indices.iter_mut().enumerate() {
        match n / 90 % 4 {
            1 => index.fields = vec!["dst_ip:keyword", "url.domain", "file.hash.sha256"],
            2 => index.fields = vec!["peer.ip:ip", "file.hash.sha256"],
            _ => {}
        }
        // One IOC in each index, of a random analyst. load.py makes the same lists.
        for _ in 0..number("LAUGER_HITS", 1) {
            let (user, ioc) = (random.below(50), random.below(100));
            let ioc = match ioc {
                0..40 => format!("198.18.{user}.{ioc}"),
                40..80 => format!("*.bad{ioc}.user{user}.example"),
                _ => format!("{:064x}", user * 1_000 + ioc),
            };
            let time = index.first + random.below(DAY as usize) as i64;
            index.hits.push(Hit { time, ioc, shard: 0, field: None });
        }
    }
    let world = World {
        indices: indices.clone(),
        frozen_delay: Duration::from_millis(number("LAUGER_FROZEN_MS", 0) as u64),
        event_size: 2_000,
        ..Default::default()
    };
    let (sim, elastic) = sim::start(world).await;
    let control = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let (sim, indices) = (sim.clone(), indices.clone());
        async move { control(&sim, &indices, uri.path(), &body).to_string() }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("{} http://{}", elastic.url, listener.local_addr().unwrap());
    axum::serve(listener, control).await.unwrap();
}

fn control(sim: &sim::Sim, original: &[Index], path: &str, body: &str) -> Value {
    let mut world = sim.lock().unwrap();
    let mut random = Random(world.total_requests() as u64);
    match path {
        "/stats" => {}
        "/down" => world.down = true,
        "/up" => world.down = false,
        // Some of everything that can go wrong, and ILM moving data
        "/trouble" => {
            world.busy_every = 53;
            for index in &mut world.indices {
                match random.below(600) {
                    0 => index.trouble.push(Trouble::Slow(HOUR * 5)),
                    1 => index.trouble.push(Trouble::Stuck(index.first, index.first + HOUR)),
                    2 => index.trouble.push(Trouble::BadShard(0, 12)),
                    3 => index.trouble.push(Trouble::Red),
                    4 => index.trouble.push(Trouble::Closed),
                    _ => {}
                }
            }
            let now = world.total_requests();
            for _ in 0..150 {
                let index = &world.indices[random.below(original.len())];
                let next = match index.tier {
                    "hot" => "warm",
                    "warm" => "cold",
                    _ => "frozen",
                };
                let step = (now + random.below(100_000), index.original.clone(), Move::Tier(next));
                world.moves.push(step);
            }
        }
        "/recover" => {
            world.busy_every = 0;
            world.indices.iter_mut().for_each(|index| index.trouble.clear());
        }
        // The lines of a results file that say what was asked for and found, and by whom
        "/check" => {
            let [scope, report, users] = serde_json::from_str::<[Value; 3]>(body).unwrap();
            let scope = Scope::read(&scope).unwrap();
            let users = users.as_array().unwrap().iter();
            let places = users.map(|user| world.users.iter().position(|known| user == known).unwrap());
            world.only = places.fold(0, |all, place| all | 1 << place);
            let (start, end) = (scope.start.millis(), scope.end.millis());
            // Hits as they are now, because some arrived since the server began
            return json!(world.false_claims(&report, &world.indices, &scope.iocs, start, end));
        }
        "/end" => std::process::exit(0),
        _ => panic!("unknown: {path}"),
    }
    json!({ "requests": world.requests, "total": world.total_requests(), "timeouts": world.timeouts, "users": world.users })
}
