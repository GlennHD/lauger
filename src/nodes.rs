//! Which nodes hold the shards that answered, and the ones that failed.
//!
//! This is only a hint for whoever runs the cluster, and changes no result. A plan looks up
//! where the shards are anyway, so it costs no request unless something failed. Elasticsearch
//! doesn't say which copy of a shard answered, so this only says who has one.

use crate::{Elastic, request};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Nodes listed on screen. The results file has all of them.
const NODES_SHOWN: usize = 10;
/// More nodes than this are counted, not named
const MOST_NAMED: usize = 3;

/// The nodes with a copy of each shard of an index. A shard on no node has none, and one that
/// isn't in here is on a node that lauger doesn't know.
pub type Copies = BTreeMap<usize, Vec<String>>;

/// Where the shards of each index are, from a `_search_shards` reply
pub fn copies(reply: &Value) -> BTreeMap<String, Copies> {
    let mut all: BTreeMap<String, Copies> = BTreeMap::new();
    for copy in reply["shards"].as_array().into_iter().flatten().filter_map(Value::as_array).flatten() {
        let (Some(index), Some(shard), Some(id)) =
            (copy["index"].as_str(), copy["shard"].as_u64(), copy["node"].as_str())
        else {
            continue;
        };
        let name = reply["nodes"][id]["name"].as_str().unwrap_or(id);
        all.entry(index.into()).or_default().entry(shard as usize).or_default().push(name.into());
    }
    all
}

/// Look up where the shards of some indices are now, given how many each has. Indices that
/// Elasticsearch says nothing about are left out.
pub async fn look_up(elastic: &Elastic, indices: &BTreeMap<String, usize>) -> BTreeMap<String, Copies> {
    let mut all = BTreeMap::new();
    for names in request::groups(indices.keys().cloned()) {
        // Without this, one closed index makes the whole request fail
        let path = format!("{}/_search_shards?ignore_unavailable=true", names.join(","));
        let Ok(reply) = elastic.get_once(&path).await else {
            break; // the cluster is in trouble, so don't bother it for a hint
        };
        let mut found = copies(&reply);
        for name in reply["indices"].as_object().into_iter().flat_map(|indices| indices.keys()) {
            let mut copies = found.remove(name).unwrap_or_default();
            // A shard without a copy is in the reply, but not which one it is
            for shard in 0..indices.get(name).copied().unwrap_or(0) {
                copies.entry(shard).or_default();
            }
            all.insert(name.clone(), copies);
        }
    }
    all
}

/// 1234567 becomes "1,234,567", as on the page.
fn show(n: usize) -> String {
    let digits = n.to_string();
    let place = |(i, digit): (usize, char)| {
        let comma = if i > 0 && (digits.len() - i).is_multiple_of(3) { "," } else { "" };
        format!("{comma}{digit}")
    };
    digits.chars().enumerate().map(place).collect()
}

/// The nodes with a copy of a shard, or those that had one if there is none now
pub fn last_known<'a>(shard: usize, now: &'a [String], planned: &'a Copies) -> &'a [String] {
    if now.is_empty() { planned.get(&shard).map_or(&[], Vec::as_slice) } else { now }
}

/// The shards that a search asked. Each counts once, however often it was asked.
#[derive(Debug, Default)]
pub struct Shards {
    total: usize,
    failed: usize,
    /// Failed ones that are on no node
    unassigned: usize,
    /// Is any shard on several nodes?
    replicas: bool,
    /// Shards with a copy on each node, and how many of these failed
    nodes: BTreeMap<String, [usize; 2]>,
    /// Failed ones whose nodes are known
    placed: usize,
    /// Indices that failed before any single shard was asked, for example because they are
    /// closed. Nobody knows which of their shards are to blame, so these are not counted.
    pub whole_indices: usize,
}

impl Shards {
    /// Add an index with all of its shards. `planned` says where they were at first, because
    /// Elasticsearch forgets a node that is gone.
    pub fn add(&mut self, shards: usize, copies: &Copies, planned: &Copies, failed: &BTreeSet<usize>) {
        self.total += shards;
        self.failed += failed.len();
        for (shard, now) in copies {
            let failed = failed.contains(shard);
            self.unassigned += usize::from(failed && now.is_empty());
            let nodes = last_known(*shard, now, planned);
            self.replicas |= nodes.len() > 1;
            self.placed += usize::from(failed && !nodes.is_empty());
            for node in nodes {
                let counts = self.nodes.entry(node.clone()).or_default();
                counts[0] += 1;
                counts[1] += usize::from(failed);
            }
        }
    }

    /// Add an index that failed as a whole. Only a shard on no node is known to be at fault.
    pub fn add_whole(&mut self, copies: &Copies, planned: &Copies) {
        let unassigned: Copies =
            copies.iter().filter(|(_, nodes)| nodes.is_empty()).map(|(n, _)| (*n, vec![])).collect();
        self.whole_indices += 1;
        self.add(unassigned.len(), &unassigned, planned, &unassigned.keys().copied().collect());
    }

    /// Did the search ask nothing?
    fn is_empty(&self) -> bool {
        self.total + self.whole_indices == 0
    }

    /// The nodes with the most failed shards first
    fn sorted(&self) -> Vec<(&str, [usize; 2])> {
        let mut nodes: Vec<_> = self.nodes.iter().map(|(name, counts)| (name.as_str(), *counts)).collect();
        nodes.sort_by_key(|(_, [_, failed])| std::cmp::Reverse(*failed));
        nodes
    }

    /// Which nodes the failed ones are on
    fn whereabouts(&self) -> Option<String> {
        let mut nodes = self.sorted();
        nodes.retain(|(_, [_, failed])| *failed > 0);
        let most = nodes.first()?.1[1];
        let on: Vec<&str> = nodes.iter().filter(|(_, [_, failed])| *failed == most).map(|(name, _)| *name).collect();
        let is_on_all = most == self.placed && on.len() <= MOST_NAMED;
        if !is_on_all && (on.len() > 1 || most * 2 < self.placed) {
            return Some(format!("They were spread over {} nodes.", nodes.len()));
        }
        let who = match most {
            1 if self.failed == 1 => "It".into(),
            n if n == self.failed => "All of them".into(),
            n => format!("{} of them", show(n)),
        };
        let verb = match (self.replicas, most) {
            (true, _) => "had a copy on",
            (false, 1) => "was on",
            (false, _) => "were on",
        };
        Some(format!("{who} {verb} {}.", on.join(" and ")))
    }

    /// In a few short sentences
    fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.failed > 0 {
            let s = if self.total == 1 { "" } else { "s" };
            parts.push(format!("{} of {} shard{s} timed out or failed.", show(self.failed), show(self.total)));
            parts.extend(self.whereabouts());
            if self.unassigned > 0 {
                let is = if self.unassigned == 1 { "is" } else { "are" };
                parts.push(format!("{} {is} on no node now.", show(self.unassigned)));
            }
        } else if self.whole_indices > 0 && self.total > 0 {
            parts.push(format!("{} shards answered.", show(self.total)));
        } else if self.total == 1 {
            parts.push("The only shard answered.".into());
        } else if self.total > 0 {
            parts.push(format!("All {} shards answered.", show(self.total)));
        }
        let other = if self.unassigned > 0 { "other " } else { "" };
        match self.whole_indices {
            0 => {}
            1 => parts.push(format!("1 index failed as a whole, so its {other}shards are not counted.")),
            n => parts.push(format!("{} indices failed as a whole, so their {other}shards are not counted.", show(n))),
        }
        parts.join(" ")
    }

    /// For the report (see API.md). Null if no shard was asked.
    pub fn record(&self) -> Value {
        if self.is_empty() {
            return Value::Null;
        }
        let node =
            |(name, [shards, failed]): (&str, [usize; 2])| json!({ "node": name, "shards": shards, "failed": failed });
        json!({
            "total": self.total, "answered": self.total - self.failed, "failed": self.failed,
            "unassigned": self.unassigned, "whole_indices": self.whole_indices, "replicas": self.replicas,
            "summary": self.summary(), "nodes": self.sorted().into_iter().map(node).collect::<Vec<_>>()
        })
    }

    pub fn print(&self) {
        if self.is_empty() {
            return;
        }
        println!("\n{}", self.summary());
        let nodes = self.sorted();
        if nodes.is_empty() {
            return;
        }
        println!("  {:>8} {:>8} {:>8}  NODE", "SHARDS", "ANSWERED", "FAILED");
        for (name, [shards, failed]) in nodes.iter().take(NODES_SHOWN) {
            println!("  {shards:>8} {:>8} {failed:>8}  {name}", shards - failed);
        }
        if let Some(rest) = nodes.get(NODES_SHOWN..).filter(|rest| !rest.is_empty()) {
            let failed: usize = rest.iter().map(|(_, [_, failed])| failed).sum();
            println!("  ... and {} more nodes, with {failed} failed shards", rest.len());
        }
        if self.replicas {
            println!("  A shard with replicas counts on each node that has a copy.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::fake;

    fn on(nodes: &[&[&str]]) -> Copies {
        nodes.iter().map(|names| names.iter().map(|name| name.to_string()).collect()).enumerate().collect()
    }

    fn shards(indices: &[(&[&[&str]], &[usize])]) -> Shards {
        let mut shards = Shards::default();
        for (nodes, failed) in indices {
            let failed = failed.iter().copied().collect();
            shards.add(nodes.len(), &on(nodes), &on(nodes), &failed);
        }
        shards
    }

    #[test]
    fn the_summary_names_the_node_that_stands_out() {
        for (nodes, failed, expected) in [
            (&[&["a"][..], &["b"]][..], &[][..], "All 2 shards answered."),
            (&[&["a"], &["b"]], &[1], "1 of 2 shards timed out or failed. It was on b."),
            (&[&["a"], &["a"], &["b"]], &[0, 1], "2 of 3 shards timed out or failed. All of them were on a."),
            (&[&["a"], &["a"], &["b"]], &[0, 1, 2], "3 of 3 shards timed out or failed. 2 of them were on a."),
            (
                &[&["a"], &["b"], &["c"]],
                &[0, 1, 2],
                "3 of 3 shards timed out or failed. They were spread over 3 nodes.",
            ),
            // Nobody knows which copy was asked
            (&[&["a", "b"], &["c"]], &[0], "1 of 2 shards timed out or failed. It had a copy on a and b."),
        ] {
            assert_eq!(shards(&[(nodes, failed)]).summary(), expected);
        }
    }

    #[test]
    fn large_numbers_have_commas() {
        assert_eq!([0, 999, 1_000, 1_234_567].map(show), ["0", "999", "1,000", "1,234,567"]);
    }

    #[test]
    fn a_shard_on_no_node_was_on_one_before() {
        let mut shards = shards(&[(&[&["b"]], &[0])]);
        shards.add(2, &on(&[&["a"], &[]]), &on(&[&["a"], &["gone"]]), &BTreeSet::from([1]));
        assert_eq!(
            shards.summary(),
            "2 of 3 shards timed out or failed. They were spread over 2 nodes. 1 is on no node now."
        );
        let record = shards.record();
        assert_eq!((&record["answered"], &record["failed"], &record["unassigned"]), (&json!(1), &json!(2), &json!(1)));
        assert_eq!(record["nodes"][1], json!({ "node": "gone", "shards": 1, "failed": 1 }));
    }

    #[test]
    fn an_index_that_failed_as_a_whole_blames_no_node() {
        let mut shards = Shards::default();
        assert_eq!(shards.record(), Value::Null);
        shards.add(2, &Copies::new(), &Copies::new(), &BTreeSet::new());
        shards.add_whole(&on(&[&["a"], &["a"]]), &Copies::new());
        assert_eq!(shards.summary(), "2 shards answered. 1 index failed as a whole, so its shards are not counted.");
        // The second shard is why
        shards.add_whole(&on(&[&["a"], &[]]), &Copies::new());
        assert_eq!(
            shards.summary(),
            "1 of 3 shards timed out or failed. 1 is on no node now. \
             2 indices failed as a whole, so their other shards are not counted."
        );
        assert_eq!(shards.record()["nodes"], json!([]));
    }

    #[tokio::test]
    async fn shards_without_a_copy_are_noticed() {
        let elastic = fake(|path, _| {
            assert!(path.contains("ignore_unavailable=true"));
            // "closed" is left out of the reply
            let copy = json!({ "index": "red", "shard": 1, "node": "n1", "primary": true });
            let nodes = json!({ "n1": { "name": "hot-1" } });
            (200, json!({ "nodes": nodes, "indices": { "red": {} }, "shards": [[], [copy]] }))
        })
        .await;
        let indices = BTreeMap::from([("red".to_string(), 2), ("closed".to_string(), 1)]);
        let found = look_up(&elastic, &indices).await;
        assert_eq!(found, BTreeMap::from([("red".to_string(), on(&[&[], &["hot-1"]]))]));
    }
}
