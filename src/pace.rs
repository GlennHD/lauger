//! When a running search will probably end, from how long its latest indices took.
//!
//! Each tier has a pace of its own, because frozen data can take a hundred times longer.
//! So a tier says nothing until a few of its indices are done. It is only a hint for
//! people, and changes no result.

use crate::time::Time;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

/// How many of the latest indices count, so that it follows a cluster that gets busy
const LATEST: usize = 20;
/// Fewer say too little
const FEWEST: usize = 3;

#[derive(Default)]
pub struct Pace(BTreeMap<String, Tier>);

#[derive(Default)]
struct Tier {
    /// Indices and their events that are left to search
    indices: usize,
    events: u64,
    /// The events of the latest indices, and how long each took
    latest: VecDeque<(u64, Duration)>,
}

impl Pace {
    pub fn plan(&mut self, tier: &str, events: u64) {
        let tier = self.0.entry(tier.into()).or_default();
        tier.indices += 1;
        tier.events += events;
    }

    pub fn searched(&mut self, tier: &str, events: u64, took: Duration) {
        let tier = self.0.entry(tier.into()).or_default();
        tier.indices = tier.indices.saturating_sub(1);
        tier.events = tier.events.saturating_sub(events);
        tier.latest.push_back((events, took));
        if tier.latest.len() > LATEST {
            tier.latest.pop_front();
        }
    }

    /// How long until the tiers with a known pace are done, and which others are left.
    /// None if no pace is known.
    fn left(&self, parallel: usize) -> Option<(Duration, Vec<&str>)> {
        let left = self.0.iter().filter(|(_, tier)| tier.indices > 0);
        let (known, unknown): (Vec<_>, Vec<_>) = left.partition(|(_, tier)| tier.latest.len() >= FEWEST);
        let times = known.iter().map(|(_, tier)| {
            let events: u64 = tier.latest.iter().map(|(events, _)| events).sum();
            let took: Duration = tier.latest.iter().map(|(_, took)| took).sum();
            let at_once = parallel.min(tier.indices).max(1);
            took.as_secs_f64() * tier.events as f64 / events.max(1) as f64 / at_once as f64
        });
        let time = Duration::try_from_secs_f64(times.sum()).ok()?;
        (!known.is_empty()).then(|| (time, unknown.iter().map(|(name, _)| name.as_str()).collect()))
    }

    /// For the report. A time and not how long, because the report can be read much later.
    pub fn record(&self, parallel: usize) -> Option<Value> {
        let (left, without) = self.left(parallel)?;
        let ends = Time::from_millis(Time::now().millis().checked_add(left.as_millis().try_into().ok()?)?)?;
        Some(json!({ "time": ends.iso(), "without": without }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_tier_has_its_own_pace() {
        let secs = Duration::from_secs;
        let mut pace = Pace::default();
        (0..10).for_each(|_| pace.plan("hot", 100));
        (0..4).for_each(|_| pace.plan("frozen", 1000));
        pace.searched("hot", 100, secs(2));
        pace.searched("hot", 100, secs(2));
        assert_eq!(pace.left(1), None, "two say too little");
        pace.searched("hot", 100, secs(5));
        // 7 are left, and each takes 3 seconds
        assert_eq!(pace.left(1), Some((secs(21), vec!["frozen"])));
        assert_eq!(pace.left(3), Some((secs(7), vec!["frozen"])));
        (0..7).for_each(|_| pace.searched("hot", 100, secs(3)));
        assert_eq!(pace.left(3), None, "nothing is known about frozen yet");
        (0..3).for_each(|_| pace.searched("frozen", 1000, secs(60)));
        assert_eq!(pace.left(3), Some((secs(60), vec![])), "one index can't be searched faster");
        pace.searched("frozen", 1000, secs(60));
        assert_eq!(pace.left(3), None);
    }

    #[test]
    fn only_the_latest_count() {
        let mut pace = Pace::default();
        (0..100).for_each(|_| pace.plan("hot", 10));
        pace.searched("hot", 10, Duration::from_secs(36_000)); // it waited for the night
        (0..LATEST).for_each(|_| pace.searched("hot", 10, Duration::from_secs(1)));
        assert_eq!(pace.left(1), Some((Duration::from_secs(79), vec![])));
    }
}
