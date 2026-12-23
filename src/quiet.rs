//! Where the data itself has holes: times in the range without any event of a data stream.
//! It was perhaps never sent, or is already deleted. A search finds nothing there, and
//! "no match" says nothing about it.
//!
//! This only uses the first and last event of each index, which a plan knows anyway. So a hole
//! inside one index goes unnoticed.

use crate::combined::data_name;
use crate::journal::iso;
use crate::plan::{self, Plan};
use crate::time::Time;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Many logs are quiet at night, so less than this is no hole
const DAY: i64 = 24 * 60 * 60 * 1000;
/// Holes in a report, the longest first
const MOST: usize = 200;

#[derive(Debug, Clone, PartialEq)]
struct Hole {
    /// A data stream, or a standalone index with `*` for its number or date
    data: String,
    from: i64,
    /// Not included
    to: i64,
}

/// Data with holes, out of how much
#[derive(Debug, Clone, Default)]
pub struct Quiet {
    holes: Vec<Hole>,
    data: usize,
}

impl Quiet {
    pub fn find(plan: &Plan, start: Time, end: Time) -> Self {
        let mut times: BTreeMap<String, Vec<(i64, i64)>> = BTreeMap::new();
        for row in &plan.rows {
            times.entry(data_name(&row.name)).or_default().push((row.first.millis(), row.last.millis()));
        }
        for index in &plan.empty {
            times.entry(data_name(&index.name)).or_default();
        }
        // Nobody knows which times these have
        let unknown: BTreeSet<String> = plan.failed.iter().map(|index| data_name(&index.name)).collect();
        times.retain(|data, _| !unknown.contains(data));
        let mut found = Self { holes: Vec::new(), data: times.len() };
        for (data, mut times) in times {
            times.sort_unstable();
            let mut until = start.millis();
            for (first, last) in times.into_iter().chain([(end.millis() + 1, end.millis() + 1)]) {
                if first - until > DAY {
                    found.holes.push(Hole { data: data.clone(), from: until, to: first });
                }
                until = until.max(last);
            }
        }
        found.holes.sort_by_key(|hole| (hole.from - hole.to, hole.data.clone()));
        found
    }

    fn with_holes(&self) -> usize {
        self.holes.iter().map(|hole| &hole.data).collect::<BTreeSet<_>>().len()
    }

    pub fn record(&self) -> Value {
        let holes = self.holes.iter().take(MOST);
        let holes = holes.map(|hole| json!({ "data": hole.data, "from": iso(hole.from), "to": iso(hole.to) }));
        json!({
            "data": self.data, "with_holes": self.with_holes(), "holes": holes.collect::<Vec<_>>(), "count": self.holes.len()
        })
    }

    pub fn print(&self) {
        const SHOWN: usize = 10;
        if self.holes.is_empty() {
            return;
        }
        println!("\nNO EVENTS for more than a day in {} of {} sources of data:", self.with_holes(), self.data);
        for Hole { data, from, to } in self.holes.iter().take(SHOWN) {
            let show = |time: i64| Time::from_millis(time).map(plan::show).unwrap_or_default();
            println!("  {}  to  {}  {data}", show(*from), show(*to));
        }
        if self.holes.len() > SHOWN {
            println!("  ... and {} more", self.holes.len() - SHOWN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Empty, Failed, Row};

    fn row(name: &str, first: i64, last: i64) -> Row {
        let time = |day: i64| Time::from_millis(day * DAY).unwrap();
        Row {
            name: name.into(),
            requested: "hot".into(),
            actual: "hot".into(),
            first: time(first),
            last: time(last),
            events: 1,
            shards: 1,
            copies: Default::default(),
            bytes: Some(1),
            docs: None,
            version: None,
        }
    }

    fn holes(rows: Vec<Row>, failed: &[&str]) -> Vec<String> {
        let failed = failed.iter().map(|name| Failed {
            name: name.to_string(),
            reason: String::new(),
            timed_out: false,
            shards: None,
        });
        let plan = Plan { rows, failed: failed.collect(), ..Default::default() };
        let quiet = Quiet::find(&plan, Time::from_millis(0).unwrap(), Time::from_millis(100 * DAY - 1).unwrap());
        quiet.holes.iter().map(|hole| format!("{} {} {}", hole.data, hole.from / DAY, hole.to / DAY)).collect()
    }

    #[test]
    fn holes_are_found_at_both_ends_and_between_indices() {
        let stream = |n: u32, first, last| row(&format!(".ds-logs-web-2026.01.01-{n:06}"), first, last);
        assert_eq!(holes(vec![stream(1, 0, 40), stream(2, 41, 99)], &[]), [""; 0]);
        // ILM renamed one of them, and they are in no order
        let mut moved = stream(1, 0, 40);
        moved.name.insert_str(0, "partial-");
        assert_eq!(holes(vec![stream(2, 50, 99), moved.clone()], &[]), ["logs-web 40 50"]);
        assert_eq!(holes(vec![stream(2, 20, 70)], &[]), ["logs-web 70 100", "logs-web 0 20"]);
        // One that covers the hole of another
        assert_eq!(holes(vec![moved, stream(2, 50, 99), stream(3, 5, 60)], &[]), [""; 0]);
    }

    #[test]
    fn data_without_any_event_in_the_range_is_one_hole() {
        let empty = vec![Empty::new("web-000001"), Empty::new("vpn-000001")];
        let plan = Plan { rows: vec![row("web-000002", 0, 99)], empty, ..Default::default() };
        let quiet = Quiet::find(&plan, Time::from_millis(0).unwrap(), Time::from_millis(100 * DAY - 1).unwrap());
        assert_eq!(quiet.holes, [Hole { data: "vpn-*".into(), from: 0, to: 100 * DAY }]);
        let record = quiet.record();
        assert_eq!([&record["data"], &record["with_holes"], &record["count"]], [2, 1, 1]);
    }

    #[test]
    fn an_index_that_could_not_be_looked_up_can_fill_a_hole() {
        let rows = || vec![row("web-2026.01.01", 0, 10), row("web-2026.02.01", 30, 99), row("dns", 50, 99)];
        assert_eq!(holes(rows(), &[]), ["dns 0 50", "web-* 10 30"]);
        assert_eq!(holes(rows(), &["web-2026.01.20"]), ["dns 0 50"]);
    }
}
