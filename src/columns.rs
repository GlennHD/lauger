//! Filters and sorting for the columns of the list of searches. They work on all searches,
//! through the index of `src/history.rs`, whatever the page has loaded.
//!
//! What a search found is only for whoever can read its data. So a filter or an order that
//! depends on it needs `Seen`, and counts everything else as "hidden": being in the list
//! would already say that something matched.

use crate::api::{Reply, Server, bad, blocking, broken, owner_name, page_size};
use crate::auth::Analyst;
use crate::history::{self, Before, Listing, Live, Sources};
use crate::store::Store;
use crate::time::start_of;
use anyhow::Result;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Query, State as Shared};
use axum::routing::get;
use axum::{Json, Router};
use jiff::civil::Date;
use rusqlite::types::Value as Sql;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/searches/ids", get(ids)).route("/api/searches/analysts", get(analysts)).with_state(server)
}

/// "left_out" is a partial search that only misses tiers its analyst left out by choice
const STATES: [&str; 9] =
    ["planning", "ready", "waiting", "searching", "stopped", "partial", "left_out", "complete", "failed"];
/// In "incomplete", nothing matched so far, but not everything was searched: only what the
/// analyst left out by choice ("left-out"), or more ("partial"). In "none", nothing was searched yet.
const RESULTS: [&str; 7] = ["match", "no-match", "incomplete", "left-out", "partial", "hidden", "none"];
const TIERS: [&str; 4] = ["hot", "warm", "cold", "frozen"];

/// What `GET /api/searches` can be asked for. Lists are separated by commas.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    /// Only searches with this in one of their IOCs or comments
    ioc: Option<String>,
    /// The same, or in their name, data, analyst, state or filters
    find: Option<String>,
    /// Only the analyst's own
    #[serde(default)]
    mine: bool,
    name: Option<String>,
    /// In the names of their data or templates
    data: Option<String>,
    /// The id of one from `GET /api/searches/analysts`, or "me"
    analyst: Option<String>,
    state: Option<String>,
    result: Option<String>,
    tier: Option<String>,
    /// Days, both included, in which the search was made
    made_from: Option<Date>,
    made_to: Option<Date>,
    /// Days, both included, of which it covers at least a part
    data_from: Option<Date>,
    data_to: Option<Date>,
    /// A column, with "-" in front to begin with the largest
    sort: Option<String>,
    pub before: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Column {
    Created,
    Name,
    Analyst,
    From,
    Iocs,
    Matched,
    State,
}

#[derive(Debug, Clone, Copy)]
pub struct Order {
    column: Column,
    down: bool,
}

impl Default for Order {
    fn default() -> Self {
        Self { column: Column::Created, down: true }
    }
}

/// The filters of the columns. Empty lists allow everything.
#[derive(Debug, Default)]
pub struct Columns {
    name: String,
    data: String,
    states: Vec<String>,
    results: Vec<String>,
    tiers: Vec<String>,
    /// From the start of a day until before the start of another, in milliseconds
    made: (Option<i64>, Option<i64>),
    covers: (Option<i64>, Option<i64>),
    order: Order,
}

/// Where a page ends: its last search, and what that has in the column of the order
#[derive(Debug, Clone)]
pub struct PageEnd {
    at: Before,
    key: Value,
}

/// What the analyst can see of the results of searches
#[derive(Debug, Default)]
pub struct Seen {
    /// Owner and data of those they can read, as `SOURCE` in SQL
    readable: Vec<String>,
    /// What running searches found so far, which the index doesn't know
    live: BTreeMap<String, Value>,
}

// Parts of the SQL in `history::list`. There, `s` is a search in the index, `n` its name, and
// `r` what is newer than the index.
const SOURCE: &str = "coalesce(s.owner, '') || '|' || coalesce(s.sources, '')";
const STATE: &str = "coalesce(r.state, s.state)";

fn shown_state() -> String {
    format!("iif({STATE} = 'partial' AND nullif(s.left_out, 'null') IS NOT NULL, 'left_out', {STATE})")
}

/// As the page says it, where a search that only misses what was left out by choice is completed
pub fn state_in_words() -> String {
    format!("CASE {0} WHEN 'left_out' THEN 'completed' WHEN 'complete' THEN 'completed' ELSE {0} END", shown_state())
}

fn choices(text: Option<String>, known: &[&str], name: &str) -> Reply<Vec<String>> {
    let text = text.unwrap_or_default();
    let chosen: Vec<String> = text.split(',').filter(|one| !one.is_empty()).map(String::from).collect();
    match chosen.iter().find(|one| !known.contains(&one.as_str())) {
        Some(wrong) => Err(bad(format!("{wrong:?} is not a {name}: use {}", known.join(", ")))),
        None => Ok(chosen),
    }
}

fn days(from: Option<Date>, to: Option<Date>) -> (Option<i64>, Option<i64>) {
    let day_after = |day: Date| start_of(day).saturating_add(24 * 60 * 60 * 1000);
    (from.map(start_of), to.map(day_after))
}

impl Asked {
    /// For the home page: the newest ones, of everyone or of the analyst
    pub fn newest(mine: bool, limit: usize) -> Self {
        Self { mine, limit: Some(limit), ..Default::default() }
    }

    /// For the home page: the newest ones made since that day in which the analyst can see a match
    pub fn matched(since: Date, limit: usize) -> Self {
        Self { result: Some("match".into()), made_from: Some(since), limit: Some(limit), ..Default::default() }
    }

    /// Call `Server::look` with it before listing.
    pub fn listing(self, server: &Server, analyst: &Analyst) -> Reply<Listing> {
        let mut owners = self.mine.then(|| analyst.names());
        if let Some(id) = &self.analyst {
            let theirs = if id == "me" { analyst.names() } else { names_of(server, id)? };
            owners = Some(match owners {
                Some(own) => own.into_iter().filter(|name| theirs.contains(name)).collect(),
                None => theirs,
            });
        }
        let wrong = || bad("\"before\" must be the \"next\" of another page");
        Ok(Listing {
            ioc: self.ioc,
            find: self.find,
            owners,
            ids: None,
            columns: Columns {
                name: self.name.unwrap_or_default().trim().to_lowercase(),
                data: self.data.unwrap_or_default().trim().to_lowercase(),
                states: choices(self.state, &STATES, "state")?,
                results: choices(self.result, &RESULTS, "result")?,
                tiers: choices(self.tier, &TIERS, "tier")?,
                made: days(self.made_from, self.made_to),
                covers: days(self.data_from, self.data_to),
                order: self.sort.as_deref().map(Order::parse).transpose()?.unwrap_or_default(),
            },
            seen: Seen::default(),
            before: self.before.map(|text| PageEnd::parse(&text).ok_or_else(wrong)).transpose()?,
            limit: page_size(self.limit)?,
        })
    }
}

impl Order {
    fn parse(text: &str) -> Reply<Self> {
        let (down, name) = text.strip_prefix('-').map_or((false, text), |name| (true, name));
        let column = match name {
            "created" => Column::Created,
            "name" => Column::Name,
            "analyst" => Column::Analyst,
            "from" => Column::From,
            "iocs" => Column::Iocs,
            "matched" => Column::Matched,
            "state" => Column::State,
            _ => return Err(bad("\"sort\" must be created, name, analyst, from, iocs, matched or state")),
        };
        Ok(Self { column, down })
    }

    /// The usual order needs no more than the place of a search, and has an index.
    fn is_usual(self) -> bool {
        self.column == Column::Created && self.down
    }
}

impl PageEnd {
    /// The reverse of `Columns::next`
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.splitn(3, '.');
        let at = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
        let key = parts.next().map(serde_json::from_str).transpose().ok()?.unwrap_or_default();
        Some(Self { at, key })
    }
}

/// Which searches to list, in SQL
#[derive(Default)]
pub struct Conditions {
    pub tables: String,
    pub sql: String,
    pub values: Vec<Sql>,
}

impl Conditions {
    /// Add a value, and get its name in SQL.
    pub fn value(&mut self, value: impl Into<Sql>) -> String {
        self.values.push(value.into());
        format!("?{}", self.values.len())
    }

    pub fn and(&mut self, condition: &str) {
        self.sql += &format!(" AND {condition}");
    }

    /// One of these words
    fn any_of(&mut self, what: &str, words: &[String]) {
        if !words.is_empty() {
            let words = self.value(json!(words).to_string());
            self.and(&format!("{what} IN (SELECT value FROM json_each({words}))"));
        }
    }
}

impl Columns {
    /// Whether it depends on what searches found, so that `Seen` is needed
    fn needs_results(&self) -> bool {
        !self.results.is_empty() || self.order.column == Column::Matched
    }

    /// Add what these columns ask for. Gives what to sort by, and the order in SQL.
    pub fn add_to(&self, all: &mut Conditions, live: &Live, seen: &Seen, before: Option<&PageEnd>) -> (String, String) {
        let live: BTreeMap<&String, Value> = live
            .iter()
            .map(|(id, state)| {
                let found = seen.live.get(id).unwrap_or(&Value::Null);
                let record = json!({
                    "state": state.name(), "coverage": found["coverage"], "matches": found["matches"],
                    "can_read": found["can_read"] == json!(true)
                });
                (id, record)
            })
            .collect();
        let live = all.value(json!(live).to_string());
        all.tables = format!(
            "past_search s LEFT JOIN search_name n ON n.search = s.id
              LEFT JOIN (SELECT key AS id, value ->> 'state' AS state, value ->> 'coverage' AS coverage,
               value ->> 'matches' AS matches, value ->> 'can_read' AS can_read FROM json_each({live})) r ON r.id = s.id"
        );
        if !self.name.is_empty() {
            let name = all.value(self.name.clone());
            all.and(&format!("instr(lower(n.name), {name})"));
        }
        if !self.data.is_empty() {
            let data = all.value(self.data.clone());
            all.and(&format!(
                "(instr(lower(s.target), {data}) OR EXISTS (SELECT 1 FROM template_use u
                  JOIN template_version v ON v.template = u.template AND v.version = u.version
                  WHERE u.search = s.id AND instr(lower(v.name), {data})))"
            ));
        }
        all.any_of(&shown_state(), &self.states);
        if !self.tiers.is_empty() {
            // An index can be on several, such as "hot+warm"
            let tiers = all.value(json!(self.tiers).to_string());
            all.and(&format!(
                "EXISTS (SELECT 1 FROM json_each({tiers}) t WHERE EXISTS (SELECT 1 FROM json_each(s.work, '$.tiers') w
                  WHERE instr('+' || (w.value ->> 'tier') || '+', '+' || t.value || '+'))
                 OR EXISTS (SELECT 1 FROM json_each(s.work, '$.reused') w
                  WHERE instr('+' || (w.value ->> 'tier') || '+', '+' || t.value || '+')))"
            ));
        }
        // A search whose file has another name has no time
        for (column, compare, moment) in [
            ("nullif(s.created, 0)", ">=", self.made.0),
            ("nullif(s.created, 0)", "<", self.made.1),
            ("s.end", ">=", self.covers.0),
            ("s.start", "<", self.covers.1),
        ] {
            if let Some(moment) = moment {
                let moment = all.value(moment);
                all.and(&format!("{column} {compare} {moment}"));
            }
        }
        let mut result = String::new();
        if self.needs_results() {
            let readable = all.value(json!(seen.readable).to_string());
            let newest = |name: &str| format!("iif(r.id IS NULL, s.{name}, r.{name})");
            let (coverage, matches) = (newest("coverage"), newest("matches"));
            result = format!(
                "CASE WHEN {coverage} IS NULL THEN 'none'
                  WHEN NOT iif(r.id IS NULL, {SOURCE} IN (SELECT value FROM json_each({readable})), r.can_read) THEN 'hidden'
                  WHEN {matches} > 0 THEN 'match' WHEN {coverage} = 'complete' THEN 'no-match'
                  WHEN {} = 'left_out' THEN 'left-out' ELSE 'partial' END",
                shown_state()
            );
            let mut wanted = self.results.clone();
            if wanted.iter().any(|one| one == "incomplete") {
                wanted.extend(["left-out".into(), "partial".into()]);
            }
            all.any_of(&result, &wanted);
        }

        let Order { column, down } = self.order;
        let key = match column {
            Column::Created => "s.created".into(),
            Column::Name => "lower(n.name)".into(),
            Column::Analyst => "lower(substr(s.owner, instr(s.owner, '/') + 1))".into(),
            Column::From => "s.start".into(),
            Column::Iocs => "s.ioc_count".into(),
            Column::State => state_in_words(),
            Column::Matched => format!(
                "CASE {result} WHEN 'match' THEN iif(r.id IS NULL, s.matches, r.matches)
                  WHEN 'hidden' THEN NULL WHEN 'none' THEN NULL ELSE 0 END"
            ),
        };
        if let Some(PageEnd { at, key: last }) = before {
            let (created, number) = (all.value(at.0), all.value(at.1));
            let older = format!("(s.created, s.number) < ({created}, {number})");
            let last = match last {
                Value::Number(number) => number.as_i64().map(Sql::from),
                Value::String(text) => Some(Sql::from(text.clone())),
                _ => None,
            };
            if self.order.is_usual() {
                all.and(&older);
            } else if let Some(last) = last {
                let (last, compare) = (all.value(last), if down { "<" } else { ">" });
                all.and(&format!("(({key}) IS NULL OR ({key}) {compare} {last} OR (({key}) = {last} AND {older}))"));
            } else {
                all.and(&format!("(({key}) IS NULL AND {older})"));
            }
        }
        let order = if self.order.is_usual() {
            "s.created DESC, s.number DESC".into()
        } else {
            // What has nothing in this column comes last, whichever way it goes
            format!("sort_key IS NULL, sort_key {}, s.created DESC, s.number DESC", if down { "DESC" } else { "ASC" })
        };
        (key, order)
    }

    /// The `next` of a page that ends with this search
    pub fn next(&self, (created, number): Before, key: Value) -> String {
        if self.order.is_usual() { format!("{created}.{number}") } else { format!("{created}.{number}.{key}") }
    }
}

impl Server {
    /// Find out what the analyst can read, if the listing depends on it.
    pub async fn look(self: &Arc<Self>, listing: &mut Listing, live: &Live, analyst: &Arc<Analyst>) -> Reply<()> {
        if !listing.columns.needs_results() {
            return Ok(());
        }
        let this = self.clone();
        let (pairs, sources) = blocking(move || {
            this.read_unread()?;
            sources_of_all(&this.store)
        })
        .await?;
        self.learn_live(sources.names(), analyst).await;
        let can_read = |(owner, number): &&(Option<String>, Option<i64>)| sources.can_read(analyst, owner, *number);
        let readable = pairs.iter().filter(can_read).map(|(owner, number)| {
            format!("{}|{}", owner.as_deref().unwrap_or_default(), number.map(|n| n.to_string()).unwrap_or_default())
        });
        listing.seen.readable = readable.collect();
        let searches = self.searches();
        let running = live.keys().filter_map(|id| Some((id.clone(), searches.get(id)?.summary(id, analyst))));
        listing.seen.live = running.collect();
        Ok(())
    }
}

type Pair = (Option<String>, Option<i64>);

/// Every owner with every list of data they searched
fn sources_of_all(store: &Store) -> Result<(Vec<Pair>, Sources)> {
    store.read(|db| {
        let mut find = db.prepare_cached("SELECT DISTINCT owner, sources FROM past_search")?;
        let pairs = find.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let pairs = pairs.collect::<rusqlite::Result<Vec<Pair>>>()?;
        let sources = Sources::read(db, pairs.iter().filter_map(|(_, number)| *number))?;
        Ok((pairs, sources))
    })
}

/// Everyone who made a search, by the names they have now
fn people(server: &Server) -> Result<BTreeMap<String, Vec<String>>> {
    let mut people: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for owner in history::owners(&server.store)? {
        people.entry(server.links.now(&owner)).or_default().push(owner);
    }
    Ok(people)
}

fn names_of(server: &Server, id: &str) -> Reply<Vec<Option<String>>> {
    let names = people(server).map_err(broken)?.remove(id).unwrap_or_default();
    Ok(names.into_iter().map(Some).collect())
}

/// Whose searches there are, to choose from
async fn analysts(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
) -> Reply<Json<Value>> {
    let people = blocking(move || people(&server)).await?;
    let all =
        people.keys().map(|id| json!({ "id": id, "name": owner_name(id), "you": analyst.owns(&Some(id.clone())) }));
    Ok(Json(json!({ "analysts": all.collect::<Vec<_>>() })))
}

/// The caller's own searches that fit, on all pages, to select them at once. Running ones are
/// left out, because nothing can be done with several of those.
async fn ids(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    asked: Result<Query<Asked>, QueryRejection>,
) -> Reply<Json<Value>> {
    let mut listing = asked?.0.listing(&server, &analyst)?;
    let live = server.live();
    server.look(&mut listing, &live, &analyst).await?;
    let all = blocking(move || {
        server.read_unread()?;
        let all = history::ids(&server.store, &listing, &live)?;
        let count = all.len();
        let is_running = |id: &String| live.get(id).is_some_and(|state| state.is_active());
        let own = all.into_iter().filter(|(id, owner)| analyst.owns(owner) && !is_running(id));
        Ok(json!({ "ids": own.map(|(id, _)| id).collect::<Vec<_>>(), "count": count }))
    });
    Ok(Json(all.await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::State;
    use crate::api::tests::{Test, elastic_with_users};
    use crate::history::tests::{Folder, analyst, file};
    use crate::history::{Status, list};
    use crate::names;
    use std::cmp::Ordering;

    type Key<'a> = &'a dyn Fn(&Value) -> Option<Value>;

    /// Every filter and order must choose the same as a look at each search by itself.
    #[test]
    fn columns_fit_a_scan_of_the_list() {
        let folder = Folder::new("columns");
        let mut live = Live::new();
        for n in 0..29_u64 {
            let id = format!("202601{:02}T000000{:03}Z", n / 4 + 1, n);
            let iocs: Vec<String> = (0..n % 4 + 1).map(|i| format!("198.51.100.{i}")).collect();
            let owner = [Some("native1/bob"), Some("native1/Ann"), None][n as usize % 3];
            let status = [Status::Searched, Status::Missed, Status::Searched][n as usize / 2 % 3];
            let matched: Vec<&str> = iocs.iter().map(String::as_str).take((n % 5) as usize).collect();
            let mut text = file(&iocs.join("\n"), owner, &[(["logs-a", "logs-b"][n as usize % 2], status)], &matched);
            if n % 2 == 0 && text.contains("\"reason\"") {
                text = text.replace("\"progress\":", "\"left_out\":[\"frozen\"],\"progress\":");
            }
            if n % 7 == 5 {
                // Stopped before anything was searched
                text.truncate(text.find('\n').unwrap() + 1);
            }
            folder.write(&id, &text);
            if n % 4 != 1 {
                let name = ["Beacons", "phishing", "Årsrapport.1"][n as usize % 3];
                folder.store.write(|db| names::save(db, &id, Some(name))).unwrap();
            }
            if n % 9 == 8 {
                live.insert(id, State::Searching);
            }
        }
        folder.catch_up();
        let (pairs, _) = sources_of_all(&folder.store).unwrap();
        let of_bob = pairs.iter().filter(|(owner, _)| owner.as_deref() != Some("native1/Ann"));
        let readable: Vec<String> = of_bob
            .map(|(owner, number)| {
                format!("{}|{}", owner.as_deref().unwrap_or(""), number.map(|n| n.to_string()).unwrap_or_default())
            })
            .collect();
        let found = json!({ "coverage": "partial", "matches": 2, "can_read": true });
        let seen =
            || Seen { readable: readable.clone(), live: live.keys().map(|id| (id.clone(), found.clone())).collect() };
        let ask = |columns: &dyn Fn() -> Columns, limit: usize| -> Vec<Value> {
            let (mut all, mut before) = (Vec::new(), None);
            loop {
                let listing = Listing { columns: columns(), seen: seen(), before, limit, ..Default::default() };
                let page = list(&folder.store, &listing, &live, &analyst()).unwrap();
                all.extend(page.lines.into_iter().map(|line| {
                    let mut record = line.record;
                    if live.contains_key(&line.id) {
                        record["state"] = json!("searching");
                        record["coverage"] = json!("partial");
                        record["matches"] = json!(2);
                    } else if record["owner"] == "Ann" {
                        record["matches"] = Value::Null;
                    }
                    record
                }));
                match page.next {
                    Some(next) => before = Some(PageEnd::parse(&next).unwrap()),
                    None => return all,
                }
            }
        };
        let ids = |all: &[Value]| all.iter().map(|one| one["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let by_choice = |one: &Value| one["state"] == "partial" && !one["left_out"].is_null();
        let result = |one: &Value| match (&one["coverage"], one["matches"].as_i64()) {
            (Value::Null, _) => "none",
            (_, None) => "hidden",
            (_, Some(1..)) => "match",
            (coverage, _) if coverage == "complete" => "no-match",
            _ if by_choice(one) => "left-out",
            _ => "partial",
        };
        let everything = ask(&Columns::default, 200);
        assert_eq!(everything.len(), 29);

        let text = |text: &Value| text.as_str().map(|text| json!(text.to_ascii_lowercase()));
        let keys: [(Column, Key); 7] = [
            (Column::Created, &|one| text(&one["created"])),
            (Column::Name, &|one| text(&one["name"])),
            (Column::Analyst, &|one| text(&one["owner"])),
            (Column::From, &|one| text(&one["from"])),
            (Column::Iocs, &|one| Some(one["ioc_count"].clone())),
            (Column::Matched, &|one| (result(one) != "none").then(|| one["matches"].clone()).filter(|n| !n.is_null())),
            (Column::State, &|one| {
                let completed = by_choice(one) || one["state"] == "complete";
                if completed { Some(json!("completed")) } else { text(&one["state"]) }
            }),
        ];
        let compare = |a: &Value, b: &Value| match (a.as_i64(), b.as_i64()) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => a.as_str().cmp(&b.as_str()),
        };
        for (column, key) in keys {
            for down in [false, true] {
                let mut expected = everything.clone();
                // Stable, so what is equal stays newest first
                expected.sort_by(|a, b| match (key(a), key(b)) {
                    (Some(a), Some(b)) if down => compare(&b, &a),
                    (Some(a), Some(b)) => compare(&a, &b),
                    (a, b) => {
                        if a.is_some() == b.is_some() {
                            Ordering::Equal
                        } else {
                            b.is_some().cmp(&a.is_some())
                        }
                    }
                });
                let sorted = || Columns { order: Order { column, down }, ..Default::default() };
                for limit in [3, 200] {
                    assert_eq!(ids(&ask(&sorted, limit)), ids(&expected), "{column:?}, down: {down}, by {limit}");
                }
            }
        }

        let fits = |columns: &dyn Fn() -> Columns, expected: &dyn Fn(&Value) -> bool| {
            let expected: Vec<Value> = everything.iter().filter(|one| expected(one)).cloned().collect();
            assert!(!expected.is_empty() && expected.len() < everything.len(), "{:?} tries nothing", columns());
            assert_eq!(ids(&ask(columns, 4)), ids(&expected), "{:?}", columns());
        };
        for wanted in RESULTS {
            fits(&|| Columns { results: vec![wanted.into()], ..Default::default() }, &|one| {
                result(one) == wanted || wanted == "incomplete" && ["left-out", "partial"].contains(&result(one))
            });
        }
        let state = |one: &Value| if by_choice(one) { json!("left_out") } else { one["state"].clone() };
        for wanted in ["searching", "stopped", "partial", "left_out", "complete"] {
            fits(&|| Columns { states: vec![wanted.into()], ..Default::default() }, &|one| state(one) == wanted);
        }
        fits(&|| Columns { name: "beac".into(), ..Default::default() }, &|one| one["name"] == "Beacons");
        let day = |day: i8| Some(jiff::civil::date(2026, 1, day));
        fits(&|| Columns { made: days(day(3), day(4)), ..Default::default() }, &|one| {
            ("2026-01-03".."2026-01-05").contains(&one["created"].as_str().unwrap())
        });
    }

    #[tokio::test]
    async fn being_listed_never_tells_what_was_found() {
        let test = Test::with_sign_in("columns", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        let search = ann.begin().await; // of data that bob can't read all of
        let done = ann.wait(&search, "complete").await;
        assert_eq!(done["matches"], 1);
        let count = async |who: &Test, query: &str| {
            who.get(&format!("searches?{query}")).await["searches"].as_array().unwrap().len()
        };
        for (query, for_ann, for_bob) in [
            ("result=match", 1, 0),
            ("result=hidden", 0, 1),
            ("result=no-match,incomplete,none", 0, 0),
            ("result=match,hidden", 1, 1),
            ("sort=-matched", 1, 1),
            ("analyst=me", 1, 0),
            ("analyst=native1/ann&state=complete&tier=frozen", 1, 1),
            ("analyst=native1/ann&mine=true", 1, 0),
            ("tier=warm", 0, 0),
            ("state=partial,left_out", 0, 0),
            ("data=LOG&data_from=2020-01-01", 1, 1),
            ("made_from=2020-01-01&made_to=2020-01-31", 0, 0),
        ] {
            assert_eq!((count(&ann, query).await, count(&bob, query).await), (for_ann, for_bob), "{query}");
        }
        // Nor does the order: what is hidden has no place in it
        let next = bob.get("searches?sort=-matched&limit=1").await["next"].clone();
        assert_eq!(next, Value::Null);
        ann.create().await;
        let next = bob.get("searches?sort=matched&limit=1").await["next"].clone();
        assert!(next.as_str().unwrap().ends_with(".null"), "{next}");

        let id = search.strip_prefix("searches/").unwrap();
        let picked = ann.get("searches/ids?state=complete").await;
        assert_eq!(picked, json!({ "ids": [id], "count": 1 }));
        assert_eq!(bob.get("searches/ids?state=complete").await, json!({ "ids": [], "count": 1 }));
        let analysts = bob.get("searches/analysts").await;
        assert_eq!(analysts["analysts"], json!([{ "id": "native1/ann", "name": "ann", "you": false }]));
        for wrong in ["state=done", "result=no", "tier=ice", "sort=size", "made_from=yesterday", "before=1", "nam=x"] {
            assert_eq!(ann.status(&format!("searches?{wrong}")).await, 400, "{wrong}");
        }
    }
}
