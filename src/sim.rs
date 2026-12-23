//! A simulated Elasticsearch cluster, for testing at the size of a real one.
//!
//! It answers the same requests, knows every event it holds, and writes down
//! what each search really covered. Tests can then compare that with what
//! lauger claims.

use crate::Elastic;
use crate::fields::fits;
use crate::ioc::{self, Ioc, Kind};
use crate::queue::Queue;
use crate::remote;
use crate::search::source_name;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const HOUR: i64 = 3_600_000;
pub const DAY: i64 = 24 * HOUR;
/// Nodes in each tier
const NODES: usize = 3;

#[derive(Clone)]
pub struct Hit {
    pub time: i64,
    pub ioc: String,
    pub shard: usize,
    /// The field that holds the IOC, or None if they all do
    pub field: Option<&'static str>,
}

/// A field and a value to look for in it
type Term = (String, String);

impl Hit {
    fn matches(&self, terms: &BTreeSet<Term>) -> bool {
        terms.iter().any(|(field, value)| *value == self.ioc && self.field.is_none_or(|own| own == field))
    }
}

#[derive(Clone, PartialEq)]
pub enum Trouble {
    /// IOC searches over more time than this time out
    Slow(i64),
    /// IOC searches that touch this time always time out
    Stuck(i64, i64),
    /// This shard fails for this many more searches
    BadShard(usize, u32),
    /// No shard has a live copy
    Red,
    Closed,
}

#[derive(Clone)]
pub struct Index {
    pub original: String,
    pub tier: &'static str,
    pub first: i64,
    pub last: i64,
    pub events: u64,
    pub shards: usize,
    /// Names, and types where they are not the usual ones: "dst_ip:keyword"
    pub fields: Vec<&'static str>,
    pub hits: Vec<Hit>,
    pub trouble: Vec<Trouble>,
    /// Different for every index ever made
    id: usize,
    /// The shards that got an event after the index was filled
    pub writes: Vec<usize>,
    /// ILM copies it before mounting it, so its creation date is lost
    pub copied: bool,
}

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

impl Index {
    pub fn new(original: &str, tier: &'static str, first: i64, last: i64) -> Self {
        Self {
            original: original.into(),
            tier,
            first,
            last,
            events: 1_000_000_000,
            shards: 1,
            fields: vec!["source.ip", "destination.ip", "url.domain", "file.hash.sha256"],
            hits: Vec::new(),
            trouble: Vec::new(),
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            writes: Vec::new(),
            copied: false,
        }
    }

    fn settings(&self) -> Value {
        let mounted = ["cold", "frozen"].contains(&self.tier);
        let created = if mounted && self.copied { self.id + 1_000_000 } else { self.id };
        let mut settings = json!({
            "index.number_of_shards": self.shards.to_string(), "index.creation_date": created.to_string(),
            "index.uuid": if mounted { format!("{}-{}", self.tier, self.id) } else { self.id.to_string() }
        });
        if mounted {
            settings["index.store.snapshot.snapshot_uuid"] = json!(format!("snapshot-{}", self.id));
        }
        settings
    }

    fn stats(&self) -> Value {
        let shards: Map<String, Value> = (0..self.shards)
            .map(|shard| {
                let last = 1_000 + self.writes.iter().filter(|written| **written == shard).count();
                let numbers = json!({ "max_seq_no": last, "local_checkpoint": last, "global_checkpoint": last });
                (shard.to_string(), json!([{ "routing": { "primary": true }, "seq_no": numbers }]))
            })
            .collect();
        json!({
            "primaries": {
                "store": { "total_data_set_size_in_bytes": 50_u64 << 30 }, "docs": { "count": self.events }
            },
            "shards": shards
        })
    }

    /// ILM adds a prefix on the cold and frozen tiers.
    pub fn name(&self) -> String {
        let (cluster, original) = remote::split(&self.original);
        let added = match self.tier {
            "cold" => "restored-",
            "frozen" => "partial-",
            _ => "",
        };
        format!("{cluster}{added}{original}")
    }

    fn is_backing(&self) -> bool {
        remote::split(&self.original).1.starts_with(".ds-")
    }

    fn mapping(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        self.fields.iter().map(|field| {
            field.split_once(':').unwrap_or((field, if field.ends_with(".ip") { "ip" } else { "keyword" }))
        })
    }

    /// The fields that a search for this IOC has to look in
    pub fn fields_for(&self, ioc: &Ioc) -> Vec<&'static str> {
        let part = match ioc.group.kind {
            Kind::Ip | Kind::Cidr => "ip",
            Kind::Domain | Kind::Subdomains => "domain",
            Kind::Email => "email",
            Kind::Filename => "file.name",
            _ => "hash",
        };
        let wanted = |name: &str| match ioc.group.is_automatic() {
            true => name.contains(part),
            false => ioc.group.fields.iter().any(|field| field == name),
        };
        self.mapping().map(|(name, _)| name).filter(|name| wanted(name)).collect()
    }

    fn is(&self, trouble: Trouble) -> bool {
        self.trouble.contains(&trouble)
    }
}

/// Something ILM does partway through a test
pub enum Move {
    Tier(&'static str),
    Delete,
}

/// A stretch of time that a search really covered
pub struct Covered {
    search: usize,
    shard: Option<usize>,
    from: i64,
    to: i64,
    /// Shared, because many searches look for the same
    terms: Arc<BTreeSet<Term>>,
}

#[derive(Default)]
pub struct World {
    pub indices: Vec<Index>,
    /// Moves to make once this many requests have arrived
    pub moves: Vec<(usize, String, Move)>,
    /// Every so many requests, reply that the cluster is busy
    pub busy_every: usize,
    /// How often in a row each request has been told that
    pub refused: HashMap<u64, u32>,
    /// Real time taken by searches of frozen data
    pub frozen_delay: Duration,
    /// Bytes of filler in each event
    pub event_size: usize,
    /// The roles of whoever searches
    pub roles: Vec<&'static str>,
    /// Indices such as ".ds-logs-a-2026.07.01-000001" are in a data stream
    pub streams: bool,
    /// Makes the source of an event, for pictures of the page
    pub source: Option<fn(&Index, &Hit) -> Value>,
    /// Don't write down what was covered, to save memory
    pub forget: bool,
    pub requests: BTreeMap<&'static str, usize>,
    pub timeouts: usize,
    /// Bytes
    pub largest_reply: usize,
    pub longest_path: usize,
    /// Events whose timestamps had to be read, by tier
    pub events_read: BTreeMap<&'static str, u64>,
    /// Searches of frozen data for IOCs, by name
    pub frozen_searches: usize,
    /// The number of the search that is running, for tests with several
    pub search: usize,
    /// Ask `was_covered` about these searches only, as bits. 0 means all.
    pub only: usize,
    /// Everyone who has signed in, if they do. Their place here is the number of their searches.
    pub users: Vec<String>,
    pub terms: HashSet<Arc<BTreeSet<Term>>>,
    /// Refuse everything, as if the cluster were down
    pub down: bool,
    /// By original index name
    pub covered: HashMap<String, Vec<Covered>>,
    /// Where each index is, by every name that finds it
    pub names: HashMap<String, usize>,
}

pub type Sim = Arc<Mutex<World>>;

pub async fn start(world: World) -> (Sim, Elastic) {
    let sim = Arc::new(Mutex::new(world));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(handle).with_state(sim.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::new();
    (sim, Elastic::new(client, &url, "test".into(), Duration::from_millis(1), Queue::start(8, 4)))
}

type Answer = (u16, Value);

async fn handle(State(sim): State<Sim>, uri: Uri, headers: HeaderMap, body: Bytes) -> (StatusCode, String) {
    let (delay, (status, reply)) = {
        let mut world = sim.lock().unwrap();
        let auth = headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok()).unwrap_or_default();
        let user = world.user(auth);
        let frozen_before = world.frozen_searches;
        let answer = match &user {
            Some(user) if uri.path().starts_with("/_security/") => security(user, uri.path(), &body),
            _ if world.down => (503, Value::Null),
            _ => world.answer(uri.path(), uri.query().unwrap_or_default(), &body),
        };
        let delay = if world.frozen_searches > frozen_before { world.frozen_delay } else { Duration::ZERO };
        (delay, answer)
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let reply = reply.to_string();
    let mut world = sim.lock().unwrap();
    world.largest_reply = world.largest_reply.max(reply.len());
    (StatusCode::from_u16(status).unwrap(), reply)
}

/// Someone who signed in, or a script with an API key
struct User {
    name: String,
    is_key: bool,
}

/// What Elasticsearch says about a user. All of them can read everything, and "admin" is one.
fn security(User { name, is_key }: &User, path: &str, body: &[u8]) -> Answer {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let reply = match path {
        "/_security/_authenticate" if *is_key => json!({
            "username": name, "roles": [], "authentication_type": "api_key", "api_key": { "id": name, "name": name },
            "authentication_realm": { "name": "_es_api_key" }
        }),
        "/_security/_authenticate" => json!({
            "username": name, "roles": if name == "admin" { vec!["lauger_admin"] } else { vec!["analyst"] },
            "authentication_type": "realm", "authentication_realm": { "name": "native1" }
        }),
        "/_security/user/_has_privileges" => {
            let names = body["index"][0]["names"].as_array().unwrap().iter();
            let can: Map<String, Value> =
                names.map(|name| (name.as_str().unwrap().into(), json!({ "read": true }))).collect();
            json!({ "index": can })
        }
        _ => json!({ "indices": [] }),
    };
    (200, reply)
}

fn error(status: u16, kind: &str, reason: String) -> Answer {
    (status, json!({ "error": { "type": kind, "reason": reason }, "status": status }))
}

/// Elasticsearch leaves out another cluster that fails, and replies as if nothing was wrong.
fn without_errors(target: &str, (status, reply): Answer) -> Answer {
    if status == 200 || !remote::is_remote(target) {
        return (status, reply);
    }
    let failure = json!({ "status": "skipped", "failures": [{ "reason": reply["error"] }] });
    let clusters = json!({ "total": 1, "skipped": 1, "failed": 0, "details": { "east": failure } });
    let shards = json!({ "total": 0, "successful": 0, "failed": 0 });
    let hits = json!({ "total": { "value": 0 }, "hits": [] });
    (200, json!({ "timed_out": false, "_shards": shards, "_clusters": clusters, "hits": hits }))
}

impl World {
    pub fn total_requests(&self) -> usize {
        self.requests.values().sum()
    }

    /// Note whose request this is. None for tests without sign-in.
    fn user(&mut self, auth: &str) -> Option<User> {
        let (scheme, secret) = auth.split_once(' ')?;
        let text = String::from_utf8(BASE64_STANDARD.decode(secret).ok()?).ok()?;
        let name = text.split_once(':')?.0.to_string();
        self.search = self.users.iter().position(|user| *user == name).unwrap_or_else(|| {
            self.users.push(name.clone());
            self.users.len() - 1
        });
        Some(User { name, is_key: scheme == "ApiKey" })
    }

    pub fn delete(&mut self, original: &str) {
        self.indices.retain(|index| index.original != original);
        self.names.clear();
    }

    /// An event arrives, however old it is. What was searched before says nothing about it.
    pub fn arrive(&mut self, original: &str, hit: Hit) {
        let index = self.indices.iter_mut().find(|index| index.original == original).unwrap();
        index.writes.push(hit.shard);
        self.appear(original, hit);
    }

    /// An event that was already written can be found from now on.
    pub fn appear(&mut self, original: &str, hit: Hit) {
        let index = self.indices.iter_mut().find(|index| index.original == original).unwrap();
        index.events += 1;
        index.hits.push(hit);
        self.covered.remove(original);
    }

    fn answer(&mut self, path: &str, query: &str, body: &[u8]) -> Answer {
        let (target, api) = path[1..].split_once('/').unwrap_or(("", &path[1..]));
        if path == "/_security/_authenticate" {
            let realm = json!({ "name": "native1" });
            return (200, json!({ "username": "ann", "roles": self.roles, "authentication_realm": realm }));
        }
        if path == "/_security/user/_privileges" {
            return (200, json!({ "indices": [{ "names": ["*"], "privileges": ["read"] }] }));
        }
        let api =
            ["_settings", "_search_shards", "_stats", "_field_caps", "_msearch", "_search", "_resolve", "_mapping"]
                .into_iter()
                .find(|name| api.starts_with(name) || target == *name)
                .unwrap_or("other");
        *self.requests.entry(api).or_default() += 1;
        let clock = self.total_requests();
        self.longest_path = self.longest_path.max(path.len() + query.len());
        for (_, name, step) in self.moves.extract_if(.., |(at, _, _)| *at <= clock).collect::<Vec<_>>() {
            match step {
                Move::Tier(tier) => {
                    self.indices.iter_mut().filter(|index| index.original == name).for_each(|index| index.tier = tier);
                    self.names.clear();
                }
                Move::Delete => self.delete(&name),
            }
        }
        if self.names.is_empty() {
            for (i, index) in self.indices.iter().enumerate() {
                self.names.insert(index.name(), i);
                // The old name is an alias, except for the indices of data streams
                if !index.is_backing() {
                    self.names.insert(index.original.clone(), i);
                }
            }
        }
        if self.busy_every > 0 && clock.is_multiple_of(self.busy_every) {
            // The count is shared by requests that arrive in any order, so retries of
            // one can keep landing on it. Let it through before lauger gives up.
            let mut request = DefaultHasher::new();
            (path, query, body).hash(&mut request);
            let refused = self.refused.entry(request.finish()).or_default();
            if *refused < 3 {
                *refused += 1;
                return error(429, "es_rejected_execution_exception", "busy".into());
            }
            *refused = 0;
        }
        if api == "_msearch" {
            return self.msearch(body);
        }
        if let Some((_, target)) = path.split_once("/_resolve/index/").filter(|_| query.contains("closed")) {
            let closed: Vec<Value> = (self.resolve(target).unwrap_or_default().into_iter())
                .map(|i| &self.indices[i])
                .filter(|index| index.is(Trouble::Closed))
                .map(|index| json!({ "name": index.name(), "attributes": ["closed"] }))
                .collect();
            return (200, json!({ "indices": closed }));
        }
        if path.ends_with("/_resolve/cluster") {
            let names = self.indices.iter().map(|index| remote::split(&index.original).0.trim_end_matches(':'));
            let state = |name: &str| (name.to_string(), json!({ "connected": true, "version": { "number": "9.5.5" } }));
            return (200, names.filter(|name| !name.is_empty()).map(state).collect());
        }
        if api == "_resolve" {
            let streams: BTreeSet<String> = self.indices.iter().filter_map(|index| self.stream(index)).collect();
            let streams: Vec<Value> = streams.iter().map(|name| json!({ "name": name })).collect();
            let one = |index: &Index| match self.stream(index) {
                Some(stream) => json!({ "name": index.name(), "data_stream": stream }),
                None => json!({ "name": index.name() }),
            };
            let indices: Vec<Value> = self.indices.iter().map(one).collect();
            return (200, json!({ "indices": indices, "data_streams": streams }));
        }
        let found = match self.resolve(target) {
            Ok(found) => found,
            Err(answer) if api == "_search" => return without_errors(target, answer),
            Err(answer) => return answer,
        };
        let body: Value = serde_json::from_slice(body).unwrap_or_default();
        if remote::is_remote(target) && !["_field_caps", "_search"].contains(&api) {
            return error(400, "illegal_argument_exception", format!("{api} does not reach other clusters"));
        }
        match api {
            "_settings" => {
                let one = |&i: &usize| (self.indices[i].name(), json!({ "settings": self.indices[i].settings() }));
                (200, found.iter().map(one).collect())
            }
            "_search_shards" => self.search_shards(&found, query),
            "_stats" => {
                let red = found.iter().filter(|&&i| self.indices[i].is(Trouble::Red)).count();
                let indices: Map<String, Value> =
                    found.iter().map(|&i| (self.indices[i].name(), self.indices[i].stats())).collect();
                (200, json!({ "_shards": { "failed": red }, "indices": indices }))
            }
            "_mapping" => (200, json!({})),
            "_field_caps" => self.field_caps(&found, query, &body),
            "_search" => {
                let shard = query.split_once("_shards:").map(|(_, n)| n.parse().unwrap());
                without_errors(target, self.search(&found, shard, &body))
            }
            _ => error(400, "illegal_argument_exception", format!("not simulated: {path}")),
        }
    }

    fn stream(&self, index: &Index) -> Option<String> {
        (self.streams && index.is_backing()).then(|| source_name(&index.original))
    }

    fn resolve(&self, target: &str) -> Result<Vec<usize>, Answer> {
        let mut found = BTreeSet::new();
        for part in target.split(',') {
            let matching: Vec<usize> = match part.strip_suffix('*') {
                Some(start) => (0..self.indices.len())
                    .filter(|&i| {
                        let index = &self.indices[i];
                        index.original.starts_with(start)
                            || index.name().starts_with(start)
                            || self.stream(index).is_some_and(|stream| stream.starts_with(start))
                    })
                    .collect(),
                None => match self.names.get(part) {
                    Some(&i) => vec![i],
                    None => {
                        let inside = |&i: &usize| self.stream(&self.indices[i]).as_deref() == Some(part);
                        (0..self.indices.len()).filter(inside).collect()
                    }
                },
            };
            if matching.is_empty() && !part.ends_with('*') && remote::split(part).1.starts_with(".ds-") {
                // What an analyst sees who can only read the data stream
                return Err(error(403, "security_exception", format!("unauthorized on indices [{part}]")));
            }
            if matching.is_empty() && !part.ends_with('*') {
                return Err(error(404, "index_not_found_exception", format!("no such index [{part}]")));
            }
            found.extend(matching);
        }
        Ok(found.into_iter().collect())
    }

    fn search_shards(&self, found: &[usize], query: &str) -> Answer {
        let mut found = found.to_vec();
        if query.contains("ignore_unavailable=true") {
            found.retain(|&i| !self.indices[i].is(Trouble::Closed));
        }
        let node = |tier: &str, n: usize| format!("{tier}-{}", n % NODES + 1);
        let nodes: Value = ["hot", "warm", "cold", "frozen"]
            .iter()
            .flat_map(|tier| (0..NODES).map(move |n| (tier, node(tier, n))))
            .map(|(tier, name)| (format!("id-{name}"), json!({ "name": name, "roles": [format!("data_{tier}")] })))
            .collect();
        let names: Value = found.iter().map(|&i| (self.indices[i].name(), json!({}))).collect();
        let mut groups = Vec::new();
        for (i, index) in found.iter().map(|&i| (i, &self.indices[i])) {
            if index.is(Trouble::Closed) {
                return error(400, "index_closed_exception", format!("closed [{}]", index.name()));
            }
            for shard in 0..index.shards {
                groups.push(if index.is(Trouble::Red) {
                    json!([])
                } else {
                    let node = format!("id-{}", node(index.tier, i + shard));
                    json!([{ "primary": true, "index": index.name(), "shard": shard, "node": node }])
                });
            }
        }
        (200, json!({ "nodes": nodes, "indices": names, "shards": groups }))
    }

    fn field_caps(&self, found: &[usize], query: &str, body: &Value) -> Answer {
        let mut found = found.to_vec();
        if let Some(tier) = body["index_filter"]["term"]["_tier"].as_str() {
            found.retain(|&i| format!("data_{}", self.indices[i].tier) == tier);
        }
        // A pattern finds no closed indices
        if query == "filter_path=indices,failures" {
            found.retain(|&i| !self.indices[i].is(Trouble::Closed));
        }
        if found.is_empty() {
            return (200, json!({ "indices": [], "fields": {} }));
        }
        let wanted: Vec<&str> = body["fields"].as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect();
        let (dead, live): (Vec<&Index>, Vec<&Index>) = found
            .iter()
            .map(|&i| &self.indices[i])
            .partition(|index| index.is(Trouble::Red) || index.is(Trouble::Closed));
        if live.is_empty() && query != "filter_path=indices,failures" {
            return error(503, "no_shard_available_action_exception", "all shards failed".into());
        }
        let mut fields = Map::new();
        let mut with: BTreeMap<&str, BTreeMap<&str, Vec<String>>> = BTreeMap::new();
        let only_ips = query.contains("types=ip");
        let mut asked: HashMap<&str, bool> = HashMap::new();
        for index in &live {
            for (name, kind) in index.mapping() {
                if (!only_ips || kind == "ip")
                    && *asked.entry(name).or_insert_with(|| wanted.iter().any(|pattern| fits(pattern, name)))
                {
                    with.entry(name).or_default().entry(kind).or_default().push(index.name());
                }
            }
        }
        for (name, kinds) in with {
            let everywhere = kinds.len() == 1 && kinds.values().all(|names| names.len() == live.len());
            let types: Value = kinds
                .into_iter()
                .map(|(kind, names)| {
                    let mut cap = json!({ "type": kind, "searchable": true });
                    if !everywhere && query.contains("include_unmapped=true") {
                        cap["indices"] = json!(names);
                    }
                    (kind.to_string(), cap)
                })
                .collect();
            fields.insert(name.into(), types);
        }
        let names: Vec<String> = live.iter().map(|index| index.name()).collect();
        let mut reply = json!({ "indices": names, "fields": fields });
        if !dead.is_empty() {
            reply["failed_indices"] = json!(dead.len());
            let reason = json!({ "type": "no_shard_available_action_exception", "reason": "no shard" });
            let failed = |index: &&Index| json!({ "indices": [index.name()], "failure": { "error": reason } });
            reply["failures"] = dead.iter().map(failed).collect();
        }
        (200, reply)
    }

    fn msearch(&mut self, body: &[u8]) -> Answer {
        let lines: Vec<Value> = body
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let replies: Vec<Value> = lines
            .chunks(2)
            .map(|pair| {
                let target = pair[0]["index"].as_str().unwrap();
                let answer = match self.resolve(target) {
                    Ok(found) => self.search(&found, None, &pair[1]),
                    Err(answer) => answer,
                };
                let (status, mut reply) = without_errors(target, answer);
                reply["status"] = json!(status);
                reply
            })
            .collect();
        (200, json!({ "responses": replies }))
    }

    fn search(&mut self, found: &[usize], shard: Option<usize>, body: &Value) -> Answer {
        let mut iocs = BTreeSet::new();
        values(&body["query"], &mut iocs);
        let undated = !body["query"]["bool"]["must_not"].is_null();
        let range = match &body["query"]["range"]["@timestamp"] {
            Value::Null => &body["query"]["bool"]["filter"][0]["range"]["@timestamp"],
            range => range,
        };
        let from = range["gte"].as_i64().unwrap_or(i64::MIN);
        let to = range["lt"].as_i64().unwrap_or(i64::MAX);
        if let Some(&i) = found.iter().find(|&&i| self.indices[i].is(Trouble::Closed)) {
            return error(400, "index_closed_exception", format!("closed [{}]", self.indices[i].name()));
        }

        let (mut total, mut failed, mut timed_out, mut shards, mut took) = (0, 0, false, 0, 1);
        let mut hits: Vec<(usize, Hit)> = Vec::new();
        let mut by_index = Vec::new();
        let (mut first, mut last) = (i64::MAX, i64::MIN);
        for &i in found {
            let index = &mut self.indices[i];
            let name = index.name();
            let asked: Vec<usize> =
                shard.map_or((0..index.shards).collect(), |n| if n < index.shards { vec![n] } else { vec![] });
            shards += asked.len();
            if index.tier == "frozen" && !iocs.is_empty() {
                self.frozen_searches += 1;
            }
            if index.is(Trouble::Red) {
                failed += asked.len();
                continue;
            }
            let inside = index.first < to && index.last >= from;
            let mut broken = false;
            for trouble in &mut index.trouble {
                match trouble {
                    Trouble::Slow(most) if !iocs.is_empty() && inside => {
                        let span = to.saturating_sub(from);
                        timed_out |= span > *most;
                        took = took.max(span.min(*most) * 60_000 / *most);
                    }
                    Trouble::Stuck(a, b) if !iocs.is_empty() => timed_out |= *a < to && from < *b,
                    Trouble::BadShard(n, left) if *left > 0 && asked.contains(n) => {
                        *left -= 1;
                        failed += 1;
                        broken = true;
                    }
                    _ => {}
                }
            }
            if iocs.is_empty() {
                if !inside {
                    continue;
                }
                // Events are spread evenly
                let span = (index.last + 1 - index.first) as f64;
                let part = (to.min(index.last + 1) - from.max(index.first)) as f64 / span;
                let count = (index.events as f64 * part) as u64;
                total += count;
                let (a, b) = (from.max(index.first), to.min(index.last + 1) - 1);
                (first, last) = (first.min(a), last.max(b));
                // Without a query, the first and last come from the index's own
                // summary. Otherwise every event is read (seen with "profile").
                if !body["aggs"].is_null() && !body["query"].is_null() {
                    *self.events_read.entry(index.tier).or_default() += count;
                }
                by_index
                    .push(json!({ "key": name, "doc_count": count, "first": { "value": a }, "last": { "value": b } }));
            } else if !undated {
                hits.extend(
                    index
                        .hits
                        .iter()
                        .filter(|hit| (from..to).contains(&hit.time) && asked.contains(&hit.shard))
                        .filter(|hit| hit.matches(&iocs))
                        .map(|hit| (i, hit.clone())),
                );
                if !broken && !timed_out && !self.forget {
                    if !self.terms.contains(&iocs) {
                        self.terms.insert(Arc::new(iocs.clone()));
                    }
                    let terms = self.terms.get(&iocs).unwrap().clone();
                    self.covered.entry(index.original.clone()).or_default().push(Covered {
                        search: self.search,
                        shard,
                        from,
                        to,
                        terms,
                    });
                }
            }
        }
        self.timeouts += usize::from(timed_out);
        if failed > 0 && failed == shards {
            return error(503, "search_phase_execution_exception", "all shards failed".into());
        }

        total += hits.len() as u64;
        hits.sort_by_key(|(_, hit)| hit.time);
        let mut buckets = Map::new();
        if let Some(filters) = body["aggs"]["iocs"]["filters"]["filters"].as_object() {
            for (key, query) in filters {
                let mut wanted = BTreeSet::new();
                values(query, &mut wanted);
                let times: Vec<i64> =
                    hits.iter().filter(|(_, hit)| hit.matches(&wanted)).map(|(_, hit)| hit.time).collect();
                buckets.insert(
                    key.clone(),
                    json!({
                        "doc_count": times.len(), "first": { "value": times.first() }, "last": { "value": times.last() }
                    }),
                );
            }
        }
        let size = body["size"].as_u64().unwrap() as usize;
        let filler = "x".repeat(if size > 0 { self.event_size } else { 0 });
        let events: Vec<Value> = hits
            .iter()
            .take(size)
            .enumerate()
            .map(|(n, (i, hit))| {
                let index = &self.indices[*i];
                let source = match self.source {
                    Some(source) => source(index, hit),
                    None => json!({ "@timestamp": hit.time, "ioc": hit.ioc, "filler": filler }),
                };
                json!({
                    "_index": index.name(), "_id": format!("{}-{n}", hit.time), "_source": source,
                    "matched_queries": iocs.iter()
                        .filter(|term| hit.matches(&BTreeSet::from([(*term).clone()])))
                        .map(|(field, _)| field).collect::<BTreeSet<_>>()
                })
            })
            .collect();
        // What "profile" says about a query for fields: those that the index has
        let has = |index: &Index| {
            let fields = index.mapping().map(|(name, _)| format!("ConstantScore(FieldExistsQuery [field={name}])"));
            let query = json!([{ "description": fields.collect::<Vec<_>>().join(" ") }]);
            json!({ "id": format!("[node][{}][0]", index.name()), "searches": [{ "query": query }] })
        };
        let profile: Vec<Value> =
            if body["profile"].is_null() { Vec::new() } else { found.iter().map(|&i| has(&self.indices[i])).collect() };
        let bound = |time: i64| if total > 0 { json!({ "value": time }) } else { json!({ "value": null }) };
        (
            200,
            json!({
                "took": took, "timed_out": timed_out,
                "_shards": { "total": shards, "successful": shards - failed, "failed": failed },
                "hits": { "total": { "value": total }, "hits": events }, "profile": { "shards": profile },
                "aggregations": {
                    "by_index": { "buckets": by_index }, "iocs": { "buckets": buckets },
                    "first": bound(first), "last": bound(last)
                }
            }),
        )
    }

    /// Did complete searches for this IOC cover all of the index's time, in every
    /// field that can hold it?
    pub fn was_covered(&self, index: &Index, ioc: &Ioc, start: i64, end: i64) -> bool {
        index.fields_for(ioc).into_iter().all(|field| self.field_was_covered(index, field, &ioc.value, start, end))
    }

    fn field_was_covered(&self, index: &Index, field: &str, ioc: &str, start: i64, end: i64) -> bool {
        let term = (field.to_string(), ioc.to_string());
        (0..index.shards).all(|shard| {
            let mut parts: Vec<(i64, i64)> = self
                .covered
                .get(&index.original)
                .into_iter()
                .flatten()
                .filter(|part| part.shard.is_none_or(|n| n == shard))
                .filter(|part| self.only == 0 || self.only >> part.search & 1 == 1)
                .filter(|part| part.terms.contains(&term)) // the slowest, so it goes last
                .map(|part| (part.from, part.to))
                .collect();
            parts.sort();
            let mut reached = index.first.max(start);
            for (from, to) in parts {
                if from <= reached {
                    reached = reached.max(to);
                }
            }
            reached > index.last.min(end)
        })
    }

    /// Everything wrong with a report's claims. `all` is every index that was
    /// in scope when the search began, including any deleted since.
    pub fn false_claims(&self, report: &Value, all: &[Index], iocs: &[Ioc], start: i64, end: i64) -> Vec<String> {
        let mut wrong = Vec::new();
        for (ioc, result) in iocs.iter().zip(report["results"].as_array().unwrap()) {
            let mapped = |index: &Index| !index.fields_for(ioc).is_empty();
            let in_scope: Vec<&Index> =
                all.iter().filter(|index| index.first <= end && index.last >= start && mapped(index)).collect();
            let planted = in_scope
                .iter()
                .flat_map(|index| {
                    let fields = index.fields_for(ioc);
                    index.hits.iter().filter(move |hit| hit.field.is_none_or(|field| fields.contains(&field)))
                })
                .filter(|hit| hit.ioc == ioc.value && (start..=end).contains(&hit.time))
                .count() as u64;
            let events = result["events"].as_u64().unwrap();
            if result["result"] == "no match" && planted > 0 {
                wrong.push(format!("{}: no match, but {planted} events were there", ioc.value));
            }
            if result["result"] == "no match" || result["coverage"] == "complete" {
                for index in &in_scope {
                    if !self.was_covered(index, ioc, start, end) {
                        wrong.push(format!(
                            "{}: {}, but {} was not searched",
                            ioc.value, result["result"], index.original
                        ));
                    }
                }
                if events != planted {
                    wrong.push(format!("{}: {events} events reported, {planted} planted", ioc.value));
                }
            }
            if events > planted {
                wrong.push(format!("{}: {events} events reported, only {planted} planted", ioc.value));
            }
        }
        wrong
    }
}

/// Everything a query looks for, and where
fn values(query: &Value, found: &mut BTreeSet<Term>) {
    match query {
        Value::Object(map) => {
            for (key, value) in map {
                match key.as_str() {
                    "term" => {
                        for (field, value) in value.as_object().unwrap() {
                            let text = value.as_str().or(value["value"].as_str()).unwrap();
                            found.insert((field.clone(), text.to_string()));
                        }
                    }
                    "terms" => {
                        for (field, list) in value.as_object().unwrap() {
                            found.extend(
                                list.as_array()
                                    .unwrap()
                                    .iter()
                                    .map(|text| (field.clone(), text.as_str().unwrap().into())),
                            );
                        }
                    }
                    // Many hashes (a|b), or domains, always with a dot at the end or without:
                    // (a\.example|b\.example)\.? or with what is below them (.*\.)?(...)\.?
                    "regexp" => {
                        for (field, value) in value.as_object().unwrap() {
                            let pattern = value["value"].as_str().unwrap();
                            assert!(pattern.len() <= 1_000, "Elasticsearch refuses this pattern");
                            // An IP range in a text field: 198\.51\.100\.[0-9]{1,3}
                            if pattern.contains("[0-9]") {
                                for range in pattern.trim_matches(['(', ')']).split('|') {
                                    let (fixed, _) = range.split_once("[0-9]").unwrap();
                                    let any = range.matches("[0-9]").count();
                                    let ip = format!("{}{}", fixed.replace('\\', ""), vec!["0"; any].join("."));
                                    found.insert((field.clone(), format!("{ip}/{}", 32 - 8 * any)));
                                }
                                continue;
                            }
                            let (start, names) = match pattern.strip_prefix(ioc::BELOW) {
                                Some(names) => ("*.", names),
                                None => ("", pattern),
                            };
                            let whole = names.strip_suffix(ioc::DOT);
                            let is_domain =
                                names.contains("\\.") && !field.contains("email") && !field.contains("file");
                            assert!(whole.is_some() || !is_domain, "misses the dot at the end: {pattern}");
                            let names = whole.unwrap_or(names).trim_matches(['(', ')']).split('|');
                            found.extend(
                                names.map(|name| (field.clone(), format!("{start}{}", name.replace('\\', "")))),
                            );
                        }
                    }
                    _ => values(value, found),
                }
            }
        }
        Value::Array(list) => list.iter().for_each(|value| values(value, found)),
        _ => {}
    }
}

/// 200 data streams, with one index each per day: today is hot, a week is
/// warm, up to day 30 is cold and up to day 90 is frozen.
pub fn big_cluster(streams: usize, days: i64, end: i64) -> Vec<Index> {
    let mut indices = Vec::new();
    for stream in 0..streams {
        for age in 0..days {
            let tier = match age {
                0 => "hot",
                1..=6 => "warm",
                7..=29 => "cold",
                _ => "frozen",
            };
            let first = end - (age + 1) * DAY;
            let name = format!(".ds-logs-source{stream:03}.events-prod-2026.01.01-{:06}", days - age);
            indices.push(Index::new(&name, tier, first, first + DAY - 1));
        }
    }
    indices
}
