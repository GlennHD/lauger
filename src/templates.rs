//! Search templates. Each one describes a kind of log, such as firewall or DNS: where it
//! is, and which of its fields hold IPs, domains and hashes. A search can use several.
//!
//! Everyone can use every template, but only its owner and admins can change it. It holds
//! only names: searches still run with the analyst's own access. Every version is kept,
//! and a search has its own copy, so changing a template never changes a search.

use crate::api::{Failure, Reply, Server, bad, failure, owner_name};
use crate::audit::{Action, Outcome};
use crate::auth::{Analyst, Caller};
use crate::fields::{CLASSES, How, Lookup, Rules, fetch_each};
use crate::ioc::{Group, Kind};
use crate::journal::iso;
use crate::links::Links;
use crate::names::is_unfit;
use crate::search::source_name;
use crate::store::{self, Store, read_old};
use crate::time::Time;
use crate::{Elastic, HttpError, metrics, parse_target, plan, request};
use anyhow::{Context, Result, bail};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path as UrlPath, State as Shared};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::{StreamExt, stream};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

const MAX_NAME: usize = 80;
const MAX_DESCRIPTION: usize = 300;

/// What people write
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Content {
    pub name: String,
    /// What it is for
    pub description: String,
    pub target: String,
    /// Which fields hold IPs, domains and hashes, besides lauger's own
    pub fields: Rules,
}

#[derive(Debug, Clone)]
pub struct Template {
    pub id: i64,
    pub version: i64,
    pub content: Content,
    /// "<realm>/<user name>", or None without sign-in
    pub owner: Option<String>,
    /// None for those from before lauger wrote this down
    pub changed: Option<i64>,
    pub changed_by: Option<String>,
}

/// Why a template could not be changed
#[derive(Debug)]
pub enum Refusal {
    BadName,
    BadDescription,
    NameTaken,
    NotFound,
    NotYours,
    /// By someone else, since this analyst opened it. This is how it is now.
    Changed(Box<Template>),
    NotSaved(String),
}

impl From<rusqlite::Error> for Refusal {
    fn from(error: rusqlite::Error) -> Self {
        Refusal::NotSaved(error.to_string())
    }
}

/// Who wants to change a template
pub struct Editor<'a> {
    pub owner: &'a Option<String>,
    pub is_admin: bool,
    pub links: &'a Links,
}

impl Editor<'_> {
    fn may_change(&self, template: &Template) -> bool {
        self.is_admin || template.owner.as_deref().map(|name| self.links.now(name)) == *self.owner
    }
}

/// For `store::STEPS`. Before the database, templates were in `templates.json`.
pub fn make_table(db: &Transaction, dir: &Path) -> Result<()> {
    #[derive(Deserialize)]
    struct Old {
        id: i64,
        name: String,
        target: String,
        #[serde(default)]
        fields: Rules,
        owner: Option<String>,
    }
    // AUTOINCREMENT never gives the number of a deleted template to another
    db.execute_batch(
        "CREATE TABLE template
         (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, target TEXT NOT NULL,
          fields TEXT NOT NULL, owner TEXT) STRICT",
    )?;
    let old: Vec<Old> = read_old(&dir.join("templates.json"))?.unwrap_or_default();
    for Old { id, name, target, fields, owner } in old {
        db.execute(
            "INSERT INTO template (id, name, target, fields, owner) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, name, target, serde_json::to_string(&fields)?, owner],
        )?;
    }
    Ok(())
}

/// For `store::STEPS`. Times are in milliseconds since 1970.
pub fn add_versions(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "ALTER TABLE template ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
         -- They stay after a template was deleted, because searches name them
         CREATE TABLE template_version
         (template INTEGER NOT NULL, version INTEGER NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL,
          target TEXT NOT NULL, fields TEXT NOT NULL, time INTEGER, author TEXT,
          PRIMARY KEY (template, version)) STRICT, WITHOUT ROWID;
         INSERT INTO template_version (template, version, name, description, target, fields, time, author)
          SELECT id, 1, name, '', target, fields, NULL, owner FROM template;
         -- From here on, only the versions have these
         ALTER TABLE template DROP COLUMN name;
         ALTER TABLE template DROP COLUMN target;
         ALTER TABLE template DROP COLUMN fields;
         -- Which search was made from which. What it covers is only in its results file.
         CREATE TABLE template_use
         (search TEXT NOT NULL, template INTEGER NOT NULL, version INTEGER NOT NULL, owner TEXT,
          PRIMARY KEY (search, template)) STRICT, WITHOUT ROWID;
         CREATE INDEX use_of_template ON template_use (template, owner, search);",
    )?;
    Ok(())
}

// Reading and changing

const COLUMNS: &str = "v.template, v.version, v.name, v.description, v.target, v.fields, v.time, v.author";

/// Reads `COLUMNS`, and then the owner.
fn read(row: &rusqlite::Row) -> rusqlite::Result<Template> {
    let fields: String = row.get(5)?;
    let fields = serde_json::from_str(&fields)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, error.into()))?;
    Ok(Template {
        id: row.get(0)?,
        version: row.get(1)?,
        content: Content { name: row.get(2)?, description: row.get(3)?, target: row.get(4)?, fields },
        changed: row.get(6)?,
        changed_by: row.get(7)?,
        owner: row.get(8)?,
    })
}

pub fn all(store: &Store) -> rusqlite::Result<Vec<Template>> {
    store.read(list)
}

fn list(db: &Connection) -> rusqlite::Result<Vec<Template>> {
    db.prepare(&format!(
        "SELECT {COLUMNS}, t.owner FROM template t
         JOIN template_version v ON v.template = t.id AND v.version = t.version ORDER BY t.id"
    ))?
    .query_map([], read)?
    .collect()
}

/// Newest first
fn versions(db: &Connection, id: i64) -> rusqlite::Result<Vec<Template>> {
    db.prepare(&format!(
        "SELECT {COLUMNS}, t.owner FROM template t
         JOIN template_version v ON v.template = t.id WHERE t.id = ?1 ORDER BY v.version DESC"
    ))?
    .query_map([id], read)?
    .collect()
}

/// Add a template, or change the one with this id. `version` is the one that the change
/// started from, to notice if someone else was faster.
pub fn save(
    db: &Transaction,
    id: Option<i64>,
    version: Option<i64>,
    mut content: Content,
    editor: &Editor,
) -> Result<Template, Refusal> {
    let line = |text: &str, most| text.chars().count() <= most && !text.chars().any(is_unfit);
    content.name = content.name.trim().into();
    content.description = content.description.trim().into();
    if content.name.is_empty() || !line(&content.name, MAX_NAME) {
        return Err(Refusal::BadName);
    }
    if !line(&content.description, MAX_DESCRIPTION) {
        return Err(Refusal::BadDescription);
    }
    let list = list(db)?;
    let old = id.map(|id| find_own(&list, id, editor)).transpose()?;
    if let Some(old) = old {
        if version.is_some_and(|version| version != old.version) {
            return Err(Refusal::Changed(Box::new(old.clone())));
        }
        if old.content == content {
            return Ok(old.clone());
        }
    }
    // Compared here, because SQLite only knows upper and lower case in English
    let name = content.name.to_lowercase();
    if list.iter().any(|other| other.content.name.to_lowercase() == name && Some(other.id) != id) {
        return Err(Refusal::NameTaken);
    }
    let (id, version, owner) = match old {
        Some(old) => {
            db.execute("UPDATE template SET version = ?2 WHERE id = ?1", (old.id, old.version + 1))?;
            // It keeps its owner, even if that name was linked to a new one
            (old.id, old.version + 1, old.owner.clone())
        }
        None => {
            db.execute("INSERT INTO template (version, owner) VALUES (1, ?1)", [editor.owner])?;
            (db.last_insert_rowid(), 1, editor.owner.clone())
        }
    };
    let now = Time::now().millis();
    let fields = serde_json::to_string(&content.fields).map_err(|error| Refusal::NotSaved(error.to_string()))?;
    db.execute(
        "INSERT INTO template_version (template, version, name, description, target, fields, time, author)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![id, version, content.name, content.description, content.target, fields, now, editor.owner],
    )?;
    Ok(Template { id, version, content, owner, changed: Some(now), changed_by: editor.owner.clone() })
}

/// Returns the one it deleted.
pub fn delete(db: &Transaction, id: i64, editor: &Editor) -> Result<Template, Refusal> {
    let template = find_own(&list(db)?, id, editor)?.clone();
    db.execute("DELETE FROM template WHERE id = ?1", [id])?;
    Ok(template)
}

fn find_own<'a>(list: &'a [Template], id: i64, editor: &Editor) -> Result<&'a Template, Refusal> {
    let template = list.iter().find(|template| template.id == id).ok_or(Refusal::NotFound)?;
    if editor.may_change(template) { Ok(template) } else { Err(Refusal::NotYours) }
}

// Searching with templates

/// A template in a new search
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    id: i64,
    /// Refuse to search if it is not this one any more
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<i64>,
}

pub fn how_many(db: &Connection) -> rusqlite::Result<i64> {
    db.query_row("SELECT count(*) FROM template", [], |row| row.get(0))
}

/// A template that a search was made from. It can have been changed or deleted since.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Used {
    pub id: i64,
    pub version: i64,
    pub name: String,
}

/// The data and fields of some templates together, with what the analyst adds.
///
/// More is searched rather than less. So a field is only left out if every template leaves
/// it out and no other data is added, or if the analyst says so for this search. What
/// `web/templates.js` shows must be the same.
pub fn combine(templates: &[&Content], target: &str, rules: &Rules) -> Result<(String, Rules)> {
    let mut parts: Vec<&str> = templates.iter().map(|template| template.target.as_str()).collect();
    parts.extend((!target.is_empty() || templates.is_empty()).then_some(target));
    let is_out = |name: &&str| name.starts_with('-');
    if let Some(out) = parts.iter().flat_map(|part| part.split(',')).find(is_out).filter(|_| parts.len() > 1) {
        // Elasticsearch would leave it out of the others as well
        match templates.iter().find(|template| template.target.split(',').any(|name| name == out)) {
            Some(template) => bail!("{:?} leaves out data ({out}), so it can only be used on its own", template.name),
            None => bail!("{out} would also leave out data of the templates: choose the data without them"),
        }
    }
    let mut names: Vec<&str> = Vec::new();
    for name in parts.iter().flat_map(|part| part.split(',')) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut all = Rules::default();
    for class in CLASSES {
        let (own, rule) = (rules.of(class), all.of_mut(class));
        for name in templates.iter().flat_map(|template| &template.fields.of(class).add).chain(&own.add) {
            if !rule.add.contains(name) {
                rule.add.push(name.clone());
            }
        }
        let first = templates.first().filter(|_| target.is_empty());
        let shared = first.into_iter().flat_map(|first| &first.fields.of(class).leave_out).filter(|name| {
            templates.iter().all(|template| template.fields.of(class).leave_out.contains(name))
                && !own.add.contains(name)
        });
        for name in shared.chain(&own.leave_out) {
            if !rule.leave_out.contains(name) {
                rule.leave_out.push(name.clone());
            }
        }
    }
    all.check()?;
    Ok((names.join(","), all))
}

/// The data and fields for a new search, and the templates that they come from
pub fn for_search(store: &Store, wanted: &[Wanted], target: &str, rules: &Rules) -> Reply<(String, Rules, Vec<Used>)> {
    let all = if wanted.is_empty() { Vec::new() } else { all(store)? };
    let mut chosen: Vec<&Template> = Vec::new();
    for Wanted { id, version } in wanted {
        let template = all.iter().find(|template| template.id == *id);
        let template = template.ok_or_else(|| bad(format!("there is no template {id}: it may have been deleted")))?;
        if version.is_some_and(|version| version != template.version) {
            let error = format!(
                "the template {:?} was changed just now: look at what it covers, and search again",
                template.content.name
            );
            return Err(failure(StatusCode::CONFLICT, error));
        }
        if !chosen.iter().any(|other| other.id == template.id) {
            chosen.push(template);
        }
    }
    if !(target.is_empty() && !chosen.is_empty()) {
        parse_target(target).map_err(bad)?;
    }
    rules.check().map_err(bad)?;
    let contents: Vec<&Content> = chosen.iter().map(|template| &template.content).collect();
    let (target, rules) = combine(&contents, target, rules).map_err(bad)?;
    let used =
        |template: &&Template| Used { id: template.id, version: template.version, name: template.content.name.clone() };
    Ok((target, rules, chosen.iter().map(used).collect()))
}

/// The same for the command line, by name, from the folder of a server on this computer
pub fn from_folder(dir: &Path, names: &[String], target: Option<&str>, rules: &Rules) -> Result<(String, Rules)> {
    let all = if names.is_empty() { Vec::new() } else { list(&store::open_folder(dir)?)? };
    let mut chosen = Vec::new();
    for name in names {
        let same = |template: &&Template| template.content.name.to_lowercase() == name.trim().to_lowercase();
        let template = all.iter().find(same).with_context(|| {
            let names: Vec<&str> = all.iter().map(|template| template.content.name.as_str()).collect();
            let known =
                if names.is_empty() { "there are none".into() } else { format!("there is {}", names.join(", ")) };
            format!("no template {name:?} in {}: {known}", dir.display())
        })?;
        chosen.push(&template.content);
    }
    combine(&chosen, target.unwrap_or_default(), rules)
}

pub fn save_used(db: &Transaction, search: &str, owner: &Option<String>, used: &[Used]) -> rusqlite::Result<()> {
    for Used { id, version, .. } in used {
        db.execute(
            "INSERT OR REPLACE INTO template_use (search, template, version, owner) VALUES (?1, ?2, ?3, ?4)",
            params![search, id, version, owner],
        )?;
    }
    Ok(())
}

pub fn forget_used(db: &Transaction, search: &str) -> rusqlite::Result<()> {
    db.execute("DELETE FROM template_use WHERE search = ?1", [search])?;
    Ok(())
}

/// The templates that a search was made from
pub fn used_by(store: &Store, search: &str) -> rusqlite::Result<Vec<Used>> {
    store.read(|db| {
        db.prepare_cached(
            "SELECT u.template, u.version, v.name FROM template_use u
             JOIN template_version v ON v.template = u.template AND v.version = u.version
             WHERE u.search = ?1 ORDER BY v.name",
        )?
        .query_map([search], |row| Ok(Used { id: row.get(0)?, version: row.get(1)?, name: row.get(2)? }))?
        .collect()
    })
}

/// How often a template was used, which says more about it than its age
#[derive(Default)]
struct Usage {
    searches: i64,
    /// The newest search with it, and the newest of this analyst
    last: Option<String>,
    yours: Option<String>,
}

fn usage(db: &Connection, analyst: &Analyst) -> rusqlite::Result<HashMap<i64, Usage>> {
    let mut all: HashMap<i64, Usage> = HashMap::new();
    let mut find =
        db.prepare_cached("SELECT template, owner, count(*), max(search) FROM template_use GROUP BY template, owner")?;
    let rows = find.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))?;
    for row in rows {
        let (id, owner, searches, last): (i64, Option<String>, i64, Option<String>) = row?;
        let usage = all.entry(id).or_default();
        usage.searches += searches;
        if analyst.owns(&owner) {
            usage.yours = last.clone().max(usage.yours.take());
        }
        usage.last = last.max(usage.last.take());
    }
    Ok(all)
}

// What a template covers

const CHECKED: [Kind; 5] = [Kind::Ip, Kind::Subdomains, Kind::Md5, Kind::Sha1, Kind::Sha256];

/// What the indices of one data stream, or one standalone index, offer for a type of IOC
#[derive(Default)]
struct Seen {
    /// Indices with a field for it
    covered: usize,
    /// Indices with only an object that holds all kinds of values
    perhaps: usize,
    fields: BTreeMap<(String, How), usize>,
    problems: BTreeMap<String, usize>,
}

#[derive(Default)]
struct Source {
    /// The names in the target that find it
    found_by: BTreeSet<String>,
    indices: usize,
    /// Indices whose fields could not be read
    unread: usize,
    types: BTreeMap<Kind, Seen>,
}

/// Which data there is now, and how each type of IOC would be searched in it. This finds
/// fields in the same way as a search, and reads only mappings, never events.
async fn check(elastic: &Elastic, target: &str, rules: &Rules, parallel: usize) -> Result<Value> {
    let (out, wanted): (Vec<String>, Vec<String>) =
        target.split(',').map(String::from).partition(|name| name.starts_with('-'));
    let out: String = out.iter().map(|name| format!(",{name}")).collect();
    let out = &out;
    // One by one, to notice names that find nothing
    let mut lists = stream::iter(wanted)
        .map(|name| async move {
            let found = plan::list(elastic, &format!("{name}{out}")).await;
            (name, found)
        })
        .buffered(parallel);
    let (mut indices, mut empty) = (BTreeMap::<String, Vec<String>>::new(), Vec::new());
    while let Some((name, found)) = lists.next().await {
        let is_refused = |error: &anyhow::Error| {
            error.downcast_ref::<HttpError>().is_some_and(|error| [403, 404].contains(&error.status))
        };
        match found {
            Ok(found) if found.is_empty() => empty.push(name),
            Ok(found) => found.into_keys().for_each(|index| indices.entry(index).or_default().push(name.clone())),
            Err(error) if is_refused(&error) => empty.push(name),
            Err(error) => return Err(error),
        }
    }
    drop(lists);
    let groups = CHECKED.map(Group::automatic);
    let lookup = &Lookup::for_groups(groups.clone(), rules);
    let mut replies = stream::iter(request::groups(indices.keys().cloned()))
        .map(|names| async move {
            let caps = fetch_each(lookup, elastic, &names).await;
            (names, caps)
        })
        .buffer_unordered(parallel);
    let mut sources: BTreeMap<String, Source> = BTreeMap::new();
    while let Some((names, all)) = replies.next().await {
        for (name, caps) in names.iter().zip(all) {
            let source = sources.entry(source_name(name)).or_default();
            source.indices += 1;
            source.found_by.extend(indices[name].iter().cloned());
            let Some(caps) = caps else {
                source.unread += 1;
                continue;
            };
            for group in &groups {
                let usable = lookup.usable(&caps, group);
                let seen = source.types.entry(group.kind).or_default();
                if usable.is_covered(group) {
                    seen.covered += 1;
                } else if !usable.fields.is_empty() {
                    seen.perhaps += 1;
                }
                for field in usable.fields {
                    *seen.fields.entry((field.name, field.how)).or_default() += 1;
                }
                if let Some(problem) = usable.problem {
                    *seen.problems.entry(problem).or_default() += 1;
                }
            }
        }
    }
    let sources: Vec<Value> = sources.iter().map(|(name, source)| source.record(name)).collect();
    Ok(json!({ "sources": sources, "empty": empty }))
}

impl Source {
    fn record(&self, name: &str) -> Value {
        let types: serde_json::Map<String, Value> = self
            .types
            .iter()
            .map(|(kind, seen)| {
                let fields: Vec<Value> = seen
                    .fields
                    .iter()
                    .map(|((name, how), indices)| json!({ "field": name, "type": how.name(), "indices": indices }))
                    .collect();
                let problems: Vec<Value> =
                    seen.problems.iter().map(|(detail, n)| json!({ "detail": detail, "indices": n })).collect();
                let record = json!({
                    "covered": seen.covered, "perhaps": seen.perhaps, "fields": fields, "not_searchable": problems
                });
                (kind.name().to_string(), record)
            })
            .collect();
        json!({ "name": name, "found_by": self.found_by, "indices": self.indices, "unread": self.unread, "types": types })
    }
}

// Requests

/// Reading the list is in `api::stable`.
pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/templates", post(add))
        .route("/api/templates/check", post(check_new))
        .route("/api/templates/{id}", get(show).post(change))
        .route("/api/templates/{id}/delete", post(remove))
        .with_state(server)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTemplate {
    name: String,
    #[serde(default)]
    description: String,
    target: String,
    #[serde(default)]
    fields: Rules,
    /// The version that a change started from
    version: Option<i64>,
}

impl NewTemplate {
    fn content(self) -> Reply<(Content, Option<i64>)> {
        let Self { name, description, target, fields, version } = self;
        fields.check().map_err(bad)?;
        let target = parse_target(&target).map_err(bad)?;
        if target.split(',').all(|name| name.starts_with('-')) {
            return Err(bad("the template only leaves out data: add some"));
        }
        Ok((Content { name, description, target, fields }, version))
    }
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::BadName => bad(format!("a template needs a name of up to {MAX_NAME} characters")),
            Refusal::BadDescription => {
                bad(format!("the description can have up to {MAX_DESCRIPTION} characters, on one line"))
            }
            Refusal::NameTaken => failure(StatusCode::CONFLICT, "there is already a template with this name"),
            Refusal::NotFound => failure(StatusCode::NOT_FOUND, "no such template"),
            Refusal::NotYours => {
                failure(StatusCode::FORBIDDEN, "only its owner or an admin can change this template: make a copy")
            }
            Refusal::Changed(now) => {
                let error = "someone else changed this template in the meantime: look at their version first";
                Failure(StatusCode::CONFLICT, json!({ "error": error, "current": now.version_record() }))
            }
            Refusal::NotSaved(error) => {
                failure(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save the template: {error}"))
            }
        }
    }
}

impl Template {
    /// One version, for its history
    fn version_record(&self) -> Value {
        let mut record = json!(self.content);
        record["version"] = json!(self.version);
        record["changed"] = json!(self.changed.map(iso));
        record["changed_by"] = json!(self.changed_by.as_deref().and_then(owner_name));
        record
    }

    fn record(&self, analyst: &Analyst, usage: Option<&Usage>) -> Value {
        let time = |search: Option<&String>| metrics::created(search?).map(|time| iso(time.millis()));
        let mut record = self.version_record();
        record["id"] = json!(self.id);
        record["owner"] = json!(self.owner.as_deref().and_then(owner_name));
        record["yours"] = json!(analyst.owns(&self.owner));
        record["can_change"] = json!(analyst.owns(&self.owner) || analyst.is_admin());
        record["searches"] = json!(usage.map_or(0, |usage| usage.searches));
        record["last_used"] = json!(usage.and_then(|usage| time(usage.last.as_ref())));
        record["last_used_by_you"] = json!(usage.and_then(|usage| time(usage.yours.as_ref())));
        record
    }
}

/// Write the audit log about a change to a template, if it was made or refused.
fn change_one(
    server: &Server,
    caller: &Caller,
    action: Action,
    id: Option<i64>,
    change: impl FnOnce(&Transaction, &Editor) -> Result<Template, Refusal>,
) -> Reply<Json<Value>> {
    let editor = Editor { owner: &caller.owner, is_admin: caller.is_admin(), links: &server.links };
    server.store.write(|db| {
        let done = change(db, &editor);
        if matches!(done, Err(Refusal::NotYours)) {
            server.audit.try_write(&caller.who, action, Outcome::Failure, json!({ "template": { "id": id } }));
        }
        let template = done?;
        let Template { id, version, content, owner, .. } = &template;
        let details =
            json!({ "id": id, "version": version, "name": content.name, "target": content.target, "owner": owner });
        // Nothing is saved if this fails
        server.record(caller, action, json!({ "template": details }))?;
        Ok(Json(template.record(caller, usage(db, caller)?.get(id))))
    })
}

pub async fn show_all(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
) -> Reply<Json<Value>> {
    let (mut all, usage) = server.store.read(|db| Ok::<_, Failure>((list(db)?, usage(db, &analyst)?)))?;
    all.sort_by_key(|template| template.content.name.to_lowercase());
    let all: Vec<Value> = all.iter().map(|template| template.record(&analyst, usage.get(&template.id))).collect();
    Ok(Json(json!({ "templates": all })))
}

/// One template, with all its versions
async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    UrlPath(id): UrlPath<i64>,
) -> Reply<Json<Value>> {
    let (versions, usage) = server.store.read(|db| Ok::<_, Failure>((versions(db, id)?, usage(db, &analyst)?)))?;
    let latest = versions.first().ok_or(Refusal::NotFound)?;
    let mut record = latest.record(&analyst, usage.get(&id));
    record["versions"] = versions.iter().map(Template::version_record).collect();
    Ok(Json(record))
}

async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<NewTemplate>, JsonRejection>,
) -> Reply<(StatusCode, Json<Value>)> {
    let (content, _) = body?.0.content()?;
    let saved =
        change_one(&server, &caller, Action::CreateTemplate, None, |db, editor| save(db, None, None, content, editor))?;
    Ok((StatusCode::CREATED, saved))
}

async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    body: Result<Json<NewTemplate>, JsonRejection>,
) -> Reply<Json<Value>> {
    let (content, version) = body?.0.content()?;
    change_one(&server, &caller, Action::ChangeTemplate, Some(id), |db, editor| {
        save(db, Some(id), version, content, editor)
    })
}

async fn remove(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    UrlPath(id): UrlPath<i64>,
    _: axum::body::Bytes, // as in `api::again`
) -> Reply<Json<Value>> {
    let done = change_one(&server, &caller, Action::DeleteTemplate, Some(id), |db, editor| delete(db, id, editor));
    done.map(|_| Json(json!({})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    target: String,
    #[serde(default)]
    fields: Rules,
}

/// What a template covers, or would cover, as far as this analyst can see
async fn check_new(
    Shared(server): Shared<Arc<Server>>,
    Extension(analyst): Extension<Arc<Analyst>>,
    body: Result<Json<Draft>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Draft { target, fields }) = body?;
    let target = parse_target(&target).map_err(bad)?;
    fields.check().map_err(bad)?;
    let found = check(&analyst.elastic.share(), &target, &fields, server.limits.parallel).await;
    found.map(Json).map_err(|error| failure(StatusCode::BAD_GATEWAY, format!("{error:#}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users, with_admins};
    use crate::fake::fake;
    use crate::fields::Class;

    fn content(name: &str, target: &str, rules: &[(Class, &[&str], &[&str])]) -> Content {
        let mut fields = Rules::default();
        for (class, add, leave_out) in rules {
            let list = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
            (fields.of_mut(*class).add, fields.of_mut(*class).leave_out) = (list(add), list(leave_out));
        }
        Content { name: name.into(), description: String::new(), target: target.into(), fields }
    }

    #[test]
    fn together_they_search_more_and_never_less() {
        let fw = content("Firewall", "logs-fw-*,logs-nat", &[(Class::Ip, &["station"], &["nat.*", "geo.ip"])]);
        let vpn = content("VPN", "logs-vpn,logs-nat", &[(Class::Ip, &["station", "peer"], &["geo.ip"])]);
        let all = |templates: &[&Content], target: &str, own: &Rules| {
            let (target, rules) = combine(templates, target, own).unwrap();
            (target, rules.ip.add.join(","), rules.ip.leave_out.join(","))
        };
        let none = Rules::default();
        let expect = |target: &str, add: &str, out: &str| (target.to_string(), add.to_string(), out.to_string());
        assert_eq!(all(&[&fw], "", &none), expect("logs-fw-*,logs-nat", "station", "nat.*,geo.ip"));
        // What only one of them leaves out can matter in the other's data
        assert_eq!(all(&[&fw, &vpn], "", &none), expect("logs-fw-*,logs-nat,logs-vpn", "station,peer", "geo.ip"));
        assert_eq!(all(&[&fw], "logs-x", &none), expect("logs-fw-*,logs-nat,logs-x", "station", ""));
        // What the analyst says for this search counts for all of it
        let own = content("", "", &[(Class::Ip, &["nat.*"], &["peer"])]).fields;
        assert_eq!(all(&[&fw], "", &own), expect("logs-fw-*,logs-nat", "station,nat.*", "geo.ip,peer"));
        assert_eq!(all(&[], "a-*,-a-old", &own), expect("a-*,-a-old", "nat.*", "peer"));

        // "-logs-vpn" would also take it away from the other template
        let most = content("Most", "logs-*,-logs-vpn", &[]);
        assert!(combine(&[&most], "", &none).is_ok());
        assert!(combine(&[&most, &vpn], "", &none).unwrap_err().to_string().contains("Most"));
        assert!(combine(&[&most], "logs-vpn", &none).is_err());
        assert!(combine(&[&vpn], "-logs-nat", &none).is_err());
    }

    #[tokio::test]
    async fn they_are_shared_but_only_their_owner_and_admins_change_them() {
        let test = Test::with_sign_in("templates", elastic_with_users(Arc::default()).await).await;
        assert_eq!(test.status("templates").await, 401);
        assert_eq!(test.post("templates", json!({})).await.0, 401);
        // eve is an admin
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let new = |name: &str, target: &str| json!({ "name": name, "target": target });

        let (status, made) = bob.post("templates", new(" Web ", "logs-web-*,logs-dns")).await;
        assert_eq!((status, &made["name"], &made["yours"]), (201, &json!("Web"), &json!(true)));
        let seen = &ann.get("v1/templates").await["templates"][0];
        assert_eq!(
            (&seen["owner"], &seen["yours"], &seen["can_change"]),
            (&json!("bob"), &json!(false), &json!(false))
        );
        assert_eq!((&seen["target"], &seen["version"]), (&json!("logs-web-*,logs-dns"), &json!(1)));

        for (name, target, status) in [
            ("", "logs", 400),
            ("web", "logs", 409),
            ("bad", "a/_doc", 400),
            ("bad", "", 400),
            ("bad", "-logs", 400),
            (&"x".repeat(81), "logs", 400),
        ] {
            assert_eq!(bob.post("templates", new(name, target)).await.0, status, "{name:?} {target:?}");
        }
        let long = json!({ "name": "bad", "target": "logs", "description": "x".repeat(301) });
        assert_eq!(bob.post("templates", long).await.0, 400);
        assert_eq!(ann.post("templates/1", new("Mine", "logs")).await.0, 403);
        assert_eq!(ann.post("templates/1/delete", json!({})).await.0, 403);
        assert_eq!(bob.post("templates/9", new("Other", "logs")).await.0, 404);
        assert_eq!(bob.get("templates/9").await["error"], "no such template");

        // An admin can, and it stays bob's. A change on top of an old version is refused.
        let change = |version: i64, target: &str| json!({ "name": "web", "target": target, "version": version });
        let (status, changed) = eve.post("templates/1", change(1, "logs-*")).await;
        assert_eq!((status, &changed["version"], &changed["owner"]), (200, &json!(2), &json!("bob")));
        let (status, refused) = bob.post("templates/1", change(1, "logs-web-*")).await;
        assert_eq!((status, &refused["current"]["target"]), (409, &json!("logs-*")));
        assert_eq!(refused["current"]["changed_by"], "eve");
        // The same again is not a new version
        assert_eq!(bob.post("templates/1", change(2, "logs-*")).await.1["version"], 2);

        // They are still there after a restart, with their history
        let again = test.restarted(with_admins(elastic_with_users(Arc::default()).await)).await.browser("ann").await;
        let one = again.get("templates/1").await;
        let versions: Vec<&Value> = one["versions"].as_array().unwrap().iter().map(|one| &one["target"]).collect();
        assert_eq!(versions, ["logs-*", "logs-web-*,logs-dns"]);
        assert_eq!((&one["versions"][1]["name"], &one["versions"][1]["changed_by"]), (&json!("Web"), &json!("bob")));

        assert_eq!(bob.post("templates/1/delete", json!({})).await.0, 200);
        assert_eq!(ann.get("templates").await, json!({ "templates": [] }));
        // Its number is not used again
        assert_eq!(bob.post("templates", new("New", "logs")).await.1["id"], 2);
    }

    #[tokio::test]
    async fn a_search_keeps_what_its_templates_said() {
        let test = Test::with_sign_in("made-from", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        for (name, target) in [("One", "day"), ("Two", "partial-old")] {
            let new =
                json!({ "name": name, "target": target, "fields": { "ip": { "add": [name], "leave_out": ["x"] } } });
            assert_eq!(bob.post("templates", new).await.0, 201);
        }
        let new = |templates: Value| json!({ "templates": templates, "iocs": "198.51.100.1", "from": "1970-01-01T00:00:00Z" });
        let (status, search) = ann.post("searches", new(json!([{ "id": 1 }, { "id": 2, "version": 1 }]))).await;
        assert_eq!(status, 201, "{search}");
        assert_eq!(search["target"], "day,partial-old");
        assert_eq!(search["fields"]["ip"], json!({ "add": ["One", "Two"], "leave_out": ["x"] }));
        let used = json!([{ "id": 1, "version": 1, "name": "One" }, { "id": 2, "version": 1, "name": "Two" }]);
        assert_eq!(search["templates"], used);
        let id = search["id"].as_str().unwrap();
        ann.wait(&format!("searches/{id}"), "ready").await;

        let change = json!({ "name": "First", "target": "day", "version": 1 });
        assert_eq!(bob.post("templates/1", change).await.1["searches"], 1);
        assert_eq!(bob.post("templates/2/delete", json!({})).await.0, 200);
        // From a new version, which must be the one that the analyst saw
        let (status, refused) = ann.post("searches", new(json!([{ "id": 1, "version": 1 }]))).await;
        assert_eq!(status, 409, "{refused}");
        assert_eq!(ann.post("searches", new(json!([{ "id": 2 }]))).await.0, 400);
        assert_eq!(ann.post("searches", new(json!([]))).await.0, 400, "no data at all");
        assert_eq!(ann.get("searches").await["searches"].as_array().unwrap().len(), 1);

        // Nothing changed for the search, also after a restart
        let restarted = test.restarted(with_admins(elastic_with_users(Arc::default()).await)).await;
        let again = restarted.browser("ann").await;
        for ann in [&ann, &again] {
            let shown = ann.get(&format!("searches/{id}")).await;
            assert_eq!((&shown["templates"], &shown["target"]), (&used, &json!("day,partial-old")));
            assert_eq!(ann.get("searches").await["searches"][0]["templates"], used);
            let template = &ann.get("templates").await["templates"][0];
            assert_eq!((&template["name"], &template["searches"]), (&json!("First"), &json!(1)));
            assert!(template["last_used"].is_string() && template["last_used"] == template["last_used_by_you"]);
        }
        assert_eq!(bob.get("templates").await["templates"][0]["last_used_by_you"], Value::Null);

        // The command line finds it by name, while the server runs
        let own = Rules::default();
        let (target, _) = from_folder(&test.dir, &["first".into()], Some("more"), &own).unwrap();
        assert_eq!(target, "day,more");
        let error = from_folder(&test.dir, &["Two".into()], None, &own).unwrap_err().to_string();
        assert!(error.contains("there is First"), "{error}");
        assert!(from_folder(&test.dir.join("elsewhere"), &["First".into()], None, &own).is_err());
    }

    #[tokio::test]
    async fn a_check_says_what_is_covered_and_what_is_not() {
        let elastic = fake(|path, _| {
            let (target, api) = path[1..].split_once('/').unwrap();
            if api.starts_with("_settings") {
                let settings = json!({ "settings": { "index.number_of_shards": "1" } });
                return match target {
                    "logs-*,-logs-old" => (
                        200,
                        json!({ ".ds-logs-fw-2026.12.01-000001": settings, ".ds-logs-fw-2026.12.02-000002": settings,
                                "logs-win": settings, "logs-broken": settings }),
                    ),
                    "gone-*,-logs-old" => (200, json!({})),
                    _ => (404, json!({ "error": { "type": "index_not_found_exception", "reason": "none" } })),
                };
            }
            if target.contains("logs-broken") {
                return (400, json!({ "error": { "type": "index_closed_exception", "reason": "closed" } }));
            }
            if api.starts_with("_mapping") {
                return (200, json!({}));
            }
            let fields = |name: &str| match name {
                ".ds-logs-fw-2026.12.01-000001" => {
                    vec![("source.ip", "ip", true), ("file.hash.sha256", "keyword", true)]
                }
                ".ds-logs-fw-2026.12.02-000002" => vec![("source.ip", "ip", false)],
                _ => vec![("event_data", "flattened", true)],
            };
            let names: Vec<&str> = target.split(',').collect();
            let mut all = json!({});
            for name in &names {
                for (field, kind, searchable) in fields(name) {
                    let cap = &mut all[field][kind];
                    if cap.is_null() {
                        *cap = json!({ "searchable": true, "indices": [], "non_searchable_indices": [] });
                    }
                    cap["indices"].as_array_mut().unwrap().push(json!(name));
                    if !searchable {
                        cap["non_searchable_indices"].as_array_mut().unwrap().push(json!(name));
                    }
                }
            }
            (200, json!({ "indices": names, "fields": all }))
        })
        .await;
        let found = check(&elastic, "logs-*,gone-*,typo,-logs-old", &Rules::default(), 4).await.unwrap();
        assert_eq!(found["empty"], json!(["gone-*", "typo"]));
        let [broken, fw, win] = &found["sources"].as_array().unwrap()[..] else { panic!("{found}") };
        assert!(fw["found_by"].as_array().is_some_and(|names| !names.is_empty()), "{fw}");
        assert_eq!(
            (&broken["name"], &broken["indices"], &broken["unread"]),
            (&json!("logs-broken"), &json!(1), &json!(1))
        );
        assert_eq!((&fw["name"], &fw["indices"], &fw["unread"]), (&json!("logs-fw"), &json!(2), &json!(0)));
        let ip = &fw["types"]["ip"];
        assert_eq!(
            (&ip["covered"], &ip["not_searchable"][0]["detail"]),
            (&json!(1), &json!("source.ip is not indexed"))
        );
        assert_eq!((&fw["types"]["sha256"]["covered"], &fw["types"]["md5"]["covered"]), (&json!(1), &json!(0)));
        // An object can hold anything, so it is not sure to hold IPs
        assert_eq!((&win["types"]["ip"]["covered"], &win["types"]["ip"]["perhaps"]), (&json!(0), &json!(1)));
    }
}
