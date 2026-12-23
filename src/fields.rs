//! Which fields of an index can hold an IOC.
//!
//! Field names differ between sources, so lauger reads them from the mapping of
//! each index instead of using a fixed list. For IPs, any field of type `ip`
//! counts. Other fields are found by name: ECS, common names from other schemas,
//! and what the analysts add. A search then uses the fields each index really has.

use crate::filter::{Filter, Operator};
use crate::ioc::{Group, Kind};
use crate::journal::{OnlyFor, Scope};
use crate::remote;
use crate::request::{self, is_timeout};
use crate::reuse::hash;
use crate::search::original_name;
use crate::templates::Chosen;
use crate::unseen::hides_fields;
use crate::{Elastic, HttpError};
use anyhow::{Result, ensure};
use futures::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};

/// In a list of fields, this means the ones lauger finds in each index
pub const AUTOMATIC: &str = "*";
/// By default, Elasticsearch maps new text as `name` and `name.keyword`
const SUBFIELDS: [&str; 2] = [".keyword", ".raw"];
/// Field names or patterns in one list of a template
const MAX_PATTERNS: usize = 200;
/// Data streams and indices named in a report
const NAMES_SHOWN: usize = 20;
const MAX_SUGGESTED: usize = 20;

/// How a field stores its values, which decides how it is searched
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum How {
    Ip,
    Keyword,
    /// A whole object kept as one field. Searching it looks in all of its keys.
    Flattened,
    /// A keyword that a script works out for each event
    Runtime,
    /// Split into words
    Text,
}

impl How {
    fn from_type(name: &str) -> Option<Self> {
        match name {
            "ip" => Some(How::Ip),
            "flattened" => Some(How::Flattened),
            "runtime keyword" => Some(How::Runtime),
            "keyword" | "constant_keyword" | "wildcard" => Some(How::Keyword),
            "text" | "match_only_text" => Some(How::Text),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            How::Ip => "ip",
            How::Keyword => "keyword",
            How::Flattened => "flattened",
            How::Runtime => "runtime keyword",
            How::Text => "text",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    pub name: String,
    pub how: How,
    /// The nested object it is in. Elasticsearch only finds it by this path.
    pub nested: Option<String>,
}

/// The types of IOC that data, fields and templates are for. Each covers a few `Kind`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Ip,
    Domain,
    Hash,
    Email,
    Filename,
}

pub const CLASSES: [Class; 5] = [Class::Ip, Class::Domain, Class::Hash, Class::Email, Class::Filename];

impl Class {
    pub fn of(kind: Kind) -> Self {
        match kind {
            Kind::Ip | Kind::Cidr => Class::Ip,
            Kind::Domain | Kind::Subdomains => Class::Domain,
            Kind::Md5 | Kind::Sha1 | Kind::Sha256 => Class::Hash,
            Kind::Email => Class::Email,
            Kind::Filename => Class::Filename,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Class::Ip => "ip",
            Class::Domain => "domain",
            Class::Hash => "hash",
            Class::Email => "email",
            Class::Filename => "filename",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        CLASSES.into_iter().find(|class| class.name() == name)
    }

    pub fn plural(self) -> &'static str {
        match self {
            Class::Ip => "IPs",
            Class::Domain => "domains",
            Class::Hash => "hashes",
            Class::Email => "email addresses",
            Class::Filename => "file names",
        }
    }

    /// Kinds that together use every field of this class
    fn kinds(self) -> &'static [Kind] {
        match self {
            Class::Ip => &[Kind::Ip],
            Class::Domain => &[Kind::Subdomains],
            Class::Hash => &[Kind::Md5, Kind::Sha1, Kind::Sha256],
            Class::Email => &[Kind::Email],
            Class::Filename => &[Kind::Filename],
        }
    }

    /// Names used by common sources that don't follow ECS
    fn common(self) -> &'static [&'static str] {
        match self {
            Class::Ip => &[
                "*_ip",
                "*.ip",
                "srcip",
                "dstip",
                "*ip_address",
                "*ip_addr",
                "*ipaddr",
                "*_ipv4",
                "*_ipv6",
                "*Ip",
                "*IP",
                "*IpAddress",
                "*IPAddress",
                "*SourceAddress",
                "*DestAddress",
                "*DestinationAddress",
                "srcaddr",
                "dstaddr",
                "src_addr",
                "dst_addr",
                "id.orig_h",
                "id.resp_h",
            ],
            Class::Domain => &[
                "src_domain",
                "dst_domain",
                "dest_domain",
                "source_domain",
                "destination_domain",
                "url_domain",
                "dns_domain",
                "dns_query",
                "*dns.rrname",
                "*dns.query.rrname",
                "*query_name",
                "*QueryName",
                "*DestinationHostname",
                "*tls.sni",
                "*tls_sni",
                "*http.hostname",
            ],
            Class::Hash => &[
                "md5",
                "*.md5",
                "*_md5",
                "*MD5",
                "sha1",
                "*.sha1",
                "*_sha1",
                "*SHA1",
                "sha256",
                "*.sha256",
                "*_sha256",
                "*SHA256",
                "hash",
                "*file_hash",
                "*filehash",
                "*fileHash",
                "*FileHash",
            ],
            // Not those that often hold a name too, such as "Ann <ann@corp.example>"
            Class::Email => &[
                "email_address",
                "*.email_address",
                "*_email",
                "*_email_address",
                "*EmailAddress",
                "*SenderAddress",
                "*RecipientAddress",
                "*SenderFromAddress",
                "*SenderMailFromAddress",
                "sender_address",
                "*.sender_address",
                "recipient_address",
                "*.recipient_address",
                "*mailfrom",
                "*rcptto",
            ],
            // Not those that often hold a path, such as TargetFilename and ProcessName
            Class::Filename => &["filename", "*.filename", "*file_name", "*fileName", "*FileName"],
        }
    }

    /// Fields that would mislead. Threat intelligence fields hold every known IOC,
    /// not what happened. A machine's own address is in all of its events, so an
    /// index with nothing else would seem to be searched for IPs. Metricbeat's
    /// istio.pilot.no.ip counts pods, and is not an address.
    fn left_out(self) -> &'static [&'static str] {
        match self {
            Class::Ip => &["threat.*", "host.ip", "observer.ip", "istio.pilot.no.ip"],
            _ => &["threat.*"],
        }
    }
}

/// What the analysts say about one class: field names, or patterns such as `*_ip`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Rule {
    pub add: Vec<String>,
    pub leave_out: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Rules {
    pub ip: Rule,
    pub domain: Rule,
    pub hash: Rule,
    pub email: Rule,
    pub filename: Rule,
}

impl Rules {
    pub fn of(&self, class: Class) -> &Rule {
        match class {
            Class::Ip => &self.ip,
            Class::Domain => &self.domain,
            Class::Hash => &self.hash,
            Class::Email => &self.email,
            Class::Filename => &self.filename,
        }
    }

    pub fn of_mut(&mut self, class: Class) -> &mut Rule {
        match class {
            Class::Ip => &mut self.ip,
            Class::Domain => &mut self.domain,
            Class::Hash => &mut self.hash,
            Class::Email => &mut self.email,
            Class::Filename => &mut self.filename,
        }
    }

    /// What these say about one type of IOC, and nothing about the others
    pub fn only(&self, class: Class) -> Self {
        let mut rules = Self::default();
        *rules.of_mut(class) = self.of(class).clone();
        rules
    }

    pub fn check(&self) -> Result<()> {
        for list in CLASSES.iter().flat_map(|class| [&self.of(*class).add, &self.of(*class).leave_out]) {
            ensure!(list.len() <= MAX_PATTERNS, "use at most {MAX_PATTERNS} field names or patterns in one list");
            list.iter().try_for_each(|name| check_pattern(name))?;
        }
        Ok(())
    }
}

/// A field name, or a pattern that is not so wide that it means nothing
pub fn check_pattern(name: &str) -> Result<()> {
    let valid = |c: char| c.is_ascii_alphanumeric() || "._-@*".contains(c);
    ensure!(!name.is_empty() && name.chars().all(valid), "{name:?} is not a field name");
    let letters = name.chars().filter(char::is_ascii_alphanumeric).count();
    ensure!(!name.contains('*') || letters >= 2, "{name:?} would match too many fields");
    ensure!(name != "message", "use the raw message text option to search message");
    Ok(())
}

/// Does a name fit a pattern, where `*` stands for anything?
pub fn fits(pattern: &str, name: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let Some(mut name) = name.strip_prefix(start) else {
        return false;
    };
    let mut parts: Vec<&str> = rest.split('*').collect();
    let end = parts.pop().unwrap_or_default();
    for part in parts {
        match name.find(part) {
            Some(at) => name = &name[at + part.len()..],
            None => return false,
        }
    }
    name.ends_with(end)
}

/// The name without what a mapping adds for a second way to store the values
fn base(name: &str) -> &str {
    SUBFIELDS.iter().chain(&[".text"]).find_map(|end| name.strip_suffix(end)).unwrap_or(name)
}

fn listed<'a>(mut list: impl Iterator<Item = &'a str>, name: &str) -> bool {
    list.any(|pattern| fits(pattern, name) || fits(pattern, base(name)))
}

fn strings(list: &[String]) -> impl Iterator<Item = &str> {
    list.iter().map(String::as_str)
}

/// A field named after one kind of hash can't hold another. Searching it anyway
/// would make an index seem covered.
fn is_other_hash(kind: Kind, name: &str) -> bool {
    if Class::of(kind) != Class::Hash {
        return false;
    }
    let name: String = name.to_lowercase().chars().filter(|c| !"_-".contains(*c)).collect();
    let kinds = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "ssdeep", "tlsh", "imphash", "ja3"];
    kinds.iter().any(|other| name.contains(other)) && !name.contains(kind.name())
}

#[derive(PartialEq)]
enum Want {
    No,
    /// It fits a pattern, so its type decides
    Perhaps,
    /// It was named, so it is a problem if it can't be searched
    Named,
}

fn want(group: &Group, rules: &Rules, name: &str, kind: &str) -> Want {
    let named = |list: &[String]| {
        let (patterns, names): (Vec<&str>, Vec<&str>) = strings(list).partition(|name| name.contains('*'));
        if listed(names.into_iter(), name) {
            Want::Named
        } else if listed(patterns.into_iter().filter(|pattern| *pattern != AUTOMATIC), name) {
            Want::Perhaps
        } else {
            Want::No
        }
    };
    let own = named(&group.fields);
    if own != Want::No || !group.fields.iter().any(|field| field == AUTOMATIC) {
        return own;
    }
    let class = Class::of(group.kind);
    let rule = rules.of(class);
    if listed(strings(&rule.leave_out), name) || is_other_hash(group.kind, name) {
        return Want::No;
    }
    let added = named(&rule.add);
    let parent_domain = group.kind == Kind::Domain && base(name).ends_with("registered_domain");
    if added == Want::Named || (added == Want::Perhaps && !parent_domain) {
        return added;
    }
    if parent_domain || listed(class.left_out().iter().copied(), name) {
        Want::No
    } else if listed(group.kind.fields().iter().copied(), name) {
        Want::Named
    } else if kind == How::Flattened.name()
        || (class == Class::Ip && kind == "ip")
        || listed(class.common().iter().copied(), name)
    {
        Want::Perhaps
    } else {
        Want::No
    }
}

/// What one index offers for a group of IOCs
#[derive(Debug, Default, PartialEq)]
pub struct Usable {
    pub fields: Vec<Field>,
    /// What is wrong with fields that should be searched but can't be
    pub problem: Option<String>,
}

impl Usable {
    /// Does it have a field that is meant for these IOCs? A flattened field can hold
    /// them, but most only hold things like labels, so it doesn't count as one.
    pub fn is_covered(&self, group: &Group) -> bool {
        let chosen = |field: &Field| listed(strings(&group.fields).filter(|name| *name != AUTOMATIC), &field.name);
        self.fields.iter().any(|field| field.how != How::Flattened || chosen(field))
    }
}

/// Why a filter keeps an index from being searched
#[derive(Debug, PartialEq)]
pub enum Blocked {
    /// It lacks a field that events must have, so none of them can pass
    Unmapped,
    /// The filter can't be trusted there
    Problem(String),
}

/// Looks up the fields that a search needs
pub struct Lookup {
    groups: Vec<Group>,
    /// Those with an IPv6 range, which only a field of type `ip` can match
    v6_ranges: BTreeSet<Group>,
    rules: Rules,
    filters: Vec<Filter>,
    search_message: bool,
    /// Names and patterns to ask for
    pub names: Vec<String>,
    /// How many of them to ask for at once
    at_once: AtomicUsize,
}

impl Lookup {
    pub fn new(scope: &Scope) -> Self {
        let groups = scope.iocs.iter().map(|ioc| ioc.group.clone());
        let v6 = scope.iocs.iter().filter(|ioc| ioc.group.kind == Kind::Cidr && ioc.value.contains(':'));
        let mut lookup = Self::for_groups(groups, &scope.rules);
        lookup.v6_ranges = v6.map(|ioc| ioc.group.clone()).collect();
        let filtered = scope.filters.iter().map(|filter| filter.field.clone());
        let more: BTreeSet<String> = filtered.chain(scope.search_message.then(|| "message".into())).collect();
        lookup.names.retain(|name| !more.contains(name));
        lookup.names.extend(more);
        lookup.filters = scope.filters.clone();
        lookup.search_message = scope.search_message;
        lookup
    }

    /// Without filters or raw message text
    pub fn for_groups(groups: impl IntoIterator<Item = Group>, rules: &Rules) -> Self {
        let groups: BTreeSet<Group> = groups.into_iter().collect();
        let mut names = BTreeSet::new();
        for group in &groups {
            let class = Class::of(group.kind);
            names.extend(strings(&group.fields).filter(|field| *field != AUTOMATIC));
            if group.fields.iter().any(|field| field == AUTOMATIC) {
                names.extend(group.kind.fields().iter().chain(class.common()));
                names.extend(strings(&rules.of(class).add));
            }
        }
        let names: BTreeSet<String> = names
            .into_iter()
            .flat_map(|name| [name.to_string()].into_iter().chain(SUBFIELDS.map(|end| format!("{name}{end}"))))
            .collect();
        Self {
            v6_ranges: BTreeSet::new(),
            groups: groups.into_iter().collect(),
            rules: rules.clone(),
            filters: Vec::new(),
            search_message: false,
            names: names.into_iter().collect(),
            at_once: AtomicUsize::new(usize::MAX),
        }
    }

    /// The fields of each index, by its name now. Indices that could not answer
    /// are left out. This reads mappings, never events.
    pub async fn fetch(&self, elastic: &Elastic, indices: &str) -> Result<HashMap<String, Value>> {
        // Listing where fields are unmapped would double the reply
        let options = "include_unmapped=true&filter_path=-fields.*.unmapped,-fields.*.object";
        let mut replies = ask(elastic, indices, options, &self.names, &self.at_once).await?;
        let any_ip =
            |group: &Group| Class::of(group.kind) == Class::Ip && group.fields.iter().any(|field| field == AUTOMATIC);
        if self.groups.iter().any(|group| group.fields.iter().any(|field| field == AUTOMATIC)) {
            let types = if self.groups.iter().any(any_ip) { "ip,flattened" } else { "flattened" };
            let body = json!({ "fields": ["*"] });
            replies.push(elastic.field_caps(indices, &format!("{options}&types={types}"), &body).await?);
        }
        // Only listed for indices that have it in any event
        let ignored = json!({ "fields": ["_ignored"] });
        replies.push(elastic.field_caps(indices, &format!("{options}&include_empty_fields=false"), &ignored).await?);
        let parts = "*.mappings.runtime.*.type,*.mappings.dynamic,*.mappings.**.dynamic,*.mappings.**.enabled";
        let mut mappings = match remote::parts(indices).1 {
            Some(here) => elastic.get(&format!("{here}/_mapping?filter_path={parts}")).await?,
            None => Value::Null,
        };
        let mut replies = replies.iter().map(split);
        let mut all = replies.next().unwrap_or_default();
        for mut reply in replies {
            // An index only counts if it is in every reply
            all.retain(|name, caps| {
                let Some(Value::Object(more)) = reply.remove(name).map(|mut caps| caps["fields"].take()) else {
                    return false;
                };
                if let Some(fields) = caps["fields"].as_object_mut() {
                    fields.extend(more);
                }
                true
            });
        }
        // Another cluster doesn't show its mappings, so look at some events to be sure
        for (_, caps) in all.iter_mut().filter(|(name, _)| remote::is_remote(name)) {
            caps["hides_fields"] = json!(true);
        }
        for (name, mapping) in mappings.as_object_mut().into_iter().flatten() {
            // ILM can rename an index between two requests
            let caps = all.iter_mut().find(|(other, _)| original_name(other) == original_name(name));
            if let Some((_, caps)) = caps {
                caps["hides_fields"] = json!(hides_fields(&mapping["mappings"]));
                caps["runtime"] = mapping["mappings"]["runtime"].take();
            }
        }
        Ok(all)
    }

    /// Would this field be searched for these IOCs, if it could be?
    pub fn wants(&self, group: &Group, name: &str, kind: &str) -> bool {
        want(group, &self.rules, name, kind) != Want::No
    }

    /// The same for one index, which may be called something else by now.
    pub async fn fetch_one(&self, elastic: &Elastic, index: &str) -> Result<(String, Value)> {
        let mut found = self.fetch(elastic, index).await?.into_iter();
        match (found.next(), found.next()) {
            (Some(one), None) => Ok(one),
            // It looks the same as an index without the fields, but it is not
            _ => anyhow::bail!("its fields could not be read"),
        }
    }

    /// Which of its fields an index can be searched by, for a group of IOCs.
    /// Having none of them is not a problem.
    pub fn usable(&self, caps: &Value, group: &Group) -> Usable {
        let found = caps["fields"].as_object();
        let mut good: Vec<Field> = Vec::new();
        let mut bad: Vec<(&str, String)> = Vec::new();
        for (name, types) in found.into_iter().flatten() {
            for (kind, cap) in types.as_object().into_iter().flatten() {
                if ["object", "nested", "unmapped"].contains(&kind.as_str()) || name == "message" {
                    continue;
                }
                let want = want(group, &self.rules, name, kind);
                if want == Want::No {
                    continue;
                }
                let Some(how) = How::from_type(kind) else {
                    // Some sources store an IPv4 address as a number
                    let number = Class::of(group.kind) == Class::Ip
                        && ["long", "unsigned_long", "integer"].contains(&kind.as_str());
                    if want == Want::Named || number {
                        bad.push((name, format!("has type {kind}")));
                    }
                    continue;
                };
                let how = if how == How::Keyword && is_runtime(caps, name) { How::Runtime } else { how };
                let field = Field { name: name.clone(), how, nested: nested_path(caps, name) };
                if cap["searchable"] != json!(true) {
                    bad.push((name, "is not indexed".into()));
                } else if how == How::Ip && Class::of(group.kind) != Class::Ip {
                    bad.push((name, "has type ip".into()));
                } else if how == How::Text && !group.kind.in_text() {
                    let what = if group.kind == Kind::Cidr { "ranges" } else { "subdomains" };
                    bad.push((name, format!("is text, where {what} can't be matched")));
                } else {
                    if how != How::Ip && self.v6_ranges.contains(group) {
                        bad.push((name, format!("is a {}, where IPv6 ranges can't be matched", how.name())));
                    }
                    good.push(field);
                }
            }
        }
        // The same values can be mapped in two ways. One is enough, and the
        // stricter type is exact.
        good.sort_by(|a, b| (a.how, a.name.len(), &a.name).cmp(&(b.how, b.name.len(), &b.name)));
        let mut seen = BTreeSet::new();
        good.retain(|field| seen.insert(base(&field.name).to_string()));
        bad.retain(|(name, _)| good.iter().any(|field| field.name == *name) || !seen.contains(base(name)));
        good.sort();

        if self.search_message && group.kind.in_text() {
            for (kind, cap) in caps["fields"]["message"].as_object().into_iter().flatten() {
                if How::from_type(kind) == Some(How::Text) && cap["searchable"] == json!(true) {
                    good.push(Field { name: "message".into(), how: How::Text, nested: None });
                } else if kind != "object" && kind != "unmapped" {
                    bad.push(("message", "is not searchable text".into()));
                }
            }
        }
        let problem = bad.iter().map(|(name, why)| format!("{name} {why}")).collect::<Vec<_>>().join("; ");
        Usable { fields: good, problem: (!problem.is_empty()).then_some(problem) }
    }

    /// Can a filter keep this index from being searched properly?
    pub fn blocked(&self, caps: &Value) -> Option<Blocked> {
        let mut unmapped = false;
        for Filter { field, operator, .. } in &self.filters {
            match caps["fields"][field].as_object() {
                Some(types) if types.values().any(|cap| cap["searchable"] != json!(true)) => {
                    return Some(Blocked::Problem(format!("{field} (in a filter, not indexed)")));
                }
                Some(_) if nested_path(caps, field).is_some() => {
                    return Some(Blocked::Problem(format!("{field} (in a filter, inside a nested object)")));
                }
                Some(_) => {}
                None => unmapped |= matches!(operator, Operator::Is | Operator::Exists),
            }
        }
        unmapped.then_some(Blocked::Unmapped)
    }

    /// Names and patterns that someone typed, rather than lauger's own
    fn typed(&self) -> BTreeSet<&str> {
        let classes: BTreeSet<Class> = self.groups.iter().map(|group| Class::of(group.kind)).collect();
        let own = self
            .groups
            .iter()
            .flat_map(|group| strings(&group.fields).filter(|field| *field != AUTOMATIC && !group.kind.is_ours(field)));
        own.chain(classes.iter().flat_map(|class| strings(&self.rules.of(*class).add)))
            .chain(self.filters.iter().map(|filter| filter.field.as_str()))
            .collect()
    }
}

/// Ask about fields. Elasticsearch refuses patterns that are too complex together,
/// so ask for fewer at once until it accepts them, and remember that in `at_once`.
async fn ask(
    elastic: &Elastic,
    indices: &str,
    options: &str,
    names: &[String],
    at_once: &AtomicUsize,
) -> Result<Vec<Value>> {
    'smaller: loop {
        let size = at_once.load(Ordering::Relaxed).min(names.len()).max(1);
        let mut replies = Vec::new();
        for part in names.chunks(size) {
            match elastic.field_caps(indices, options, &json!({ "fields": part })).await {
                Ok(reply) => replies.push(reply),
                Err(error) if size > 1 && is_too_complex(&error) => {
                    at_once.fetch_min(size.div_ceil(2), Ordering::Relaxed);
                    continue 'smaller;
                }
                Err(error) => return Err(error),
            }
        }
        return Ok(replies);
    }
}

fn is_too_complex(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpError>().is_some_and(|error| error.status == 400 && error.reason.contains("too complex"))
}

/// Runtime fields can also come in groups, such as `net` with `net.ip`
fn is_runtime(caps: &Value, name: &str) -> bool {
    let parents = name.match_indices('.').map(|(at, _)| &name[..at]);
    parents.chain([name]).any(|name| caps["runtime"][name].is_object())
}

/// The nested object that a field is in. Elasticsearch lists the parents of
/// every field it returns.
fn nested_path(caps: &Value, name: &str) -> Option<String> {
    let parents = name.rmatch_indices('.').map(|(at, _)| &name[..at]);
    parents.into_iter().find(|parent| caps["fields"][*parent]["nested"].is_object()).map(String::from)
}

/// Split a reply about many indices into one for each, as if it had been asked
/// for on its own.
pub fn split(reply: &Value) -> HashMap<String, Value> {
    let list = |names: &Value| -> Option<BTreeSet<String>> {
        names.as_array().map(|names| names.iter().filter_map(|name| name.as_str().map(String::from)).collect())
    };
    let mut split: HashMap<String, Map<String, Value>> =
        list(&reply["indices"]).unwrap_or_default().into_iter().map(|name| (name, Map::new())).collect();
    for (field, types) in reply["fields"].as_object().into_iter().flatten() {
        for (kind, cap) in types.as_object().into_iter().flatten().filter(|(kind, _)| *kind != "unmapped") {
            let unsearchable = list(&cap["non_searchable_indices"]);
            let add = |name: &str, fields: &mut Map<String, Value>| {
                let searchable = match &unsearchable {
                    Some(names) => !names.contains(name),
                    None => cap["searchable"] == json!(true),
                };
                let types = fields.entry(field.clone()).or_insert_with(|| json!({}));
                types[kind] = json!({ "searchable": searchable });
            };
            match list(&cap["indices"]) {
                Some(with) => with.iter().for_each(|name| {
                    if let Some(fields) = split.get_mut(name) {
                        add(name, fields);
                    }
                }),
                // Without a list, this is true of every index
                None => split.iter_mut().for_each(|(name, fields)| add(name, fields)),
            }
        }
    }
    split.into_iter().map(|(name, fields)| (name, json!({ "fields": fields }))).collect()
}

/// The fields of some indices, together if possible. None means that they
/// could not be read, which must never pass for having none.
pub async fn fetch_each(lookup: &Lookup, elastic: &Elastic, names: &[String]) -> Vec<Option<Value>> {
    let mut found = Vec::new();
    let mut queue = vec![names];
    while let Some(part) = queue.pop() {
        match lookup.fetch(elastic, &part.join(",")).await {
            Ok(mut caps) => found.extend(part.iter().map(|name| caps.remove(name))),
            // One index that has just moved must not hide the others
            Err(error) if part.len() > 1 && !is_timeout(&error) => {
                let (first, second) = part.split_at(part.len() / 2);
                queue.extend([second, first]); // the last goes first
            }
            Err(_) => found.extend(part.iter().map(|_| None)),
        }
    }
    found
}

// What a search is going to use, to show before it starts

#[derive(Debug, Clone, Default)]
struct Seen {
    /// And in how many indices
    fields: BTreeMap<Field, usize>,
    problems: BTreeMap<String, usize>,
    without: usize,
    without_in: BTreeSet<String>,
    /// How many indices are in scope for these IOCs
    indices: usize,
}

/// The fields found in all the indices of a search
#[derive(Debug, Clone, Default)]
pub struct Survey {
    indices: usize,
    /// Indices whose fields could not be read yet
    unread: usize,
    groups: BTreeMap<Group, Seen>,
    /// Typed names and patterns that no index has a field for
    missing: BTreeSet<String>,
    suggested: BTreeMap<Class, Vec<(String, String)>>,
    /// For each index, something that changes with the fields a search would use
    pub fingerprints: HashMap<String, String>,
}

/// `names` are indices, and `source_name` turns one into the name to show. An index counts
/// only for the types of IOC that it is in scope for.
pub async fn survey(
    elastic: &Elastic,
    scope: &Scope,
    only: &OnlyFor,
    names: Vec<String>,
    parallel: usize,
    source_name: fn(&str) -> String,
) -> Survey {
    let lookup = Lookup::new(scope);
    let mut survey = Survey { indices: names.len(), ..Default::default() };
    survey.groups = lookup.groups.iter().map(|group| (group.clone(), Seen::default())).collect();
    let is_in_scope = |name: &str, group: &Group| {
        only.get(&*original_name(name)).is_none_or(|classes| classes.contains(&Class::of(group.kind)))
    };
    for name in &names {
        for (group, seen) in &mut survey.groups {
            seen.indices += usize::from(is_in_scope(name, group));
        }
    }
    let mut missing = lookup.typed();
    let mut replies = stream::iter(request::groups(names))
        .map(|names| {
            let lookup = &lookup;
            async move {
                let caps = fetch_each(lookup, elastic, &names).await;
                (names, caps)
            }
        })
        .buffer_unordered(parallel);
    while let Some((names, all)) = replies.next().await {
        for (name, caps) in names.iter().zip(all) {
            let Some(caps) = caps else {
                survey.unread += 1;
                continue;
            };
            if let Some(fields) = caps["fields"].as_object() {
                missing.retain(|typed| !fields.keys().any(|field| listed([*typed].into_iter(), field)));
            }
            let blocked = lookup.blocked(&caps);
            let mut all = Vec::new();
            for (group, seen) in survey.groups.iter_mut().filter(|(group, _)| is_in_scope(name, group)) {
                let usable = match &blocked {
                    Some(Blocked::Problem(problem)) => Usable { fields: Vec::new(), problem: Some(problem.clone()) },
                    Some(Blocked::Unmapped) => Usable::default(),
                    None => lookup.usable(&caps, group),
                };
                all.push(format!("{} {usable:?}", group.name()));
                if !usable.is_covered(group) && usable.problem.is_none() {
                    seen.without += 1;
                    seen.without_in.insert(source_name(name));
                }
                for field in usable.fields {
                    *seen.fields.entry(field).or_default() += 1;
                }
                if let Some(problem) = usable.problem {
                    *seen.problems.entry(problem).or_default() += 1;
                }
            }
            survey.fingerprints.insert(name.clone(), hash(&all));
        }
    }
    drop(replies);
    survey.missing = missing.into_iter().map(String::from).collect();
    let classes: BTreeSet<Class> = survey.groups.keys().map(|group| Class::of(group.kind)).collect();
    // Types that share their data are looked up together
    let mut by_target: BTreeMap<&str, Vec<Class>> = BTreeMap::new();
    for class in classes {
        if let Some(target) = scope.target_for(class) {
            by_target.entry(target).or_default().push(class);
        }
    }
    for (target, classes) in by_target {
        match union(elastic, target, HINTS).await {
            Ok(all) => survey.suggested.extend(suggest(&all, &scope.rules, classes)),
            Err(error) => eprintln!("Could not look for more fields to suggest: {error:#}"),
        }
    }
    survey
}

impl Survey {
    /// For the web API (see API.md)
    pub fn record(&self) -> Value {
        let types: Vec<Value> = self
            .groups
            .iter()
            .map(|(group, seen)| {
                let mut fields: Vec<_> = seen.fields.iter().collect();
                fields.sort_by_key(|(_, indices)| std::cmp::Reverse(**indices));
                let fields: Vec<Value> = fields
                    .into_iter()
                    .map(|(Field { name, how, nested }, indices)| {
                        json!({ "field": name, "type": how.name(), "nested": nested, "indices": indices })
                    })
                    .collect();
                let problems: Vec<Value> = seen
                    .problems
                    .iter()
                    .map(|(detail, indices)| json!({ "detail": detail, "indices": indices }))
                    .collect();
                json!({
                    "ioc_type": group.kind.name(), "asked": group.fields, "fields": fields, "not_searchable": problems,
                    "indices": seen.indices, "indices_without": seen.without,
                    "without": seen.without_in.iter().take(NAMES_SHOWN).collect::<Vec<_>>(),
                    "without_count": seen.without_in.len()
                })
            })
            .collect();
        json!({
            "indices": self.indices, "unread": self.unread, "types": types, "missing": self.missing,
            "suggested": suggestions(&self.suggested)
        })
    }

    pub fn print(&self) {
        println!("\nFields to search");
        for (group, seen) in &self.groups {
            let mut fields: Vec<_> = seen.fields.iter().collect();
            fields.sort_by_key(|(_, indices)| std::cmp::Reverse(**indices));
            let shown: Vec<String> =
                fields.iter().map(|(field, indices)| format!("{} ({indices})", field.name)).collect();
            let shown = if seen.indices == 0 && self.indices > 0 {
                "not searched, because no data was chosen for these".into()
            } else if shown.is_empty() {
                "NONE".into()
            } else {
                shown.join(", ")
            };
            println!("  {:<18} {shown}", group.kind.name());
            if seen.without > 0 {
                let names: Vec<&str> = seen.without_in.iter().take(3).map(String::as_str).collect();
                let more = if seen.without_in.len() > 3 { ", ..." } else { "" };
                println!("  {:<18} nothing to search in {} indices: {}{more}", "", seen.without, names.join(", "));
            }
            for (problem, indices) in &seen.problems {
                println!("  {:<18} not searchable in {indices} indices: {problem}", "");
            }
        }
        println!("  The numbers are indices, of {}.", self.indices);
        if self.unread > 0 {
            println!("  The fields of {} indices could not be read yet.", self.unread);
        }
        if !self.missing.is_empty() {
            let names: Vec<&str> = self.missing.iter().map(String::as_str).collect();
            println!("  In no index: {}. Check the spelling.", names.join(", "));
        }
        for (class, fields) in &self.suggested {
            let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
            println!("  Not used, but may hold {}: {}", class.plural(), names.join(", "));
        }
    }
}

/// The fields a search used for a group of IOCs, from a survey's record
pub fn from_record(record: &Value, group: &Group) -> Vec<Field> {
    let types = record["types"].as_array().into_iter().flatten();
    let same = |one: &&Value| one["ioc_type"] == group.kind.name() && one["asked"] == json!(group.fields);
    let found = types.filter(same).flat_map(|one| one["fields"].as_array().into_iter().flatten());
    let mut seen = BTreeSet::new();
    found
        .filter_map(|field| {
            let name = field["field"].as_str()?;
            let how = How::from_type(field["type"].as_str()?)?;
            // A field can have another type elsewhere, but one search has to pick
            let nested = field["nested"].as_str().map(String::from);
            (name != "message" && seen.insert(name)).then(|| Field { name: name.into(), how, nested })
        })
        .collect()
}

// Suggestions, and the fields of data that is not being searched yet

/// Wide patterns for fields worth a second look. `hint` then goes by whole words.
const HINTS: &[&str] = &[
    "*ip*", "*IP*", "*Ip*", "*addr*", "*Addr*", "*domain*", "*Domain*", "*host*", "*Host*", "*dns*", "*DNS*", "*fqdn*",
    "*FQDN*", "*sni*", "*query*", "*Query*", "*hash*", "*Hash*", "*md5*", "*MD5*", "*sha1*", "*SHA1*", "*sha256*",
    "*SHA256*",
];

/// Every matching field in a target, with its types. Which index has which is
/// not looked up, so this takes few and small requests.
pub async fn union(elastic: &Elastic, target: &str, patterns: &[&str]) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let patterns: Vec<String> = patterns.iter().map(|pattern| pattern.to_string()).collect();
    let at_once = AtomicUsize::new(usize::MAX);
    let mut replies = Vec::new();
    for part in crate::plan::split_target(target) {
        let options = "filters=-metadata,-parent,-nested&filter_path=fields.*.*.searchable";
        replies.extend(ask(elastic, &part, options, &patterns, &at_once).await?);
    }
    for reply in &replies {
        for (name, types) in reply["fields"].as_object().into_iter().flatten() {
            let types = types.as_object().into_iter().flatten();
            if types.clone().any(|(_, cap)| cap["searchable"] == json!(true)) {
                all.entry(name.clone()).or_default().extend(types.map(|(kind, _)| kind.clone()));
            }
        }
    }
    Ok(all)
}

/// Fields by name, with their types
pub type Known = BTreeMap<String, BTreeSet<String>>;
/// For each class, the names and types of some fields
type ByClass = BTreeMap<Class, Vec<(String, String)>>;

/// All the fields of some data, those that would be searched for each class, and others that
/// may be worth adding. `targets` is as in `Scope`.
pub async fn look_up(
    elastic: &Elastic,
    target: &str,
    targets: &BTreeMap<Class, String>,
    rules: &Rules,
) -> Result<(Known, ByClass, ByClass)> {
    let (mut fields, mut all_used, mut all_suggested) = (Known::new(), ByClass::new(), ByClass::new());
    // Classes that share their data are looked up together
    let mut by_target: BTreeMap<&str, Vec<Class>> = BTreeMap::new();
    for class in CLASSES {
        let own = if targets.is_empty() { Some(target) } else { targets.get(&class).map(String::as_str) };
        if let Some(target) = own {
            by_target.entry(target).or_default().push(class);
        }
    }
    for (target, classes) in by_target {
        let all = union(elastic, target, &["*"]).await?;
        all_used.extend(used(&all, rules).into_iter().filter(|(class, _)| classes.contains(class)));
        all_suggested.extend(suggest(&all, rules, classes));
        for (name, types) in all {
            fields.entry(name).or_default().extend(types);
        }
    }
    Ok((fields, all_used, all_suggested))
}

/// Which of these fields would be searched for each class
pub fn used(all: &BTreeMap<String, BTreeSet<String>>, rules: &Rules) -> BTreeMap<Class, Vec<(String, String)>> {
    let mut used = BTreeMap::new();
    for class in CLASSES {
        let groups: Vec<Group> = class.kinds().iter().map(|kind| Group::automatic(*kind)).collect();
        let wanted = |name: &str, kind: &str| {
            How::from_type(kind).is_some() && groups.iter().any(|group| want(group, rules, name, kind) != Want::No)
        };
        let fields: Vec<(String, String)> = all
            .iter()
            .filter(|(name, types)| types.iter().any(|kind| wanted(name, kind)))
            // Only one way to store the same values is searched
            .filter(|(name, _)| base(name) == name.as_str() || !all.contains_key(base(name)))
            .map(|(name, types)| (name.clone(), types.iter().cloned().collect::<Vec<_>>().join(", ")))
            .collect();
        used.insert(class, fields);
    }
    used
}

/// Fields that look as if they could hold IOCs, but would not be searched
pub fn suggest(
    all: &BTreeMap<String, BTreeSet<String>>,
    rules: &Rules,
    classes: impl IntoIterator<Item = Class>,
) -> BTreeMap<Class, Vec<(String, String)>> {
    let used: BTreeSet<String> =
        self::used(all, rules).into_values().flatten().map(|(name, _)| base(&name).to_string()).collect();
    let mut suggested = BTreeMap::new();
    for class in classes {
        let fields: Vec<(String, String)> = all
            .iter()
            .filter(|(name, types)| {
                let fits = types.iter().any(|kind| match How::from_type(kind) {
                    Some(How::Ip) => class == Class::Ip,
                    Some(_) => hint(class, base(name)),
                    None => false,
                });
                let out = listed(strings(&rules.of(class).leave_out), name) || name.starts_with("threat.");
                fits && !out
                    && !used.contains(base(name))
                    && (base(name) == name.as_str() || !all.contains_key(base(name)))
            })
            .map(|(name, types)| (name.clone(), types.iter().cloned().collect::<Vec<_>>().join(", ")))
            .take(MAX_SUGGESTED)
            .collect();
        if !fields.is_empty() {
            suggested.insert(class, fields);
        }
    }
    suggested
}

pub fn suggestions(fields: &BTreeMap<Class, Vec<(String, String)>>) -> Value {
    fields
        .iter()
        .map(|(class, fields)| {
            let fields: Vec<Value> = fields.iter().map(|(name, kind)| json!({ "field": name, "type": kind })).collect();
            (class.name().to_string(), json!(fields))
        })
        .collect::<Map<_, _>>()
        .into()
}

/// For the `fields` command
pub async fn print_target(elastic: &Elastic, chosen: &Chosen) -> Result<()> {
    let (all, used, suggested) = look_up(elastic, &chosen.target, &chosen.targets, &chosen.rules).await?;
    ensure!(!all.is_empty(), "no fields found: check the target");
    for (class, fields) in &used {
        println!("Searched for {}", class.plural());
        if fields.is_empty() {
            println!("  NONE");
        }
        fields.iter().for_each(|(name, kind)| println!("  {name} ({kind})"));
        if let Some(fields) = suggested.get(class) {
            println!("  Not searched, but may hold {}:", class.plural());
            fields.iter().for_each(|(name, kind)| println!("    {name} ({kind})"));
        }
    }
    println!("\nChange them with --fields and --leave-out. An index can lack some of these fields.");
    Ok(())
}

/// Does the last word of a name suggest what it holds? "client_address" may hold
/// an IP, but "description" and "email.address" don't.
fn hint(class: Class, name: &str) -> bool {
    let words = words(name);
    let Some(last) = words.last().map(String::as_str) else {
        return false;
    };
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    match class {
        Class::Ip => {
            let joined = last.strip_suffix("ip").is_some_and(|start| {
                [
                    "",
                    "src",
                    "dst",
                    "dest",
                    "source",
                    "destination",
                    "client",
                    "server",
                    "remote",
                    "local",
                    "nat",
                    "peer",
                ]
                .contains(&start)
            });
            (joined || ["ips", "ipv4", "ipv6", "ipaddr", "ipaddress", "addr", "address"].contains(&last))
                && !has(&["mac", "email", "mail", "from", "to", "cc", "bcc", "sender", "reply", "memory", "street"])
        }
        Class::Domain => {
            ["domain", "hostname", "fqdn", "host", "sni", "rrname", "query"].contains(&last)
                || (last == "name" && has(&["host", "dns", "domain"]))
        }
        Class::Hash => ["hash", "md5", "sha1", "sha256", "checksum", "digest"].contains(&last),
        Class::Email => {
            ["email", "mail", "sender", "recipient", "recipients", "mailfrom", "rcptto"].contains(&last)
                || (last == "address"
                    && has(&["email", "mail", "from", "to", "cc", "bcc", "sender", "reply", "recipient"]))
        }
        Class::Filename => {
            ["filename", "image", "executable"].contains(&last) || (last == "name" && has(&["file", "process", "dll"]))
        }
    }
}

/// "winlog.event_data.SourceAddress" has winlog, event, data, source and address.
fn words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut before = '.';
    for c in name.chars() {
        let starts = !before.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && !before.is_ascii_uppercase());
        if c.is_ascii_alphanumeric() {
            if starts || words.is_empty() {
                words.push(String::new());
            }
            if let Some(word) = words.last_mut() {
                word.push(c.to_ascii_lowercase());
            }
        }
        before = c;
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ioc;
    use crate::time::Time;

    fn lookup(list: &str, rules: Rules, search_message: bool) -> Lookup {
        Lookup::new(&Scope {
            target: "logs".into(),
            targets: Default::default(),
            start: Time::now(),
            end: Time::now(),
            iocs: ioc::parse_list(list).unwrap(),
            rules,
            filters: Vec::new(),
            search_message,
            earlier: None,
            owner: None,
        })
    }

    fn rule(add: &[&str], leave_out: &[&str]) -> Rule {
        let owned = |list: &[&str]| list.iter().map(|name| name.to_string()).collect();
        Rule { add: owned(add), leave_out: owned(leave_out) }
    }

    /// An index with these fields, such as "dst_ip:keyword"
    fn index(fields: &[&str]) -> Value {
        let fields: Map<String, Value> = fields
            .iter()
            .map(|field| field.split_once(':').unwrap())
            .map(|(name, kind)| (name.to_string(), json!({ kind: { "searchable": kind != "nested" } })))
            .collect();
        json!({ "fields": fields })
    }

    fn names(usable: &Usable) -> Vec<&str> {
        usable.fields.iter().map(|field| field.name.as_str()).collect()
    }

    const IP: &str = "198.51.100.1";
    const SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn find(list: &str, rules: Rules, fields: &[&str]) -> (Vec<String>, Option<String>) {
        let lookup = lookup(list, rules, false);
        let usable = lookup.usable(&index(fields), &lookup.groups[0]);
        (names(&usable).into_iter().map(String::from).collect(), usable.problem)
    }

    #[test]
    fn patterns_match_names() {
        for (pattern, name, fit) in [
            ("dst_ip", "dst_ip", true),
            ("dst_ip", "x_dst_ip", false),
            ("*_ip", "dst_ip", true),
            ("*_ip", "_ip", true),
            ("*_ip", "dst_ip2", false),
            ("net.*.ip", "net.a.b.ip", true),
            ("net.*.ip", "net.ip", false),
            ("a*a", "a", false),
            ("*ab*b", "xab", false),
        ] {
            assert_eq!(fits(pattern, name), fit, "{pattern} {name}");
        }
        for bad in ["", "*", "a*", "*.*", "a b", "a,b", "a/b", "message"] {
            assert!(check_pattern(bad).is_err(), "{bad:?}");
        }
        assert!(check_pattern("*_ip").is_ok() && check_pattern("a").is_ok());
    }

    #[test]
    fn ips_are_found_by_type_and_by_name() {
        let fields = [
            "peer:ip",
            "dst_ip:keyword",
            "source.ip:ip",
            "host.ip:ip",
            "threat.indicator.ip:ip",
            "zip:keyword",
            "is_vpn_ip:boolean",
            "istio.pilot.no.ip:long",
        ];
        assert_eq!(
            find(IP, Rules::default(), &fields),
            (vec!["dst_ip".into(), "peer".into(), "source.ip".into()], None)
        );
    }

    #[test]
    fn analysts_can_add_and_leave_out_fields() {
        let rules = Rules { ip: rule(&["host.ip", "*_station"], &["peer", "dst_*"]), ..Default::default() };
        let fields = ["peer:ip", "dst_ip:keyword", "host.ip:ip", "base_station:keyword", "old_station:date"];
        assert_eq!(find(IP, rules, &fields), (vec!["base_station".into(), "host.ip".into()], None));
    }

    #[test]
    fn named_fields_that_cannot_be_searched_are_a_problem() {
        let rules = Rules { ip: rule(&["station"], &[]), ..Default::default() };
        let (names, problem) = find(IP, rules, &["station:long", "source.ip:date", "dst_ip:long", "is_vpn_ip:boolean"]);
        assert!(names.is_empty());
        assert_eq!(problem.unwrap(), "dst_ip has type long; source.ip has type date; station has type long");
    }

    #[test]
    fn values_mapped_twice_are_searched_once() {
        let fields = ["dst_ip:text", "dst_ip.keyword:keyword", "src_ip:ip", "src_ip.keyword:keyword", "nat_ip:text"];
        assert_eq!(find(IP, Rules::default(), &fields).0, ["dst_ip.keyword", "nat_ip", "src_ip"]);
        // A range can use the keyword, but not text alone
        let (names, problem) = find("198.51.100.0/24", Rules::default(), &fields);
        assert_eq!(names, ["dst_ip.keyword", "src_ip"]);
        assert_eq!(problem.unwrap(), "nat_ip is text, where ranges can't be matched");
        let (names, problem) = find("2001:db8::/32", Rules::default(), &["dst_ip:keyword", "src_ip:ip"]);
        assert_eq!(names, ["dst_ip", "src_ip"]);
        assert!(problem.unwrap().contains("IPv6 ranges"));
    }

    #[test]
    fn hashes_only_use_fields_for_their_kind() {
        let fields = ["file_md5:keyword", "file_sha256:keyword", "file_hash:keyword", "pe.imphash:keyword"];
        assert_eq!(find(SHA256, Rules::default(), &fields).0, ["file_hash", "file_sha256"]);
        let rules = Rules { hash: rule(&["*_md5", "ioc"], &["file_hash"]), ..Default::default() };
        assert_eq!(find(SHA256, rules, &["file_md5:keyword", "ioc:keyword", "file_hash:keyword"]).0, ["ioc"]);
    }

    #[test]
    fn exact_domains_leave_out_parent_domains() {
        let fields = ["url.domain:keyword", "url.registered_domain:keyword"];
        assert_eq!(find("bad.example,domain+exact", Rules::default(), &fields).0, ["url.domain"]);
        assert_eq!(find("bad.example", Rules::default(), &fields).0.len(), 2);
    }

    #[test]
    fn fields_in_nested_objects_know_their_path() {
        let lookup = lookup(IP, Rules::default(), false);
        let caps = index(&["net:nested", "net.peer.ip:ip", "source.ip:ip"]);
        let paths: Vec<_> =
            lookup.usable(&caps, &lookup.groups[0]).fields.into_iter().map(|field| field.nested).collect();
        assert_eq!(paths, [Some("net".into()), None]);
    }

    #[test]
    fn message_text_is_only_searched_when_asked_for() {
        let caps = index(&["message:match_only_text", "source.ip:ip"]);
        for (list, on, expected) in [
            (IP, false, vec!["source.ip"]),
            (IP, true, vec!["source.ip", "message"]),
            ("198.51.100.0/24", true, vec!["source.ip"]),
        ] {
            let lookup = lookup(list, Rules::default(), on);
            assert_eq!(names(&lookup.usable(&caps, &lookup.groups[0])), expected);
        }
    }

    #[test]
    fn replies_about_many_indices_are_split() {
        let split = split(&json!({
            "indices": ["a", "b", "c"],
            "fields": {
                "source.ip": { "ip": { "searchable": true } },
                "url.domain": {
                    "keyword": { "searchable": false, "indices": ["a", "b"], "non_searchable_indices": ["b"] },
                    "unmapped": { "searchable": false, "indices": ["c"] }
                }
            }
        }));
        let lookup = lookup("bad.example", Rules::default(), false);
        let usable = |name: &str| lookup.usable(&split[name], &lookup.groups[0]);
        assert_eq!(names(&usable("a")), ["url.domain"]);
        assert_eq!(usable("b").problem.unwrap(), "url.domain is not indexed");
        assert_eq!(usable("c"), Usable::default());
        assert!(split["c"]["fields"]["source.ip"]["ip"].is_object());
    }

    #[tokio::test]
    async fn patterns_that_are_too_complex_together_are_asked_for_in_parts() {
        let elastic = crate::fake::fake(|path, body| {
            if path.contains("_mapping") {
                return (200, json!({}));
            }
            let asked = body["fields"].as_array().unwrap();
            if asked.len() > 10 {
                return (400, json!({ "error": { "reason": "The field names are too complex to process." } }));
            }
            let with = |name: &str| asked.contains(&json!(name)) && !path.contains("types=ip");
            let fields: Map<String, Value> = ["dst_ip", "url.domain"]
                .into_iter()
                .filter(|name| with(if *name == "dst_ip" { "*_ip" } else { name }))
                .map(|name| (name.to_string(), json!({ "keyword": { "searchable": true } })))
                .collect();
            (200, json!({ "indices": ["day"], "fields": fields }))
        })
        .await;
        let lookup = lookup("198.51.100.1\nbad.example", Rules::default(), false);
        let (_, caps) = lookup.fetch_one(&elastic, "day").await.unwrap();
        assert_eq!(caps["fields"].as_object().unwrap().keys().collect::<Vec<_>>(), ["dst_ip", "url.domain"]);
        assert!(lookup.at_once.load(Ordering::Relaxed) <= 10);
    }

    #[test]
    fn filter_fields_must_be_searchable() {
        let blocked = |caps: Value, operator| {
            let filter = Filter { field: "host.name".into(), operator, values: vec!["web".into()] };
            Lookup { filters: vec![filter], ..lookup(IP, Rules::default(), false) }.blocked(&json!({ "fields": caps }))
        };
        let mapped = |searchable: bool| json!({ "host.name": { "keyword": { "searchable": searchable } } });
        assert_eq!(blocked(mapped(true), Operator::Is), None);
        assert!(matches!(blocked(mapped(false), Operator::IsNot), Some(Blocked::Problem(_))));
        assert_eq!(blocked(json!({}), Operator::Is), Some(Blocked::Unmapped));
        assert_eq!(blocked(json!({}), Operator::NotExists), None);
        let nested = json!({ "host": { "nested": {} }, "host.name": { "keyword": { "searchable": true } } });
        assert!(matches!(blocked(nested, Operator::Is), Some(Blocked::Problem(_))));
    }

    #[test]
    fn likely_fields_are_suggested() {
        let all: BTreeMap<String, BTreeSet<String>> = [
            ("host.ip", "ip"),
            ("dst_ip", "keyword"),
            ("client_address", "keyword"),
            ("email.from.address", "keyword"),
            ("description", "text"),
            ("recipient", "keyword"),
            ("winlog.event_data.RemoteHost", "keyword"),
            ("host.name", "keyword"),
            ("file_sha256", "keyword"),
            ("commit_hash", "keyword"),
            ("hashes_seen", "long"),
        ]
        .into_iter()
        .map(|(name, kind)| (name.to_string(), BTreeSet::from([kind.to_string()])))
        .collect();
        let names = |found: &BTreeMap<Class, Vec<(String, String)>>, class| -> Vec<String> {
            found.get(&class).into_iter().flatten().map(|(name, _)| name.clone()).collect()
        };
        let suggested = suggest(&all, &Rules::default(), CLASSES);
        assert_eq!(names(&suggested, Class::Ip), ["client_address", "host.ip"]);
        assert_eq!(names(&suggested, Class::Domain), ["host.name", "winlog.event_data.RemoteHost"]);
        assert_eq!(names(&suggested, Class::Hash), ["commit_hash"]);
        assert_eq!(names(&used(&all, &Rules::default()), Class::Ip), ["dst_ip"]);
        // Once left out or added, they are not suggested again
        let rules = Rules { ip: rule(&["client_address"], &["host.ip"]), ..Default::default() };
        assert!(names(&suggest(&all, &rules, CLASSES), Class::Ip).is_empty());
    }

    #[test]
    fn flattened_fields_are_searched_but_do_not_count_as_covered() {
        let usable = |list: &str, rules: Rules, fields: &[&str]| {
            let lookup = lookup(list, rules, false);
            let usable = lookup.usable(&index(fields), &lookup.groups[0]);
            (names(&usable).join(" "), usable.is_covered(&lookup.groups[0]))
        };
        for list in [IP, "bad.example", SHA256] {
            assert_eq!(
                usable(list, Rules::default(), &["labels:flattened", "threat.x:flattened"]),
                ("labels".into(), false)
            );
        }
        assert_eq!(usable(IP, Rules::default(), &["labels:flattened", "src:ip"]), ("labels src".into(), true));
        let out = Rules { ip: rule(&[], &["labels"]), ..Default::default() };
        assert_eq!(usable(IP, out, &["labels:flattened"]), (String::new(), false));
    }

    #[test]
    fn keywords_made_by_a_script_are_told_apart() {
        let lookup = lookup("bad.example", Rules::default(), false);
        let mut caps = index(&["dns_query:keyword", "net.query_name:keyword", "url_domain:keyword"]);
        caps["runtime"] = json!({ "dns_query": { "type": "keyword" }, "net": { "type": "composite" } });
        let how: Vec<How> = lookup.usable(&caps, &lookup.groups[0]).fields.iter().map(|field| field.how).collect();
        assert_eq!(how, [How::Runtime, How::Runtime, How::Keyword]);
        assert_eq!(How::from_type(How::Runtime.name()), Some(How::Runtime)); // it is saved by name
    }
}
