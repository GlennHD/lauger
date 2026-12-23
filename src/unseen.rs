//! Values that are in the events, but that no search can find.
//!
//! Elasticsearch keeps an event even if it can't index all of it: a field may not
//! be mapped, or a value may be too long or not fit the field's type. An IOC in
//! there would look like "no match", so a search states which fields it affects.

use crate::Elastic;
use crate::fields::{Field, How};
use crate::ioc::Kind;
use crate::remote;
use crate::request::{self, Slice, range};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Events to look at for fields that are not mapped
const SAMPLE: usize = 50;
/// The most names of ignored fields to read from one index
const MAX_FIELDS: usize = 10_000;

#[derive(Debug, PartialEq)]
pub enum Unseen {
    /// Some values of a field that is searched. If only longer values than
    /// `above` were left out, that is no problem for a shorter IOC.
    Ignored { field: String, events: u64, above: Option<u64> },
    /// A field that is not mapped, and what type it seems to have
    Unmapped { field: String, kind: &'static str },
    /// There are more fields with ignored values than lauger reads, so any IOC could be in one
    TooMany,
}

impl Unseen {
    /// Why this matters to an IOC of this kind, searched by these fields
    pub fn problem(&self, kind: Kind, used: &[Field], wants: impl Fn(&str, &str) -> bool) -> Option<String> {
        match self {
            Unseen::Ignored { field, events, above } => {
                let matters =
                    used.iter().any(|used| used.name == *field) && above.is_none_or(|above| above < kind.longest());
                matters.then(|| format!("{field} has values that Elasticsearch did not index, in {events} events"))
            }
            Unseen::Unmapped { field, kind } => {
                wants(field, kind).then(|| format!("{field} is not mapped, but events have it"))
            }
            Unseen::TooMany => {
                Some(format!("more than {MAX_FIELDS} fields have values that Elasticsearch did not index"))
            }
        }
    }
}

/// Look for them in one index. `caps` comes from `Lookup::fetch`, and says
/// whether there is anything to look for, so most indices need no request.
pub async fn find(
    elastic: &Elastic,
    index: &str,
    caps: &Value,
    used: &BTreeSet<Field>,
    slice: Slice,
    timeout: u64,
) -> Result<Vec<Unseen>> {
    let mut found = Vec::new();
    if caps["fields"]["_ignored"].is_object() {
        found.extend(ignored(elastic, index, caps, used, slice, timeout).await?);
    }
    if caps["hides_fields"] == json!(true) {
        let body = json!({ "size": SAMPLE, "track_total_hits": false, "query": range(slice) });
        let reply = request::complete(elastic, index, None, body, timeout).await?;
        let mut kinds = BTreeMap::new();
        for hit in reply["hits"]["hits"].as_array().into_iter().flatten() {
            unmapped(caps, "", &hit["_source"], &mut kinds);
        }
        found.extend(kinds.into_iter().map(|(field, kind)| Unseen::Unmapped { field, kind }));
    }
    Ok(found)
}

/// Fields with values that Elasticsearch did not index. It lists their names in
/// the `_ignored` field of each event.
async fn ignored(
    elastic: &Elastic,
    index: &str,
    caps: &Value,
    used: &BTreeSet<Field>,
    slice: Slice,
    timeout: u64,
) -> Result<Vec<Unseen>> {
    let body = json!({
        "size": 0, "query": range(slice),
        "aggs": { "ignored": { "terms": { "field": "_ignored", "size": MAX_FIELDS } } }
    });
    let reply = request::complete(elastic, index, None, body, timeout).await?;
    let list = &reply["aggregations"]["ignored"];
    let buckets = list["buckets"].as_array().context("no list of ignored fields")?;
    let counts: BTreeMap<&str, u64> =
        buckets.iter().filter_map(|bucket| Some((bucket["key"].as_str()?, bucket["doc_count"].as_u64()?))).collect();
    if counts.is_empty() {
        return Ok(Vec::new()); // only outside the time range
    }

    // `_ignored` has the real name of a field, and a search may use an alias
    let mut stored = BTreeMap::new();
    let here =
        if remote::is_remote(index) { Vec::new() } else { used.iter().map(|field| field.name.clone()).collect() };
    for names in request::groups(here) {
        let path = format!("{index}/_mapping/field/{}?include_defaults=true", names.join(","));
        let reply = elastic.get(&path).await?;
        for one in reply.as_object().into_iter().flat_map(|indices| indices.values()) {
            for (name, field) in one["mappings"].as_object().into_iter().flatten() {
                let options = field["mapping"].as_object().and_then(|options| options.values().next());
                let options = options.unwrap_or(&Value::Null);
                let real = options["path"].as_str().unwrap_or(name).to_string();
                stored.insert(name.clone(), (real, options["ignore_above"].as_u64()));
            }
        }
    }
    // Another cluster doesn't say which fields are aliases, only what fields there are
    let mut behind_aliases = BTreeSet::new();
    let mut aliases = Vec::new();
    if remote::is_remote(index) {
        let names: Vec<String> = used.iter().map(|field| field.name.clone()).collect();
        let real = remote::exist(elastic, &[index.to_string()], &names).await?.remove(index).unwrap_or_default();
        aliases.extend(names.iter().filter(|name| !real.contains(*name)).cloned());
        behind_aliases.extend(real.into_iter().filter(|name| !names.contains(name)));
    }
    let mut found = Vec::new();
    for (_, events) in counts.iter().filter(|(ignored, _)| behind_aliases.contains(**ignored)) {
        let one = |field: &String| Unseen::Ignored { field: field.clone(), events: *events, above: None };
        found.extend(aliases.iter().map(one));
    }
    if list["sum_other_doc_count"] != json!(0) {
        found.push(Unseen::TooMany);
    }
    let mut known = BTreeSet::new();
    for Field { name, .. } in used {
        let (real, above) = stored.get(name).cloned().unwrap_or((name.clone(), None));
        // OpenTelemetry data can be searched without the "attributes." in front
        let same =
            |ignored: &str| ignored == real || ignored.strip_suffix(name).is_some_and(|start| start.ends_with('.'));
        for (ignored, events) in counts.iter().filter(|(ignored, _)| same(ignored)) {
            known.insert(*ignored);
            found.push(Unseen::Ignored { field: name.clone(), events: *events, above });
        }
    }
    // An index can stop mapping new fields once it has too many
    let others = counts.keys().filter(|name| !known.contains(*name) && !caps["fields"][**name].is_object());
    found.extend(others.map(|name| Unseen::Unmapped { field: name.to_string(), kind: "" }));
    Ok(found)
}

/// Collect the fields of an event that are not in the index's mapping. `caps` only
/// lists fields that could hold IOCs, and so does whoever reads the result.
fn unmapped(caps: &Value, name: &str, value: &Value, found: &mut BTreeMap<String, &'static str>) {
    let is_flattened = caps["fields"][name][How::Flattened.name()].is_object();
    match value {
        Value::Array(values) => values.iter().for_each(|value| unmapped(caps, name, value, found)),
        Value::Object(fields) if !is_flattened => {
            for (key, value) in fields {
                let name = if name.is_empty() { key.clone() } else { format!("{name}.{key}") };
                unmapped(caps, &name, value, found);
            }
        }
        Value::String(text) if !text.is_empty() && !caps["fields"][name].is_object() => {
            let kind = if text.parse::<IpAddr>().is_ok() { "ip" } else { "" };
            let known = found.entry(name.to_string()).or_default();
            if known.is_empty() {
                *known = kind;
            }
        }
        _ => {}
    }
}

/// Can events in this index have fields that the mapping leaves out?
pub fn hides_fields(mapping: &Value) -> bool {
    let is_off = |value: &Value| *value == json!(false) || *value == json!("false");
    mapping.as_object().into_iter().flatten().any(|(key, value)| match key.as_str() {
        "dynamic" | "enabled" if !value.is_object() => is_off(value),
        // Settings such as _source and _data_stream_timestamp
        key if key.starts_with('_') && value["enabled"].is_boolean() => false,
        _ => hides_fields(value),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::fake;

    fn field(name: &str, how: How) -> Field {
        Field { name: name.into(), how, nested: None }
    }

    #[test]
    fn mappings_that_leave_fields_out_are_noticed() {
        for (mapping, hides) in [
            (json!({ "dynamic": "false" }), true),
            (json!({ "dynamic": "true", "_data_stream_timestamp": { "enabled": true } }), false),
            (json!({ "dynamic": "strict", "_source": { "enabled": false } }), false),
            (json!({ "properties": { "a": { "properties": { "raw": { "enabled": false } } } } }), true),
            // Fields that happen to have these names
            (json!({ "properties": { "enabled": { "type": "boolean" }, "dynamic": { "type": "long" } } }), false),
            (Value::Null, false),
        ] {
            assert_eq!(hides_fields(&mapping), hides, "{mapping}");
        }
    }

    #[tokio::test]
    async fn fields_that_are_not_mapped_are_found_in_a_sample() {
        let elastic = fake(|_, _| {
            let event = json!({
                "source": { "ip": "10.0.0.1" }, "labels": { "dst_ip": "10.0.0.2" }, "port": 443, "empty": "",
                "flows": [{ "peer": "-" }, { "peer": "10.0.0.3" }], "query_name": "a.example"
            });
            (200, json!({ "timed_out": false, "_shards": { "total": 1, "successful": 1, "failed": 0 }, "hits": { "hits": [{ "_source": event }] } }))
        })
        .await;
        let caps =
            json!({ "hides_fields": true, "fields": { "source.ip": { "ip": {} }, "labels": { "flattened": {} } } });
        let found = find(&elastic, "day", &caps, &BTreeSet::new(), Slice { from: 0, to: 1 }, 1).await.unwrap();
        let unmapped = |field: &str, kind| Unseen::Unmapped { field: field.into(), kind };
        assert_eq!(found, [unmapped("flows.peer", "ip"), unmapped("query_name", "")]);
        let problem = |wanted: bool| found[0].problem(Kind::Ip, &[], |_, kind| wanted && kind == "ip");
        assert_eq!(
            (problem(true).unwrap().as_str(), problem(false)),
            ("flows.peer is not mapped, but events have it", None)
        );
    }

    #[tokio::test]
    async fn ignored_values_are_a_problem_if_they_could_be_an_ioc() {
        let elastic = fake(|path, _| {
            if path.contains("_mapping/field") {
                return (
                    200,
                    json!({ "day": { "mappings": {
                    "dst_ip": { "mapping": { "dst_ip": { "type": "alias", "path": "f1" } } },
                    "url.domain": { "mapping": { "domain": { "type": "keyword", "ignore_above": 1024 } } },
                    "file_hash": { "mapping": { "file_hash": { "type": "keyword", "ignore_above": 50 } } }
                } } }),
                );
            }
            let names = ["f1", "url.domain", "file_hash", "new_ip", "note"];
            let buckets = names.map(|name| json!({ "key": name, "doc_count": 3 }));
            (
                200,
                json!({
                    "timed_out": false, "_shards": { "total": 1, "successful": 1, "failed": 0 },
                    "aggregations": { "ignored": { "sum_other_doc_count": 0, "buckets": buckets } }
                }),
            )
        })
        .await;
        let caps = json!({ "fields": { "_ignored": { "_ignored": {} }, "note": { "text": {} } } });
        let used = [field("dst_ip", How::Ip), field("url.domain", How::Keyword), field("file_hash", How::Keyword)];
        let found =
            find(&elastic, "day", &caps, &used.iter().cloned().collect(), Slice { from: 0, to: 1 }, 1).await.unwrap();
        let problems = |kind, used: &[Field]| -> Vec<String> {
            found
                .iter()
                .filter_map(|one| one.problem(kind, used, |name, _| kind == Kind::Ip && name.ends_with("_ip")))
                .collect()
        };
        let why = "has values that Elasticsearch did not index, in 3 events";
        assert_eq!(
            problems(Kind::Ip, &used[..1]),
            [format!("dst_ip {why}"), "new_ip is not mapped, but events have it".into()]
        );
        assert!(problems(Kind::Domain, &used[1..2]).is_empty()); // only longer ones were left out
        assert_eq!(problems(Kind::Sha256, &used[2..]), [format!("file_hash {why}")]);
        assert!(problems(Kind::Md5, &used[2..]).is_empty());
    }

    #[tokio::test]
    async fn more_ignored_fields_than_lauger_reads_are_a_problem_for_every_ioc() {
        let elastic = fake(|_, _| {
            let list = json!({ "sum_other_doc_count": 5, "buckets": [{ "key": "note", "doc_count": 9 }] });
            let shards = json!({ "total": 1, "successful": 1, "failed": 0 });
            (200, json!({ "timed_out": false, "_shards": shards, "aggregations": { "ignored": list } }))
        })
        .await;
        let caps = json!({ "fields": { "_ignored": { "_ignored": {} }, "note": { "text": {} } } });
        let found = find(&elastic, "day", &caps, &BTreeSet::new(), Slice { from: 0, to: 1 }, 1).await.unwrap();
        assert_eq!(found, [Unseen::TooMany]);
        for kind in [Kind::Ip, Kind::Subdomains, Kind::Md5] {
            let problem = found[0].problem(kind, &[], |_, _| false).unwrap();
            assert_eq!(problem, "more than 10000 fields have values that Elasticsearch did not index");
        }
    }
}
