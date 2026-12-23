//! Data on other clusters, which Elasticsearch calls `cluster:index` (cross-cluster search).
//!
//! Only searches and field lookups reach another cluster. Settings, mappings, sizes and
//! nodes don't, so what a plan needs comes from those two:
//!
//! - **Which indices there are:** from a field lookup. Unlike the API made for that, it says
//!   when a cluster didn't answer.
//! - **Their tier:** from the `_tier` field. Their size stays unknown.
//! - **Their state:** unknown too, so results from an earlier search are never used again.
//! - **What a role hides:** from what "profile" says about a query, see `hidden`.
//!
//! By default Elasticsearch leaves out a cluster that it can't reach, and replies as if
//! nothing was wrong. `skipped` turns that into an error, for every reply.

use crate::fields::split as split_caps;
use crate::plan::Settings;
use crate::{Elastic, HttpError, is_busy, request};
use anyhow::{Context, Error, Result};
use futures::{StreamExt, future, stream};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

const SUGGEST_TIMEOUT: Duration = Duration::from_secs(3);
const STATES_TIMEOUT: Duration = Duration::from_secs(10);
const TIERS: [&str; 5] = ["hot", "warm", "cold", "frozen", "content"];

/// "east:logs-1" becomes "east:" and "logs-1". The first part is empty for this cluster.
pub fn split(name: &str) -> (&str, &str) {
    match name.find(':') {
        // "logs::failures" is part of a data stream here
        Some(at) if !name[at + 1..].starts_with(':') => name.split_at(at + 1),
        _ => ("", name),
    }
}

pub fn is_remote(name: &str) -> bool {
    !split(name).0.is_empty()
}

/// The parts of a target that are on other clusters, and those that are here. Only names
/// to leave out are the same as nothing.
pub fn parts(target: &str) -> (Option<String>, Option<String>) {
    let (remote, local): (Vec<&str>, Vec<&str>) = target.split(',').partition(|name| is_remote(name));
    let join = |names: Vec<&str>| names.iter().any(|name| !name.starts_with('-')).then(|| names.join(","));
    (join(remote), join(local))
}

/// An error that came inside a reply, as if Elasticsearch had returned it on its own
fn error(cluster: &str, reason: &Value) -> Error {
    let kind = reason["type"].as_str().unwrap_or_default();
    let status = match kind {
        "index_not_found_exception" => 404,
        "security_exception" => 403,
        kind if ["connect", "disconnect", "seed_node", "no_shard", "all_shards", "search_phase", "rejected"]
            .iter()
            .any(|part| kind.contains(part)) =>
        {
            503
        }
        _ => 400,
    };
    let text = reason["reason"].as_str().unwrap_or("it did not answer");
    HttpError { status, kind: kind.into(), reason: format!("cluster {cluster}: {text}") }.into()
}

/// Did a search leave out a cluster? This is about the `_clusters` in its reply.
pub fn skipped(clusters: &Value) -> Option<Error> {
    if !clusters.is_object() || (clusters["skipped"] == json!(0) && clusters["failed"].as_u64().unwrap_or(0) == 0) {
        return None;
    }
    let left_out = |cluster: &Value| ["skipped", "failed"].contains(&cluster["status"].as_str().unwrap_or_default());
    let details = clusters["details"].as_object().into_iter().flatten().find(|(_, cluster)| left_out(cluster));
    Some(match details {
        Some((name, cluster)) => error(name, &cluster["failures"][0]["reason"]),
        None => error("?", &Value::Null),
    })
}

/// List the indices in a target that is only about other clusters.
pub async fn list(elastic: &Elastic, target: &str) -> Result<BTreeMap<String, Settings>> {
    let body = json!({ "fields": ["@timestamp"] });
    let reply = elastic.field_caps(target, "filter_path=indices,failures", &body).await?;
    let mut names: BTreeSet<String> = strings(&reply["indices"]).collect();
    for failure in reply["failures"].as_array().into_iter().flatten() {
        let reason = &failure["failure"]["error"];
        for name in strings(&failure["indices"]) {
            // One broken index is set apart later. Anything else could hide any number of them.
            let is_index = reason["type"] == "no_shard_available_action_exception"
                || !name.contains('*') && !target.split(',').any(|asked| asked == name);
            if !is_index {
                return Err(error(split(&name).0.trim_end_matches(':'), reason));
            }
            names.insert(name);
        }
    }
    // Closed indices have no fields to look up
    let closed = elastic.get(&format!("_resolve/index/{target}?expand_wildcards=closed")).await?;
    let closed = closed["indices"].as_array().into_iter().flatten();
    names.extend(closed.filter_map(|index| {
        let is_closed = strings(&index["attributes"]).any(|attribute| attribute == "closed");
        index["name"].as_str().filter(|_| is_closed).map(String::from)
    }));
    Ok(names.into_iter().map(|name| (name, Settings::unknown())).collect())
}

/// What there is on other clusters, for choosing data. A cluster that doesn't answer in
/// time is left out, which is fine for this, because its data can still be typed.
pub async fn suggestions(elastic: &Elastic) -> Vec<(&'static str, Vec<Value>)> {
    let ask = elastic.get_once("_resolve/index/*:*?expand_wildcards=open");
    let Ok(Ok(mut reply)) = tokio::time::timeout(SUGGEST_TIMEOUT, ask).await else { return Vec::new() };
    let mut list = |name: &'static str| {
        let Value::Array(mut all) = reply[name].take() else { return (name, Vec::new()) };
        all.retain(|one| one["name"].as_str().is_some_and(is_remote));
        (name, all)
    };
    vec![list("indices"), list("data_streams")]
}

/// Each other cluster that this one knows, and whether it can be reached now. This needs no
/// privileges, and reads nothing there.
pub async fn states(elastic: &Elastic) -> Result<Vec<Value>> {
    let ask = elastic.get_once("_resolve/cluster?timeout=5s");
    let reply = tokio::time::timeout(STATES_TIMEOUT, ask).await.context("no answer in time")??;
    let clusters = reply.as_object().context("not a list of clusters")?;
    let state = |(name, cluster): (&String, &Value)| {
        json!({
            "name": name, "connected": cluster["connected"] == json!(true),
            "version": cluster["version"]["number"], "error": cluster["error"]
        })
    };
    Ok(clusters.iter().map(state).collect())
}

fn strings(list: &Value) -> impl Iterator<Item = String> {
    list.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from))
}

/// The tier that each index is meant for. Those without one are left out.
pub async fn tiers(elastic: &Elastic, names: &[String]) -> Result<HashMap<String, &'static str>> {
    let target = &names.join(",");
    let lists = TIERS.map(|tier| async move {
        let filter = json!({ "term": { "_tier": format!("data_{tier}") } });
        let body = json!({ "fields": ["@timestamp"], "index_filter": filter });
        let reply = elastic.field_caps(target, "filter_path=indices", &body).await?;
        Ok::<_, Error>(strings(&reply["indices"]).map(|name| (name, tier)).collect::<Vec<_>>())
    });
    Ok(future::try_join_all(lists).await?.into_iter().flatten().collect())
}

pub async fn shards(elastic: &Elastic, name: &str) -> Result<usize> {
    let body = json!({ "size": 0, "track_total_hits": false });
    let reply: Value = elastic.search(name, None, &body).await?;
    request::check_complete(&reply)?;
    Ok(reply["_shards"]["total"].as_u64().context("no shard count")? as usize)
}

/// Those of these fields that each index has, by their real names. This also finds fields
/// that a role hides. A role that hides events makes it fail.
///
/// A query for a field that is not mapped becomes one that matches nothing, and "profile"
/// says what became of each. It reads no events.
pub async fn exist(
    elastic: &Elastic,
    names: &[String],
    fields: &[String],
) -> Result<HashMap<String, BTreeSet<String>>> {
    let any: Vec<Value> = fields.iter().map(|field| json!({ "exists": { "field": field } })).collect();
    let body = json!({
        "size": 0, "track_total_hits": false, "profile": true, "query": { "bool": { "should": any } }
    });
    let path = format!(
        "{}/_search?filter_path=timed_out,_shards,_clusters,profile.shards.id,\
         profile.shards.searches.query.description",
        names.join(",")
    );
    let reply = elastic.post(&path, &body).await?;
    request::check_complete(&reply)?;
    let mut found: HashMap<String, BTreeSet<String>> = HashMap::new();
    for shard in reply["profile"]["shards"].as_array().context("no profile in the reply")? {
        // [node][east:logs-1][0]
        let index = shard["id"].as_str().and_then(|id| id.split("][").nth(1)).context("no index in a profile")?;
        let searches = shard["searches"].as_array().into_iter().flatten();
        let queries = searches.flat_map(|search| search["query"].as_array().into_iter().flatten());
        let fields = found.entry(index.into()).or_default();
        queries.filter_map(|query| query["description"].as_str()).for_each(|text| fields.extend(mapped(text)));
    }
    Ok(found)
}

/// The fields in the description of a query, such as
/// "ConstantScore(FieldExistsQuery [field=a]) ConstantScore(_field_names:b)"
fn mapped(description: &str) -> BTreeSet<String> {
    let after = |start: &'static str| description.split(start).skip(1);
    let until = |text: &str| text.split([']', ')', ' ', '^']).next().unwrap_or_default().to_string();
    after("[field=").chain(after("_field_names:")).map(until).collect()
}

/// Those of these indices in which a role hides events, or any of these fields. Nothing
/// says so for another cluster, so this looks for signs of it.
pub async fn hidden(elastic: &Elastic, names: Vec<String>, fields: &[String], parallel: usize) -> BTreeSet<String> {
    let hidden = stream::iter(request::groups(names))
        .map(|names| async move {
            let (mut hidden, mut queue) = (BTreeSet::new(), vec![names]);
            while let Some(mut names) = queue.pop() {
                match hidden_in(elastic, &names, fields).await {
                    Ok(found) => hidden.extend(found),
                    Err(error) if names.len() > 1 && !is_busy(&error) => {
                        queue.push(names.split_off(names.len() / 2));
                        queue.push(names);
                    }
                    // Not being able to tell is no better
                    Err(_) => hidden.extend(names),
                }
            }
            hidden
        })
        .buffer_unordered(parallel);
    hidden.concat().await
}

async fn hidden_in(elastic: &Elastic, names: &[String], fields: &[String]) -> Result<Vec<String>> {
    let real = exist(elastic, names, fields).await?;
    let all: BTreeSet<&String> = real.values().flatten().collect();
    if all.is_empty() {
        return Ok(Vec::new());
    }
    let reply = elastic.field_caps(&names.join(","), "include_unmapped=true", &json!({ "fields": all })).await?;
    let shown = split_caps(&reply);
    let is_hidden = |name: &&String| {
        let shown = shown.get(*name).map_or(&Value::Null, |caps| &caps["fields"]);
        real.get(*name).is_none_or(|real| real.iter().any(|field| !shown[field].is_object()))
    };
    Ok(names.iter().filter(is_hidden).cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_say_which_cluster_they_are_on() {
        for (name, parts) in [
            ("east:logs-1", ("east:", "logs-1")),
            ("logs-1", ("", "logs-1")),
            ("logs::failures", ("", "logs::failures")),
            ("*:.ds-logs-1", ("*:", ".ds-logs-1")),
        ] {
            assert_eq!(split(name), parts);
        }
        let both = parts("logs-*,east:web-*,-logs-old,-east:web-old");
        assert_eq!(both, (Some("east:web-*,-east:web-old".into()), Some("logs-*,-logs-old".into())));
        assert_eq!(parts("east:web-*,-old"), (Some("east:web-*".into()), None));
    }

    #[test]
    fn a_cluster_that_was_left_out_is_an_error() {
        let reply = |skipped: u32, kind: &str| {
            json!({ "total": 2, "skipped": skipped, "failed": 0, "details": {
                "west": { "status": "successful" },
                "east": { "status": if skipped > 0 { "skipped" } else { "successful" },
                          "failures": [{ "reason": { "type": kind, "reason": "why" } }] }
            } })
        };
        assert!(skipped(&Value::Null).is_none());
        assert!(skipped(&reply(0, "")).is_none());
        for (kind, status) in
            [("connect_transport_exception", 503), ("index_not_found_exception", 404), ("security_exception", 403)]
        {
            let error = skipped(&reply(1, kind)).unwrap();
            assert_eq!(error.to_string(), format!("Elasticsearch returned {status}: cluster east: why"));
        }
    }

    #[tokio::test]
    async fn a_cluster_only_counts_as_connected_if_it_says_so() {
        let elastic = crate::fake::fake(|path, _| match path {
            "/_resolve/cluster?timeout=5s" => {
                let east = json!({ "connected": true, "version": { "number": "9.5.5" } });
                let west = json!({ "connected": true, "error": "no access" });
                (200, json!({ "east": east, "gone": { "connected": false }, "odd": {}, "west": west }))
            }
            _ => (404, Value::Null),
        });
        let states = states(&elastic.await).await.unwrap();
        let shown: Vec<_> =
            states.iter().map(|one| (one["name"].as_str().unwrap(), one["connected"] == true, &one["error"])).collect();
        let nothing = Value::Null;
        let expected = [
            ("east", true, &nothing),
            ("gone", false, &nothing),
            ("odd", false, &nothing),
            ("west", true, &json!("no access")),
        ];
        assert_eq!(shown, expected);
        assert_eq!(states[0]["version"], "9.5.5");
        let refuses = crate::fake::fake(|_, _| (403, Value::Null)).await;
        assert!(super::states(&refuses).await.is_err());
    }

    #[test]
    fn fields_are_read_from_the_description_of_a_query() {
        let text = "ConstantScore(FieldExistsQuery [field=url.domain]) ConstantScore(_field_names:note) \
                    MatchNoDocsQuery(\"unmapped\")";
        assert_eq!(mapped(text), BTreeSet::from(["note".to_string(), "url.domain".into()]));
        assert_eq!(mapped("(ConstantScore(_field_names:a) (_field_names:b^0.0))").len(), 2);
    }
}
