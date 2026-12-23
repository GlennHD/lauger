//! Opens a match in Kibana's Discover, with the IOC, the data and the time already filled in.
//! lauger only makes the address and never opens it. An admin sets where Kibana is.
//!
//! Kibana's own links go through `/app/r`, which takes everything as JSON. So no IOC is ever
//! put together with a query or an address as text. Unlike an address of Discover, such a link
//! can also name the data itself, so no data view has to exist in that space.

use crate::affected;
use crate::api::{Reply, Server, bad, broken, failure};
use crate::audit::Action;
use crate::auth::Caller;
use crate::fields::Class;
use crate::filter::{Filter, Operator};
use crate::ioc::Ioc;
use crate::journal::{Scope, iso};
use crate::preferences;
use crate::search;
use crate::team_links::check_address;
use crate::time::Time;
use anyhow::{Context, Result, ensure};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State as Shared};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

const SETTING: &str = "kibana";
/// Many proxies refuse more than 8 KB for the first line of a request
const MAX_LINK: usize = 7_500;
/// Shown before the first match and after the last one, so that a single event is not at the edge
const AROUND_MS: i64 = 60_000;
/// What a computer did before and after a match says how it began and what came next
const AROUND_COMPUTER_MS: i64 = 60 * 60_000;

/// Where Kibana is, with its space, such as `https://kibana.example.com/s/soc`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Setting {
    pub address: String,
    pub by: Option<String>,
    pub time: String,
}

pub fn setting(server: &Server) -> Reply<Option<Setting>> {
    server.store.setting(SETTING).map_err(broken)
}

/// People copy the address from any page of Kibana, so only keep what comes before the page.
fn check_kibana(address: &str) -> Result<String> {
    let mut url = Url::parse(&check_address(address)?)?;
    let parts: Vec<&str> = url.path().split('/').collect();
    // A space can be called "app" too, as in /s/app/app/discover
    let page = (1..parts.len()).find(|&i| parts[i] == "app" && parts[i - 1] != "s");
    let base = parts[..page.unwrap_or(parts.len())].join("/");
    url.set_path(&base);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.as_str().trim_end_matches('/').into())
}

/// The address without its space, and the space. The one that Kibana starts with is "default",
/// and has nothing in the address.
fn split_space(address: &str) -> (&str, &str) {
    match address.rsplit_once("/s/") {
        Some((base, space)) if !space.contains('/') => (base, space),
        _ => (address, "default"),
    }
}

pub fn space_of(address: &str) -> String {
    split_space(address).1.into()
}

/// The same Kibana, in the space that somebody prefers
fn in_space(address: &str, space: Option<&str>) -> String {
    match space {
        None => address.into(),
        Some("default") => split_space(address).0.into(),
        Some(space) => format!("{}/s/{space}", split_space(address).0),
    }
}

/// One of the pills above the events in Discover
fn pill(data: &str, label: String, query: Value) -> Value {
    json!({
        "meta": { "index": data, "type": "custom", "alias": label, "disabled": false, "negate": false },
        "query": query, "$state": { "store": "appState" }
    })
}

/// A link to the matches of one IOC. It looks in the same fields as the search did.
fn link(kibana: &str, id: &str, scope: &Scope, survey: &Value, ioc: &Ioc, first: Time, last: Time) -> Result<String> {
    let query = ioc.query(&search::fields_of(scope, survey, &ioc.group)).context("no field can hold this IOC")?;
    let target = scope.target_for(Class::of(ioc.group.kind)).unwrap_or(&scope.target);
    let data = format!("lauger-{id}");
    let mut filters = vec![pill(&data, format!("IOC: {}", ioc.value), query)];
    filters.extend(scope.filters.iter().map(|filter| pill(&data, filter.to_string(), filter.query())));
    discover(kibana, &data, target, first.plus(-AROUND_MS), last.plus(AROUND_MS), filters)
}

/// A link to everything of one computer, user or address around a time, in all data of a search.
/// Its filters are left out, because this is about what else happened.
fn around(kibana: &str, id: &str, target: &str, who: &Filter, time: Time) -> Result<String> {
    let data = format!("lauger-{id}");
    let filters = vec![pill(&data, who.to_string(), who.query())];
    discover(kibana, &data, target, time.plus(-AROUND_COMPUTER_MS), time.plus(AROUND_COMPUTER_MS), filters)
}

fn discover(kibana: &str, data: &str, target: &str, from: Time, to: Time, filters: Vec<Value>) -> Result<String> {
    let params = json!({
        "dataViewSpec": { "id": data, "title": target, "timeFieldName": "@timestamp" },
        "timeRange": { "from": from.iso(), "to": to.iso(), "mode": "absolute" },
        "filters": filters, "query": { "language": "kuery", "query": "" }
    });
    let mut url = Url::parse(&format!("{kibana}/app/r"))?;
    // The version says how old the names above are, so that a newer Kibana can translate them
    url.query_pairs_mut()
        .append_pair("l", "DISCOVER_APP_LOCATOR")
        .append_pair("v", "9.0.0")
        .append_pair("lz", &lz_str::compress_to_base64(params.to_string().as_str()));
    ensure!(
        url.as_str().len() <= MAX_LINK,
        "there are too many fields or indices for a link. Use the Elasticsearch query under More instead"
    );
    Ok(url.into())
}

// Request handlers

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/searches/{id}/kibana", get(open))
        .route("/api/searches/{id}/kibana/around", get(open_around))
        .with_state(server)
}

/// Where Kibana is, in the space of this analyst
fn address_for(server: &Server, caller: &Caller) -> Reply<String> {
    let Some(Setting { address, .. }) = setting(server)? else {
        return Err(failure(StatusCode::NOT_FOUND, "no admin has set the address of Kibana"));
    };
    let space = preferences::of(server, caller).map_err(broken)?.kibana_space;
    Ok(in_space(&address, space.as_deref()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Around {
    field: String,
    value: String,
    time: String,
}

/// The names come from saved events, so this is only for who can read the results.
async fn open_around(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    wanted: Result<Query<Around>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(Around { field, value, time }) = wanted?;
    if !affected::is_name(&field) {
        return Err(bad("this is not a field for a computer, user or address"));
    }
    let time = Time::parse(&time).map_err(|_| bad("this is not a time"))?;
    server.check_access(&id, &caller, Action::OpenInKibana).await?;
    let address = address_for(&server, &caller)?;
    let target = {
        let mut searches = server.searches();
        server.find(&mut searches, &id)?.scope.target.clone()
    };
    let who = Filter { field, operator: Operator::Is, values: vec![value] };
    let link = around(&address, &id, &target, &who, time).map_err(bad)?;
    Ok(Json(json!({ "address": link })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    ioc: String,
    ioc_type: String,
}

/// The link has the times of the matches, so it is only for who can read the results.
async fn open(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    wanted: Result<Query<Wanted>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(Wanted { ioc, ioc_type }) = wanted?;
    server.check_access(&id, &caller, Action::OpenInKibana).await?;
    let address = address_for(&server, &caller)?;
    let mut searches = server.searches();
    let entry = server.find(&mut searches, &id)?;
    let Some((ioc, first, last)) = entry.match_of(&ioc, &ioc_type) else {
        return Err(failure(StatusCode::NOT_FOUND, "this search has no match with a time for this IOC"));
    };
    let link = link(&address, &id, &entry.scope, &entry.survey(), ioc, first, last).map_err(bad)?;
    Ok(Json(json!({ "address": link })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    address: Option<String>,
}

/// Set where Kibana is, or null for no links. `admin::router` makes sure that only admins get here.
pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<Json<Value>> {
    let address = body?.0.address.map(|address| check_kibana(&address)).transpose().map_err(bad)?;
    server.record(&caller, Action::ChangeKibana, json!({ "kibana": { "address": address } }))?;
    let setting = address.map(|address| Setting { address, by: caller.name.clone(), time: iso(Time::now().millis()) });
    server.store.change_setting(SETTING, &setting).map_err(broken)?;
    Ok(Json(json!({ "kibana": setting })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::Rules;
    use crate::ioc::parse_list;

    fn scope(iocs: &str, filters: Vec<Filter>) -> Scope {
        let (start, end) = (Time::from_millis(0).unwrap(), Time::from_millis(1_000_000_000).unwrap());
        Scope {
            target: "logs-*,-logs-old".into(),
            targets: Default::default(),
            start,
            end,
            iocs: parse_list(iocs).unwrap(),
            rules: Rules::default(),
            filters,
            search_message: false,
            earlier: None,
            owner: None,
        }
    }

    /// The JSON in a link, as Kibana reads it
    fn read(link: &str) -> Value {
        let url = Url::parse(link).unwrap();
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["l", "v", "lz"], "{link}");
        let text = lz_str::decompress_from_base64(&pairs[2].1).unwrap();
        serde_json::from_str(&String::from_utf16(&text).unwrap()).unwrap()
    }

    #[test]
    fn a_link_has_the_ioc_the_data_and_the_time() {
        // What an analyst types in a filter can hold anything
        let nasty = r#"a"}] OR *:* &p={}#'()!\é"#;
        let filter = Filter { field: "host.name".into(), operator: Operator::Is, values: vec![nasty.into()] };
        let scope = scope("bad.example", vec![filter]);
        let survey = json!({ "types": [{ "ioc_type": "domain+subdomains", "asked": ["*"], "fields": [
            { "field": "dns.question.name", "type": "keyword", "nested": null }
        ] }] });
        let at = |millis| Time::from_millis(millis).unwrap();
        let link = link("https://kibana.example/s/soc", "1", &scope, &survey, &scope.iocs[0], at(600_000), at(700_500))
            .unwrap();
        assert!(link.starts_with("https://kibana.example/s/soc/app/r?l="), "{link}");
        let params = read(&link);
        assert_eq!(params["dataViewSpec"]["title"], "logs-*,-logs-old");
        assert_eq!(
            params["timeRange"],
            json!({ "from": "1970-01-01T00:09:00+00:00", "to": "1970-01-01T00:12:40.500+00:00", "mode": "absolute" })
        );
        let filters = params["filters"].as_array().unwrap();
        assert_eq!(filters[0]["meta"]["alias"], "IOC: *.bad.example");
        assert_eq!(
            filters[0]["query"],
            scope.iocs[0].query(&search::fields_of(&scope, &survey, &scope.iocs[0].group)).unwrap()
        );
        assert!(filters[0]["query"]["bool"]["should"][0]["regexp"]["dns.question.name"].is_object());
        let asked = &filters[1]["query"]["bool"]["should"][0]["match_phrase"]["host.name"];
        assert_eq!((filters.len(), asked), (2, &json!(nasty)));
    }

    #[test]
    fn a_computer_opens_with_an_hour_before_and_after() {
        let who = Filter { field: "host.name".into(), operator: Operator::Is, values: vec!["pc-1".into()] };
        let link = around("https://kibana.example", "1", "logs-*", &who, Time::from_millis(7_200_000).unwrap());
        let params = read(&link.unwrap());
        let range = &params["timeRange"];
        assert_eq!(
            (&range["from"], &range["to"]),
            (&json!("1970-01-01T01:00:00+00:00"), &json!("1970-01-01T03:00:00+00:00"))
        );
        assert_eq!(params["filters"][0]["meta"]["alias"], "host.name is pc-1");
        assert_eq!(params["dataViewSpec"]["title"], "logs-*");
    }

    #[test]
    fn a_link_is_never_too_long_for_a_proxy() {
        let scope = scope("bad.example", Vec::new());
        let make = |count: usize| {
            let fields: Vec<Value> = (0..count)
                .map(|n| json!({ "field": format!("vendor{}.part{n}.domain", n * 7919 % 1000), "type": "keyword", "nested": null }))
                .collect();
            let survey = json!({ "types": [{ "ioc_type": "domain+subdomains", "asked": ["*"], "fields": fields }] });
            link("https://kibana.example", "1", &scope, &survey, &scope.iocs[0], scope.start, scope.end)
        };
        let length = make(100).unwrap().len();
        assert!(length < MAX_LINK, "{length}");
        assert!(make(2_000).unwrap_err().to_string().contains("too many fields"));
    }

    #[test]
    fn everyone_can_have_a_space_of_their_own() {
        for (address, space, expected) in [
            ("https://kibana.example/s/soc", None, "https://kibana.example/s/soc"),
            ("https://kibana.example/s/soc", Some("tier-2"), "https://kibana.example/s/tier-2"),
            ("https://kibana.example/base", Some("tier-2"), "https://kibana.example/base/s/tier-2"),
            ("https://kibana.example/base/s/soc", Some("default"), "https://kibana.example/base"),
        ] {
            assert_eq!(in_space(address, space), expected);
        }
        let spaces = ["https://kibana.example/s/soc", "https://kibana.example"].map(space_of);
        assert_eq!(spaces, ["soc", "default"]);
    }

    #[test]
    fn only_the_start_of_a_kibana_address_is_kept() {
        for (address, kept) in [
            ("https://kibana.example", "https://kibana.example"),
            ("https://kibana.example/", "https://kibana.example"),
            ("https://kibana.example/s/soc/", "https://kibana.example/s/soc"),
            (
                "https://kibana.example:5601/base/s/soc/app/discover#/?_g=(a:/app/b)",
                "https://kibana.example:5601/base/s/soc",
            ),
            ("https://kibana.example/s/soc/app", "https://kibana.example/s/soc"),
            ("https://kibana.example/s/app/app/home?x=1", "https://kibana.example/s/app"),
            ("https://kibana.example/s/app/", "https://kibana.example/s/app"),
        ] {
            assert_eq!(check_kibana(address).unwrap(), kept, "{address}");
        }
        for address in ["", "kibana.example", "javascript:alert(1)", "https://ann:secret@kibana.example"] {
            assert!(check_kibana(address).is_err(), "{address:?}");
        }
    }
}
