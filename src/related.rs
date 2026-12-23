//! Other investigations that searched for the same IOCs, so that two analysts notice that they
//! work on the same incident. It never says whether anything matched, because not everyone may
//! know that. Which IOCs somebody searched for, everyone sees anyway.

use crate::api::{Failure, Reply, Server, blocking};
use crate::auth::Caller;
use crate::common_values;
use crate::investigations::is_there;
use crate::ioc::{Group, Ioc, Kind};
use crate::journal::iso;
use axum::extract::{Extension, Path, State as Shared};
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Looking up more takes too long, and this many say enough
const MOST_IOCS: i64 = 1_000;
const MOST: usize = 5;
const EXAMPLES: usize = 3;

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/investigations/{id}/related", get(show)).with_state(server)
}

/// The IOCs of an investigation, without very common ones, which connect everything
fn iocs_of(db: &Connection, id: i64, common: &common_values::List) -> rusqlite::Result<Vec<(i64, String)>> {
    let mut find = db.prepare_cached(
        "SELECT DISTINCT v.number, v.kind, v.value FROM investigation_search i
         JOIN past_search s ON s.id = i.search JOIN past_ioc p ON p.search = s.number
         JOIN past_value v ON v.number = p.value WHERE i.investigation = ?1 LIMIT ?2",
    )?;
    let rows = find.query_map([id, MOST_IOCS], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    let rows: Vec<(i64, String, String)> = rows.collect::<rusqlite::Result<_>>()?;
    let rare = |(number, kind, value): (i64, String, String)| {
        let ioc = Ioc { group: Group::automatic(Kind::from_name(&kind)?), value, comment: String::new() };
        common.found_by(&ioc).is_null().then_some((number, ioc.value))
    };
    Ok(rows.into_iter().filter_map(rare).collect())
}

/// Those with the most of the same IOCs first
fn related(db: &Connection, id: i64, common: &common_values::List) -> rusqlite::Result<Vec<Value>> {
    let mut shared: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    let mut find = db.prepare_cached(
        "SELECT DISTINCT i.investigation FROM past_ioc p JOIN past_search s ON s.number = p.search
         JOIN investigation_search i ON i.search = s.id WHERE p.value = ?1 AND i.investigation != ?2",
    )?;
    for (number, value) in iocs_of(db, id, common)? {
        for other in find.query_map([number, id], |row| row.get(0))? {
            shared.entry(other?).or_default().push(value.clone());
        }
    }
    let mut shared: Vec<(i64, Vec<String>)> = shared.into_iter().collect();
    shared.sort_by_key(|(other, iocs)| (std::cmp::Reverse(iocs.len()), std::cmp::Reverse(*other)));
    let mut name = db.prepare_cached("SELECT title, status, updated FROM investigation WHERE id = ?1")?;
    let record = |(other, mut iocs): (i64, Vec<String>)| {
        let count = iocs.len();
        iocs.sort();
        iocs.truncate(EXAMPLES);
        name.query_row([other], |row| {
            let (title, status): (String, String) = (row.get(0)?, row.get(1)?);
            Ok(json!({
                "id": other, "title": title, "status": status, "updated": iso(row.get(2)?),
                "shared": count, "iocs": iocs
            }))
        })
    };
    shared.into_iter().take(MOST).map(record).collect()
}

async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(_): Extension<Caller>,
    Path(id): Path<i64>,
) -> Reply<Json<Value>> {
    let found = blocking(move || {
        server.read_unread()?;
        let common = common_values::List::load(&server.store)?;
        Ok(server.store.read(|db| {
            is_there(db, id)?;
            Ok::<_, Failure>(related(db, id, &common)?)
        }))
    });
    Ok(Json(json!({ "related": found.await?? })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn investigations_with_the_same_iocs_find_each_other() {
        let test = Test::with_sign_in("related", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        for (who, title, iocs) in [
            (&ann, "Phish", "198.51.100.1\n198.51.100.2\nbad.example\n8.8.8.8"),
            (&bob, "Beacon", "198.51.100.1\nbad.example"),
            (&bob, "One", "198.51.100.2"),
            (&bob, "Only a common one", "8.8.8.8\n203.0.113.9"),
        ] {
            let search = json!({ "target": "day", "iocs": iocs, "last": "7d" });
            let (status, made) = who.post("searches", search).await;
            assert_eq!(status, 201, "{made}");
            let (status, reply) = who.post("investigations", json!({ "title": title, "searches": [made["id"]] })).await;
            assert_eq!(status, 201, "{reply}");
        }
        let found = ann.get("investigations/1/related").await;
        let told: Vec<_> =
            found["related"].as_array().unwrap().iter().map(|one| (&one["title"], &one["iocs"])).collect();
        let expected =
            [(&json!("Beacon"), &json!(["*.bad.example", "198.51.100.1"])), (&json!("One"), &json!(["198.51.100.2"]))];
        assert_eq!(told, expected, "{found}");
        assert_eq!(ann.get("investigations/4/related").await["related"], json!([]));
        assert_eq!(ann.status("investigations/9/related").await, 404);
    }
}
