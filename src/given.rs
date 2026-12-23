//! News for one person about investigations: a colleague gave them a next step, made them the lead,
//! or put them on it. It comes with the notifications about searches (see notify.rs).
//!
//! Like those, this keeps no text. Whether it still holds is looked up when someone asks, so a step
//! that is done or went to someone else is no news any more.

use crate::auth::{Analyst, Caller};
use crate::investigations::person_name;
use crate::journal::iso;
use crate::store::Store;
use crate::time::Time;
use anyhow::Result;
use rusqlite::{Transaction, params};
use serde_json::{Value, json};
use std::path::Path;

pub const MOST: usize = 50;
const KEPT_DAYS: i64 = 30;

/// For `store::STEPS`. 'time' is in milliseconds since 1970, and 'step' only for a next step.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE given
         (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, kind TEXT NOT NULL,
          investigation INTEGER NOT NULL REFERENCES investigation, step INTEGER,
          person TEXT NOT NULL, author TEXT, read INTEGER NOT NULL) STRICT;
         CREATE INDEX given_to ON given (person, time);",
    )?;
    Ok(())
}

pub enum Given {
    /// A next step, by its id
    Step(i64),
    Lead,
    /// They are on the investigation
    Person,
}

/// Tell this person, unless they did it themselves.
pub fn tell(db: &Transaction, caller: &Caller, investigation: i64, given: Given, person: &str) -> rusqlite::Result<()> {
    if caller.owns(&Some(person.into())) {
        return Ok(());
    }
    let (kind, step) = match given {
        Given::Step(step) => ("step", Some(step)),
        Given::Lead => ("lead", None),
        Given::Person => ("person", None),
    };
    let now = Time::now().millis();
    db.execute(
        "DELETE FROM given WHERE time < ?1 OR (person = ?2 AND investigation = ?3 AND kind = ?4 AND step IS ?5)",
        params![now - KEPT_DAYS * 86_400_000, person, investigation, kind, step],
    )?;
    db.execute(
        "INSERT INTO given (time, kind, investigation, step, person, author, read) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
        params![now, kind, investigation, step, person, caller.owner],
    )?;
    Ok(())
}

/// What was given to the caller and still is theirs, newest first
pub fn to(store: &Store, analyst: &Analyst) -> Result<Vec<Value>> {
    let names = serde_json::to_string(&analyst.names())?;
    store.read(|db| {
        let mut find = db.prepare_cached(
            "SELECT g.id, g.time, g.kind, g.read, g.author, i.id, i.title, s.text
             FROM given g JOIN investigation i ON i.id = g.investigation
             LEFT JOIN investigation_step s ON s.id = g.step
             WHERE g.person IN (SELECT value FROM json_each(?1)) AND i.status = 'open'
              AND CASE g.kind
               WHEN 'step' THEN s.person = g.person AND s.done IS NULL
               WHEN 'lead' THEN i.owner = g.person
               ELSE EXISTS (SELECT 1 FROM investigation_person p WHERE p.investigation = i.id AND p.person = g.person) END
             ORDER BY g.time DESC, g.id DESC LIMIT ?2",
        )?;
        let rows = find.query_map(params![names, MOST as i64], |row| {
            Ok(json!({
                "id": row.get::<_, i64>(0)?, "time": iso(row.get(1)?), "kind": row.get::<_, String>(2)?,
                "read": row.get::<_, bool>(3)?, "by": person_name(row.get(4)?),
                "investigation": { "id": row.get::<_, i64>(5)?, "title": row.get::<_, String>(6)? },
                "step": row.get::<_, Option<String>>(7)?
            }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    })
}

/// Only what is theirs, because anyone could send these numbers.
pub fn mark_read(db: &Transaction, analyst: &Analyst, ids: &[i64]) -> rusqlite::Result<()> {
    let names = json!(analyst.names()).to_string();
    let mark = "UPDATE given SET read = 1 WHERE id = ?1 AND person IN (SELECT value FROM json_each(?2))";
    for id in ids {
        db.execute(mark, params![id, names])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};
    use std::sync::Arc;

    #[tokio::test]
    async fn people_hear_about_what_they_were_given() {
        let test = Test::with_sign_in("given", elastic_with_users(Arc::default()).await).await;
        let (ann, bob) = (test.browser("ann").await, test.browser("bob").await);
        for who in [&bob, &ann] {
            who.post("investigations", json!({ "title": "Phish" })).await;
        }
        let kinds = async |who: &Test| -> Vec<(String, bool)> {
            let given = who.get("notifications").await["given"].clone();
            let all = given.as_array().unwrap().iter();
            all.map(|one| (one["kind"].as_str().unwrap().into(), one["read"] == true)).collect()
        };
        let step = |person: Value| json!({ "text": "Ask IT", "person": person });
        ann.post("investigations/2/steps", step(json!("native1/bob"))).await;
        ann.post("investigations/2/steps", step(json!("native1/ann"))).await; // she knows
        ann.post("investigations/2", json!({ "version": 1, "people": ["native1/bob"] })).await;
        ann.post("investigations/2", json!({ "version": 2, "owner": "native1/bob" })).await;
        assert_eq!(kinds(&ann).await, []);
        let all = |read: bool| ["lead", "person", "step"].map(|kind| (kind.to_string(), read)).to_vec();
        assert_eq!(kinds(&bob).await, all(false));
        let news = bob.get("notifications").await["given"].clone();
        assert_eq!((&news[2]["by"], &news[2]["step"]), (&json!("ann"), &json!("Ask IT")));
        assert_eq!(news[2]["investigation"], json!({ "id": 2, "title": "Phish" }));

        // Nobody else can mark it
        let ids: Vec<&Value> = news.as_array().unwrap().iter().map(|one| &one["id"]).collect();
        ann.post("notifications/read", json!({ "ids": [], "given": ids })).await;
        assert_eq!(kinds(&bob).await, all(false));
        assert_eq!(bob.post("notifications/read", json!({ "ids": [], "given": ids })).await.0, 200);
        assert_eq!(kinds(&bob).await, all(true));

        // What does not hold any more goes away
        let done = json!({ "version": 1, "text": "Ask IT", "person": "native1/bob", "done": true });
        ann.post("investigations/2/steps/1", done).await;
        assert_eq!(kinds(&bob).await, all(true)[..2]);
        ann.post("investigations/2", json!({ "version": 3, "status": "closed", "conclusion": "Blocked" })).await;
        assert_eq!(kinds(&bob).await, []);
    }
}
