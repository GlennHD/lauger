//! A script that gets no reply can't know whether its search was made. If it sends the
//! same `Idempotency-Key` again, it gets the search it already has instead of a second
//! one.

use crate::api::{Failure, Reply, bad, failure};
use crate::store::Store;
use crate::time::Time;
use anyhow::Result;
use axum::http::{HeaderMap, StatusCode};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

/// How long a key is remembered, which API.md promises
const DAYS: i64 = 7;
const HEADER: &str = "idempotency-key";

/// For `store::STEPS`. `request` is a hash of what was asked for.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE repeat
         (owner TEXT NOT NULL, key TEXT NOT NULL, request TEXT NOT NULL, search TEXT NOT NULL, made INTEGER NOT NULL,
          PRIMARY KEY (owner, key)) STRICT",
    )?;
    Ok(())
}

/// A request that can be repeated safely
pub struct Repeat {
    owner: String,
    key: String,
    request: String,
}

impl Repeat {
    /// Reads the header. None if there isn't one.
    pub fn new(headers: &HeaderMap, owner: &Option<String>, request: &impl Serialize) -> Reply<Option<Self>> {
        let Some(key) = headers.get(HEADER) else { return Ok(None) };
        let key = key.to_str().ok().filter(|key| (1..=200).contains(&key.len()));
        let key = key.ok_or_else(|| bad("\"Idempotency-Key\" must be 1 to 200 plain characters"))?.into();
        let request = serde_json::to_vec(request).map_err(crate::api::broken)?;
        let request = Sha256::digest(request).iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Some(Self { owner: owner.clone().unwrap_or_default(), key, request }))
    }

    /// The search that this request already made. It may be gone since, or was never
    /// finished making.
    pub fn earlier(&self, store: &Store) -> Reply<Option<String>> {
        let oldest = Time::now().millis() / 1000 - DAYS * 24 * 60 * 60;
        let found: Option<(String, String)> = store.read(|db| {
            let sql = "SELECT request, search FROM repeat WHERE owner = ?1 AND key = ?2 AND made > ?3";
            db.query_row(sql, params![self.owner, self.key, oldest], |row| Ok((row.get(0)?, row.get(1)?))).optional()
        })?;
        match found {
            Some((request, _)) if request != self.request => {
                Err(failure(StatusCode::CONFLICT, "this Idempotency-Key was already used for a different request"))
            }
            found => Ok(found.map(|(_, search)| search)),
        }
    }

    /// Call this before making the search. After a crash in between, the search isn't
    /// there, and the next try makes it.
    pub fn save(&self, store: &Store, search: &str) -> Reply<()> {
        let now = Time::now().millis() / 1000;
        store.write(|db| {
            db.execute("DELETE FROM repeat WHERE made <= ?1", [now - DAYS * 24 * 60 * 60])?;
            db.execute(
                "INSERT OR REPLACE INTO repeat (owner, key, request, search, made) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![self.owner, self.key, self.request, search, now],
            )?;
            Ok::<_, Failure>(())
        })
    }
}
