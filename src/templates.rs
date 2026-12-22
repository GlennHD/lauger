//! Named selections of data streams, indices and patterns, to use again in later
//! searches. Everyone can use every template, but only its owner can change it. It
//! holds only names: searches still run with the analyst's own access.

use crate::store::{Store, read_old};
use anyhow::Result;
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_NAME: usize = 80;

#[derive(Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: i64,
    pub name: String,
    pub target: String,
    /// "<realm>/<user name>", or None without sign-in
    pub owner: Option<String>,
}

/// Why a template could not be changed
#[derive(Debug, PartialEq)]
pub enum Refusal {
    BadName,
    NameTaken,
    NotFound,
    NotYours,
    NotSaved(String),
}

impl From<rusqlite::Error> for Refusal {
    fn from(error: rusqlite::Error) -> Self {
        Refusal::NotSaved(error.to_string())
    }
}

/// For `store::STEPS`. Before the database, templates were in `templates.json`.
pub fn make_table(db: &Transaction, dir: &Path) -> Result<()> {
    // AUTOINCREMENT never gives the number of a deleted template to another
    db.execute_batch(
        "CREATE TABLE template
         (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, target TEXT NOT NULL, owner TEXT) STRICT",
    )?;
    let old: Vec<Template> = read_old(&dir.join("templates.json"))?.unwrap_or_default();
    for Template { id, name, target, owner } in old {
        db.execute("INSERT INTO template (id, name, target, owner) VALUES (?1, ?2, ?3, ?4)", params![id, name, target, owner])?;
    }
    Ok(())
}

pub fn all(store: &Store) -> rusqlite::Result<Vec<Template>> {
    store.read(list)
}

fn list(db: &Connection) -> rusqlite::Result<Vec<Template>> {
    db.prepare("SELECT id, name, target, owner FROM template ORDER BY id")?
        .query_map([], |row| Ok(Template { id: row.get(0)?, name: row.get(1)?, target: row.get(2)?, owner: row.get(3)? }))?
        .collect()
}

/// Add a template, or change the one with this id.
pub fn save(store: &Store, id: Option<i64>, name: &str, target: String, owner: &Option<String>) -> Result<Template, Refusal> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(Refusal::BadName);
    }
    store.write(|db| {
        let list = list(db)?;
        if let Some(id) = id {
            check_own(&list, id, owner)?;
        }
        // Compared here, because SQLite only knows upper and lower case in English
        let same = |other: &Template| other.name.to_lowercase() == name.to_lowercase() && Some(other.id) != id;
        if list.iter().any(same) {
            return Err(Refusal::NameTaken);
        }
        let id = match id {
            Some(id) => {
                db.execute("UPDATE template SET name = ?2, target = ?3 WHERE id = ?1", params![id, name, target])?;
                id
            }
            None => {
                db.execute("INSERT INTO template (name, target, owner) VALUES (?1, ?2, ?3)", params![name, target, owner])?;
                db.last_insert_rowid()
            }
        };
        Ok(Template { id, name: name.into(), target, owner: owner.clone() })
    })
}

pub fn delete(store: &Store, id: i64, owner: &Option<String>) -> Result<(), Refusal> {
    store.write(|db| {
        check_own(&list(db)?, id, owner)?;
        db.execute("DELETE FROM template WHERE id = ?1", [id])?;
        Ok(())
    })
}

fn check_own(list: &[Template], id: i64, owner: &Option<String>) -> Result<(), Refusal> {
    let template = list.iter().find(|template| template.id == id).ok_or(Refusal::NotFound)?;
    if template.owner == *owner { Ok(()) } else { Err(Refusal::NotYours) }
}
