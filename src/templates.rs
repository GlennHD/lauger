//! Named selections of data streams, indices and patterns, to use again in later
//! searches, and which of their fields hold IPs, domains and hashes. Everyone can
//! use every template, but only its owner can change it. It holds only names:
//! searches still run with the analyst's own access.

use crate::fields::Rules;
use crate::links::Links;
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
    #[serde(default)]
    pub fields: Rules,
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
         (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, target TEXT NOT NULL,
          fields TEXT NOT NULL, owner TEXT) STRICT",
    )?;
    let old: Vec<Template> = read_old(&dir.join("templates.json"))?.unwrap_or_default();
    for Template { id, name, target, fields, owner } in old {
        db.execute(
            "INSERT INTO template (id, name, target, fields, owner) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, name, target, serde_json::to_string(&fields)?, owner],
        )?;
    }
    Ok(())
}

pub fn all(store: &Store) -> rusqlite::Result<Vec<Template>> {
    store.read(list)
}

fn list(db: &Connection) -> rusqlite::Result<Vec<Template>> {
    let read = |row: &rusqlite::Row| {
        let fields: String = row.get(3)?;
        let fields = serde_json::from_str(&fields)
            .map_err(|error| rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, error.into()))?;
        Ok(Template { id: row.get(0)?, name: row.get(1)?, target: row.get(2)?, fields, owner: row.get(4)? })
    };
    db.prepare("SELECT id, name, target, fields, owner FROM template ORDER BY id")?.query_map([], read)?.collect()
}

/// Add a template, or change the one with this id.
pub fn save(
    store: &Store,
    id: Option<i64>,
    name: &str,
    target: String,
    fields: Rules,
    owner: &Option<String>,
    links: &Links,
) -> Result<Template, Refusal> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(Refusal::BadName);
    }
    let fields_text = serde_json::to_string(&fields).map_err(|error| Refusal::NotSaved(error.to_string()))?;
    store.write(|db| {
        let list = list(db)?;
        // It keeps its owner, even if that name was linked to a new one
        let owner = match id {
            Some(id) => &check_own(&list, id, owner, links)?.owner,
            None => owner,
        };
        // Compared here, because SQLite only knows upper and lower case in English
        let same = |other: &Template| other.name.to_lowercase() == name.to_lowercase() && Some(other.id) != id;
        if list.iter().any(same) {
            return Err(Refusal::NameTaken);
        }
        let id = match id {
            Some(id) => {
                db.execute(
                    "UPDATE template SET name = ?2, target = ?3, fields = ?4 WHERE id = ?1",
                    params![id, name, target, fields_text],
                )?;
                id
            }
            None => {
                db.execute(
                    "INSERT INTO template (name, target, fields, owner) VALUES (?1, ?2, ?3, ?4)",
                    params![name, target, fields_text, owner],
                )?;
                db.last_insert_rowid()
            }
        };
        Ok(Template { id, name: name.into(), target, fields, owner: owner.clone() })
    })
}

/// Returns the one it deleted.
pub fn delete(store: &Store, id: i64, owner: &Option<String>, links: &Links) -> Result<Template, Refusal> {
    store.write(|db| {
        let template = check_own(&list(db)?, id, owner, links)?.clone();
        db.execute("DELETE FROM template WHERE id = ?1", [id])?;
        Ok(template)
    })
}

fn check_own<'a>(
    list: &'a [Template],
    id: i64,
    owner: &Option<String>,
    links: &Links,
) -> Result<&'a Template, Refusal> {
    let template = list.iter().find(|template| template.id == id).ok_or(Refusal::NotFound)?;
    if template.owner.as_deref().map(|name| links.now(name)) == *owner { Ok(template) } else { Err(Refusal::NotYours) }
}
