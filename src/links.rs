//! User names that changed. Owners are "<realm>/<user name>", so moving to single
//! sign-on gives everyone a new one. An admin can link the old one to the new one, and
//! then the old searches and templates are that analyst's again.
//!
//! The admin could be wrong, so a link never opens results. It even takes away the
//! free pass that owners have: results of a linked name need `Analyst::can_read`
//! from everyone. A linked search also can't be started, because that would put
//! results found with one access into a file that another name may own again.

use crate::store::Store;
use anyhow::Result;
use rusqlite::{Transaction, params};
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{PoisonError, RwLock};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Link {
    pub old: String,
    pub new: String,
    pub by: String,
    pub reason: String,
    pub time: String,
}

/// New names by old name. The server and everyone signed in share one.
#[derive(Default)]
pub struct Links(RwLock<HashMap<String, String>>);

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE owner_link
         (old TEXT PRIMARY KEY, new TEXT NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL, time TEXT NOT NULL) STRICT",
    )?;
    Ok(())
}

pub fn all(store: &Store) -> rusqlite::Result<Vec<Link>> {
    store.read(|db| {
        let read = |row: &rusqlite::Row| {
            Ok(Link { old: row.get(0)?, new: row.get(1)?, by: row.get(2)?, reason: row.get(3)?, time: row.get(4)? })
        };
        db.prepare("SELECT old, new, by, reason, time FROM owner_link ORDER BY old")?.query_map([], read)?.collect()
    })
}

impl Links {
    pub fn load(&self, store: &Store) -> rusqlite::Result<()> {
        let names = all(store)?.into_iter().map(|link| (link.old, link.new)).collect();
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = names;
        Ok(())
    }

    /// Who an owner is now
    pub fn now(&self, owner: &str) -> String {
        let names = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let mut owner = owner;
        // `check` prevents circles. This makes sure that one could never hang the server.
        for _ in 0..names.len() {
            match names.get(owner) {
                Some(new) => owner = new,
                None => break,
            }
        }
        owner.into()
    }

    pub fn old_names(&self) -> Vec<String> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect()
    }

    pub fn is_linked(&self, owner: &str) -> bool {
        self.0.read().unwrap_or_else(PoisonError::into_inner).contains_key(owner)
    }

    /// Why this link can't be made
    pub fn check(&self, old: &str, new: &str) -> Result<(), String> {
        for name in [old, new] {
            let parts = name.split_once('/').filter(|(realm, user)| !realm.is_empty() && !user.is_empty());
            if parts.is_none() || name.chars().count() > 300 || name.chars().any(char::is_control) {
                return Err("write names as realm/user name, such as native1/bob".into());
            }
        }
        if old == new {
            return Err("the two names are the same".into());
        }
        for name in [old, new] {
            if self.is_linked(name) {
                return Err(format!("{name} is already linked to {}", self.now(name)));
            }
        }
        Ok(())
    }

    pub fn add(&self, store: &Store, link: &Link) -> rusqlite::Result<()> {
        let Link { old, new, by, reason, time } = link;
        store.write(|db| {
            db.execute(
                "INSERT INTO owner_link (old, new, by, reason, time) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![old, new, by, reason, time],
            )
        })?;
        self.load(store)
    }

    pub fn remove(&self, store: &Store, old: &str) -> rusqlite::Result<()> {
        store.write(|db| db.execute("DELETE FROM owner_link WHERE old = ?1", [old]))?;
        self.load(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;

    #[test]
    fn names_are_followed_without_circles() {
        let dir = TestDir::new("links");
        let store = Store::open(&dir.0).unwrap();
        let links = Links::default();
        let link = |old: &str, new: &str| {
            links.check(old, new)?;
            let link =
                Link { old: old.into(), new: new.into(), by: "eve".into(), reason: "x".into(), time: "t".into() };
            links.add(&store, &link).map_err(|error| error.to_string())
        };
        link("native1/bob", "saml/bob").unwrap();
        link("saml/bob", "oidc/bob").unwrap();
        assert_eq!((links.now("native1/bob"), links.now("native1/ann")), ("oidc/bob".into(), "native1/ann".into()));
        for (old, new) in
            [("oidc/bob", "native1/bob"), ("native1/bob", "x/y"), ("x/y", "x/y"), ("bob", "x/y"), ("/b", "x/y")]
        {
            assert!(link(old, new).is_err(), "{old} {new}");
        }
        let again = Links::default();
        again.load(&store).unwrap();
        assert_eq!(again.now("native1/bob"), "oidc/bob");
        links.remove(&store, "saml/bob").unwrap();
        assert_eq!(links.now("native1/bob"), "saml/bob");
    }
}
