//! Named selections of data streams, indices and patterns, to use again in later
//! searches, and which of their fields hold IPs, domains and hashes. Everyone can
//! use every template, but only its owner can change it. It holds only names:
//! searches still run with the analyst's own access.

use crate::fields::Rules;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

const MAX_NAME: usize = 80;

#[derive(Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: u64,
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

pub struct Templates {
    path: PathBuf,
    list: Mutex<Vec<Template>>,
}

impl Templates {
    /// A file that can't be read is an error, so that saving never wipes it.
    pub fn open(path: PathBuf) -> Result<Self> {
        let list = if path.exists() {
            let text = std::fs::read(&path).with_context(|| format!("could not read {}", path.display()))?;
            serde_json::from_slice(&text).with_context(|| format!("{} is damaged", path.display()))?
        } else {
            Vec::new()
        };
        Ok(Self { path, list: Mutex::new(list) })
    }

    pub fn all(&self) -> Vec<Template> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Add a template, or change the one with this id.
    pub fn save(
        &self,
        id: Option<u64>,
        name: &str,
        target: String,
        fields: Rules,
        owner: &Option<String>,
    ) -> Result<Template, Refusal> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
            return Err(Refusal::BadName);
        }
        self.change(|list| {
            let place = id.map(|id| find_own(list, id, owner)).transpose()?;
            let same = |other: &Template| other.name.to_lowercase() == name.to_lowercase() && Some(other.id) != id;
            if list.iter().any(same) {
                return Err(Refusal::NameTaken);
            }
            let id = id.unwrap_or_else(|| list.iter().map(|template| template.id).max().unwrap_or(0) + 1);
            let template = Template { id, name: name.into(), target, fields, owner: owner.clone() };
            match place {
                Some(place) => list[place] = template.clone(),
                None => list.push(template.clone()),
            }
            Ok(template)
        })
    }

    /// Returns the one it deleted.
    pub fn delete(&self, id: u64, owner: &Option<String>) -> Result<Template, Refusal> {
        self.change(|list| {
            let place = find_own(list, id, owner)?;
            Ok(list.remove(place))
        })
    }

    /// Change a copy, and keep it only once it is on disk.
    fn change<T>(&self, change: impl FnOnce(&mut Vec<Template>) -> Result<T, Refusal>) -> Result<T, Refusal> {
        let mut list = self.list.lock().unwrap_or_else(PoisonError::into_inner);
        let mut new = list.clone();
        let done = change(&mut new)?;
        // Renaming replaces the file in one step, so it is never half written
        let draft = self.path.with_extension("tmp");
        serde_json::to_vec_pretty(&new)
            .map_err(std::io::Error::from)
            .and_then(|text| std::fs::write(&draft, text))
            .and_then(|()| std::fs::rename(&draft, &self.path))
            .map_err(|error| Refusal::NotSaved(error.to_string()))?;
        *list = new;
        Ok(done)
    }
}

fn find_own(list: &[Template], id: u64, owner: &Option<String>) -> Result<usize, Refusal> {
    let place = list.iter().position(|template| template.id == id).ok_or(Refusal::NotFound)?;
    if list[place].owner == *owner { Ok(place) } else { Err(Refusal::NotYours) }
}
