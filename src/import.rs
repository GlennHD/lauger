//! Reading IOCs from files: CSV, MISP (JSON and CSV) and STIX 2. For ordinary text see import/report.rs.
//!
//! Everything in a file that could be an IOC ends up in `iocs` or in `problems`,
//! so nothing is left out without saying so. The files are untrusted: their size
//! and nesting are limited, and nothing they point to is ever fetched.
//!
//! The formats: the [MISP core format](https://www.misp-standard.org/rfc/misp-standard-core.html)
//! and [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html).

use crate::ioc::{self, Kind, Row};
use crate::names::is_unfit;
use crate::time::Time;
use anyhow::{Context, Result, bail, ensure};
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::PathBuf;

/// The largest file that is read
pub const MAX_BYTES: usize = 10 * 1024 * 1024;
/// The most IOCs, and the most problems, in one file
const MAX_ENTRIES: usize = 10_000;
/// The deepest that brackets may nest in a STIX pattern. JSON has its own limit
/// of 128, set by `serde_json`.
const MAX_DEPTH: usize = 32;
const MAX_COMMENT: usize = 300;

/// An IOC found in a file
#[derive(Debug, Serialize)]
pub struct Found {
    pub ioc: String,
    pub ioc_type: &'static str,
    pub comment: String,
    /// Why to think twice about it, such as "revoked". Empty if nothing.
    pub mark: String,
    /// False if it should only be searched if the analyst asks
    pub selected: bool,
}

/// Something in a file that is not in `iocs`
#[derive(Debug, Serialize)]
pub struct Problem {
    /// Where in the file, such as "line 3"
    pub at: String,
    pub text: String,
    pub reason: String,
}

/// What a column of a CSV file holds
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Use {
    Ioc,
    Type,
    Comment,
    Ignore,
}

#[derive(Debug, Serialize)]
pub struct Column {
    pub name: String,
    pub used_as: Use,
    pub example: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Import {
    pub format: &'static str,
    pub iocs: Vec<Found>,
    pub problems: Vec<Problem>,
    /// Other things the analyst should know
    pub notes: Vec<String>,
    /// Only for CSV files where the analyst can choose what each column is
    pub columns: Vec<Column>,
}

/// Find the IOCs in ordinary text.
pub fn read_report(text: &str) -> Result<Import> {
    ensure!(text.len() <= MAX_BYTES, "the text is larger than {} MB", MAX_BYTES / 1024 / 1024);
    let mut import = Import::default();
    import.report(text)?;
    Ok(import)
}

/// Work out what kind of file this is, and read it. `columns` says what each
/// column of a CSV file holds; without it, lauger guesses.
pub fn read(text: &str, columns: Option<&[Use]>, now: Time) -> Result<Import> {
    ensure!(text.len() <= MAX_BYTES, "the file is larger than {} MB", MAX_BYTES / 1024 / 1024);
    let text = text.trim_start_matches('\u{feff}');
    let start = text.trim_start();
    ensure!(!start.is_empty(), "the file is empty");
    ensure!(!text.contains('\0'), "this is not a text file. CSV and JSON files must be UTF-8");
    ensure!(
        !start.starts_with('<'),
        "XML files are not supported, such as STIX 1 or MISP XML. Export STIX 2.1, MISP JSON or CSV"
    );
    let mut import = Import::default();
    // A CSV file can start with "[", as in "[.]" or a heading, so it must look like JSON
    let json_like =
        start.starts_with('{') || (start.starts_with('[') && start[1..].trim_start().starts_with(['{', ']']));
    if json_like {
        ensure!(columns.is_none(), "columns can only be chosen for CSV files");
        let value: Value = serde_json::from_str(text).context("the file is not valid JSON, or is nested too deeply")?;
        import.json(&value, now)?;
    } else {
        import.csv(text, columns)?;
    }
    ensure!(
        import.iocs.len() <= MAX_ENTRIES && import.problems.len() <= MAX_ENTRIES,
        "the file holds more than {MAX_ENTRIES} IOCs or problems. Split it into smaller files"
    );
    Ok(import)
}

/// File contents shown to people must stay on one line, and must not be able to
/// move the cursor of a terminal or reorder the text around them.
fn clean(text: &str, max: usize) -> String {
    let text: String = text.chars().map(|c| if is_unfit(c) { ' ' } else { c }).collect();
    match text.trim().char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text.trim()[..end]),
        None => text.trim().to_string(),
    }
}

fn joined<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    let mut all: Vec<String> = Vec::new();
    for part in parts {
        let part = clean(part, MAX_COMMENT);
        if !part.is_empty() && !all.contains(&part) {
            all.push(part);
        }
    }
    all.join("; ")
}

/// What is known about a value besides its type
#[derive(Default)]
struct About {
    comment: Vec<String>,
    /// Reasons not to select it
    marks: Vec<String>,
    /// Worth knowing, but no reason to leave it out
    hints: Vec<String>,
}

impl Import {
    fn problem(&mut self, at: &str, text: &str, reason: impl std::fmt::Display) {
        let (at, text) = (clean(at, 100), clean(text, 200));
        // One more than the limit is enough to know that it was passed
        if self.problems.len() <= MAX_ENTRIES {
            self.problems.push(Problem { at, text, reason: clean(&reason.to_string(), 300) });
        }
    }

    /// Add one value. `kind` is a lauger type, or empty to work it out.
    fn add(&mut self, at: &str, value: &str, kind: &str, context: &About) {
        let value = value.trim();
        if value.is_empty() {
            return self.problem(at, "", "there is no value");
        }
        let row = Row { ioc: value.to_string(), kind: kind.to_string(), ..Row::default() };
        let checked = ioc::check(std::slice::from_ref(&row));
        let found = match checked.into_iter().next().map(|row| row.ioc) {
            Some(Ok(found)) => found,
            Some(Err(error)) => return self.problem(at, value, error),
            None => return self.problem(at, value, "it was not understood"),
        };
        let mut marks: Vec<&str> = context.marks.iter().map(String::as_str).collect();
        // Only the host of a URL can be searched for, which may find far more
        if kind.is_empty() && value.contains('/') && found.group.kind != Kind::Cidr {
            marks.push("only the host of a URL is searched");
        }
        let selected = marks.is_empty();
        marks.extend(context.hints.iter().map(String::as_str));
        let mark = joined(marks);
        // A URL keeps its path in the comment that `check` made
        let comment = joined(context.comment.iter().map(String::as_str).chain([found.comment.as_str()]));
        if self.iocs.len() <= MAX_ENTRIES {
            self.iocs.push(Found { ioc: found.value, ioc_type: found.group.kind.name(), comment, mark, selected });
        }
    }

    fn json(&mut self, value: &Value, now: Time) -> Result<()> {
        let items: &[Value] = value.as_array().map_or(std::slice::from_ref(value), Vec::as_slice);
        let stix = |item: &Value| {
            item["type"] == "bundle"
                || item["type"] == "indicator"
                || item["objects"].is_array()
                || (item["type"].is_string() && item["id"].as_str().is_some_and(|id| id.contains("--")))
        };
        if items.iter().any(stix) {
            self.format = "STIX 2";
            let mut objects: Vec<&Value> = Vec::new();
            for item in items {
                match item["objects"].as_array() {
                    Some(inside) => objects.extend(inside),
                    None => objects.push(item),
                }
            }
            self.stix(&objects, now);
            return Ok(());
        }
        self.format = "MISP JSON";
        let mut understood = false;
        for (i, item) in items.iter().enumerate() {
            let at = if items.len() > 1 { format!("item {}", i + 1) } else { "the file".to_string() };
            understood |= self.misp(&at, item, 0);
        }
        ensure!(understood, "this JSON is neither a STIX 2 bundle nor a MISP export");
        Ok(())
    }

    /// A MISP event, or a search reply that holds events or attributes
    fn misp(&mut self, at: &str, value: &Value, depth: usize) -> bool {
        if depth > 3 {
            return false;
        }
        if let Some(reply) = value.get("response") {
            for (i, item) in reply.as_array().map_or(std::slice::from_ref(reply), Vec::as_slice).iter().enumerate() {
                if !self.misp(&format!("result {}", i + 1), item, depth + 1) {
                    self.problem(
                        &format!("result {}", i + 1),
                        &item.to_string(),
                        "this is not a MISP event or attribute",
                    );
                }
            }
            return true;
        }
        let event = value.get("Event").filter(|event| event.is_object());
        let event = event.unwrap_or(value);
        let holds = ["Attribute", "Object", "info", "ShadowAttribute"];
        if !holds.iter().any(|key| event.get(key).is_some()) {
            return false;
        }
        // Say which event, if there are several
        let place = if at == "the file" { String::new() } else { format!("{at}, ") };
        let info = event["info"].as_str().map(|info| format!("MISP: {info}"));
        self.attributes(&format!("{place}attribute"), &event["Attribute"], info.as_deref(), &[]);
        for (i, object) in self.list("MISP object", &event["Object"]).iter().enumerate() {
            let name = object["name"].as_str().unwrap_or("object");
            let marks =
                if flag(&object["deleted"]) == Some(true) { vec!["deleted in MISP".to_string()] } else { vec![] };
            let at = format!("{place}{} object {}, attribute", clean(name, 40), i + 1);
            self.attributes(&at, &object["Attribute"], info.as_deref(), &marks);
        }
        for (i, proposal) in self.list("proposal", &event["ShadowAttribute"]).iter().enumerate() {
            let text = proposal["value"].as_str().unwrap_or_default();
            self.problem(&format!("{place}proposal {}", i + 1), text, "a proposal that the event has not accepted");
        }
        true
    }

    /// The items of a JSON array. Anything else that is there is a problem.
    fn list<'a>(&mut self, name: &str, value: &'a Value) -> &'a [Value] {
        match value {
            Value::Array(items) => items,
            Value::Null => &[],
            other => {
                self.problem(name, &other.to_string(), "expected a list here");
                &[]
            }
        }
    }

    fn attributes(&mut self, name: &str, list: &Value, info: Option<&str>, marks: &[String]) {
        for (i, attribute) in self.list(name, list).iter().enumerate() {
            let at = format!("{name} {}", i + 1);
            match attribute.as_object() {
                Some(attribute) => self.attribute(&at, attribute, info, marks),
                None => self.problem(&at, &attribute.to_string(), "this is not an attribute"),
            }
            // Proposals to change this attribute
            for proposal in attribute["ShadowAttribute"].as_array().into_iter().flatten() {
                let text = proposal["value"].as_str().unwrap_or_default();
                self.problem(&at, text, "a proposal that the event has not accepted");
            }
        }
    }

    /// One MISP attribute, from JSON or from a row of CSV
    fn attribute(&mut self, at: &str, attribute: &Map<String, Value>, info: Option<&str>, marks: &[String]) {
        let text = |key: &str| attribute.get(key).and_then(Value::as_str).map(str::trim).unwrap_or_default();
        let (kind, value) = (text("type"), text("value"));
        // A search for attributes puts the event inside each of them
        let own_info =
            attribute.get("Event").and_then(|event| event["info"].as_str()).map(|info| format!("MISP: {info}"));
        let csv_info = || (!text("event_info").is_empty()).then(|| format!("MISP: {}", text("event_info")));
        let own_info = own_info.or_else(csv_info);
        let mut context = About { marks: marks.to_vec(), ..About::default() };
        context.comment.push(text("comment").to_string());
        context.comment.extend(info.map(String::from).or(own_info));
        if attribute.get("deleted").and_then(flag) == Some(true) {
            context.marks.push("deleted in MISP".into());
        }
        if attribute.get("to_ids").and_then(flag) == Some(false) {
            context.marks.push("not for detection (to_ids is off)".into());
        }
        let decayed = attribute.get("decay_score").and_then(Value::as_array);
        if decayed.is_some_and(|scores| scores.iter().any(|score| flag(&score["decayed"]) == Some(true)))
            || attribute.get("decay_score_decayed").and_then(flag) == Some(true)
        {
            context.marks.push("decayed in MISP".into());
        }

        // Some types hold two values, such as "filename|md5"
        let (first_kind, second_kind) = kind.split_once('|').unwrap_or((kind, ""));
        let (first, second) = match second_kind {
            "" => (value, ""),
            _ => value.split_once('|').unwrap_or((value, "")),
        };
        let lauger_kind = |misp: &str| match misp {
            "ip-src" | "ip-dst" | "ip" => Some("ip"),
            "domain" | "hostname" => Some("domain"),
            "md5" => Some("md5"),
            "sha1" => Some("sha1"),
            "sha256" => Some("sha256"),
            "email" | "email-src" | "email-dst" | "email-reply-to" => Some("email"),
            "filename" | "email-attachment" => Some("filename"),
            "url" | "uri" => Some(""),
            _ => None,
        };
        let unsupported = |kind: &str| format!("lauger can't search the MISP type {kind:?}");
        match (first_kind, second_kind) {
            (_, "") => match lauger_kind(first_kind) {
                Some(found) => self.add(at, value, found, &context),
                None if value.is_empty() && kind.is_empty() => self.problem(at, "", "it has no type or value"),
                None => self.problem(at, value, unsupported(kind)),
            },
            ("domain", "ip") => {
                self.add(at, first, "domain", &context);
                self.add(at, second, "ip", &context);
            }
            ("ip-src" | "ip-dst" | "hostname", "port") => {
                context.comment.push(format!("port {second} (the port is not searched)"));
                self.add(at, first, lauger_kind(first_kind).unwrap_or_default(), &context);
            }
            ("filename" | "malware-sample", "md5" | "sha1" | "sha256") => {
                context.comment.push(format!("file {first}"));
                self.add(at, second, second_kind, &context);
            }
            // "malware-sample" alone holds "filename|md5"
            _ => self.problem(at, value, unsupported(kind)),
        }
    }

    fn stix(&mut self, objects: &[&Value], now: Time) {
        let text = |object: &Value, key: &str| object[key].as_str().unwrap_or_default().to_string();
        // A bundle can hold several versions of an object. The newest counts,
        // and revoking is final.
        let mut newest: BTreeMap<String, (String, bool)> = BTreeMap::new();
        for object in objects {
            let entry = newest.entry(text(object, "id")).or_default();
            entry.0 = entry.0.clone().max(text(object, "modified"));
            entry.1 |= flag(&object["revoked"]) == Some(true);
        }
        let mut others: BTreeMap<String, usize> = BTreeMap::new();
        for (i, object) in objects.iter().enumerate() {
            let kind = text(object, "type");
            let name = text(object, "name");
            let at = match name.is_empty() {
                true => format!("object {} ({kind})", i + 1),
                false => format!("indicator {name:?}"),
            };
            let (latest, revoked) = newest.get(&text(object, "id")).cloned().unwrap_or_default();
            let mut context = About::default();
            if revoked {
                context.marks.push("revoked".into());
            }
            if text(object, "modified") < latest {
                context.marks.push("an older version of this indicator".into());
            }
            match kind.as_str() {
                "indicator" => self.indicator(&at, object, context, now),
                // Observables say that something was seen, not that it is bad
                "ipv4-addr" | "ipv6-addr" | "domain-name" | "url" | "email-addr" => {
                    context.marks.push("an observable, not an indicator".into());
                    let lauger_kind = match kind.as_str() {
                        "domain-name" => "domain",
                        "email-addr" => "email",
                        "url" => "",
                        _ => "ip",
                    };
                    self.add(&at, &text(object, "value"), lauger_kind, &context);
                }
                "file" if object["hashes"].is_object() => {
                    context.marks.push("an observable, not an indicator".into());
                    context.comment.extend(object["name"].as_str().map(|name| format!("file {name}")));
                    for (algorithm, hash) in object["hashes"].as_object().into_iter().flatten() {
                        let hash = hash.as_str().unwrap_or_default();
                        match hash_kind(algorithm) {
                            Some(kind) => self.add(&at, hash, kind, &context),
                            None => self.problem(&at, hash, format!("lauger can't search {algorithm:?} hashes")),
                        }
                    }
                }
                "" => self.problem(&at, &object.to_string(), "this is not a STIX object"),
                _ => *others.entry(clean(&kind, 40)).or_default() += 1,
            }
        }
        if !others.is_empty() {
            let list: Vec<String> = others.iter().map(|(kind, count)| format!("{count} {kind}")).collect();
            self.notes.push(format!("Objects that are not indicators were not read: {}.", list.join(", ")));
        }
    }

    fn indicator(&mut self, at: &str, object: &Value, mut context: About, now: Time) {
        let text = |key: &str| object[key].as_str().unwrap_or_default();
        let time = |key: &str| object[key].as_str().map(Time::parse);
        context.comment.extend(["name", "description"].map(|key| text(key).to_string()));
        match time("valid_until") {
            Some(Ok(until)) if until <= now => context.marks.push(format!("expired {}", until.format("%Y-%m-%d"))),
            Some(Ok(until)) => context.hints.push(format!("expires {}", until.format("%Y-%m-%d"))),
            Some(Err(_)) => context.marks.push("its expiry date could not be read".into()),
            None => {}
        }
        if let Some(Ok(from)) = time("valid_from")
            && from > now
        {
            context.hints.push(format!("valid from {}", from.format("%Y-%m-%d")));
        }
        // STIX 2.0 has no pattern_type, because its only language is its own
        let language = object["pattern_type"].as_str().unwrap_or("stix");
        let pattern = text("pattern");
        if language != "stix" {
            return self.problem(at, pattern, format!("{language:?} patterns are not supported, only STIX patterns"));
        }
        if pattern.is_empty() {
            return self.problem(at, "", "the indicator has no pattern");
        }
        match stix_pattern(pattern) {
            Err(reason) => self.problem(at, pattern, reason),
            Ok(values) => {
                for value in values {
                    match value {
                        Ok((kind, value)) => self.add(at, &value, kind, &context),
                        Err(reason) => self.problem(at, pattern, reason),
                    }
                }
            }
        }
    }

    fn csv(&mut self, text: &str, columns: Option<&[Use]>) -> Result<()> {
        let first = text.lines().find(|line| !line.trim().is_empty() && !line.starts_with('#')).unwrap_or_default();
        // The separator that the first line has most of
        let separator =
            b",\t;".iter().copied().rev().max_by_key(|&c| first.bytes().filter(|&b| b == c).count()).unwrap_or(b',');
        let mut reader = csv::ReaderBuilder::new()
            .delimiter(separator)
            .has_headers(false)
            .flexible(true)
            .comment(Some(b'#'))
            .trim(csv::Trim::All)
            .from_reader(text.as_bytes());
        let mut rows: Vec<(usize, Vec<String>)> = Vec::new();
        // The reader says where it began to look, which is before any blank
        // lines and comments that it passed over
        let mut lines = text.split_inclusive('\n').peekable();
        let (mut line, mut byte) = (1, 0);
        for record in reader.records() {
            let record = record.context("the file could not be read as CSV")?;
            let looked_from = record.position().map_or(0, |position| position.byte());
            while let Some(passed) = lines.next_if(|next| {
                byte < looked_from || next.trim_end_matches(['\r', '\n']).is_empty() || next.starts_with('#')
            }) {
                (line, byte) = (line + 1, byte + passed.len() as u64);
            }
            if record.iter().any(|cell| !cell.is_empty()) {
                rows.push((line, record.iter().map(String::from).collect()));
            }
            ensure!(
                rows.len() <= MAX_ENTRIES + 1,
                "the file has more than {MAX_ENTRIES} rows. Split it into smaller files"
            );
        }
        let width = rows.iter().map(|(_, cells)| cells.len()).max().unwrap_or(0);
        ensure!(width > 0, "the file has no rows");
        ensure!(width <= 100, "the file has more than 100 columns");

        let header: Vec<String> = rows[0].1.iter().map(|name| plain(name)).collect();
        let column = |name: &str| header.iter().position(|heading| heading == name);
        // MISP's export names its columns, so there is nothing to choose
        if columns.is_none()
            && column("type").is_some()
            && column("value").is_some()
            && (column("toids").is_some() || column("category").is_some())
        {
            self.format = "MISP CSV";
            let names: Vec<String> = rows[0].1.iter().map(|name| name.to_lowercase()).collect();
            for (line, cells) in &rows[1..] {
                let at = format!("line {line}");
                let attribute: Map<String, Value> =
                    names.iter().cloned().zip(cells.iter().map(|cell| Value::String(cell.clone()))).collect();
                if cells.len() != names.len() {
                    self.problem(&at, &cells.join(", "), "it does not have as many cells as the heading");
                    continue;
                }
                self.attribute(&at, &attribute, None, &[]);
            }
            return Ok(());
        }

        self.format = "CSV";
        let is_ioc = |cell: &str| !cell.is_empty() && is_ioc(cell);
        // Headings are words. Anything else on the first line could be a mistyped IOC.
        let heading = rows.len() > 1
            && rows[0].1.iter().all(|name| {
                name.is_empty()
                    || (name.starts_with(char::is_alphabetic)
                        && name.chars().all(|c| c.is_alphanumeric() || " _#()/-".contains(c))
                        && !(name.len() >= 6 && name.chars().all(|c| c.is_ascii_hexdigit())))
            });
        let body = &rows[usize::from(heading)..];
        let cells = |i: usize| body.iter().filter_map(move |(_, cells)| cells.get(i)).filter(|cell| !cell.is_empty());
        let used: Vec<Use> = match columns {
            Some(chosen) => {
                ensure!(chosen.len() == width, "say what each of the {width} columns is");
                chosen.to_vec()
            }
            None => {
                let headings: Vec<String> =
                    (0..width).map(|i| header.get(i).filter(|_| heading).cloned().unwrap_or_default()).collect();
                guess(&headings, |i| cells(i).cloned().collect())
            }
        };
        let name = |i: usize| match rows[0].1.get(i) {
            Some(name) if heading && !name.is_empty() => clean(name, 60),
            _ => format!("column {}", i + 1),
        };
        self.columns = (0..width)
            .map(|i| Column {
                name: name(i),
                used_as: used[i],
                example: cells(i).next().map(|cell| clean(cell, 60)).unwrap_or_default(),
            })
            .collect();
        for (i, &column) in used.iter().enumerate() {
            let odd = if column == Use::Comment { cells(i).filter(|cell| is_ioc(cell)).count() } else { 0 };
            if odd > 0 {
                self.notes.push(format!("{} was read as a comment, but {odd} of its values look like IOCs.", name(i)));
            }
            if column == Use::Ignore && cells(i).next().is_some() {
                self.notes.push(format!("{} was left out.", name(i)));
            }
        }
        if !used.contains(&Use::Ioc) {
            self.notes.push("No column of IOCs was found. Choose one.".into());
        }
        if heading {
            let names: Vec<String> = (0..width).map(name).collect();
            self.notes.push(format!("The first line was read as headings: {}.", names.join(", ")));
        }

        for (line, row) in body {
            let at = format!("line {line}");
            let cell = |i: usize| row.get(i).map(String::as_str).unwrap_or_default();
            let kind = (0..width).find(|&i| used[i] == Use::Type).map(cell).unwrap_or_default();
            let mut context = About::default();
            for i in (0..width).filter(|&i| used[i] == Use::Comment && !cell(i).is_empty()) {
                let name = name(i);
                let plain_comment = !heading
                    || ["comment", "comments", "note", "notes", "description", "context"]
                        .contains(&plain(&name).as_str());
                context.comment.push(if plain_comment { cell(i).to_string() } else { format!("{name}: {}", cell(i)) });
            }
            let values: Vec<&str> =
                (0..width).filter(|&i| used[i] == Use::Ioc).map(cell).filter(|cell| !cell.is_empty()).collect();
            if values.is_empty() && !used.contains(&Use::Ioc) {
                continue; // the note above says so once
            }
            if values.is_empty() {
                self.problem(&at, &row.join(", "), "there is no IOC on this line");
            }
            let kind = match plain(kind).as_str() {
                "" => String::new(),
                word => type_named(word).map_or_else(|| kind.to_lowercase(), String::from),
            };
            for value in values {
                self.add(&at, value, &kind, &context);
            }
        }
        Ok(())
    }

    /// The same as lines of an IOC list, to check and edit before searching.
    /// Those that are not selected are commented out.
    pub fn as_list(&self) -> String {
        let mut list = format!("# Imported from {}\n", self.format);
        for found in &self.iocs {
            let comment = joined([found.comment.as_str(), found.mark.as_str()]);
            let off = if found.selected { "" } else { "# " };
            let _ = writeln!(list, "{off}{},{},{comment}", found.ioc, found.ioc_type);
        }
        for problem in &self.problems {
            let _ = writeln!(list, "# Not imported, {}: {} ({})", problem.at, problem.text, problem.reason);
        }
        list
    }

    /// What happened, in a few lines
    pub fn summary(&self) -> String {
        let off = self.iocs.iter().filter(|found| !found.selected).count();
        let mut summary = format!(
            "{}. IOCs: {}. Not selected: {off}. Not imported: {}.\n",
            self.format,
            self.iocs.len(),
            self.problems.len()
        );
        for note in &self.notes {
            let _ = writeln!(summary, "{note}");
        }
        for problem in &self.problems {
            let _ = writeln!(summary, "  {}: {} ({})", problem.at, problem.text, problem.reason);
        }
        summary
    }
}

/// True or false, also as MISP's CSV writes them
fn flag(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Number(number) => Some(number.as_i64() != Some(0)),
        Value::String(text) => match text.to_lowercase().as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn is_ioc(cell: &str) -> bool {
    kind_of(cell).is_some()
}

fn kind_of(cell: &str) -> Option<Kind> {
    let row = Row { ioc: cell.to_string(), ..Row::default() };
    ioc::check(std::slice::from_ref(&row)).pop()?.ioc.ok().map(|ioc| ioc.group.kind)
}

fn plain(text: &str) -> String {
    text.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect()
}

/// Other names for the types in people's spreadsheets
fn type_named(word: &str) -> Option<&'static str> {
    Some(match word {
        "ip" | "ipv4" | "ipv6" | "ipaddress" | "ipaddr" | "ipsrc" | "ipdst" | "cidr" | "iprange" | "subnet" => "ip",
        "domain" | "domainname" | "hostname" | "fqdn" => "domain",
        "md5" => "md5",
        "sha1" => "sha1",
        "sha256" => "sha256",
        "email" | "emailaddress" | "emailsrc" | "emaildst" | "sender" => "email",
        "filename" | "file" => "filename",
        "domainexact" => "domain+exact",
        "domainsubdomains" => "domain+subdomains",
        "url" | "uri" => "",
        _ => return None,
    })
}

/// What each column of a CSV file most likely is. `headings` are empty strings
/// if the file has none.
fn guess(headings: &[String], cells: impl Fn(usize) -> Vec<String>) -> Vec<Use> {
    let width = headings.len();
    // Next to other IOCs, a column of email addresses or file names says more about those
    let mut about = vec![false; width];
    let mut used: Vec<Use> = (0..width)
        .map(|i| {
            let cells = cells(i);
            let kinds: Vec<Kind> = cells.iter().filter_map(|cell| kind_of(cell)).collect();
            let iocs = kinds.len();
            // A heading can say so, however many of the values are mistyped
            let named =
                ["ioc", "iocs", "indicator", "indicators", "value", "observable"].contains(&headings[i].as_str());
            about[i] = !named && kinds.iter().filter(|kind| kind.is_often_said()).count() * 2 > iocs;
            if named || (iocs > 0 && iocs * 2 >= cells.len()) { Use::Ioc } else { Use::Comment }
        })
        .collect();
    // A list with one column is a list of IOCs, mistakes and all
    if width == 1 {
        return vec![Use::Ioc];
    }
    if (0..width).any(|i| used[i] == Use::Ioc && !about[i]) {
        (0..width).filter(|i| about[*i]).for_each(|i| used[i] = Use::Comment);
    }
    let types = (0..width).find(|&i| {
        let cells = cells(i);
        let known = cells.iter().filter(|cell| type_named(&plain(cell)).is_some()).count();
        used[i] == Use::Comment && known > 0 && known * 2 >= cells.len()
    });
    if let Some(i) = types {
        used[i] = Use::Type;
    }
    used
}

type PatternValue = Result<(&'static str, String), String>;

fn hash_kind(algorithm: &str) -> Option<&'static str> {
    match plain(algorithm).as_str() {
        "md5" => Some("md5"),
        "sha1" => Some("sha1"),
        "sha256" => Some("sha256"),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
enum Token {
    /// A keyword, operator or object path
    Word(String),
    Text(String),
    Symbol(char),
}

/// Split a STIX pattern into tokens, as its grammar does
fn tokens(pattern: &str) -> Result<Vec<Token>, String> {
    let unreadable = || "the pattern could not be read".to_string();
    let chars: Vec<char> = pattern.chars().collect();
    let word = |c: char| c.is_alphanumeric() || "_-:.*+".contains(c);
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c.is_whitespace() {
            i += 1;
        } else if c == '/' && next == Some('*') {
            let end = (i + 2..chars.len()).find(|&j| chars[j] == '*' && chars.get(j + 1) == Some(&'/'));
            i = end.ok_or_else(unreadable)? + 2;
        } else if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '\'' {
            let mut text = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err(unreadable()),
                    Some('\'') => break,
                    // Only \' and \\ are escapes
                    Some('\\') if matches!(chars.get(i + 1), Some('\'' | '\\')) => {
                        text.push(chars[i + 1]);
                        i += 2;
                    }
                    Some(&c) => {
                        text.push(c);
                        i += 1;
                    }
                }
            }
            i += 1;
            tokens.push(Token::Text(text));
        } else if "=!<>".contains(c) {
            let both = next.filter(|&next| next == '=' || (c == '<' && next == '>'));
            tokens.push(Token::Word([Some(c), both].into_iter().flatten().collect()));
            i += 1 + usize::from(both.is_some());
        } else if "[](),".contains(c) {
            tokens.push(Token::Symbol(c));
            i += 1;
        } else if word(c) {
            let mut text = String::new();
            while i < chars.len() {
                if word(chars[i]) {
                    text.push(chars[i]);
                    i += 1;
                } else if chars[i] == '[' && !text.is_empty() {
                    // A list index, such as to_refs[0], is part of the path
                    let end = (i + 1..chars.len()).find(|&j| !(chars[j].is_ascii_digit() || "-*".contains(chars[j])));
                    match end {
                        Some(end) if chars[end] == ']' && end > i + 1 => {
                            text.extend(&chars[i..=end]);
                            i = end + 1;
                        }
                        _ => break,
                    }
                } else {
                    break;
                }
            }
            tokens.push(Token::Word(text));
        } else {
            return Err(unreadable());
        }
    }
    Ok(tokens)
}

struct Pattern {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
}

impl Pattern {
    fn next(&mut self) -> Result<Token, String> {
        let token = self.tokens.get_mut(self.at).ok_or("the pattern ends too soon")?;
        self.at += 1;
        Ok(std::mem::replace(token, Token::Symbol(' ')))
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let found = matches!(self.tokens.get(self.at), Some(Token::Word(found)) if found == word);
        self.at += usize::from(found);
        found
    }

    fn eat(&mut self, symbol: char) -> bool {
        let found = self.tokens.get(self.at) == Some(&Token::Symbol(symbol));
        self.at += usize::from(found);
        found
    }

    /// Conditions joined by OR. Each is searched on its own.
    fn any(&mut self) -> Result<Vec<PatternValue>, String> {
        let mut values = self.one()?;
        loop {
            if self.eat_word("OR") {
                values.extend(self.one()?);
            } else if self.eat_word("AND") || self.eat_word("FOLLOWEDBY") {
                return Err("it joins conditions with AND or FOLLOWEDBY. Half of it would be a different IOC".into());
            } else {
                return Ok(values);
            }
        }
    }

    fn one(&mut self) -> Result<Vec<PatternValue>, String> {
        let close = if self.eat('[') {
            Some(']')
        } else if self.eat('(') {
            Some(')')
        } else {
            None
        };
        let values = match close {
            Some(close) => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err("its brackets are nested too deeply".into());
                }
                let values = self.any()?;
                if !self.eat(close) {
                    return Err(format!("the pattern could not be read: expected {close:?}"));
                }
                self.depth -= 1;
                values
            }
            None => self.comparison()?,
        };
        for qualifier in ["WITHIN", "REPEATS", "START"] {
            if self.eat_word(qualifier) {
                return Err(format!("it has a {qualifier} condition, which a search for one value would ignore"));
            }
        }
        Ok(values)
    }

    fn comparison(&mut self) -> Result<Vec<PatternValue>, String> {
        let unreadable = "the pattern could not be read";
        let mut negated = self.eat_word("NOT");
        if self.eat_word("EXISTS") {
            self.path()?;
            return Ok(vec![Err("EXISTS has no value to search for".into())]);
        }
        let path = self.path()?;
        negated |= self.eat_word("NOT");
        let Token::Word(operator) = self.next()? else { return Err(unreadable.into()) };
        let mut values = Vec::new();
        if operator == "IN" {
            if !self.eat('(') {
                return Err(unreadable.into());
            }
            while !self.eat(')') {
                values.push(self.literal()?);
                if !self.eat(',') && self.tokens.get(self.at) != Some(&Token::Symbol(')')) {
                    return Err(unreadable.into());
                }
            }
        } else {
            values.push(self.literal()?);
        }
        if negated || !["=", "==", "IN", "ISSUBSET"].contains(&operator.as_str()) {
            let operator = if negated { "NOT" } else { &operator };
            return Ok(vec![Err(format!("{operator} is not supported, only = and IN, and ISSUBSET for IP ranges"))]);
        }
        let Some(kind) = path_kind(&path) else {
            return Ok(vec![Err(format!("lauger can't search {path}"))]);
        };
        if operator == "ISSUBSET" && kind != "ip" {
            return Ok(vec![Err("ISSUBSET is only supported for IP ranges".into())]);
        }
        Ok(values
            .into_iter()
            .map(|value| value.map(|value| (kind, value)).ok_or("the value is not text".into()))
            .collect())
    }

    /// An object path, such as `file:hashes.'SHA-256'`
    fn path(&mut self) -> Result<String, String> {
        let Token::Word(mut path) = self.next()? else { return Err("the pattern could not be read".into()) };
        if !path.contains(':') {
            return Err("the pattern could not be read".into());
        }
        while path.ends_with(['.', ':']) {
            let (Token::Word(part) | Token::Text(part)) = self.next()? else {
                return Err("the pattern could not be read".into());
            };
            path.push_str(&part);
            // More of the path can follow a quoted key
            if matches!(self.tokens.get(self.at), Some(Token::Word(word)) if word.starts_with('.')) {
                let Token::Word(rest) = self.next()? else { break };
                path.push_str(&rest);
            }
        }
        Ok(path)
    }

    /// A value. None for numbers, times and binary values, which no IOC is.
    fn literal(&mut self) -> Result<Option<String>, String> {
        match self.next()? {
            Token::Text(text) => Ok(Some(text)),
            Token::Word(word) => {
                // t'2026-01-01T00:00:00Z', h'0a' and b'AA=='
                if ["t", "h", "b"].contains(&word.as_str()) {
                    self.next()?;
                }
                Ok(None)
            }
            Token::Symbol(_) => Err("the pattern could not be read".into()),
        }
    }
}

fn path_kind(path: &str) -> Option<&'static str> {
    match path {
        "ipv4-addr:value" | "ipv6-addr:value" | "network-traffic:src_ref.value" | "network-traffic:dst_ref.value" => {
            Some("ip")
        }
        "domain-name:value" => Some("domain"),
        "email-addr:value"
        | "email-message:from_ref.value"
        | "email-message:sender_ref.value"
        | "email-message:to_refs[*].value" => Some("email"),
        "file:name" => Some("filename"),
        "url:value" => Some(""),
        _ => hash_kind(path.strip_prefix("file:hashes.")?),
    }
}

/// The values in a STIX pattern, or why the whole pattern is refused
fn stix_pattern(pattern: &str) -> Result<Vec<PatternValue>, String> {
    let mut parser = Pattern { tokens: tokens(pattern)?, at: 0, depth: 0 };
    let values = parser.any()?;
    if parser.at < parser.tokens.len() {
        return Err("the pattern could not be read".into());
    }
    Ok(values)
}

// The command line

#[derive(clap::Args, Debug, PartialEq)]
pub struct Args {
    /// A CSV file, a MISP export (JSON or CSV) or a STIX 2 bundle
    file: PathBuf,
    /// Where to write the IOC list, which must not exist yet [default: print it]
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// What each column of a CSV file is, if lauger guesses wrong, such as
    /// ioc,type,comment,ignore
    #[arg(long, value_name = "USES", value_delimiter = ',', value_parser = parse_use)]
    columns: Option<Vec<Use>>,
    /// The file is ordinary text, such as a threat report: find the IOCs in it
    #[arg(long, conflicts_with = "columns")]
    report: bool,
}

fn parse_use(text: &str) -> Result<Use, String> {
    serde_json::from_value(json!(text)).map_err(|_| "use ioc, type, comment or ignore".to_string())
}

pub fn run(args: &Args) -> Result<()> {
    let mut bytes = Vec::new();
    std::fs::File::open(&args.file)
        .and_then(|file| file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
        .with_context(|| format!("could not read {}", args.file.display()))?;
    ensure!(bytes.len() <= MAX_BYTES, "the file is larger than {} MB", MAX_BYTES / 1024 / 1024);
    let Ok(text) = String::from_utf8(bytes) else { bail!("the file is not UTF-8 text") };
    let import = match args.report {
        true => read_report(&text)?,
        false => read(&text, args.columns.as_deref(), Time::now())?,
    };
    eprint!("{}", import.summary());
    match &args.out {
        Some(path) => {
            let mut file =
                std::fs::File::create_new(path).with_context(|| format!("could not create {}", path.display()))?;
            file.write_all(import.as_list().as_bytes())?;
            eprintln!("Wrote {}. Check it, then search with --iocs.", path.display());
        }
        None => print!("{}", import.as_list()),
    }
    Ok(())
}

// The web API

pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    // A file grows when it is sent as a JSON string
    Router::new()
        .route("/api/import", post(import_file))
        // For scripts, see `api::stable`
        .route("/api/v1/import", post(import_file))
        .layer(DefaultBodyLimit::max(3 * MAX_BYTES))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    text: String,
    #[serde(default)]
    columns: Option<Vec<Use>>,
    /// It is ordinary text
    #[serde(default)]
    report: bool,
}

async fn import_file(body: Result<Json<Upload>, JsonRejection>) -> Response {
    let bad = |error: String| (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    let upload = match body {
        Ok(Json(upload)) => upload,
        Err(error) => return bad(error.body_text()),
    };
    // Reading a large file takes a while, so other requests must not wait for it
    let task = tokio::task::spawn_blocking(move || match upload.report {
        true => read_report(&upload.text),
        false => read(&upload.text, upload.columns.as_deref(), Time::now()),
    });
    match task.await {
        Ok(Ok(import)) => Json(import).into_response(),
        Ok(Err(error)) => bad(format!("{error:#}")),
        Err(_) => bad("the file could not be read".into()),
    }
}

mod report;
#[cfg(test)]
mod tests;
