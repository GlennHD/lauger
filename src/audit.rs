//! The audit log: who signed in, searched, opened, exported or changed something.
//! AUDIT.md describes it.
//!
//! Each line is JSON with field names from the Elastic Common Schema (ECS), so
//! other systems can read it. It never holds credentials or anything from an event.
//! Each line also holds a number and the hash of the line before. Changing, removing
//! or adding a line breaks that chain, which `check` finds.
//!
//! To write something new here, add an `Action` and its names, then call
//! `Server::record` in `src/api.rs` before doing it. `Audit::try_write` is for
//! refusals. The test `every_request_that_matters_is_in_the_audit_log` lists every
//! request and what it writes, and AUDIT.md has the same list for readers.

use crate::store;
use crate::time::Time;
use anyhow::{Context, Result, bail, ensure};
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Pages ask again every few seconds, or for more events. For this long, that
/// counts as opening something once.
const SAME_VISIT: Duration = Duration::from_secs(60 * 60);
/// Lines to look at for one page
const MOST_LOOKED_AT: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    StartServer,
    SignIn,
    SignOut,
    /// By an admin, for someone else
    EndSessions,
    /// By a script, which sends its key with each request instead of signing in
    UseKey,
    CreateSearch,
    StartSearch,
    StopSearch,
    NameSearch,
    DeleteSearch,
    TakeOver,
    OpenResults,
    OpenHistory,
    OpenEvents,
    ExportEvents,
    ExportFile,
    CreateTemplate,
    ChangeTemplate,
    ChangeIocList,
    ChangeChecklist,
    DeleteTemplate,
    ChangeSetting,
    ChangeCommonValues,
    ChangeTeamLinks,
    ChangeUpdates,
    CheckForUpdates,
    AskForUpdate,
    ChangePicture,
    ChangeProfile,
    /// By an admin, unlike the others
    StopOther,
    ChangePriority,
    ChangeLimits,
    ChangeWebhook,
    ChangeKibana,
    ChangeSharing,
    ChangeMessage,
    OpenInKibana,
    CreateInvestigation,
    ChangeInvestigation,
    OpenInvestigation,
    OpenReport,
    ExportReport,
    LinkName,
    UnlinkName,
    OpenAudit,
    /// The metrics of others, by name
    OpenPeople,
    ChangeExpiry,
    KeepEvents,
    /// By the server itself
    RemoveEvents,
}

impl Action {
    /// Its name, and ECS's category and type
    fn names(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Action::StartServer => ("start-server", "process", "start"),
            Action::SignIn => ("sign-in", "authentication", "start"),
            Action::SignOut => ("sign-out", "authentication", "end"),
            Action::EndSessions => ("end-sessions", "authentication", "end"),
            Action::UseKey => ("use-api-key", "authentication", "start"),
            Action::CreateSearch => ("create-search", "database", "info"),
            Action::StartSearch => ("start-search", "database", "access"),
            Action::StopSearch => ("stop-search", "database", "info"),
            Action::NameSearch => ("name-search", "database", "change"),
            Action::DeleteSearch => ("delete-search", "database", "deletion"),
            Action::TakeOver => ("take-over-search", "database", "access"),
            Action::OpenResults => ("open-results", "database", "access"),
            Action::OpenHistory => ("open-history", "database", "access"),
            Action::OpenEvents => ("open-events", "database", "access"),
            Action::ExportEvents => ("export-events", "database", "access"),
            Action::ExportFile => ("export-file", "database", "access"),
            Action::CreateTemplate => ("create-template", "configuration", "creation"),
            Action::ChangeTemplate => ("change-template", "configuration", "change"),
            Action::ChangeIocList => ("change-ioc-list", "configuration", "change"),
            Action::ChangeChecklist => ("change-checklist", "configuration", "change"),
            Action::DeleteTemplate => ("delete-template", "configuration", "deletion"),
            Action::ChangeSetting => ("change-setting", "configuration", "change"),
            Action::ChangeCommonValues => ("change-common-values", "configuration", "change"),
            Action::ChangeTeamLinks => ("change-team-links", "configuration", "change"),
            Action::ChangeUpdates => ("change-updates", "configuration", "change"),
            Action::CheckForUpdates => ("check-for-updates", "configuration", "info"),
            Action::AskForUpdate => ("ask-for-update", "configuration", "info"),
            Action::ChangePicture => ("change-picture", "configuration", "change"),
            Action::ChangeProfile => ("change-profile", "configuration", "change"),
            Action::StopOther => ("admin-stop-search", "database", "info"),
            Action::ChangePriority => ("change-priority", "database", "info"),
            Action::ChangeLimits => ("change-limits", "configuration", "change"),
            Action::ChangeWebhook => ("change-webhook", "configuration", "change"),
            Action::ChangeMessage => ("change-message", "configuration", "change"),
            Action::ChangeKibana => ("change-kibana", "configuration", "change"),
            Action::ChangeSharing => ("change-sharing", "configuration", "change"),
            Action::OpenInKibana => ("open-in-kibana", "database", "access"),
            Action::CreateInvestigation => ("create-investigation", "database", "creation"),
            Action::ChangeInvestigation => ("change-investigation", "database", "change"),
            Action::OpenInvestigation => ("open-investigation", "database", "access"),
            Action::OpenReport => ("open-report", "database", "access"),
            Action::ExportReport => ("export-report", "database", "access"),
            Action::LinkName => ("link-user-name", "configuration", "creation"),
            Action::UnlinkName => ("unlink-user-name", "configuration", "deletion"),
            Action::OpenAudit => ("open-audit-log", "database", "access"),
            Action::OpenPeople => ("open-people-metrics", "database", "access"),
            Action::ChangeExpiry => ("change-expiry", "configuration", "change"),
            Action::KeepEvents => ("keep-events", "database", "change"),
            Action::RemoveEvents => ("remove-events", "database", "deletion"),
        }
    }

    fn is_repeated_by_pages(self) -> bool {
        matches!(
            self,
            Action::UseKey
                | Action::OpenResults
                | Action::OpenHistory
                | Action::OpenEvents
                | Action::OpenInvestigation
                | Action::OpenReport
                | Action::OpenAudit
                | Action::OpenPeople
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Success,
    /// Refused
    Failure,
}

/// Who did it. The names are None without sign-in, or when a sign-in was refused.
#[derive(Debug, Clone, Default)]
pub struct Who {
    pub name: Option<String>,
    /// "<realm>/<user name>", which is who their searches belong to
    pub owner: Option<String>,
    /// None for the server itself
    pub address: Option<IpAddr>,
}

pub struct Audit {
    pub dir: PathBuf,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The file being written, such as "2026-12.ndjson"
    file: String,
    /// The number and hash of the last line
    last: Option<(u64, String)>,
    opened: HashMap<Visit, Instant>,
}

/// Who opened what, to count it once
type Visit = (Option<String>, Option<IpAddr>, Action, Outcome, String);

impl Audit {
    /// Carry on with the log in this folder, or begin one.
    pub fn open(dir: PathBuf) -> Result<Self> {
        store::create_dir(&dir)?;
        let mut state = State::default();
        let mut cut = 0;
        for name in files(&dir)?.into_iter().rev() {
            let path = dir.join(&name);
            let text = std::fs::read(&path).with_context(|| format!("could not read {}", path.display()))?;
            let whole = text.iter().rposition(|&byte| byte == b'\n').map_or(0, |end| end + 1);
            if whole < text.len() {
                // The server went down while writing, before it did what the line says
                cut += text.len() - whole;
                File::options().write(true).open(&path)?.set_len(whole as u64)?;
            }
            state.file = state.file.max(name);
            if let Some(line) =
                text[..whole].strip_suffix(b"\n").and_then(|text| text.rsplit(|&byte| byte == b'\n').next())
            {
                let number = number(line).with_context(|| {
                    format!("{} is damaged: move the audit folder away to begin a new log", path.display())
                })?;
                state.last = Some((number, hash(line)));
                break;
            }
        }
        let audit = Self { dir, state: Mutex::new(state) };
        let mut details = json!({ "version": crate::VERSION });
        if cut > 0 {
            details["unfinished_bytes_removed"] = json!(cut);
        }
        audit
            .write(&Who::default(), Action::StartServer, Outcome::Success, details)
            .with_context(|| format!("could not write the audit log in {}", audit.dir.display()))?;
        Ok(audit)
    }

    /// Add a line. Whatever it describes must not happen if this fails. `details`
    /// is an object, and must not hold credentials or anything from an event.
    pub fn write(&self, who: &Who, action: Action, outcome: Outcome, details: Value) -> std::io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let visit = action
            .is_repeated_by_pages()
            .then(|| (who.owner.clone(), who.address, action, outcome, details.to_string()));
        if let Some(visit) = &visit {
            state.opened.retain(|_, opened| opened.elapsed() < SAME_VISIT);
            if state.opened.contains_key(visit) {
                return Ok(());
            }
        }

        let now = Time::now();
        let number = state.last.as_ref().map_or(1, |(number, _)| number + 1);
        let previous = state.last.as_ref().map(|(_, hash)| hash);
        let line = line(now, number, previous, who, action, outcome, details).to_string();
        // Never go back to an earlier file, even if the clock is set back
        let name = now.format("%Y-%m.ndjson").max(state.file.clone());
        append(&self.dir.join(&name), &line)?;
        state.file = name;
        state.last = Some((number, hash(line.as_bytes())));
        if let Some(visit) = visit {
            state.opened.insert(visit, Instant::now());
        }
        Ok(())
    }

    /// For what must go ahead even if it can't be written down, such as refusing
    /// someone or stopping a search.
    pub fn try_write(&self, who: &Who, action: Action, outcome: Outcome, details: Value) {
        if let Err(error) = self.write(who, action, outcome, details) {
            eprintln!("Could not write to the audit log that {:?} did {}: {error}", who.owner, action.names().0);
        }
    }
}

fn line(
    now: Time,
    number: u64,
    previous: Option<&String>,
    who: &Who,
    action: Action,
    outcome: Outcome,
    mut details: Value,
) -> Value {
    let (name, category, kind) = action.names();
    details["previous_hash"] = json!(previous);
    let mut line = json!({
        "@timestamp": now.format("%Y-%m-%dT%H:%M:%S.%3fZ"),
        "ecs": { "version": "9.0.0" },
        "event": {
            "kind": "event", "module": "lauger", "dataset": "lauger.audit", "sequence": number,
            "action": name, "category": [category], "type": [kind],
            "outcome": if outcome == Outcome::Success { "success" } else { "failure" }
        },
        "lauger": details
    });
    if let Some(owner) = &who.owner {
        line["user"] =
            json!({ "id": owner, "name": who.name, "domain": owner.split_once('/').map(|(realm, _)| realm) });
    }
    if let Some(address) = who.address {
        line["source"] = json!({ "ip": address.to_canonical() });
    }
    line
}

/// The file is opened each time, so that a log that was moved away starts again
/// instead of going on unseen.
fn append(path: &Path, line: &str) -> std::io::Result<()> {
    let mut file = store::private().append(true).create(true).open(path)?;
    let before = file.metadata()?.len();
    let written = file.write_all(format!("{line}\n").as_bytes());
    if written.is_err() {
        // Half a line would spoil the next one
        let _ = file.set_len(before);
    }
    written
}

/// The log's files, oldest first
pub fn files(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for file in std::fs::read_dir(dir).with_context(|| format!("could not read {}", dir.display()))? {
        let name = file?.file_name().to_string_lossy().into_owned();
        let month = name.strip_suffix(".ndjson").and_then(|month| month.split_once('-'));
        let is_number = |text: &str, length| text.len() == length && text.bytes().all(|byte| byte.is_ascii_digit());
        if month.is_some_and(|(year, month)| is_number(year, 4) && is_number(month, 2)) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

fn number(line: &[u8]) -> Result<u64> {
    let line: Value = serde_json::from_slice(line).context("a line is not JSON")?;
    line["event"]["sequence"].as_u64().context("a line has no number")
}

fn hash(line: &[u8]) -> String {
    Sha256::digest(line).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Which entries to show. Empty means all.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Wanted {
    /// Only entries with a lower number, for the next page
    #[serde(skip_serializing)]
    pub before: Option<u64>,
    /// Part of "<realm>/<user name>", or of the name, which for an API key has its user
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// "success" or "failure"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Its id
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// The last day, in UTC
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<Date>,
}

impl Wanted {
    fn includes(&self, line: &Value) -> bool {
        let is = |wanted: &Option<String>, found: &Value| wanted.as_ref().is_none_or(|wanted| found == wanted);
        let user = |name: &str| line["user"][name].as_str().unwrap_or_default().to_lowercase();
        // The time starts with the day, so that text can be compared
        let day = line["@timestamp"].as_str().and_then(|time| time.get(..10)).unwrap_or_default();
        self.user
            .as_ref()
            .is_none_or(|part| ["id", "name"].iter().any(|name| user(name).contains(&part.to_lowercase())))
            && is(&self.action, &line["event"]["action"])
            && is(&self.outcome, &line["event"]["outcome"])
            && is(&self.search, &line["lauger"]["search"]["id"])
            && self.to.is_none_or(|last| day <= last.to_string().as_str())
    }
}

/// Some of the log, newest first
#[derive(Debug, Default)]
pub struct Page {
    pub lines: Vec<Value>,
    /// Look on from before this number. None if this was the start of the log.
    pub next: Option<u64>,
    /// The time of the oldest line that was looked at
    pub back_to: Value,
    /// Lines that are not JSON or have no number
    pub damaged: usize,
}

/// Read the log backwards. Gives up after looking at `MOST_LOOKED_AT` lines,
/// so that a rare filter can't keep the server busy for long: `next` then goes on.
pub fn read(dir: &Path, wanted: &Wanted, limit: usize) -> Result<Page> {
    let mut page = Page::default();
    let mut looked_at = 0;
    for name in files(dir)?.into_iter().rev() {
        let text = std::fs::read(dir.join(&name)).with_context(|| format!("could not read {name}"))?;
        // Whatever follows the last line break is still being written
        let Some(whole) = text.iter().rposition(|&byte| byte == b'\n') else {
            continue;
        };
        for line in text[..whole].rsplit(|&byte| byte == b'\n') {
            let parsed: Option<(u64, Value)> = (serde_json::from_slice(line).ok())
                .and_then(|line: Value| Some((line["event"]["sequence"].as_u64()?, line)));
            let Some((number, line)) = parsed else {
                page.damaged += 1;
                continue;
            };
            if wanted.before.is_some_and(|before| number >= before) {
                page.damaged = 0; // counted on an earlier page
                continue;
            }
            // Only now is it clear that there is more
            if page.lines.len() == limit || looked_at == MOST_LOOKED_AT {
                page.next = Some(number + 1);
                return Ok(page);
            }
            looked_at += 1;
            page.back_to = line["@timestamp"].clone();
            if wanted.includes(&line) {
                page.lines.push(line);
            }
        }
    }
    Ok(page)
}

/// What `check` found in a log without breaks
#[derive(Debug, PartialEq)]
pub struct Checked {
    pub lines: u64,
    pub first: u64,
    pub last: u64,
    pub last_hash: String,
}

/// Follow the chain through the whole log. The error says where it breaks.
pub fn check(dir: &Path) -> Result<Checked> {
    let mut found: Option<Checked> = None;
    for name in files(dir)? {
        let file = File::open(dir.join(&name)).with_context(|| format!("could not open {name}"))?;
        for (n, line) in BufReader::new(file).split(b'\n').enumerate() {
            let line = line.with_context(|| format!("could not read {name}"))?;
            let place = || format!("{name}, line {}", n + 1);
            let number = number(&line).with_context(place)?;
            let record: Value = serde_json::from_slice(&line).with_context(place)?;
            let previous = record["lauger"]["previous_hash"].as_str();
            match &mut found {
                None => {
                    ensure!((number == 1) == previous.is_none(), "{}: not the start of a log", place());
                    found = Some(Checked { lines: 1, first: number, last: number, last_hash: hash(&line) });
                }
                Some(found) => {
                    if number != found.last + 1 {
                        bail!(
                            "{}: number {number} follows {}, so lines were removed, added or moved",
                            place(),
                            found.last
                        );
                    }
                    if previous != Some(&found.last_hash) {
                        bail!("{}: the line before it was changed", place());
                    }
                    *found =
                        Checked { lines: found.lines + 1, first: found.first, last: number, last_hash: hash(&line) };
                }
            }
        }
    }
    found.with_context(|| format!("there is no audit log in {}", dir.display()))
}

/// The `audit` command
pub fn run(dir: &Path) -> Result<()> {
    let Checked { lines, first, last, last_hash } = check(&dir.join("audit"))?;
    println!("{lines} lines, numbers {first} to {last}, without a break.");
    if first > 1 {
        println!("Lines 1 to {} are not here. That is fine only if someone moved them away on purpose.", first - 1);
    }
    println!("Last line: {last}, SHA-256 {last_hash}");
    println!(
        "Compare it with a copy kept elsewhere: whoever can write these files could have made all of them again, or removed the end."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("lauger-audit-{}-{name}", std::process::id())))
        }

        fn lines(&self) -> Vec<Value> {
            let read = |name| std::fs::read_to_string(self.0.join(name)).unwrap();
            let text: String = files(&self.0).unwrap().into_iter().map(read).collect();
            text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
        }

        /// Its only file
        fn file(&self) -> PathBuf {
            self.0.join(files(&self.0).unwrap().last().unwrap())
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn bob() -> Who {
        Who { name: Some("bob".into()), owner: Some("native1/bob".into()), address: Some("192.0.2.1".parse().unwrap()) }
    }

    fn export(audit: &Audit, id: &str) -> std::io::Result<()> {
        audit.write(&bob(), Action::ExportEvents, Outcome::Success, json!({ "search": { "id": id } }))
    }

    #[test]
    fn lines_say_who_did_what() {
        let folder = Folder::new("lines");
        let audit = Audit::open(folder.0.clone()).unwrap();
        export(&audit, "a\nb").unwrap();
        let lines = folder.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!((&lines[0]["event"]["action"], &lines[0]["user"]), (&json!("start-server"), &Value::Null));
        let line = &lines[1];
        assert_eq!(line["event"]["action"], "export-events");
        assert_eq!((&line["event"]["outcome"], &line["event"]["sequence"]), (&json!("success"), &json!(2)));
        assert_eq!(line["user"], json!({ "id": "native1/bob", "name": "bob", "domain": "native1" }));
        assert_eq!((&line["source"]["ip"], &line["lauger"]["search"]["id"]), (&json!("192.0.2.1"), &json!("a\nb")));
        #[cfg(unix)]
        for (path, mode) in [(folder.0.clone(), 0o700), (folder.file(), 0o600)] {
            let found = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions());
            assert_eq!(found & 0o777, mode, "{}", path.display());
        }
    }

    #[test]
    fn pages_go_from_new_to_old() {
        let folder = Folder::new("pages");
        let audit = Audit::open(folder.0.clone()).unwrap();
        for id in ["a", "b", "a", "a"] {
            export(&audit, id).unwrap();
        }
        // As if it began last month, and was damaged since
        let (now, old) = (folder.file(), folder.0.join("2020-01.ndjson"));
        let text = std::fs::read_to_string(&now).unwrap();
        let (first, rest) = text.split_at(text.match_indices('\n').nth(1).unwrap().0 + 1);
        std::fs::write(&old, first).unwrap();
        std::fs::write(&now, rest.replacen('\n', "\nnonsense\n", 1) + "{\"half").unwrap();

        let numbers =
            |page: &Page| page.lines.iter().map(|line| line["event"]["sequence"].as_u64().unwrap()).collect::<Vec<_>>();
        let get =
            |wanted: &Wanted, before, limit| read(&folder.0, &Wanted { before, ..wanted.clone() }, limit).unwrap();
        let all = Wanted::default();
        let page = get(&all, None, 2);
        assert_eq!((numbers(&page), page.next, page.damaged), (vec![5, 4], Some(4), 1));
        let page = get(&all, page.next, 2);
        assert_eq!((numbers(&page), page.next), (vec![3, 2], Some(2)));
        let page = get(&all, page.next, 2);
        assert_eq!((numbers(&page), page.next), (vec![1], None));

        let text = |text: &str| Some(text.to_string());
        for (wanted, expected) in [
            (Wanted { search: text("a"), ..Default::default() }, vec![5, 4, 2]),
            (Wanted { user: text("BOB"), search: text("b"), ..Default::default() }, vec![3]),
            (Wanted { user: text("eve"), ..Default::default() }, vec![]),
            (Wanted { user: text("api key"), ..Default::default() }, vec![]),
            (Wanted { action: text("start-server"), ..Default::default() }, vec![1]),
            (Wanted { outcome: text("failure"), ..Default::default() }, vec![]),
            (Wanted { to: Some(jiff::civil::date(2020, 1, 1)), ..Default::default() }, vec![]),
            (Wanted { to: Some(Time::now().date()), ..Default::default() }, vec![5, 4, 3, 2, 1]),
        ] {
            assert_eq!(numbers(&get(&wanted, None, 10)), expected, "{wanted:?}");
        }
    }

    #[test]
    fn the_page_names_every_action() {
        let page = include_str!("../web/audit.js");
        let guide = include_str!("../AUDIT.md");
        let source = include_str!("audit.rs");
        let names = source
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Action::")?.split_once("=> (\"")?.1.split('"').next());
        let names: Vec<&str> = names.collect();
        assert!(names.len() > 20);
        for name in names {
            assert!(page.contains(&format!("\"{name}\":")) && guide.contains(&format!("`{name}`")), "{name}");
        }
    }

    #[test]
    fn any_change_breaks_the_chain() {
        let folder = Folder::new("chain");
        let audit = Audit::open(folder.0.clone()).unwrap();
        for id in ["a", "b", "c", "d"] {
            export(&audit, id).unwrap();
        }
        drop(audit);
        // The chain goes on after a restart
        Audit::open(folder.0.clone()).unwrap();
        let whole = check(&folder.0).unwrap();
        assert_eq!((whole.lines, whole.first, whole.last), (6, 1, 6));

        let text = std::fs::read_to_string(folder.file()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let changed = lines[2].replace("bob", "eve");
        let bad: [(&str, Vec<&str>); 5] = [
            ("changed", vec![lines[0], lines[1], &changed, lines[3], lines[4], lines[5]]),
            ("removed", vec![lines[0], lines[1], lines[3], lines[4], lines[5]]),
            ("start removed", vec![lines[1].trim_end_matches('}'), lines[2]]),
            ("swapped", vec![lines[0], lines[2], lines[1], lines[3], lines[4], lines[5]]),
            ("added", vec![lines[0], lines[1], lines[1], lines[2], lines[3], lines[4], lines[5]]),
        ];
        for (what, lines) in bad {
            std::fs::write(folder.file(), format!("{}\n", lines.join("\n"))).unwrap();
            assert!(check(&folder.0).is_err(), "{what}");
        }
        // Moving old lines away and cutting the end can't be told apart from a
        // shorter log, so these must show in the numbers and the last hash
        for (lines, first, last) in [(&lines[2..], 3, 6), (&lines[..4], 1, 4)] {
            std::fs::write(folder.file(), format!("{}\n", lines.join("\n"))).unwrap();
            let left = check(&folder.0).unwrap();
            assert_eq!((left.first, left.last), (first, last));
        }
    }

    #[test]
    fn the_chain_crosses_months_and_crashes() {
        let folder = Folder::new("months");
        let audit = Audit::open(folder.0.clone()).unwrap();
        export(&audit, "a").unwrap();
        drop(audit);
        // As if that was long ago, and the server went down while writing
        let old = folder.0.join("2001-01.ndjson");
        std::fs::rename(folder.file(), &old).unwrap();
        File::options().append(true).open(&old).unwrap().write_all(b"{\"@time").unwrap();
        let audit = Audit::open(folder.0.clone()).unwrap();
        assert_eq!(files(&folder.0).unwrap().len(), 2);
        assert_eq!(folder.lines()[2]["lauger"]["unfinished_bytes_removed"], 7);
        assert_eq!(check(&folder.0).unwrap().lines, 3);
        // A log whose files are deleted while the server runs doesn't look new
        std::fs::remove_file(folder.file()).unwrap();
        export(&audit, "b").unwrap();
        assert!(check(&folder.0).unwrap_err().to_string().contains("removed"));

        std::fs::write(folder.file(), "nonsense\n").unwrap();
        assert!(Audit::open(folder.0.clone()).is_err());
    }

    #[test]
    fn failing_to_write_is_an_error_and_leaves_no_gap() {
        let folder = Folder::new("full");
        let audit = Audit::open(folder.0.clone()).unwrap();
        let (file, aside) = (folder.file(), folder.0.join("aside"));
        std::fs::rename(&file, &aside).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(export(&audit, "a").is_err());
        std::fs::remove_dir(&file).unwrap();
        std::fs::rename(&aside, &file).unwrap();
        export(&audit, "a").unwrap();
        assert_eq!(check(&folder.0).unwrap().last, 2);
        // A real full disk
        #[cfg(target_os = "linux")]
        assert!(append(Path::new("/dev/full"), "x").is_err());
    }

    #[test]
    fn opening_a_page_counts_once() {
        let folder = Folder::new("once");
        let audit = Audit::open(folder.0.clone()).unwrap();
        let open = |who: &Who, action, outcome, id: &str| {
            audit.write(who, action, outcome, json!({ "search": { "id": id } })).unwrap();
            folder.lines().len()
        };
        use Action::*;
        use Outcome::*;
        let elsewhere = Who { address: Some("192.0.2.2".parse().unwrap()), ..bob() };
        assert_eq!(open(&bob(), OpenResults, Failure, "a"), 2);
        assert_eq!(open(&bob(), OpenResults, Success, "a"), 3);
        assert_eq!(open(&bob(), OpenResults, Success, "a"), 3);
        assert_eq!(open(&bob(), OpenEvents, Success, "a"), 4);
        assert_eq!(open(&bob(), OpenResults, Success, "b"), 5);
        assert_eq!(open(&elsewhere, OpenResults, Success, "a"), 6);
        assert_eq!(open(&bob(), ExportFile, Success, "a"), 7);
        assert_eq!(open(&bob(), ExportFile, Success, "a"), 8);
    }
}
