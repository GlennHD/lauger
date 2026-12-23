//! The metrics by person: when each was last active, what they use lauger for, and how much
//! they searched.
//!
//! What they searched comes from the saved searches, like the other metrics. The days come
//! from the audit log, which is read when someone asks. So the log stays the only record of
//! who did what, and a month that is moved away is gone from here too. Only the last time
//! someone was active also comes from `profiles`, which notices what the log doesn't have.
//!
//! These are numbers about colleagues. Only admins see everyone, until one of them opens it
//! to all. Everyone always sees their own. Nothing here says what a search found, not even
//! as a count, because not everyone may know that.

use crate::api::{Reply, Server, blocking, broken, owner_name};
use crate::audit::{self, Action};
use crate::auth::Caller;
use crate::history;
use crate::journal::iso;
use crate::links::Links;
use crate::metrics::{Period, Step, Totals, bar_of, bars, unit};
use crate::profiles;
use crate::store;
use crate::time::{Time, start_of};
use anyhow::{Context, Result};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Query, State as Shared};
use axum::routing::get;
use axum::{Json, Router};
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

const SETTING: &str = "people metrics";
const SCRIPT: &str = "_es_api_key/";

/// Who may see the numbers of everyone
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Access {
    #[default]
    Admins,
    Everyone,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    access: Access,
}

/// What an entry in the audit log says that someone used. The others only show that they
/// were active: some are written without a click, such as the earlier results of an IOC.
fn part_of(action: &str) -> Option<&'static str> {
    Some(match action {
        "create-search" | "start-search" | "stop-search" | "name-search" | "delete-search" | "take-over-search" => {
            "searches"
        }
        "open-results" | "open-events" | "open-in-kibana" => "results",
        "export-events" | "export-file" | "export-report" => "exports",
        "create-investigation" | "change-investigation" | "open-investigation" | "open-report" => "investigations",
        "create-template" | "change-template" | "delete-template" => "templates",
        "admin-stop-search"
        | "change-priority"
        | "end-sessions"
        | "change-limits"
        | "change-webhook"
        | "change-kibana"
        | "change-sharing"
        | "change-message"
        | "change-common-values"
        | "change-team-links"
        | "change-updates"
        | "check-for-updates"
        | "ask-for-update"
        | "change-expiry"
        | "link-user-name"
        | "unlink-user-name"
        | "open-audit-log" => "admin",
        _ => return None,
    })
}

// Reading the audit log

#[derive(Deserialize)]
struct Line<'a> {
    #[serde(rename = "@timestamp", borrow)]
    time: Cow<'a, str>,
    #[serde(borrow)]
    event: Event<'a>,
    #[serde(borrow)]
    user: Option<User<'a>>,
}

#[derive(Deserialize)]
struct Event<'a> {
    #[serde(borrow)]
    action: Cow<'a, str>,
    #[serde(borrow)]
    outcome: Cow<'a, str>,
}

#[derive(Deserialize)]
struct User<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
}

/// What someone did on one day
#[derive(Debug, Clone, Default)]
struct Day {
    last: i64,
    used: BTreeSet<&'static str>,
}

/// One file of the log
#[derive(Default)]
struct Month {
    /// Up to where it was read
    read: u64,
    first: Option<Date>,
    /// By owner, as they were called then
    people: HashMap<String, BTreeMap<Date, Day>>,
    /// The log knows whose API key it was, and what it is called
    scripts: HashMap<String, String>,
}

impl Month {
    /// Read what was added since the last time.
    fn catch_up(&mut self, path: &Path) -> Result<()> {
        let mut file = File::open(path)?;
        if file.metadata()?.len() < self.read {
            *self = Self::default(); // another file took its place
        }
        file.seek(SeekFrom::Start(self.read))?;
        let mut file = BufReader::new(file);
        let mut line = Vec::new();
        loop {
            line.clear();
            let length = file.read_until(b'\n', &mut line)?;
            // Without a line break, it is still being written
            if line.last() != Some(&b'\n') {
                return Ok(());
            }
            self.read += length as u64;
            // The audit log says itself where it is damaged
            if let Ok(line) = serde_json::from_slice(&line) {
                self.add(line);
            }
        }
    }

    fn add(&mut self, Line { time, event, user }: Line) {
        let Ok(time) = Time::parse(&time) else {
            return;
        };
        let date = time.date();
        self.first = Some(self.first.map_or(date, |first| first.min(date)));
        let Some(User { id, name }) = user.filter(|_| event.outcome == "success") else {
            return;
        };
        if let Some(name) = name.filter(|_| id.starts_with(SCRIPT) && !self.scripts.contains_key(&*id)) {
            self.scripts.insert(id.to_string(), name.into());
        }
        if !self.people.contains_key(&*id) {
            self.people.insert(id.to_string(), BTreeMap::new());
        }
        let day = self.people.get_mut(&*id).expect("just added").entry(date).or_default();
        day.last = day.last.max(time.millis());
        day.used.extend(part_of(&event.action));
    }
}

/// What was read of the audit log, by file. Each line is read once.
#[derive(Default)]
pub struct Activity(Mutex<BTreeMap<String, Month>>);

/// Who was active in some time
#[derive(Default)]
struct Active {
    /// The day the log starts
    since: Option<Date>,
    /// By owner, as they are called now
    people: HashMap<String, BTreeMap<Date, Day>>,
    scripts: HashMap<String, String>,
}

impl Activity {
    /// Since this day, if there is one. Months before it are not read.
    fn since(&self, dir: &Path, first: Option<Date>, links: &Links) -> Result<Active> {
        let files = audit::files(dir)?;
        let mut months = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        months.retain(|name, _| files.contains(name));
        let from = first.map(|first| first.strftime("%Y-%m.ndjson").to_string()).unwrap_or_default();
        let mut found = Active::default();
        if let Some(name) = files.first() {
            found.since = started(&dir.join(name))?;
        }
        for name in files.into_iter().filter(|name| *name >= from) {
            let month = months.entry(name.clone()).or_default();
            month.catch_up(&dir.join(&name)).with_context(|| format!("could not read {name}"))?;
            found.since = found.since.into_iter().chain(month.first).min();
            found.scripts.extend(month.scripts.clone());
            for (owner, days) in &month.people {
                let days = days.iter().filter(|(day, _)| first.is_none_or(|first| **day >= first));
                for (day, did) in days {
                    let person = found.people.entry(links.now(owner)).or_default();
                    let now = person.entry(*day).or_default();
                    now.last = now.last.max(did.last);
                    now.used.extend(&did.used);
                }
            }
        }
        Ok(found)
    }
}

/// The day of the first line of a file
fn started(path: &Path) -> Result<Option<Date>> {
    let mut line = Vec::new();
    match File::open(path) {
        Ok(file) => BufReader::new(file).read_until(b'\n', &mut line)?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None), // moved away just now
        Err(error) => return Err(error.into()),
    };
    let line = serde_json::from_slice::<Line>(&line).ok();
    Ok(line.and_then(|line| Some(Time::parse(&line.time).ok()?.date())))
}

// Request handlers

pub fn router(server: Arc<Server>) -> Router {
    Router::new().route("/api/metrics/people", get(show)).with_state(server)
}

async fn show(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    query: Result<Query<Period>, QueryRejection>,
) -> Reply<Json<Value>> {
    let Query(period) = query?;
    let days = period.days()?;
    let Setting { access } = server.store.setting(SETTING).map_err(broken)?;
    let everyone = caller.owner.is_some() && (access == Access::Everyone || caller.is_admin());
    if everyone {
        server.record(&caller, Action::OpenPeople, json!({ "days": days }))?;
    }
    let reply = blocking(move || {
        server.read_unread()?;
        let today = Time::now().date();
        let totals = Totals::new(today, days);
        let first = totals.first();
        let mut active = server.activity.since(&server.audit.dir, first, &server.links)?;
        let mut searched = history::by_analyst(&server.store, totals, &server.links)?;
        let mut seen = profiles::activity(&server)?;
        let start = first.map_or(i64::MIN, start_of);
        seen.retain(|_, one| one.last_active.is_some_and(|last| last >= start));
        if !everyone {
            let is_theirs = |owner: &String| caller.owner.is_some() && caller.owns(&Some(owner.clone()));
            active.people.retain(|owner, _| is_theirs(owner));
            searched.retain(|owner, _| is_theirs(owner));
            seen.retain(|owner, _| is_theirs(owner));
        }
        let owners: BTreeSet<&String> = active.people.keys().chain(searched.keys()).chain(seen.keys()).collect();
        let people = owners.into_iter().map(|owner| {
            let mut person = person(owner, active.people.get(owner), searched.get(owner), &active.scripts);
            person["you"] = json!(caller.owns(&Some(owner.clone())));
            let seen = seen.get(owner).copied().unwrap_or_default();
            person["around"] = json!(seen.around);
            person["last_active"] = json!(last_active(active.people.get(owner)).max(seen.last_active).map(iso));
            person
        });
        let people: Vec<Value> = people.collect();
        let (unit, steps) = if everyone { over_time(&active, first, today) } else { ("day", Vec::new()) };
        Ok(json!({
            "access": access, "everyone": everyone, "from": first.map(|day| day.to_string()),
            "active_since": active.since.map(|day| day.to_string()),
            "people": people, "unit": unit, "steps": steps
        }))
    });
    Ok(Json(reply.await?))
}

fn last_active(days: Option<&BTreeMap<Date, Day>>) -> Option<i64> {
    days?.values().map(|day| day.last).max()
}

/// All but whether they are around
fn person(
    owner: &str,
    days: Option<&BTreeMap<Date, Day>>,
    searched: Option<&Step>,
    scripts: &HashMap<String, String>,
) -> Value {
    let last = last_active(days);
    let days = days.into_iter().flatten();
    let mut used: BTreeMap<&str, u32> = BTreeMap::new();
    for part in days.clone().flat_map(|(_, day)| &day.used) {
        *used.entry(part).or_default() += 1;
    }
    let none = Step::default();
    let Step { searches, iocs, events, .. } = searched.unwrap_or(&none);
    json!({
        "id": owner, "name": scripts.get(owner).cloned().or_else(|| owner_name(owner)),
        "script": owner.starts_with(SCRIPT),
        "last_active": last.map(iso), "active_days": days.count(),
        "used": used, "searches": searches, "iocs": iocs, "events": events
    })
}

/// How many people were active in each day, week or month. Not before the log starts,
/// because nobody knows.
fn over_time(active: &Active, first: Option<Date>, today: Date) -> (&'static str, Vec<Value>) {
    let Some(since) = active.since else {
        return ("day", Vec::new());
    };
    let first = first.map_or(since, |first| first.max(since));
    let unit = unit(first, today);
    let mut steps: BTreeMap<Date, u32> = bars(unit, first, today).into_iter().map(|bar| (bar, 0)).collect();
    for (_, days) in active.people.iter().filter(|(owner, _)| !owner.starts_with(SCRIPT)) {
        for bar in days.keys().map(|day| bar_of(unit, *day)).collect::<BTreeSet<_>>() {
            *steps.entry(bar).or_default() += 1;
        }
    }
    (unit, steps.into_iter().map(|(from, people)| json!({ "from": from.to_string(), "people": people })).collect())
}

/// `admin::router` makes sure that only admins get here.
pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Setting>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(setting) = body?;
    server.store.write(|db| {
        store::save_setting(db, SETTING, &setting).map_err(|error| broken(error.context("could not save it")))?;
        server.record(&caller, Action::ChangeSetting, json!({ "setting": { "people_metrics": setting.access } }))
    })?;
    Ok(Json(json!(setting)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};
    use crate::store::TestDir;
    use std::io::Write;

    fn line(time: &str, user: &str, action: &str, outcome: &str) -> String {
        let user = if user.is_empty() { Value::Null } else { json!({ "id": user, "name": "bob (API key nightly)" }) };
        let event = json!({ "action": action, "outcome": outcome });
        json!({ "@timestamp": time, "event": event, "user": user }).to_string() + "\n"
    }

    fn date(text: &str) -> Date {
        text.parse().unwrap()
    }

    #[test]
    fn the_log_is_read_once_and_by_month() {
        let dir = TestDir::new("activity");
        let (old, new) = (dir.0.join("2026-11.ndjson"), dir.0.join("2026-12.ndjson"));
        let nov = [
            line("2026-11-03T08:00:00.000Z", "", "start-server", "success"),
            line("2026-11-30T08:00:00.000Z", "native1/ann", "open-results", "success"),
        ];
        std::fs::write(&old, nov.concat()).unwrap();
        let dec = [
            line("2026-12-01T09:00:00.000Z", "native1/bob", "create-search", "success"),
            line("2026-12-01T10:00:00.000Z", "native1/bob", "start-search", "success"),
            line("2026-12-01T11:00:00.000Z", "native1/bob", "open-history", "success"),
            "damaged\n".into(),
            line("2026-12-02T09:00:00.000Z", "native1/eve", "open-audit-log", "failure"),
            line("2026-12-02T09:00:00.000Z", "_es_api_key/b1", "use-api-key", "success"),
        ];
        std::fs::write(&new, dec.concat()).unwrap();
        let (activity, links) = (Activity::default(), Links::default());
        let read = |first: Option<&str>| activity.since(&dir.0, first.map(date), &links).unwrap();

        let found = read(Some("2026-12-01"));
        assert_eq!(activity.0.lock().unwrap().len(), 1, "the month before is not needed");
        assert_eq!(found.since, Some(date("2026-11-03")));
        assert_eq!(
            found.people.keys().collect::<BTreeSet<_>>(),
            BTreeSet::from([&"_es_api_key/b1".into(), &"native1/bob".into()])
        );
        let bob = person("native1/bob", found.people.get("native1/bob"), None, &found.scripts);
        assert_eq!(
            (&bob["name"], &bob["active_days"], &bob["used"]),
            (&json!("bob"), &json!(1), &json!({ "searches": 1 }))
        );
        assert_eq!(bob["last_active"], iso(Time::parse("2026-12-01T11:00:00Z").unwrap().millis()));
        let script = person("_es_api_key/b1", found.people.get("_es_api_key/b1"), None, &found.scripts);
        assert_eq!((&script["name"], &script["script"]), (&json!("bob (API key nightly)"), &json!(true)));
        // Scripts are not people, and a week counts someone once
        let (unit, steps) = over_time(&read(None), None, date("2026-12-10"));
        let counted: Vec<_> = steps.iter().map(|step| step["people"].as_u64().unwrap()).collect();
        assert_eq!((unit, counted), ("week", vec![0, 0, 0, 0, 2, 0]));

        // A line that is only half there counts once all of it is
        let more = line("2026-12-03T09:00:00.000Z", "native1/bob", "export-file", "success");
        let (start, end) = more.split_at(30);
        let append = |text: &str| File::options().append(true).open(&new).unwrap().write_all(text.as_bytes()).unwrap();
        append(start);
        assert_eq!(read(None).people["native1/bob"].len(), 1);
        append(end);
        assert_eq!(read(None).people["native1/bob"].len(), 2);
        assert_eq!(read(Some("2026-12-02")).people["native1/bob"].len(), 1);

        // Moved away
        std::fs::remove_file(&old).unwrap();
        let left = read(None);
        assert!(left.since == Some(date("2026-12-01")) && !left.people.contains_key("native1/ann"));
    }

    #[test]
    fn every_action_is_known() {
        // Those that only show that someone was active. Decide where a new action belongs.
        let only_active = [
            "start-server",
            "sign-in",
            "sign-out",
            "use-api-key",
            "open-history",
            "change-setting",
            "change-picture",
            "change-profile",
            "change-ioc-list",
            "change-checklist",
            "keep-events",
            "remove-events",
            "open-people-metrics",
        ];
        let page = include_str!("../web/audit.js");
        let list = page.split_once("const ACTIONS = {").unwrap().1.split_once("};").unwrap().0;
        for name in list.lines().filter_map(|line| line.trim().strip_prefix('"')?.split_once("\":")) {
            assert_eq!(part_of(name.0).is_none(), only_active.contains(&name.0), "{}", name.0);
        }
    }

    #[tokio::test]
    async fn only_admins_see_colleagues_until_it_is_open_to_all() {
        let test = Test::with_sign_in("people", elastic_with_users(Arc::default()).await).await;
        assert_eq!(test.status("metrics/people").await, 401);
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let search = ann.begin().await;
        ann.wait(&search, "complete").await;
        let names = |reply: &Value| -> Vec<String> {
            reply["people"].as_array().unwrap().iter().map(|one| one["name"].as_str().unwrap().into()).collect()
        };

        let own = bob.get("metrics/people?days=30").await;
        assert_eq!((names(&own), &own["everyone"], &own["steps"]), (vec!["bob".into()], &json!(false), &json!([])));
        // eve is an admin, but can't read what ann searched
        let all = eve.get("metrics/people?days=30").await;
        assert_eq!((names(&all), &all["everyone"]), (vec!["ann".into(), "bob".into(), "eve".into()], &json!(true)));
        let first = &all["people"][0];
        assert_eq!((&first["searches"], &first["iocs"], &first["events"]), (&json!(1), &json!(2), &json!(2)));
        assert_eq!((&first["used"], &first["you"]), (&json!({ "results": 1, "searches": 1 }), &json!(false)));
        // Reading a list is not in the log, but it is something they did
        let seen = Time::parse(all["people"][1]["last_active"].as_str().unwrap()).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        bob.get("searches").await;
        let later = eve.get("metrics/people?days=30").await;
        assert!(Time::parse(later["people"][1]["last_active"].as_str().unwrap()).unwrap() > seen);
        assert_eq!((&later["people"][1]["around"], &later["people"][1]["active_days"]), (&json!(true), &json!(1)));
        assert_eq!(all["steps"].as_array().unwrap().last().unwrap()["people"], 3);
        // Nothing may tell her that it matched
        assert!(!all.to_string().contains("match") && !all.to_string().contains("found"), "{all}");

        let open = json!({ "access": "everyone" });
        assert_eq!(bob.post("admin/metrics/people", open.clone()).await.0, 403);
        assert_eq!(eve.post("admin/metrics/people", json!({ "access": "nobody" })).await.0, 400);
        assert_eq!(eve.post("admin/metrics/people", open).await.0, 200);
        assert_eq!(names(&bob.get("metrics/people").await), ["ann", "bob", "eve"]);
        eve.post("admin/metrics/people", json!({ "access": "admins" })).await;
        assert_eq!(names(&bob.get("metrics/people").await), ["bob"]);
        assert_eq!(bob.status("metrics/people?days=0").await, 400);

        // Two names of one person are one line
        let link = json!({ "old": "native1/ann", "new": "native1/bob", "reason": "moved" });
        assert_eq!(eve.post("admin/names", link).await.0, 200);
        let joined = eve.get("metrics/people").await;
        assert_eq!((names(&joined), &joined["people"][0]["searches"]), (vec!["bob".into(), "eve".into()], &json!(1)));
    }

    #[tokio::test]
    async fn without_sign_in_there_is_nobody_to_list() {
        let test = Test::new("people-local", elastic_with_users(Arc::default()).await).await;
        let reply = test.get("metrics/people").await;
        assert_eq!((&reply["people"], &reply["everyone"]), (&json!([]), &json!(false)));
    }
}
