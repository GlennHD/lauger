//! What admins choose about updates on a server that updates itself (deploy/lauger-update).
//!
//! The updater is another program, which runs as root. lauger only writes a file that says
//! when to update, and the updater doesn't trust it. Where builds come from is out of
//! lauger's reach, so that taking over an admin's account can't install anything. The
//! updater says what it does in a file that lauger can only read.
//!
//! The setup installs the updater, which never updates itself. So it can be older than this,
//! and a server can have none.

use crate::admin::Hours;
use crate::api::{Reply, Server, bad, broken, failure};
use crate::audit::Action;
use crate::auth::Caller;
use crate::journal::iso;
use crate::store::{private, save_setting};
use crate::time::Time;
use anyhow::{Context, Result};
use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write as _;
use std::sync::Arc;

/// What the updater writes. There is no option for this, because the updater can bring back
/// an older lauger, which would not start with an option that it doesn't know.
pub const STATE: &str = "/var/lib/lauger-update/state.json";
/// What the updater reads, in the results folder
const FILE: &str = "updates.json";
const SETTING: &str = "updates";
/// As in the updater: an older "Update now" no longer counts
const ASKED_LATELY: i64 = 60 * 60;
/// After "Check for updates", the updater's timer does it within this time, if nothing else did
const LOOKS_WITHIN: i64 = 12 * 60;
/// An answer from GitHub this short before is as good as a new one, and one check can't start
/// while another is going on.
const JUST_NOW: i64 = 60;

/// The updater's file has exactly this. It ignores what it doesn't know.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Wishes {
    automatic: bool,
    /// None is any hour
    hours: Option<Hours>,
    /// When someone last chose "Update now", in seconds since 1970
    asked: Option<i64>,
    /// When someone last chose "Check for updates", in seconds since 1970. The updater doesn't
    /// know this: it asks GitHub whenever the file changes, and installs nothing because of it
    /// that it would not install anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    look: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Setting {
    wishes: Wishes,
    /// Who changed `automatic` or `hours`
    by: Option<String>,
    time: Option<String>,
}

impl Default for Setting {
    fn default() -> Self {
        Self { wishes: Wishes { automatic: true, hours: None, asked: None, look: None }, by: None, time: None }
    }
}

/// As much of the updater's state as is shown here
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Updater {
    /// What it did last, or what it waits for
    news: Option<String>,
    /// When it last asked GitHub, in seconds since 1970
    checked: Option<f64>,
    newest: Option<String>,
    failed: Option<Failed>,
    /// Someone ran `lauger-update pause` on the server
    paused: bool,
    /// The `Wishes` it follows. None if it is too old to know them
    settings: Option<Value>,
    asked: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct Failed {
    name: String,
}

/// None if this server doesn't update itself
fn updater(server: &Server) -> Option<Updater> {
    serde_json::from_slice(&std::fs::read(&server.updater).ok()?).ok()
}

/// Whether the updater still has to do what "Check for updates" asked for. When GitHub didn't
/// answer, only its news says so.
fn is_looking(server: &Server, look: Option<i64>, updater: &Updater) -> bool {
    let Some(look) = look.filter(|look| seconds() - look < LOOKS_WITHIN) else { return false };
    if updater.checked.is_some_and(|checked| checked as i64 >= look - JUST_NOW) {
        return false;
    }
    let failed = updater.news.as_ref().is_some_and(|news| news.starts_with("PROBLEM: "));
    let written = std::fs::metadata(&server.updater).and_then(|file| file.modified()).ok();
    let written = written.and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
    // The news from before stays while it asks, which takes a moment
    let answered = written.is_some_and(|time| time.as_secs() as i64 >= look) && seconds() - look > 10;
    !(failed && answered)
}

fn seconds() -> i64 {
    Time::now().millis() / 1000
}

/// The number of a build, or 0 for a lauger that GitHub didn't build
fn number(version: &str) -> u64 {
    version.strip_prefix("build-").and_then(|number| number.parse().ok()).unwrap_or(0)
}

/// Write the updater's file, unless it says the same already: each change makes it look.
fn hand_over(server: &Server, wishes: &Wishes) -> Result<()> {
    let (path, draft) = (server.dir().join(FILE), server.dir().join("updates.tmp"));
    let text = serde_json::to_string(wishes)?;
    if std::fs::read_to_string(&path).is_ok_and(|old| old == text) {
        return Ok(());
    }
    let write = || {
        let mut file = private().create(true).truncate(true).open(&draft)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&draft, &path)
    };
    write().with_context(|| format!("could not write {}", path.display()))
}

/// When the server starts, because the database can come from a backup or another server.
pub fn catch_up(server: &Server) {
    if updater(server).is_none() {
        return;
    }
    let done = server.store.setting::<Setting>(SETTING).and_then(|setting| hand_over(server, &setting.wishes));
    if let Err(error) = done {
        eprintln!("Could not tell the updater what admins chose: {error:#}");
    }
}

/// Save it and tell the updater, or neither.
fn save(server: &Server, setting: &Setting) -> Result<()> {
    server.store.write(|db| {
        save_setting(db, SETTING, setting)?;
        hand_over(server, &setting.wishes)
    })
}

/// For the page for admins
pub fn show(server: &Server) -> Result<Value> {
    let Setting { wishes, by, time } = server.store.setting(SETTING)?;
    let updater = updater(server).map(|updater| {
        let looking = is_looking(server, wishes.look, &updater);
        let up_to_date = updater.newest.as_ref().is_some_and(|name| number(name) <= number(crate::VERSION));
        let Updater { news, checked, newest, failed, paused, settings, asked } = updater;
        let failed = failed.map(|failed| failed.name);
        let newer = newest.filter(|name| number(name) > number(crate::VERSION) && failed.as_ref() != Some(name));
        let checked = checked.and_then(|seconds| Time::from_millis((seconds * 1000.0) as i64));
        let waits = wishes.asked != asked && wishes.asked.is_some_and(|asked| seconds() - asked < ASKED_LATELY);
        json!({
            "news": news, "checked": checked.map(|time| time.iso()), "newer": newer, "up_to_date": up_to_date, "looking": looking, "paused": paused,
            "too_old": settings.is_none(), "asked": waits
        })
    });
    Ok(json!({
        "version": crate::VERSION, "updater": updater, "automatic": wishes.automatic, "hours": wishes.hours,
        "set_by": by, "set_at": time
    }))
}

/// Refuse what the updater would not do, instead of leaving someone waiting for it.
fn find_updater(server: &Server) -> Reply<Updater> {
    let refuse = |why| failure(StatusCode::CONFLICT, why);
    let updater = updater(server).ok_or_else(|| refuse("this server does not update itself"))?;
    if updater.settings.is_none() {
        return Err(refuse("the updater on this server is too old for this: run the setup on the server again"));
    }
    Ok(updater)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    automatic: bool,
    hours: Option<Hours>,
}

// `admin::router` makes sure that only admins get to these two.

pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Change>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Change { automatic, hours }) = body?;
    if hours.is_some_and(|hours| !hours.are_valid()) {
        return Err(bad("hours must be two different hours from 0 to 23, or null for any hour"));
    }
    find_updater(&server)?;
    let old: Setting = server.store.setting(SETTING).map_err(broken)?;
    let wishes = Wishes { automatic, hours, ..old.wishes };
    let setting = Setting { wishes, by: caller.name.clone(), time: Some(iso(Time::now().millis())) };
    server.record(&caller, Action::ChangeUpdates, json!({ "updates": { "automatic": automatic, "hours": hours } }))?;
    save(&server, &setting).map_err(broken)?;
    Ok(Json(show(&server).map_err(broken)?))
}

/// Look for a newer build, and only say what there is.
pub async fn look(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    _: Bytes,
) -> Reply<(StatusCode, Json<Value>)> {
    find_updater(&server)?;
    let mut setting: Setting = server.store.setting(SETTING).map_err(broken)?;
    setting.wishes.look = Some(seconds());
    server.record(&caller, Action::CheckForUpdates, json!({ "version": crate::VERSION }))?;
    save(&server, &setting).map_err(broken)?;
    Ok((StatusCode::ACCEPTED, Json(show(&server).map_err(broken)?)))
}

/// Look for a newer build and install it, without waiting for a quiet moment.
pub async fn ask(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    _: Bytes,
) -> Reply<(StatusCode, Json<Value>)> {
    if find_updater(&server)?.paused {
        let why = "updates are paused on the server: whoever runs it can go on with sudo lauger-update resume";
        return Err(failure(StatusCode::CONFLICT, why));
    }
    let mut setting: Setting = server.store.setting(SETTING).map_err(broken)?;
    setting.wishes.asked = Some(seconds());
    server.record(&caller, Action::AskForUpdate, json!({ "version": crate::VERSION }))?;
    save(&server, &setting).map_err(broken)?;
    Ok((StatusCode::ACCEPTED, Json(show(&server).map_err(broken)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users, with_admins};

    /// What the updater would read
    fn wishes(test: &Test) -> Value {
        serde_json::from_slice(&std::fs::read(test.dir.join(FILE)).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn admins_choose_when_to_update_and_nothing_else() {
        let access = with_admins(elastic_with_users(Arc::default()).await);
        let change = |server: &mut Server| server.updater = server.dir().join("state.json");
        let test = Test::with_server("updates", access, change).await;
        let state = test.dir.join("state.json");
        let eve = test.browser("eve").await;
        let updater = |says: Value| std::fs::write(&state, says.to_string()).unwrap();
        let off = json!({ "automatic": false, "hours": null });

        // No updater, and one from before this page
        assert_eq!(eve.get("admin").await["updates"]["updater"], Value::Null);
        assert_eq!(eve.post("admin/updates", off.clone()).await.0, 409);
        updater(json!({ "news": "build-7 is the newest", "checked": 1.5 }));
        assert_eq!(eve.get("admin").await["updates"]["updater"]["too_old"], true);
        for (path, body) in
            [("admin/updates", off.clone()), ("admin/updates/now", json!({})), ("admin/updates/check", json!({}))]
        {
            assert_eq!(eve.post(path, body).await.0, 409, "{path}");
        }
        assert!(!test.dir.join(FILE).exists());

        let follows = json!({ "automatic": true, "hours": null });
        updater(json!({ "news": "build-9 waits", "checked": 1.5, "newest": "build-9", "settings": follows }));
        let shown = eve.get("admin").await["updates"].clone();
        let expected = json!({ "news": "build-9 waits", "checked": "1970-01-01T00:00:01.500+00:00", "newer": "build-9",
            "up_to_date": false, "looking": false, "paused": false, "too_old": false, "asked": false });
        assert_eq!((&shown["updater"], &shown["automatic"]), (&expected, &json!(true)));

        for bad in [
            json!({ "automatic": true, "hours": { "from": 2, "to": 24 } }),
            json!({ "automatic": true, "hours": { "from": 2, "to": 2 } }),
            json!({ "automatic": true, "hours": null, "repository": "evil/lauger" }),
            json!({ "automatic": true, "hours": null, "asked": 5 }),
        ] {
            assert!(eve.post("admin/updates", bad).await.0 >= 400);
        }
        assert_eq!(eve.post("admin/updates/now", json!({})).await.0, 202);
        let asked = wishes(&test)["asked"].clone();
        assert!(seconds() - asked.as_i64().unwrap() < 60);
        assert_eq!(eve.get("admin").await["updates"]["updater"]["asked"], true);

        // Other settings don't ask again, and the updater's answer ends it
        let night = json!({ "automatic": true, "hours": { "from": 22, "to": 5 } });
        assert_eq!(eve.post("admin/updates", night).await.1["set_by"], "eve");
        assert_eq!(wishes(&test), json!({ "automatic": true, "hours": { "from": 22, "to": 5 }, "asked": asked }));
        updater(json!({ "settings": follows, "asked": asked, "newest": "build-9", "failed": { "name": "build-9" } }));
        let shown = eve.get("admin").await["updates"]["updater"].clone();
        assert_eq!((&shown["asked"], &shown["newer"]), (&json!(false), &Value::Null), "one that failed is not offered");

        // Checking installs nothing, so what was asked before stays as it is
        let look = |checked: i64, news: &str| {
            updater(
                json!({ "settings": follows, "asked": asked, "newest": "build-9", "checked": checked, "news": news }),
            )
        };
        look(1, "build-9 waits");
        assert_eq!(eve.post("admin/updates/check", json!({})).await.0, 202);
        let told = wishes(&test);
        assert_eq!(told["asked"], asked);
        assert!(seconds() - told["look"].as_i64().unwrap() < 60);
        let looking = async || eve.get("admin").await["updates"]["updater"]["looking"].clone();
        assert_eq!(looking().await, true);
        look(1, "PROBLEM: could not reach GitHub");
        assert_eq!(looking().await, true, "this can be the news from before");
        look(seconds(), "build-9 waits");
        assert_eq!(looking().await, false);

        // Only whoever runs the server can end a pause that was made there
        updater(json!({ "settings": follows, "paused": true }));
        assert_eq!(eve.post("admin/updates/now", json!({})).await.0, 409);
        assert_eq!(eve.post("admin/updates", off).await.0, 200);
    }

    #[tokio::test]
    async fn a_restored_server_tells_its_updater() {
        let access = with_admins(elastic_with_users(Arc::default()).await);
        let restore = |server: &mut Server| {
            let mut setting = Setting::default();
            setting.wishes.automatic = false;
            server.store.change_setting(SETTING, &setting).unwrap();
            catch_up(server);
            assert!(!server.dir().join(FILE).exists(), "nobody reads it without an updater");
            server.updater = server.dir().join("state.json");
            std::fs::write(&server.updater, "{}").unwrap();
            catch_up(server);
        };
        let test = Test::with_server("updates-restored", access, restore).await;
        assert_eq!(wishes(&test)["automatic"], false);
    }

    /// The two programs only share these names, so a change to one must not forget the other.
    #[test]
    fn the_updater_knows_the_same_files() {
        let updater = include_str!("../deploy/lauger-update");
        let path = include_str!("../deploy/lauger-update.path");
        assert!(updater.contains(&format!("DATA / \"{FILE}\"")) && path.contains(&format!("/searches/{FILE}")));
        assert!(
            updater.contains("WORK = Path(\"/var/lib/lauger-update\")") && STATE.starts_with("/var/lib/lauger-update/")
        );
    }
}
