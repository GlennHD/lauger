//! What admins decide about who sees and changes the work of others: matches on other clusters,
//! saved lists and checklists, and the timelines of investigations.
//!
//! Without admins nobody could change this, so then the defaults apply.

use crate::api::{Reply, Server, broken};
use crate::audit::Action;
use crate::auth::Caller;
use crate::journal::iso;
use crate::store::Store;
use crate::time::Time;
use anyhow::Result;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, PoisonError, RwLock};

const SETTING: &str = "sharing";

/// Each is true if it is for everyone
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    /// Matches on other clusters. Otherwise only whoever searched sees them, because nothing here
    /// says what a colleague can read there. So this can show people data that they can't read.
    pub clusters: bool,
    /// Changing and deleting lists of IOCs and checklists. Otherwise only their owner and admins can.
    pub lists: bool,
    /// Timelines of investigations. Otherwise only the lead and the people on one read and change it.
    pub timelines: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self { clusters: false, lists: false, timelines: true }
    }
}

/// The rules, and who set them
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Setting {
    rules: Rules,
    by: Option<String>,
    time: Option<String>,
}

pub fn setting(store: &Store) -> Result<Setting> {
    store.setting(SETTING)
}

/// The rules that apply now. The server and everyone signed in share one.
#[derive(Default)]
pub struct Sharing(RwLock<Rules>);

impl Sharing {
    pub fn load(&self, store: &Store) -> Result<()> {
        self.set(setting(store)?.rules);
        Ok(())
    }

    fn set(&self, rules: Rules) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = rules;
    }

    pub fn rules(&self) -> Rules {
        *self.0.read().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `admin::router` makes sure that only admins get here.
pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Rules>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(rules) = body?;
    server.record(&caller, Action::ChangeSharing, json!({ "sharing": rules }))?;
    let setting = Setting { rules, by: caller.name.clone(), time: Some(iso(Time::now().millis())) };
    server.store.change_setting(SETTING, &setting).map_err(broken)?;
    server.sharing.load(&server.store).map_err(broken)?;
    Ok(Json(json!({ "sharing": setting })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};
    use crate::store::TestDir;

    fn rules(clusters: bool, lists: bool, timelines: bool) -> Value {
        json!({ "clusters": clusters, "lists": lists, "timelines": timelines })
    }

    #[test]
    fn rules_are_kept() {
        let dir = TestDir::new("sharing");
        let store = Store::open(&dir.0).unwrap();
        let sharing = Sharing::default();
        sharing.load(&store).unwrap();
        assert_eq!(json!(sharing.rules()), rules(false, false, true));
        let set = Rules { clusters: true, lists: true, timelines: false };
        store.change_setting(SETTING, &Setting { rules: set, by: None, time: None }).unwrap();
        sharing.load(&store).unwrap();
        assert_eq!(sharing.rules(), set);
    }

    #[tokio::test]
    async fn admins_open_lists_and_checklists_to_everyone() {
        let test = Test::with_sign_in("sharing-lists", elastic_with_users(Arc::default()).await).await;
        // eve is an admin
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        bob.post("ioc-lists", json!({ "name": "Fin 7", "iocs": "198.51.100.1" })).await;
        bob.post("checklists", json!({ "name": "Phish", "steps": ["Ask"] })).await;
        let list = |version: i64| json!({ "name": "Fin 7", "iocs": "198.51.100.2", "version": version });
        let checklist = |version: i64| json!({ "name": "Phish", "steps": ["Ask IT"], "version": version });
        let status = async |path: &str, body: Value| ann.post(path, body).await.0;
        assert_eq!((status("ioc-lists/1", list(1)).await, status("checklists/1", checklist(1)).await), (403, 403));

        assert_eq!(ann.post("admin/sharing", rules(true, true, true)).await.0, 403);
        assert_eq!(eve.post("admin/sharing", json!({ "lists": true })).await.0, 400);
        assert_eq!(eve.post("admin/sharing", rules(false, true, true)).await.0, 200);
        let set = eve.get("admin").await["sharing"].clone();
        assert_eq!((&set["rules"], &set["by"]), (&rules(false, true, true), &json!("eve")));
        assert_eq!(ann.get("ioc-lists").await["lists"][0]["can_change"], true);
        assert_eq!((status("ioc-lists/1", list(1)).await, status("checklists/1", checklist(1)).await), (200, 200));

        eve.post("admin/sharing", rules(false, false, true)).await;
        assert_eq!((status("ioc-lists/1", list(2)).await, status("checklists/1/delete", json!({})).await), (403, 403));
    }

    #[tokio::test]
    async fn a_timeline_can_be_only_for_those_on_the_investigation() {
        let test = Test::with_sign_in("sharing-timelines", elastic_with_users(Arc::default()).await).await;
        let (ann, bob, eve) = (test.browser("ann").await, test.browser("bob").await, test.browser("eve").await);
        let (one, timeline) = ("investigations/1", "investigations/1/timeline");
        let entry = json!({ "time": "2026-07-01T10:00:00Z", "text": "The mail arrives" });
        let changed = json!({ "version": 1, "time": "2026-07-01T10:00:00Z", "text": "" });
        ann.post("investigations", json!({ "title": "Phish" })).await;
        ann.post(timeline, entry.clone()).await;
        eve.post("admin/sharing", rules(false, false, false)).await;

        // Not in the investigation, its changes or its report, and being an admin changes nothing
        for other in [&bob, &eve] {
            let seen = other.get(one).await;
            assert_eq!((&seen["timeline"], &seen["reads_timeline"]), (&Value::Null, &json!(false)));
            assert!(!seen.to_string().contains("The mail arrives"), "{seen}");
            let report = other.text("investigations/1/report.html").await;
            assert!(!report.contains("The mail arrives") && report.contains("Only the people on"), "{report}");
            assert_eq!(other.post(timeline, entry.clone()).await.0, 403);
            let (status, reply) = other.post("investigations/1/timeline/1", changed.clone()).await;
            assert_eq!(status, 403, "{reply}");
        }
        // Whoever isn't on it can't put themselves there, but still change the rest
        for body in [json!({ "people": ["native1/bob"] }), json!({ "owner": "native1/bob" })] {
            let mut body = body;
            body["version"] = json!(1);
            assert_eq!(bob.post(one, body.clone()).await.0, 403, "{body}");
        }
        let (status, now) = bob.post(one, json!({ "version": 1, "title": "Phishing" })).await;
        assert_eq!((status, &now["timeline"], &now["can_change_people"]), (200, &Value::Null, &json!(false)));

        // An admin can, which everyone sees
        assert_eq!(eve.get(one).await["can_change_people"], true);
        assert_eq!(eve.post(one, json!({ "version": 2, "people": ["native1/bob"] })).await.0, 200);
        assert_eq!(bob.get(one).await["timeline"][0]["text"], "The mail arrives");
        assert_eq!(bob.post(timeline, entry).await.0, 201);
        assert_eq!(ann.get(one).await["timeline"].as_array().unwrap().len(), 2);

        eve.post("admin/sharing", rules(false, false, true)).await;
        assert_eq!(eve.get(one).await["timeline"].as_array().unwrap().len(), 2);
    }
}
