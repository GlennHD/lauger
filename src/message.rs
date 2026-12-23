//! A message from the admins at the top of everyone's page, such as "Frozen data is slow until
//! noon". The page gets it with the notifications, so an open tab shows it within seconds.

use crate::admin::check_reason;
use crate::api::{Reply, Server, broken};
use crate::audit::Action;
use crate::auth::Caller;
use crate::journal::iso;
use crate::time::Time;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

const SETTING: &str = "message";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    text: String,
    by: Option<String>,
    time: String,
}

pub fn current(server: &Server) -> Reply<Option<Message>> {
    server.store.setting(SETTING).map_err(broken)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    text: Option<String>,
}

/// Show another message, or none. `admin::router` makes sure that only admins get here.
pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<Json<Value>> {
    let text = body?.0.text.map(|text| check_reason(&text)).transpose()?;
    server.record(&caller, Action::ChangeMessage, json!({ "message": { "text": text } }))?;
    let message = text.map(|text| Message { text, by: caller.name.clone(), time: iso(Time::now().millis()) });
    server.store.change_setting(SETTING, &message).map_err(broken)?;
    Ok(Json(json!({ "message": message })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users};

    #[tokio::test]
    async fn everyone_sees_what_an_admin_writes() {
        let test = Test::with_sign_in("message", elastic_with_users(Arc::default()).await).await;
        let (ann, eve) = (test.browser("ann").await, test.browser("eve").await);
        let text = json!({ "text": " Frozen data is slow until noon " });
        assert_eq!(ann.post("admin/message", text.clone()).await.0, 403, "only eve is an admin");
        assert_eq!(ann.get("notifications").await["message"], Value::Null);
        assert_eq!(eve.post("admin/message", text).await.0, 200);
        let shown = ann.get("notifications").await["message"].clone();
        assert_eq!((&shown["text"], &shown["by"]), (&json!("Frozen data is slow until noon"), &json!("eve")));
        assert_eq!(eve.get("admin").await["message"], shown);
        assert_eq!(eve.post("admin/message", json!({ "text": " " })).await.0, 400);
        assert_eq!(eve.post("admin/message", json!({ "text": null })).await.0, 200);
        assert_eq!(ann.get("notifications").await["message"], Value::Null);
    }
}
