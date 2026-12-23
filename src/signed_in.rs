//! Who is signed in, for admins, who can also end someone's sessions. For an account that was
//! taken over, or a computer that was left somewhere. Whether that person can sign in again is up
//! to Elasticsearch, so an admin has to disable the account there too.

use crate::admin::check_reason;
use crate::api::{Reply, Server, failure};
use crate::audit::Action;
use crate::auth::{Access, Caller};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Whose {
    id: String,
    reason: String,
}

/// GET /api/admin/sign-ins. API keys have no session, so they are not in it.
pub async fn show(Extension(access): Extension<Arc<Access>>) -> Json<Value> {
    Json(json!({ "people": access.signed_in() }))
}

/// POST /api/admin/sign-ins/end. Running searches carry on, as when someone signs out.
pub async fn end(
    Shared(server): Shared<Arc<Server>>,
    Extension(access): Extension<Arc<Access>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Whose>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Whose { id, reason }) = body?;
    let reason = check_reason(&reason)?;
    if !access.signed_in().iter().any(|person| person.id == id) {
        return Err(failure(StatusCode::NOT_FOUND, "this person is not signed in"));
    }
    server.record(&caller, Action::EndSessions, json!({ "person": id, "reason": reason }))?;
    let ended = access.end_sessions(&id);
    server.around.leave(&id);
    Ok(Json(json!({ "ended": ended })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with_users, with_admins};

    #[tokio::test]
    async fn admins_can_end_the_sessions_of_one_person() {
        let access = with_admins(elastic_with_users(Arc::default()).await);
        let test = Test::with_server("signed-in", access, |_| ()).await;
        let (bob, again, ann, eve) = (
            test.browser("bob").await,
            test.browser("bob").await,
            test.browser("ann").await,
            test.browser("eve").await,
        );
        assert_eq!(bob.status("admin/sign-ins").await, 403);
        let people = eve.get("admin/sign-ins").await["people"].clone();
        let shown = |i: usize| (people[i]["id"].as_str().unwrap(), people[i]["sessions"].as_u64().unwrap());
        assert_eq!([shown(0), shown(1), shown(2)], [("native1/ann", 1), ("native1/bob", 2), ("native1/eve", 1)]);

        let whose = |reason: &str| json!({ "id": "native1/bob", "reason": reason });
        assert_eq!(ann.post("admin/sign-ins/end", whose("no admin")).await.0, 403);
        assert_eq!(eve.post("admin/sign-ins/end", whose(" ")).await.0, 400);
        assert_eq!(bob.status("home").await, 200);
        let (status, reply) = eve.post("admin/sign-ins/end", whose("lost laptop")).await;
        assert_eq!((status, &reply["ended"]), (200, &json!(2)));
        assert_eq!((bob.status("home").await, again.status("home").await), (401, 401));
        assert_eq!((ann.status("home").await, eve.status("home").await), (200, 200));
        assert_eq!(eve.post("admin/sign-ins/end", whose("again")).await.0, 404);
        assert_eq!(test.browser("bob").await.status("home").await, 200); // up to Elasticsearch
    }
}
