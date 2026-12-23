//! The web page. Its files are built into the program, so there is nothing
//! else to install or serve.
//!
//! A tab can stay open while lauger is updated. So each reply names the page that belongs
//! to it, and the page compares that with itself (`noticeUpdate` in `web/app.js`).

use axum::Router;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

/// Path, type and text of each file
const FILES: [(&str, &str, &str); 36] = [
    ("/", "text/html", include_str!("../web/index.html")),
    ("/app.js", "text/javascript", include_str!("../web/app.js")),
    ("/import.js", "text/javascript", include_str!("../web/import.js")),
    ("/about.js", "text/javascript", include_str!("../web/about.js")),
    ("/affected.js", "text/javascript", include_str!("../web/affected.js")),
    ("/admin.js", "text/javascript", include_str!("../web/admin.js")),
    ("/audit.js", "text/javascript", include_str!("../web/audit.js")),
    ("/common-values.js", "text/javascript", include_str!("../web/common-values.js")),
    ("/history.js", "text/javascript", include_str!("../web/history.js")),
    ("/home.js", "text/javascript", include_str!("../web/home.js")),
    ("/investigations.js", "text/javascript", include_str!("../web/investigations.js")),
    ("/expiry.js", "text/javascript", include_str!("../web/expiry.js")),
    ("/kibana.js", "text/javascript", include_str!("../web/kibana.js")),
    ("/sharing.js", "text/javascript", include_str!("../web/sharing.js")),
    ("/notify.js", "text/javascript", include_str!("../web/notify.js")),
    ("/people.js", "text/javascript", include_str!("../web/people.js")),
    ("/restart.js", "text/javascript", include_str!("../web/restart.js")),
    ("/metrics.js", "text/javascript", include_str!("../web/metrics.js")),
    ("/searches.js", "text/javascript", include_str!("../web/searches.js")),
    ("/table.js", "text/javascript", include_str!("../web/table.js")),
    ("/find.js", "text/javascript", include_str!("../web/find.js")),
    ("/reminders.js", "text/javascript", include_str!("../web/reminders.js")),
    ("/timeline.js", "text/javascript", include_str!("../web/timeline.js")),
    ("/steps.js", "text/javascript", include_str!("../web/steps.js")),
    ("/lists.js", "text/javascript", include_str!("../web/lists.js")),
    ("/checklists.js", "text/javascript", include_str!("../web/checklists.js")),
    ("/order.js", "text/javascript", include_str!("../web/order.js")),
    ("/health.js", "text/javascript", include_str!("../web/health.js")),
    ("/preferences.js", "text/javascript", include_str!("../web/preferences.js")),
    ("/profiles.js", "text/javascript", include_str!("../web/profiles.js")),
    ("/team-links.js", "text/javascript", include_str!("../web/team-links.js")),
    ("/templates.js", "text/javascript", include_str!("../web/templates.js")),
    ("/updates.js", "text/javascript", include_str!("../web/updates.js")),
    ("/style.css", "text/css", include_str!("../web/style.css")),
    ("/icon.svg", "image/svg+xml", include_str!("../web/icon.svg")),
    ("/icons.svg", "image/svg+xml", include_str!("../web/icons.svg")),
];

/// Changes whenever one of the files does. Not the version, which only analysts may know.
static ID: LazyLock<String> = LazyLock::new(|| {
    let mut hash = Sha256::new();
    FILES.iter().for_each(|(.., text)| hash.update(text));
    hash.finalize()[..8].iter().map(|byte| format!("{byte:02x}")).collect()
});

pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    FILES.iter().fold(Router::new(), |router, (path, kind, text)| {
        // Only index.html has the placeholder
        let text = text.replace("{{page}}", &ID);
        router.route(path, get(move || async move { file(kind, text) }))
    })
}

/// Say which page belongs to this server.
pub async fn name_page(mut reply: Response) -> Response {
    let id = HeaderValue::from_str(&ID).expect("hexadecimal digits");
    reply.headers_mut().insert("x-lauger-page", id);
    reply
}

fn file(kind: &str, text: String) -> impl IntoResponse + use<> {
    let headers = [
        (header::CONTENT_TYPE, format!("{kind}; charset=utf-8")),
        // After an update, the browser must not keep the old page
        (header::CACHE_CONTROL, "no-cache".into()),
        // Log data is untrusted. Only our own files may run or load.
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                .into(),
        ),
    ];
    (headers, text)
}
