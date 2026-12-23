//! The web page. Its files are built into the program, so there is nothing
//! else to install or serve.

use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;

pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/", get(|| async { file("text/html", include_str!("../web/index.html")) }))
        .route("/app.js", get(|| async { file("text/javascript", include_str!("../web/app.js")) }))
        .route("/import.js", get(|| async { file("text/javascript", include_str!("../web/import.js")) }))
        .route("/admin.js", get(|| async { file("text/javascript", include_str!("../web/admin.js")) }))
        .route("/audit.js", get(|| async { file("text/javascript", include_str!("../web/audit.js")) }))
        .route("/common-values.js", get(|| async { file("text/javascript", include_str!("../web/common-values.js")) }))
        .route("/history.js", get(|| async { file("text/javascript", include_str!("../web/history.js")) }))
        .route(
            "/investigations.js",
            get(|| async { file("text/javascript", include_str!("../web/investigations.js")) }),
        )
        .route("/expiry.js", get(|| async { file("text/javascript", include_str!("../web/expiry.js")) }))
        .route("/notify.js", get(|| async { file("text/javascript", include_str!("../web/notify.js")) }))
        .route("/restart.js", get(|| async { file("text/javascript", include_str!("../web/restart.js")) }))
        .route("/metrics.js", get(|| async { file("text/javascript", include_str!("../web/metrics.js")) }))
        .route("/templates.js", get(|| async { file("text/javascript", include_str!("../web/templates.js")) }))
        .route("/style.css", get(|| async { file("text/css", include_str!("../web/style.css")) }))
        .route("/icons.svg", get(|| async { file("image/svg+xml", include_str!("../web/icons.svg")) }))
}

fn file(kind: &str, text: &'static str) -> impl IntoResponse + use<> {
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
