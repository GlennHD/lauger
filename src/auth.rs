//! Who is asking, and with which Elasticsearch access.
//!
//! Without sign-in, everyone on this computer uses the API key in .env. With
//! sign-in, hunters use their own Elasticsearch access, and Elasticsearch
//! decides what they can see. lauger keeps no user list. Credentials and
//! sessions are only ever held in memory, so a restart signs everyone out.

use crate::{Elastic, HttpError};
use anyhow::{Context, Result, ensure};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Request, State as Shared};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// A session ends this long after signing in, or after its last request
const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const SESSION_IDLE: Duration = Duration::from_secs(60 * 60);
/// How often to ask Elasticsearch whether a session's access still works
const RECHECK: Duration = Duration::from_secs(5 * 60);
/// Failed sign-ins allowed in this window. The limit per user name is low, so
/// that guessing here doesn't lock accounts in a company directory.
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const FAILURES_PER_USER: usize = 4;
const FAILURES_PER_ADDRESS: usize = 20;
/// How long Elasticsearch may take to check a sign-in
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);

/// Where and how to listen
pub struct Web {
    pub listen: SocketAddr,
    pub sign_in: bool,
    /// Certificate and private key files
    pub tls: Option<(PathBuf, PathBuf)>,
}

impl Web {
    /// Refuse settings that would expose data or passwords to the network.
    pub fn check(&self, elastic_url: &str) -> Result<()> {
        ensure!(
            self.listen.ip().is_loopback() || (self.sign_in && self.tls.is_some()),
            "listening beyond this computer needs --sign-in, --tls-cert and --tls-key"
        );
        if self.sign_in {
            // Not shown in errors, because it can hold a password
            let url = Url::parse(elastic_url).ok().context("ELASTIC_URL is not a valid address")?;
            ensure!(url.username().is_empty() && url.password().is_none(), "take the credentials out of ELASTIC_URL");
            let local = url.host_str().is_some_and(is_this_computer);
            ensure!(url.scheme() == "https" || local, "sign-in needs an ELASTIC_URL that starts with https://");
        }
        Ok(())
    }
}

fn is_this_computer(host: &str) -> bool {
    ["127.0.0.1", "localhost", "[::1]"].contains(&host)
}

/// The person making a request
pub struct Hunter {
    /// Shown on the page. None without sign-in.
    pub name: Option<String>,
    /// Who their hunts belong to. None without sign-in.
    pub owner: Option<String>,
    /// Searches with their access
    pub elastic: Elastic,
}

pub enum Access {
    Local(Arc<Hunter>),
    SignIn(Box<SignIn>),
}

pub struct SignIn {
    /// Has no credentials of its own
    elastic: Elastic,
    /// For checking sign-ins, which must not wait for running searches
    checks: Elastic,
    https: bool,
    /// By the secret in the hunter's cookie
    sessions: Mutex<HashMap<String, Session>>,
    /// Recent failed sign-ins, by user name and by address
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

struct Session {
    hunter: Arc<Hunter>,
    began: Instant,
    used: Instant,
    checked: Instant,
}

impl Session {
    fn is_over(&self) -> bool {
        self.began.elapsed() > SESSION_LIFETIME || self.used.elapsed() > SESSION_IDLE
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Access {
    pub fn local(elastic: Elastic) -> Self {
        Self::Local(Arc::new(Hunter { name: None, owner: None, elastic }))
    }

    pub fn sign_in(elastic: Elastic, https: bool) -> Self {
        let elastic = elastic.with_auth(String::new());
        let checks = Elastic { slots: Arc::new(Semaphore::new(8)), ..elastic.share() };
        let (sessions, failures) = Default::default();
        Self::SignIn(Box::new(SignIn { elastic, checks, https, sessions, failures }))
    }

    async fn hunter(&self, headers: &HeaderMap) -> Option<Arc<Hunter>> {
        match self {
            Self::Local(hunter) => Some(hunter.clone()),
            Self::SignIn(sign_in) => sign_in.hunter(headers).await,
        }
    }

    fn https(&self) -> bool {
        matches!(self, Self::SignIn(sign_in) if sign_in.https)
    }
}

/// Who some credentials belong to
#[derive(Debug, PartialEq)]
struct Identity {
    name: String,
    owner: String,
}

impl SignIn {
    /// The hunter whose session this is, if it is still good.
    async fn hunter(&self, headers: &HeaderMap) -> Option<Arc<Hunter>> {
        let token = self.token(headers)?;
        let (hunter, check) = {
            let mut sessions = lock(&self.sessions);
            let session = sessions.get_mut(token)?;
            if session.is_over() {
                sessions.remove(token);
                return None;
            }
            session.used = Instant::now();
            let check = session.checked.elapsed() > RECHECK;
            if check {
                session.checked = Instant::now();
            }
            (session.hunter.clone(), check)
        };
        if check {
            // Saved results don't come from Elasticsearch, so without this a
            // disabled account could go on reading them
            let same = match self.identify(&hunter.elastic.auth).await {
                Ok(identity) => Some(&identity.owner) == hunter.owner.as_ref(),
                Err(error) => !is_refusal(&error), // it may only be unreachable
            };
            if !same {
                lock(&self.sessions).remove(token);
                return None;
            }
        }
        Some(hunter)
    }

    /// Ask Elasticsearch who these credentials belong to.
    async fn identify(&self, auth: &str) -> Result<Identity> {
        let elastic = self.checks.with_auth(auth.to_string());
        let ask = async {
            let user = elastic.get_once("_security/_authenticate").await?;
            let username = user["username"].as_str().context("Elasticsearch did not say who this is")?;
            match user["authentication_type"].as_str() {
                Some("realm") => {
                    let realm = user["authentication_realm"]["name"].as_str().context("no realm in the reply")?;
                    Ok(Identity { name: username.into(), owner: format!("{realm}/{username}") })
                }
                Some("api_key") => {
                    let id = user["api_key"]["id"].as_str().context("no API key id in the reply")?;
                    let key = match elastic.get_once(&format!("_security/api_key?id={id}&owner=true")).await {
                        Ok(reply) => reply["api_keys"][0].clone(),
                        // Not allowed to look itself up
                        Err(error) if error.is::<HttpError>() => Value::Null,
                        Err(error) => return Err(error),
                    };
                    // A key without limits of its own stands for its user. One
                    // with limits must not show hunts that saw more than it can.
                    let unlimited = key["role_descriptors"].as_object().is_some_and(|roles| roles.is_empty());
                    if let (true, Some(realm)) = (unlimited, key["realm"].as_str()) {
                        return Ok(Identity { name: username.into(), owner: format!("{realm}/{username}") });
                    }
                    let label = user["api_key"]["name"].as_str().unwrap_or(id);
                    Ok(Identity { name: format!("{username} (API key {label})"), owner: format!("_es_api_key/{id}") })
                }
                _ => Err(HttpError { status: 401, reason: "not a user or an API key".into() }.into()),
            }
        };
        tokio::time::timeout(CHECK_TIMEOUT, ask).await.context("Elasticsearch took too long to answer")?
    }

    /// Count a sign-in as failed until it works, so that many at once can't get
    /// past the limit. If there were too many, returns how long to wait.
    fn begin_attempt(&self, keys: &[(String, usize)]) -> Result<(), Duration> {
        let mut failures = lock(&self.failures);
        failures.retain(|_, times| {
            times.retain(|time| time.elapsed() < FAILURE_WINDOW);
            !times.is_empty()
        });
        for (key, most) in keys {
            if let Some(times) = failures.get(key).filter(|times| times.len() >= *most) {
                return Err(FAILURE_WINDOW.saturating_sub(times[times.len() - most].elapsed()));
            }
        }
        for (key, _) in keys {
            failures.entry(key.clone()).or_default().push(Instant::now());
        }
        Ok(())
    }

    /// Take back what `begin_attempt` counted.
    fn forgive(&self, keys: &[(String, usize)]) {
        let mut failures = lock(&self.failures);
        for (key, _) in keys {
            if let Some(times) = failures.get_mut(key) {
                times.pop();
            }
        }
    }

    fn cookie_name(&self) -> &'static str {
        // Browsers only accept the __Host- prefix over HTTPS, and then refuse to
        // let other hosts or plain HTTP set the cookie
        if self.https { "__Host-lauger" } else { "lauger" }
    }

    fn cookie(&self, token: &str, seconds: u64) -> String {
        let secure = if self.https { "; Secure" } else { "" };
        format!("{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}{secure}", self.cookie_name())
    }

    fn token<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let cookies = headers.get_all(header::COOKIE).into_iter().filter_map(|value| value.to_str().ok());
        cookies
            .flat_map(|cookies| cookies.split(';'))
            .filter_map(|cookie| cookie.trim().split_once('='))
            .find_map(|(name, value)| (name == self.cookie_name()).then_some(value))
    }
}

/// Did Elasticsearch turn the credentials down, rather than fail to answer?
fn is_refusal(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpError>().is_some_and(|error| [401, 403].contains(&error.status))
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Credentials {
    Password { username: String, password: String },
    ApiKey { api_key: String },
}

impl Credentials {
    /// The Authorization header for Elasticsearch
    fn header(&self) -> Result<String, &'static str> {
        match self {
            Self::Password { username, password } => {
                if username.is_empty() || password.is_empty() {
                    return Err("enter a user name and password");
                }
                if username.contains(':') || username.chars().any(char::is_control) {
                    return Err("that is not a valid user name");
                }
                Ok(format!("Basic {}", BASE64_STANDARD.encode(format!("{username}:{password}"))))
            }
            Self::ApiKey { api_key } => {
                // Kibana shows keys encoded, or as "id:key"
                let key = api_key.trim();
                let key = if key.contains(':') { BASE64_STANDARD.encode(key) } else { key.to_string() };
                if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || "+/=-_".contains(c)) {
                    return Err("that is not an API key");
                }
                Ok(format!("ApiKey {key}"))
            }
        }
    }
}

/// What failed sign-ins are counted by, and how many are allowed
fn limits(credentials: &Credentials, address: IpAddr) -> Vec<(String, usize)> {
    let address = match address.to_canonical() {
        // One computer can have any address in its /64 network
        IpAddr::V6(ip) => format!("{:x?}", &ip.segments()[..4]),
        ip => ip.to_string(),
    };
    let mut limits = vec![(format!("address {address}"), FAILURES_PER_ADDRESS)];
    if let Credentials::Password { username, .. } = credentials {
        limits.push((format!("user {}", username.trim().to_lowercase()), FAILURES_PER_USER));
    }
    limits
}

fn error(status: StatusCode, text: impl std::fmt::Display) -> Response {
    (status, Json(json!({ "error": text.to_string() }))).into_response()
}

// Request handlers

/// GET /api/session
pub async fn session(Shared(access): Shared<Arc<Access>>, headers: HeaderMap) -> Json<Value> {
    let hunter = access.hunter(&headers).await;
    let user = hunter.as_ref().and_then(|hunter| hunter.name.as_deref());
    Json(json!({ "sign_in": matches!(*access, Access::SignIn(_)), "user": user }))
}

/// POST /api/sign-in
pub async fn sign_in(
    Shared(access): Shared<Arc<Access>>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<Credentials>, JsonRejection>,
) -> Response {
    let Access::SignIn(server) = &*access else {
        return error(StatusCode::CONFLICT, "this server runs without sign-in");
    };
    // The details could repeat part of a password
    let Ok(Json(credentials)) = body else {
        return error(StatusCode::BAD_REQUEST, "send a username and password, or an api_key");
    };
    let auth = match credentials.header() {
        Ok(auth) => auth,
        Err(text) => return error(StatusCode::BAD_REQUEST, text),
    };
    let keys = limits(&credentials, client.ip());
    if let Err(wait) = server.begin_attempt(&keys) {
        let minutes = wait.as_secs().div_ceil(60).max(1);
        let text = format!("too many failed sign-ins; try again in {minutes} min");
        let mut reply = error(StatusCode::TOO_MANY_REQUESTS, text);
        reply.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait.as_secs().max(1)));
        return reply;
    }
    let identity = match server.identify(&auth).await {
        Ok(identity) => identity,
        Err(problem) if is_refusal(&problem) => {
            println!("Sign-in from {} refused", client.ip());
            return error(StatusCode::UNAUTHORIZED, "Elasticsearch did not accept that sign-in");
        }
        Err(problem) => {
            server.forgive(&keys);
            return error(StatusCode::BAD_GATEWAY, format!("could not check the sign-in: {problem:#}"));
        }
    };
    server.forgive(&keys);
    for (key, _) in keys.iter().filter(|(key, _)| key.starts_with("user ")) {
        lock(&server.failures).remove(key);
    }

    let mut secret = [0; 32];
    if getrandom::fill(&mut secret).is_err() {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "could not make a session");
    }
    let token = BASE64_URL_SAFE_NO_PAD.encode(secret);
    println!("{:?} signed in from {}", identity.owner, client.ip());
    let now = Instant::now();
    let hunter = Hunter {
        name: Some(identity.name.clone()),
        owner: Some(identity.owner),
        elastic: server.elastic.with_auth(auth),
    };
    {
        let mut sessions = lock(&server.sessions);
        sessions.retain(|_, session| !session.is_over());
        if let Some(old) = server.token(&headers) {
            sessions.remove(old);
        }
        sessions.insert(token.clone(), Session { hunter: Arc::new(hunter), began: now, used: now, checked: now });
    }
    let cookie = server.cookie(&token, SESSION_LIFETIME.as_secs());
    ([(header::SET_COOKIE, cookie)], Json(json!({ "sign_in": true, "user": identity.name }))).into_response()
}

/// POST /api/sign-out. Running hunts carry on.
pub async fn sign_out(Shared(access): Shared<Arc<Access>>, headers: HeaderMap) -> Response {
    let Access::SignIn(server) = &*access else {
        return error(StatusCode::CONFLICT, "this server runs without sign-in");
    };
    if let Some(token) = server.token(&headers) {
        lock(&server.sessions).remove(token);
    }
    ([(header::SET_COOKIE, server.cookie("", 0))], Json(json!({ "sign_in": true, "user": null }))).into_response()
}

// Middleware

/// Let only signed-in hunters through, and tell the handler who it is.
pub async fn require(Shared(access): Shared<Arc<Access>>, mut request: Request, next: Next) -> Response {
    let Some(hunter) = access.hunter(request.headers()).await else {
        return error(StatusCode::UNAUTHORIZED, "sign in first");
    };
    request.extensions_mut().insert(hunter);
    next.run(request).await
}

/// Refuse requests that another website makes through the hunter's browser,
/// either directly (wrong Origin) or by pointing its own name at this computer
/// (wrong Host). With HTTPS the certificate already prevents the second.
pub async fn guard(Shared(access): Shared<Arc<Access>>, request: Request, next: Next) -> Response {
    let https = access.https();
    if !is_same_site(request.method(), request.uri(), request.headers(), https) {
        return error(StatusCode::FORBIDDEN, "requests from other websites are not allowed");
    }
    let mut reply = next.run(request).await;
    let headers = reply.headers_mut();
    // Hunts and events must not stay in the browser's cache after signing out
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    reply
}

fn is_same_site(method: &Method, uri: &Uri, headers: &HeaderMap, https: bool) -> bool {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    // HTTP/2 has the host in the address instead of a header
    let host = text("host").or(uri.authority().map(|host| host.as_str())).unwrap_or_default();
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    if host.is_empty() || (!https && !is_this_computer(name)) {
        return false;
    }
    let scheme = if https { "https" } else { "http" };
    if headers.contains_key(header::ORIGIN) && text("origin") != Some(&format!("{scheme}://{host}")) {
        return false;
    }
    // Following a link from elsewhere is fine, but changing something is not
    method == Method::GET || matches!(text("sec-fetch-site"), None | Some("same-origin"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn web(listen: &str, sign_in: bool, tls: bool) -> Web {
        let tls = tls.then(|| (PathBuf::from("cert"), PathBuf::from("key")));
        Web { listen: listen.parse().unwrap(), sign_in, tls }
    }

    #[test]
    fn the_network_needs_sign_in_and_https() {
        let url = "https://es.example";
        for listen in ["0.0.0.0:1", "192.0.2.1:1", "[::]:1"] {
            assert!(web(listen, false, false).check(url).is_err());
            assert!(web(listen, true, false).check(url).is_err());
            assert!(web(listen, false, true).check(url).is_err());
            assert!(web(listen, true, true).check(url).is_ok());
        }
        assert!(web("127.0.0.1:1", false, false).check("http://es.example").is_ok());
        assert!(web("127.0.0.1:1", true, false).check(url).is_ok());
    }

    #[test]
    fn passwords_need_https_to_elasticsearch() {
        let web = web("127.0.0.1:1", true, false);
        assert!(web.check("http://localhost:9200").is_ok());
        for bad in ["http://es.example:9200", "https://user:secret@es.example", "nonsense"] {
            let error = web.check(bad).unwrap_err().to_string();
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn credentials_become_a_header() {
        let password = |username: &str| Credentials::Password { username: username.into(), password: "p:w".into() };
        let key = |key: &str| Credentials::ApiKey { api_key: key.into() };
        assert_eq!(password("bob").header().unwrap(), "Basic Ym9iOnA6dw==");
        assert_eq!(key(" id:key ").header().unwrap(), "ApiKey aWQ6a2V5");
        assert_eq!(key("aWQ6a2V5").header().unwrap(), "ApiKey aWQ6a2V5");
        // "a:b" with password "c" would read as user "a" with password "b:c"
        assert!(password("a:b").header().is_err());
        assert!(key("a\r\nb").header().is_err());
    }

    #[test]
    fn hosts_and_origins_are_checked() {
        let check = |method: Method, uri: &str, headers: &[(&'static str, &str)], https| {
            let headers = headers.iter().map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap()));
            is_same_site(&method, &uri.parse().unwrap(), &headers.collect(), https)
        };
        let host = ("host", "lauger.example:8443");
        assert!(check(Method::GET, "/", &[host], true));
        assert!(!check(Method::GET, "/", &[host], false));
        assert!(!check(Method::GET, "/", &[], true));
        assert!(check(Method::POST, "https://lauger.example/", &[("origin", "https://lauger.example")], true));
        assert!(!check(Method::POST, "/", &[host, ("origin", "http://lauger.example:8443")], true));
        assert!(!check(Method::POST, "/", &[host, ("origin", "https://evil.example")], true));
        assert!(check(Method::GET, "/", &[host, ("sec-fetch-site", "cross-site")], true));
        assert!(!check(Method::POST, "/", &[host, ("sec-fetch-site", "same-site")], true));
    }

    #[tokio::test]
    async fn failed_sign_ins_are_limited() {
        let Access::SignIn(server) = Access::sign_in(crate::fake::fake(|_, _| (500, Value::Null)).await, false) else {
            unreachable!()
        };
        let keys = |user: &str, ip: &str| {
            limits(&Credentials::Password { username: user.into(), password: "x".into() }, ip.parse().unwrap())
        };
        for _ in 0..FAILURES_PER_USER {
            assert!(server.begin_attempt(&keys("Bob", "192.0.2.1")).is_ok());
        }
        assert!(server.begin_attempt(&keys("bob ", "192.0.2.2")).unwrap_err() > 14 * MINUTE);
        server.forgive(&keys("bob", "192.0.2.1"));
        assert!(server.begin_attempt(&keys("bob", "192.0.2.2")).is_ok());
        // Many names from one network
        for n in 0..FAILURES_PER_ADDRESS {
            assert!(server.begin_attempt(&keys(&format!("u{n}"), &format!("2001:db8::{n}"))).is_ok());
        }
        assert!(server.begin_attempt(&keys("carol", "2001:db8::ffff")).is_err());
        assert!(server.begin_attempt(&keys("carol", "2001:db8:1::1")).is_ok());
    }

    #[tokio::test]
    async fn sessions_end_and_disabled_accounts_lose_them() {
        let status = Arc::new(Mutex::new(200));
        let answer = status.clone();
        let elastic = crate::fake::fake(move |_, _| (*lock(&answer), json!({
            "username": "bob", "authentication_type": "realm", "authentication_realm": { "name": "native1" }
        })))
        .await;
        let Access::SignIn(server) = Access::sign_in(elastic, false) else { unreachable!() };
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("other=1; lauger=token"));
        // Ages in minutes since signing in, the last request and the last check
        let hunter = async |began: u32, used: u32, checked: u32| {
            let ago = |minutes: u32| Instant::now().checked_sub(minutes * MINUTE).expect("computer started recently");
            let hunter = Hunter {
                name: None,
                owner: Some("native1/bob".into()),
                elastic: server.elastic.with_auth("x".into()),
            };
            let session =
                Session { hunter: Arc::new(hunter), began: ago(began), used: ago(used), checked: ago(checked) };
            lock(&server.sessions).insert("token".into(), session);
            server.hunter(&headers).await.is_some()
        };
        assert!(hunter(0, 0, 0).await);
        assert!(hunter(10, 0, 6).await);
        assert!(!hunter(61, 61, 0).await);
        assert!(!hunter(12 * 60 + 1, 0, 0).await);
        *lock(&status) = 500;
        assert!(hunter(10, 0, 6).await, "Elasticsearch is only down");
        *lock(&status) = 401;
        assert!(hunter(10, 0, 4).await, "not checked yet");
        assert!(!hunter(10, 0, 6).await);
        assert!(lock(&server.sessions).is_empty());
    }

    #[tokio::test]
    async fn api_keys_with_limits_are_kept_apart_from_their_user() {
        let roles = Arc::new(Mutex::new(json!({})));
        let answer = roles.clone();
        let elastic = crate::fake::fake(move |path, _| {
            if path.contains("_authenticate") {
                let key = json!({ "id": "k1", "name": "laptop" });
                return (200, json!({ "username": "bob", "authentication_type": "api_key", "api_key": key }));
            }
            assert_eq!(path, "/_security/api_key?id=k1&owner=true");
            let roles = lock(&answer).clone();
            let status = if roles.is_null() { 403 } else { 200 };
            (status, json!({ "api_keys": [{ "realm": "native1", "role_descriptors": roles }] }))
        })
        .await;
        let Access::SignIn(server) = Access::sign_in(elastic, false) else { unreachable!() };
        assert_eq!(server.identify("x").await.unwrap().owner, "native1/bob");
        for limited in [json!({ "only": {} }), Value::Null] {
            *lock(&roles) = limited;
            assert_eq!(server.identify("x").await.unwrap().owner, "_es_api_key/k1");
        }
    }
}
