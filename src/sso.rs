//! Single sign-on through Elasticsearch, the way Kibana does it.
//!
//! The company's sign-in service (the identity provider) sends the browser back
//! to lauger with a message for Elasticsearch. Elasticsearch checks it, decides
//! the analyst's roles, and gives lauger an access token and a refresh token.
//! Access tokens last about 20 minutes, so they are renewed while in use.

use crate::{Elastic, HttpError};
use anyhow::{Context, Result, ensure};
use futures::FutureExt;
use futures::future::BoxFuture;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// A long search keeps its sign-in alive for at most this long. Renewing asks
/// Elasticsearch, not the identity provider, so without a limit someone who has
/// left could keep a search going for good.
const TOKEN_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Saml,
    Oidc,
}

/// A realm in Elasticsearch that analysts can sign in with
#[derive(Debug, Clone, PartialEq)]
pub struct Realm {
    pub kind: Kind,
    pub name: String,
    /// Shown on the button
    pub label: String,
}

/// Read "saml:okta-lauger" or "oidc:entra=Company account".
pub fn parse_realm(text: &str) -> Result<Realm, String> {
    let (realm, label) = text.split_once('=').map_or((text, None), |(realm, label)| (realm, Some(label)));
    let (kind, name) = match realm.split_once(':') {
        Some(("saml", name)) => (Kind::Saml, name),
        Some(("oidc", name)) => (Kind::Oidc, name),
        _ => return Err("use saml:<realm> or oidc:<realm>".into()),
    };
    if name.is_empty() || name.contains('/') {
        return Err("use the realm's name in Elasticsearch".into());
    }
    Ok(Realm { kind, name: name.into(), label: label.unwrap_or(name).into() })
}

/// What the browser needs to go and sign in, and what to remember until it is back
pub struct Request {
    pub redirect: String,
    memory: Value,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Saml => "saml",
            Kind::Oidc => "oidc",
        }
    }
}

impl Realm {
    pub async fn prepare(&self, service: &Elastic) -> Result<Request> {
        let path = format!("_security/{}/prepare", self.kind.name());
        let reply = service.post_once(&path, &json!({ "realm": self.name })).await?;
        let redirect = reply["redirect"].as_str().context("no address in the reply")?.to_string();
        ensure!(redirect.starts_with("https://") || redirect.starts_with("http://"), "unexpected address in the reply");
        let kept = match self.kind {
            Kind::Saml => &["id"][..],
            Kind::Oidc => &["state", "nonce"],
        };
        ensure!(kept.iter().all(|name| reply[name].is_string()), "unexpected reply to a sign-in request");
        Ok(Request { redirect, memory: reply })
    }

    /// `answer` is the SAML response, or the whole address OpenID Connect sent
    /// the browser to. Elasticsearch checks that it belongs to our request.
    pub async fn authenticate(&self, service: Arc<Elastic>, request: &Request, answer: &str) -> Result<Arc<Token>> {
        let memory = &request.memory;
        let body = match self.kind {
            Kind::Saml => json!({ "content": answer, "ids": [memory["id"]], "realm": self.name }),
            Kind::Oidc => json!({
                "redirect_uri": answer, "state": memory["state"], "nonce": memory["nonce"], "realm": self.name
            }),
        };
        let reply = service.post_once(&format!("_security/{}/authenticate", self.kind.name()), &body).await?;
        let tokens = Mutex::new(Tokens::read(&reply)?);
        Ok(Arc::new(Token { service, kind: self.kind, began: Instant::now(), tokens }))
    }
}

/// How requests to Elasticsearch prove who they are for
#[derive(Clone)]
pub enum Auth {
    /// An Authorization header that stays the same
    Fixed(String),
    Token(Arc<Token>),
}

impl From<String> for Auth {
    fn from(header: String) -> Self {
        Self::Fixed(header)
    }
}

impl Auth {
    /// The Authorization header. `refused` is one that has just been turned down.
    pub async fn header(&self, refused: Option<&str>) -> Result<String> {
        match self {
            Self::Fixed(header) => Ok(header.clone()),
            Self::Token(token) => token.clone().header(refused.map(String::from)).await,
        }
    }

    pub fn is_api_key(&self) -> bool {
        matches!(self, Self::Fixed(header) if header.starts_with("ApiKey "))
    }

    pub fn can_renew(&self) -> bool {
        matches!(self, Self::Token(_))
    }
}

/// One sign-in, shared by a session and its searches, because each refresh token
/// works only once
pub struct Token {
    /// lauger's own account, which Elasticsearch requires for these requests.
    /// It must not share its limit on requests with the ones that wait for it.
    service: Arc<Elastic>,
    kind: Kind,
    began: Instant,
    tokens: Mutex<Tokens>,
}

struct Tokens {
    access: String,
    refresh: String,
    renew_at: Instant,
}

impl Tokens {
    fn read(reply: &Value) -> Result<Self> {
        let text = |name: &str| reply[name].as_str().map(String::from).context("no token in the reply");
        let seconds = reply["expires_in"].as_u64().context("no lifetime in the reply")?;
        let renew_at = Instant::now() + Duration::from_secs(seconds - (seconds / 4).min(120));
        Ok(Self { access: text("access_token")?, refresh: text("refresh_token")?, renew_at })
    }

    fn header(&self) -> String {
        format!("Bearer {}", self.access)
    }

    fn is_good(&self, refused: Option<&str>) -> bool {
        Instant::now() < self.renew_at && refused != Some(&self.header())
    }
}

impl Token {
    // Renewing uses the same client that calls this, and the box keeps the
    // compiler from following that circle forever
    fn header(self: Arc<Self>, refused: Option<String>) -> BoxFuture<'static, Result<String>> {
        async move {
            {
                let tokens = self.tokens.lock().await;
                if tokens.is_good(refused.as_deref()) {
                    return Ok(tokens.header());
                }
            }
            // A task of its own, so that stopping a search can't lose the new
            // tokens after the old ones were used up
            tokio::spawn(async move {
                let mut tokens = self.tokens.lock().await;
                if !tokens.is_good(refused.as_deref()) {
                    *tokens = self.renew(&tokens.refresh).await?;
                }
                Ok(tokens.header())
            })
            .await?
        }
        .boxed()
    }

    async fn renew(&self, refresh: &str) -> Result<Tokens> {
        let over =
            || HttpError { status: 401, kind: String::new(), reason: "the single sign-on session has ended".into() };
        if self.began.elapsed() > TOKEN_LIFETIME {
            return Err(over().into());
        }
        let body = json!({ "grant_type": "refresh_token", "refresh_token": refresh });
        match self.service.post_once("_security/oauth2/token", &body).await {
            Ok(reply) => Tokens::read(&reply),
            Err(error) => match error.downcast_ref::<HttpError>() {
                Some(HttpError { status: 400..=428, .. }) => Err(over().into()),
                _ => Err(error), // busy or unreachable, so it is worth trying again
            },
        }
    }

    /// End the sign-in in Elasticsearch, unless a search still uses it.
    pub async fn end(self: Arc<Self>) {
        if Arc::strong_count(&self) > 1 {
            return;
        }
        let body = {
            let tokens = self.tokens.lock().await;
            json!({ "token": tokens.access, "refresh_token": tokens.refresh })
        };
        // If this fails, the tokens still expire by themselves
        let _ = self.service.post_once(&format!("_security/{}/logout", self.kind.name()), &body).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::fake_with_auth;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Each token works until the next one is made, and each refresh token once.
    async fn token(expires_in: u64) -> (Elastic, Arc<AtomicUsize>) {
        let made = Arc::new(AtomicUsize::new(1));
        let counter = made.clone();
        let elastic = fake_with_auth(move |auth, path, body| {
            let now = counter.load(Ordering::SeqCst);
            let tokens = |n: usize| {
                json!({ "access_token": format!("a{n}"), "refresh_token": format!("r{n}"), "expires_in": expires_in })
            };
            match path {
                "/_security/saml/authenticate" => {
                    assert_eq!((auth, &body["ids"]), ("service", &json!(["id1"])));
                    (200, tokens(1))
                }
                "/_security/oauth2/token" => {
                    assert_eq!(auth, "service");
                    if body["refresh_token"] != format!("r{now}") {
                        return (400, json!({ "error": "invalid_grant" }));
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    (200, tokens(now + 1))
                }
                _ if auth == format!("Bearer a{now}") => (200, json!({ "ok": true })),
                _ => (401, Value::Null),
            }
        })
        .await;
        let service = Arc::new(crate::auth::unlimited(&elastic.with_auth("service".to_string())));
        let request = Request { redirect: String::new(), memory: json!({ "id": "id1" }) };
        let token = parse_realm("saml:s").unwrap().authenticate(service, &request, "x").await.unwrap();
        (elastic.with_auth(Auth::Token(token)), made)
    }

    #[tokio::test]
    async fn tokens_are_renewed_once_for_everyone() {
        let (elastic, made) = token(1200).await;
        assert!(elastic.get("x").await.is_ok());
        assert_eq!(made.load(Ordering::SeqCst), 1);
        // Expired, or refused early
        let Auth::Token(token) = &elastic.auth else { unreachable!() };
        token.tokens.lock().await.renew_at = Instant::now();
        let copies: Vec<Elastic> = (0..20).map(|_| elastic.share()).collect();
        let replies = futures::future::join_all(copies.iter().map(|elastic| elastic.get("x"))).await;
        assert!(replies.iter().all(Result::is_ok));
        assert_eq!(made.load(Ordering::SeqCst), 2);
        token.tokens.lock().await.access = "stale".into();
        assert!(elastic.get("x").await.is_ok());
        assert_eq!(made.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn tokens_are_renewed_while_every_slot_is_taken() {
        let (elastic, made) = token(1200).await;
        // One slot, and each request keeps it while its token is renewed
        let elastic = Elastic { queue: crate::queue::Queue::start(1, 1), ..elastic };
        let Auth::Token(token) = &elastic.auth else { unreachable!() };
        token.tokens.lock().await.renew_at = Instant::now();
        let searches: Vec<Elastic> = (0..10).map(|_| elastic.share()).collect();
        let replies = futures::future::join_all(searches.iter().map(|elastic| elastic.get("x")));
        let replies = tokio::time::timeout(Duration::from_secs(10), replies).await.expect("a deadlock");
        assert!(replies.iter().all(Result::is_ok));
        assert_eq!(made.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_stopped_search_does_not_lose_the_new_tokens() {
        let (elastic, made) = token(1200).await;
        let Auth::Token(token) = &elastic.auth else { unreachable!() };
        token.tokens.lock().await.renew_at = Instant::now();
        let mut header = token.clone().header(None);
        assert!(futures::poll!(&mut header).is_pending());
        drop(header);
        assert!(elastic.get("x").await.is_ok());
        assert_eq!(made.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_ended_sign_in_is_refused() {
        let (elastic, _) = token(1200).await;
        let Auth::Token(token) = &elastic.auth else { unreachable!() };
        *token.tokens.lock().await = Tokens { access: "gone".into(), refresh: "used".into(), renew_at: Instant::now() };
        let error = elastic.get("x").await.unwrap_err();
        assert_eq!(error.downcast_ref::<HttpError>().unwrap().status, 401);
        // The search is told to stop
        tokio::time::timeout(Duration::from_secs(1), elastic.refused.notified()).await.unwrap();
    }

    #[test]
    fn realms_are_read() {
        let realm = parse_realm("oidc:entra=Company account").unwrap();
        assert_eq!((realm.kind, realm.name.as_str(), realm.label.as_str()), (Kind::Oidc, "entra", "Company account"));
        assert_eq!(parse_realm("saml:okta").unwrap().label, "okta");
        for bad in ["okta", "ldap:x", "saml:", "saml:a/b"] {
            assert!(parse_realm(bad).is_err(), "{bad}");
        }
    }
}
