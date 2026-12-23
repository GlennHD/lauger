//! Who is asking, and with which Elasticsearch access.
//!
//! Without sign-in, everyone on this computer uses the API key in .env. With
//! sign-in, analysts use their own Elasticsearch access, and Elasticsearch
//! decides what they can see. lauger keeps no user list. Credentials and
//! sessions are only ever held in memory, so a restart signs everyone out.

use crate::audit::{Action, Audit, Outcome, Who};
use crate::fields::fits;
use crate::keys::{self, Keys};
use crate::links::Links;
use crate::monitor;
use crate::profiles::{self, Around};
use crate::queue::{Member, Queue};
use crate::remote;
use crate::search::{original_name, source_name};
use crate::sharing::Sharing;
use crate::sso::{self, Auth, Kind, Realm};
use crate::time::Time;
use crate::{Elastic, HttpError};
use anyhow::{Context, Result, ensure};
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Request, State as Shared};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{AppendHeaders, IntoResponse, Redirect, Response};
use axum::{Extension, Form, Json};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use ipnet::IpNet;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// A session ends this long after signing in, or after its last request
const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const SESSION_IDLE: Duration = Duration::from_secs(60 * 60);
/// The page sends this header with what it asks by itself, on every page. Such a request
/// does not keep a session open, or one that nobody uses would never end.
pub const BY_ITSELF: &str = "x-lauger-by-itself";
/// How often to ask Elasticsearch whether a session's access still works
const RECHECK: Duration = Duration::from_secs(5 * 60);
/// Failed sign-ins allowed in this window. The limit per user name is low, so
/// that guessing here doesn't lock accounts in a company directory.
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const FAILURES_PER_USER: usize = 4;
const FAILURES_PER_ADDRESS: usize = 20;
/// Single sign-ons that an address may begin without finishing in that window
const UNFINISHED_PER_ADDRESS: usize = 100;
/// How long an analyst may take at the identity provider
const SSO_LIFETIME: Duration = Duration::from_secs(10 * 60);
const SSO_COOKIE: &str = "__Host-lauger-sso";
/// How long Elasticsearch may take to check a sign-in
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// How long to remember what data an analyst can read
const READABLE_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// Where and how to listen
pub struct Web {
    pub listen: SocketAddr,
    pub sign_in: bool,
    /// Certificate and private key files
    pub tls: Option<(PathBuf, PathBuf)>,
    pub proxy: Option<Proxy>,
    /// The role in Elasticsearch that makes someone an admin of lauger
    pub admin_role: Option<String>,
}

/// A load balancer or reverse proxy that analysts connect through, using HTTPS
pub struct Proxy {
    /// The address analysts open, such as https://lauger.example.com
    origin: String,
    host: String,
    /// Where the proxy's connections come from. Others are refused, because
    /// they could make up the headers that a proxy sets.
    trusted: Vec<IpNet>,
}

impl Proxy {
    pub fn new(url: &str, trusted: Vec<IpNet>) -> Result<Self> {
        let url = Url::parse(url).context("--public-url is not a valid address")?;
        let origin = url.origin().ascii_serialization();
        ensure!(url.scheme() == "https" && url.path() == "/", "--public-url must look like https://lauger.example.com");
        let host = origin.trim_start_matches("https://").to_string();
        Ok(Self { origin, host, trusted })
    }

    fn trusts(&self, address: IpAddr) -> bool {
        self.trusted.iter().any(|network| network.contains(&address.to_canonical()))
    }

    /// Each proxy adds the address it was called from at the end, and anything
    /// before the last trusted one could be made up.
    fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let lists = headers.get_all("x-forwarded-for").into_iter().filter_map(|value| value.to_str().ok());
        let hops: Vec<&str> = lists.flat_map(|list| list.split(',')).map(str::trim).collect();
        let mut client = peer;
        for hop in hops.into_iter().rev() {
            if !self.trusts(client) {
                break;
            }
            let address = hop.parse().or_else(|_| hop.parse::<SocketAddr>().map(|address| address.ip()));
            let Ok(address) = address else { break };
            client = address;
        }
        client
    }
}

/// Read an address or a network, such as 10.0.0.0/16.
pub fn parse_network(text: &str) -> Result<IpNet, String> {
    let address = text.parse::<IpAddr>().map(IpNet::from);
    address.or_else(|_| text.parse()).map_err(|_| "use an address or a network such as 10.0.0.0/16".into())
}

impl Web {
    /// Refuse settings that would expose data or passwords to the network.
    pub fn check(&self, elastic_url: &str) -> Result<()> {
        ensure!(
            self.listen.ip().is_loopback() || (self.sign_in && (self.tls.is_some() || self.proxy.is_some())),
            "listening beyond this computer needs --sign-in, and HTTPS: either --tls-cert and --tls-key, or --public-url and --proxy"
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

pub fn is_this_computer(host: &str) -> bool {
    ["127.0.0.1", "localhost", "[::1]"].contains(&host)
}

/// The data that a search touched, by `search::source_name`. Who may see its results
/// depends on this.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub names: BTreeSet<String>,
    /// Those that Elasticsearch did not call readable when the owner searched them. It
    /// only goes by names, so that includes data they read through an alias. It can't
    /// say either whether they lost access to these.
    pub unconfirmed: BTreeSet<String>,
}

impl Data {
    /// From the report of a search
    pub fn of(report: &Value) -> Self {
        let names = |field: &str| {
            let names = report[field].as_array().into_iter().flatten();
            names.filter_map(|name| name.as_str().map(String::from)).collect()
        };
        Self { names: names("sources"), unconfirmed: names("unconfirmed_sources") }
    }
}

/// What someone can read of a data stream or index
#[derive(Debug, Clone, Copy, PartialEq)]
enum Reads {
    Everything,
    /// A role hides some documents or fields, here or elsewhere
    Part,
    Nothing,
}

/// Ask Elasticsearch which of these the user can read. Those it says nothing about are left out.
///
/// That includes all data on other clusters: roles here can say yes when the other cluster
/// says no, and nothing tells which fields it hides. So only the owner of a search can see it.
async fn readable(elastic: &Elastic, names: &BTreeSet<String>) -> Result<BTreeMap<String, bool>> {
    let names: BTreeSet<&String> = names.iter().filter(|name| !remote::is_remote(name)).collect();
    if names.is_empty() {
        return Ok(BTreeMap::new());
    }
    let question = json!({ "index": [{ "names": names, "privileges": ["read"] }] });
    let ask = elastic.post_once("_security/user/_has_privileges", &question);
    let reply = tokio::time::timeout(CHECK_TIMEOUT, ask).await??;
    Ok(names.iter().filter_map(|&name| Some((name.clone(), reply["index"][name]["read"].as_bool()?))).collect())
}

/// Those of the names that Elasticsearch doesn't call readable, for `Data`
pub async fn unconfirmed(elastic: &Elastic, mut names: BTreeSet<String>) -> BTreeSet<String> {
    if !names.is_empty()
        && let Ok(readable) = readable(elastic, &names).await
    {
        names.retain(|name| readable.get(name) != Some(&true));
    }
    names
}

/// Those of these indices in which a role hides events or fields from whoever searches,
/// by original name. `remote::hidden` is for data on other clusters. Elasticsearch leaves those events out without saying so.
pub async fn limited<'a>(
    elastic: &Elastic,
    target: &str,
    indices: impl Iterator<Item = &'a str>,
) -> Result<BTreeSet<String>> {
    let Some(target) = &remote::parts(target).1 else { return Ok(BTreeSet::new()) };
    let (roles, hides_events) = match elastic.get("_security/user/_privileges").await {
        Ok(reply) => (list(&reply["indices"]), false),
        // An API key with roles of its own can't ask that, but can look itself up.
        // Its owner's roles limit it too, and only the second request notices those.
        Err(error) if error.is::<HttpError>() => (key_roles(elastic).await?, hides_events(elastic, target).await?),
        Err(error) => return Err(error),
    };
    let is_hidden = |index: &&str| hides_events || is_limited(&roles, target, index);
    Ok(indices.filter(is_hidden).map(|index| original_name(index).into()).collect())
}

/// The index access that this API key was given, if any
async fn key_roles(elastic: &Elastic) -> Result<Vec<Value>> {
    let ask = async {
        let user = elastic.get("_security/_authenticate").await?;
        let Some(id) = user["api_key"]["id"].as_str() else { return Ok(Value::Null) };
        elastic.get(&format!("_security/api_key?owner=true&id={id}")).await
    };
    let key = match ask.await {
        Err(error) if error.is::<HttpError>() => Value::Null, // refused, or a cluster without security
        reply => reply?,
    };
    let roles = key["api_keys"][0]["role_descriptors"].as_object().into_iter().flat_map(|roles| roles.values());
    Ok(roles.flat_map(|role| list(&role["indices"])).collect())
}

/// Does a role hide events in any of the target? Elasticsearch refuses to explain a
/// query then, whoever asks.
async fn hides_events(elastic: &Elastic, target: &str) -> Result<bool> {
    let ask = elastic.get(&format!("{target}/_validate/query?rewrite=true&ignore_unavailable=true")).await;
    match ask {
        Ok(_) => Ok(false),
        Err(error) if error.to_string().contains("document level security") => Ok(true),
        Err(error) => Err(error.context("could not check whether a role hides events")),
    }
}

/// Elasticsearch writes one value without a list in some replies.
fn list(value: &Value) -> Vec<Value> {
    match value {
        Value::Null => Vec::new(),
        Value::Array(list) => list.clone(),
        one => vec![one.clone()],
    }
}

fn is_limited(roles: &[Value], target: &str, index: &str) -> bool {
    let hides = |role: &Value| {
        let shows_all =
            |fields: &Value| list(&fields["grant"]).contains(&json!("*")) && list(&fields["except"]).is_empty();
        let fields = list(&role["field_security"]);
        !list(&role["query"]).is_empty() || !(fields.is_empty() || fields.iter().any(shows_all))
    };
    let names = [index.to_string(), original_name(index).to_string(), source_name(index)];
    let is_for = |role: &Value, names: &[String]| {
        let hides = hides(role);
        list(&role["names"]).iter().filter_map(Value::as_str).any(|pattern| {
            // Patterns that lauger can't read only count if they hide something
            let is_simple = !pattern.starts_with('/') && !pattern.contains('?');
            if is_simple { names.iter().any(|name| fits(pattern, name)) } else { hides }
        })
    };
    let known: Vec<&Value> = roles.iter().filter(|role| is_for(role, &names)).collect();
    if !known.is_empty() {
        return known.into_iter().all(hides); // one role that shows everything is enough
    }
    // The access may be to an alias that the search asked for
    let asked: Vec<String> = target.split(',').map(String::from).collect();
    roles.iter().any(|role| hides(role) && is_for(role, &asked))
}

/// The person making a request
pub struct Analyst {
    /// Shown on the page. None without sign-in.
    pub name: Option<String>,
    /// Who their searches belong to. None without sign-in.
    pub owner: Option<String>,
    /// The user name in Elasticsearch, also behind an API key. Limits for each analyst count
    /// by it, or everyone could get around them with more keys. Empty without sign-in.
    pub user: String,
    /// Checked again with the session
    admin: AtomicBool,
    links: Arc<Links>,
    pub sharing: Arc<Sharing>,
    /// Searches with their access
    pub elastic: Elastic,
    /// The same access, without waiting for running searches
    checks: Elastic,
    /// What they can read, and when that was checked
    readable: Mutex<HashMap<String, (Instant, Reads)>>,
}

impl Analyst {
    pub fn new(name: Option<String>, owner: Option<String>, admin: bool, mut elastic: Elastic) -> Self {
        let checks = unlimited(&elastic);
        let user = owner.as_deref().and_then(|owner| owner.split_once('/')).map_or("", |(_, user)| user).to_string();
        elastic.queue = elastic.queue.join_as(&user);
        let (links, sharing, readable) = Default::default();
        Self { name, owner, user, admin: admin.into(), links, sharing, elastic, checks, readable }
    }

    fn with_user(mut self, user: String) -> Self {
        self.elastic.queue = self.elastic.queue.join_as(&user);
        self.user = user;
        self
    }

    fn with_links(mut self, links: &Arc<Links>) -> Self {
        self.links = links.clone();
        self
    }

    fn with_sharing(mut self, sharing: &Arc<Sharing>) -> Self {
        self.sharing = sharing.clone();
        self
    }

    /// Is this theirs, under this name or an old one? This gives no access to results:
    /// see `trusts`.
    pub fn owns(&self, owner: &Option<String>) -> bool {
        owner.as_deref().map(|owner| self.links.now(owner)) == self.owner
    }

    /// All the owners that are theirs
    pub fn names(&self) -> Vec<Option<String>> {
        let old = self.links.old_names().into_iter().map(Some);
        old.chain([self.owner.clone()]).filter(|owner| self.owns(owner)).collect()
    }

    /// Are this owner's results theirs? Not after the name was linked to another.
    pub fn trusts(&self, owner: &Option<String>) -> bool {
        *owner == self.owner && owner.as_ref().is_none_or(|owner| !self.links.is_linked(owner))
    }

    /// Admins can do more with searches, but can't read more data.
    pub fn is_admin(&self) -> bool {
        self.admin.load(Ordering::Relaxed)
    }

    fn who(&self, address: IpAddr) -> Who {
        Who { name: self.name.clone(), owner: self.owner.clone(), address: Some(address) }
    }

    /// Must `learn` run before `can_read`? Not without sign-in, where everything that was
    /// searched without it belongs to whoever has the API key.
    pub fn needs_check(&self, owner: &Option<String>) -> bool {
        self.owner.is_some() || !self.trusts(owner)
    }

    /// Can they see the results of a search of this data, made by this owner? Others must
    /// be able to read all of it. The owner has seen the results already, but not
    /// after losing access to any of it. Only `learn` finds out.
    pub fn can_read(&self, owner: &Option<String>, data: &Data) -> bool {
        let known = lock(&self.readable);
        let reads = |name: &String| known.get(name).map(|(_, reads)| *reads);
        if !self.trusts(owner) {
            // Nobody can find out what they read on another cluster, so there the admins decide
            let shared = self.sharing.rules().clusters;
            let can = |name: &String| reads(name) == Some(Reads::Everything) || (shared && remote::is_remote(name));
            return !data.names.is_empty() && data.names.iter().all(can);
        }
        !self.needs_check(owner)
            || !data.names.difference(&data.unconfirmed).any(|name| reads(name) == Some(Reads::Nothing))
    }

    /// Ask Elasticsearch which of these data streams and indices they can read.
    /// What it doesn't answer stays unknown, and is asked again the next time.
    pub async fn learn(&self, sources: BTreeSet<String>) {
        let new: BTreeSet<String> = {
            let mut readable = lock(&self.readable);
            readable.retain(|_, (checked, _)| checked.elapsed() < READABLE_LIFETIME);
            sources.into_iter().filter(|name| !readable.contains_key(name)).collect()
        };
        if new.is_empty() {
            return;
        }
        let Ok(answer) = readable(&self.checks, &new).await else {
            return;
        };
        let ask = async {
            // A role can also hide some documents or fields. The first answer
            // doesn't say so, and saved results can't be filtered afterwards.
            let roles = self.checks.get_once("_security/user/_privileges").await?;
            let roles = roles["indices"].as_array().context("no index privileges in the reply")?.clone();
            let set = |value: &Value| !value.is_null() && value.as_array().is_none_or(|list| !list.is_empty());
            let sees_all = !roles.iter().any(|role| set(&role["query"]) || set(&role["field_security"]));
            Ok::<_, anyhow::Error>(if sees_all { Reads::Everything } else { Reads::Part })
        };
        let most = tokio::time::timeout(CHECK_TIMEOUT, ask).await.ok().and_then(Result::ok);
        let now = Instant::now();
        let answers = answer.into_iter().filter_map(|(name, can)| {
            let reads = if can { most? } else { Reads::Nothing };
            Some((name, (now, reads)))
        });
        lock(&self.readable).extend(answers);
    }
}

/// Who is making this request, and from where
#[derive(Clone)]
pub struct Caller {
    analyst: Arc<Analyst>,
    pub who: Who,
}

impl std::ops::Deref for Caller {
    type Target = Analyst;

    fn deref(&self) -> &Analyst {
        &self.analyst
    }
}

/// The same access, but not waiting in line with searches
pub fn unlimited(elastic: &Elastic) -> Elastic {
    Elastic { queue: Queue::start(8, 8), ..elastic.share() }
}

pub enum Access {
    Local(Arc<Analyst>),
    SignIn(Box<SignIn>),
}

pub struct SignIn {
    /// Has no credentials of its own
    elastic: Elastic,
    /// For checking sign-ins, which must not wait for running searches
    checks: Elastic,
    /// Analysts reach this server over HTTPS, directly or through a proxy
    https: bool,
    proxy: Option<Proxy>,
    sso: Option<Sso>,
    admin_role: Option<String>,
    links: Arc<Links>,
    sharing: Arc<Sharing>,
    /// By the secret in the analyst's cookie
    sessions: Mutex<HashMap<String, Session>>,
    /// Sent with requests, instead of a cookie
    keys: Keys,
    /// Recent sign-ins that failed or have not ended, by user name and by address
    failures: Mutex<HashMap<String, Vec<Attempt>>>,
}

struct Attempt {
    began: Instant,
    /// Elasticsearch did not accept it
    refused: bool,
}

pub struct Sso {
    realms: Vec<Realm>,
    /// lauger's own account, which can only pass sign-ins on
    service: Arc<Elastic>,
    /// Analysts who are at the identity provider, by the secret in their cookie
    begun: Mutex<HashMap<String, (Instant, Realm, sso::Request)>>,
}

struct Session {
    analyst: Arc<Analyst>,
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
        Self::Local(Arc::new(Analyst::new(None, None, false, elastic)))
    }

    /// `https` is about this server itself. `sso` comes with the credentials of
    /// lauger's own account.
    pub fn sign_in(
        elastic: Elastic,
        https: bool,
        proxy: Option<Proxy>,
        sso: Option<(Vec<Realm>, Credentials)>,
    ) -> Result<Self> {
        let elastic = elastic.with_auth(String::new());
        let checks = unlimited(&elastic);
        let sso = match sso {
            Some((realms, account)) => {
                let service = elastic.with_auth(account.header().map_err(anyhow::Error::msg)?);
                // Requests hold their place in line while their token is renewed,
                // so renewing must never wait in the same line
                let service = Arc::new(unlimited(&service));
                Some(Sso { realms, service, begun: Mutex::default() })
            }
            None => None,
        };
        let (sessions, keys, failures) = Default::default();
        let https = https || proxy.is_some();
        Ok(Self::SignIn(Box::new(SignIn {
            elastic,
            checks,
            https,
            proxy,
            sso,
            admin_role: None,
            links: Arc::default(),
            sharing: Arc::default(),
            sessions,
            keys,
            failures,
        })))
    }

    /// Make users with this Elasticsearch role admins.
    pub fn with_admins(mut self, role: Option<String>) -> Self {
        if let Self::SignIn(sign_in) = &mut self {
            sign_in.admin_role = role;
        }
        self
    }

    /// User names that changed, for the server to fill in
    pub fn links(&self) -> Arc<Links> {
        match self {
            Self::SignIn(sign_in) => sign_in.links.clone(),
            Self::Local(_) => Arc::default(), // nobody has a name
        }
    }

    /// What admins decided about the work of others, for the server to fill in
    pub fn sharing(&self) -> Arc<Sharing> {
        match self {
            Self::SignIn(sign_in) => sign_in.sharing.clone(),
            Self::Local(_) => Arc::default(),
        }
    }

    /// The queue that all searches share, if there are admins to set its limits
    pub fn admin_queue(&self) -> Option<Member> {
        match self {
            Self::SignIn(sign_in) if sign_in.admin_role.is_some() => Some(sign_in.elastic.queue.join()),
            _ => None,
        }
    }

    /// Who is making this request. None if nobody is signed in. An API key goes before a
    /// session, and one that can't be used is an error, never someone else's access.
    async fn caller(&self, headers: &HeaderMap, peer: SocketAddr, audit: &Audit) -> Result<Option<Caller>, Response> {
        let client = self.client(peer, headers);
        let analyst = match (self, keys::sent(headers)) {
            (Self::Local(analyst), None) => Some(analyst.clone()),
            (Self::Local(_), Some(_)) => {
                let why =
                    "this server runs without sign-in and has a key of its own: leave out the Authorization header";
                return Err(error(StatusCode::BAD_REQUEST, why));
            }
            (Self::SignIn(sign_in), None) => sign_in.analyst(headers).await,
            (Self::SignIn(sign_in), Some(key)) => Some(sign_in.key_analyst(key, client, audit).await?),
        };
        if analyst.is_some() && !headers.contains_key(BY_ITSELF) {
            monitor::used();
        }
        Ok(analyst.map(|analyst| Caller { who: analyst.who(client), analyst }))
    }

    fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        match self {
            Self::Local(_) => peer.ip(),
            Self::SignIn(sign_in) => sign_in.client(peer, headers),
        }
    }

    fn https(&self) -> bool {
        matches!(self, Self::SignIn(sign_in) if sign_in.https)
    }

    fn proxy(&self) -> Option<&Proxy> {
        match self {
            Self::Local(_) => None,
            Self::SignIn(sign_in) => sign_in.proxy.as_ref(),
        }
    }
}

/// Who some credentials belong to
#[derive(Debug, PartialEq)]
struct Identity {
    name: String,
    owner: String,
    /// The user name alone, also for an API key
    user: String,
    admin: bool,
}

impl SignIn {
    /// The analyst whose session this is, if it is still good.
    async fn analyst(&self, headers: &HeaderMap) -> Option<Arc<Analyst>> {
        let token = cookie(headers, self.cookie_name())?;
        let (analyst, check) = {
            let mut sessions = lock(&self.sessions);
            let session = sessions.get_mut(token)?;
            if session.is_over() {
                sessions.remove(token);
                return None;
            }
            if !headers.contains_key(BY_ITSELF) {
                session.used = Instant::now();
            }
            let check = session.checked.elapsed() > RECHECK;
            if check {
                session.checked = Instant::now();
            }
            (session.analyst.clone(), check)
        };
        if check {
            // Saved results don't come from Elasticsearch, so without this a
            // disabled account could go on reading them
            let same = match self.identify(&analyst.elastic.auth).await {
                Ok(identity) => {
                    analyst.admin.store(identity.admin, Ordering::Relaxed);
                    Some(&identity.owner) == analyst.owner.as_ref()
                }
                Err(error) => !is_refusal(&error), // it may only be unreachable
            };
            if !same {
                lock(&self.sessions).remove(token);
                return None;
            }
        }
        Some(analyst)
    }

    /// Who an API key that came with a request stands for.
    async fn key_analyst(&self, key: &str, client: IpAddr, audit: &Audit) -> Result<Arc<Analyst>, Response> {
        let header = Credentials::ApiKey { api_key: key.into() }.header();
        let header = header.map_err(|text| error(StatusCode::UNAUTHORIZED, text))?;
        let ask = async || {
            // Not counted with sign-ins, or a script with an old key could lock out the
            // people who share its address
            let limit = [(format!("keys from {}", address_key(client)), FAILURES_PER_ADDRESS)];
            self.begin_in_turn(&limit).await.map_err(too_many)?;
            let auth = Auth::Fixed(header.clone());
            let identity = match self.identify_as(&auth, true).await {
                Ok(identity) => identity,
                Err(problem) if is_refusal(&problem) => {
                    self.refuse(&limit);
                    println!("API key from {client} refused: {problem:#}");
                    return Ok(None);
                }
                // Saved results don't come from Elasticsearch, so a key that can't be
                // checked is not used
                Err(problem) => {
                    self.forgive(&limit);
                    eprintln!("Could not check an API key from {client}: {problem:#}");
                    let why = "Elasticsearch could not check the API key. The server's output says why.";
                    return Err(error(StatusCode::BAD_GATEWAY, why));
                }
            };
            self.forgive(&limit);
            Ok(Some(Arc::new(self.new_analyst(identity, auth))))
        };
        let Some(analyst) = self.keys.find(&header, ask).await? else {
            let who = Who { address: Some(client), ..Default::default() };
            audit.try_write(&who, Action::UseKey, Outcome::Failure, json!({}));
            return Err(error(StatusCode::UNAUTHORIZED, "Elasticsearch did not accept this API key"));
        };
        // Once an hour for each address
        audit.write(&analyst.who(client), Action::UseKey, Outcome::Success, json!({})).map_err(|problem| {
            eprintln!("Could not write to the audit log: {problem}");
            error(StatusCode::INTERNAL_SERVER_ERROR, "could not write the audit log, so API keys can't be used")
        })?;
        Ok(analyst)
    }

    fn new_analyst(&self, identity: Identity, auth: Auth) -> Analyst {
        let Identity { name, owner, user, admin } = identity;
        let analyst = Analyst::new(Some(name), Some(owner), admin, self.elastic.with_auth(auth));
        analyst.with_user(user).with_links(&self.links).with_sharing(&self.sharing)
    }

    /// Ask Elasticsearch who these credentials belong to.
    async fn identify(&self, auth: &Auth) -> Result<Identity> {
        self.identify_as(auth, false).await
    }

    /// The same. With `apart`, an API key is never the same as its user: it keeps the
    /// privileges that they had when it was made, so they may see more by now.
    async fn identify_as(&self, auth: &Auth, apart: bool) -> Result<Identity> {
        let elastic = self.checks.with_auth(auth.clone());
        let ask =
            async {
                let user = elastic.get_once("_security/_authenticate").await?;
                let username = user["username"].as_str().context("Elasticsearch did not say who this is")?;
                // Anyone in a company directory may be able to sign in, but every analyst
                // sees the IOCs of every search. API keys never list roles.
                if user["authentication_type"] != "api_key" && user["roles"].as_array().is_some_and(Vec::is_empty) {
                    return Err(
                        HttpError { status: 403, kind: String::new(), reason: "this user has no role".into() }.into()
                    );
                }
                let has_role =
                    |role: &String| user["roles"].as_array().is_some_and(|roles| roles.iter().any(|name| name == role));
                let admin = user["authentication_type"] != "api_key" && self.admin_role.as_ref().is_some_and(has_role);
                match user["authentication_type"].as_str() {
                    // Only tokens that lauger was given itself
                    Some(kind) if kind == "realm" || (kind == "token" && auth.can_renew()) => {
                        let realm = user["authentication_realm"]["name"].as_str().context("no realm in the reply")?;
                        Ok(Identity {
                            name: username.into(),
                            owner: format!("{realm}/{username}"),
                            user: username.into(),
                            admin,
                        })
                    }
                    Some("api_key") => {
                        let id = user["api_key"]["id"].as_str().context("no API key id in the reply")?;
                        let key = if apart {
                            Value::Null
                        } else {
                            match elastic.get_once(&format!("_security/api_key?id={id}&owner=true")).await {
                                Ok(reply) => reply["api_keys"][0].clone(),
                                // Not allowed to look itself up
                                Err(error) if error.is::<HttpError>() => Value::Null,
                                Err(error) => return Err(error),
                            }
                        };
                        // A key without limits of its own stands for its user. One
                        // with limits must not show searches that saw more than it can.
                        let unlimited = key["role_descriptors"].as_object().is_some_and(|roles| roles.is_empty());
                        if let (true, Some(realm)) = (unlimited, key["realm"].as_str()) {
                            return Ok(Identity {
                                name: username.into(),
                                owner: format!("{realm}/{username}"),
                                user: username.into(),
                                admin,
                            });
                        }
                        let label = user["api_key"]["name"].as_str().unwrap_or(id);
                        Ok(Identity {
                            name: format!("{username} (API key {label})"),
                            owner: format!("_es_api_key/{id}"),
                            user: username.into(),
                            admin,
                        })
                    }
                    _ => Err(HttpError { status: 401, kind: String::new(), reason: "not a user or an API key".into() }
                        .into()),
                }
            };
        tokio::time::timeout(CHECK_TIMEOUT, ask).await.context("Elasticsearch took too long to answer")?
    }

    /// Count a sign-in as failed until it works, so that many at once can't get
    /// past the limit. If there were too many, returns how long to wait.
    fn begin_attempt(&self, keys: &[(String, usize)]) -> Result<(), Duration> {
        let mut failures = lock(&self.failures);
        failures.retain(|_, attempts| {
            attempts.retain(|attempt| attempt.began.elapsed() < FAILURE_WINDOW);
            !attempts.is_empty()
        });
        for (key, most) in keys {
            if let Some(attempts) = failures.get(key).filter(|attempts| attempts.len() >= *most) {
                return Err(FAILURE_WINDOW.saturating_sub(attempts[attempts.len() - most].began.elapsed()));
            }
        }
        for (key, _) in keys {
            failures.entry(key.clone()).or_default().push(Attempt { began: Instant::now(), refused: false });
        }
        Ok(())
    }

    /// Like `begin_attempt`, but if the limit is only reached with sign-ins that have not
    /// ended, wait for those. Otherwise a team that signs in at once from behind one
    /// address, as after a restart, would be told about failed sign-ins it never had.
    async fn begin_in_turn(&self, keys: &[(String, usize)]) -> Result<(), Duration> {
        let start = Instant::now();
        let refused = |(key, most): &(String, usize)| {
            let failures = lock(&self.failures);
            failures.get(key).is_some_and(|all| all.iter().filter(|attempt| attempt.refused).count() >= *most)
        };
        loop {
            let begun = self.begin_attempt(keys);
            if begun.is_ok() || keys.iter().any(refused) || start.elapsed() > CHECK_TIMEOUT {
                return begun;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Elasticsearch did not accept what `begin_attempt` counted, so it stays.
    fn refuse(&self, keys: &[(String, usize)]) {
        let mut failures = lock(&self.failures);
        for (key, _) in keys {
            let open = failures.get_mut(key).and_then(|all| all.iter_mut().find(|attempt| !attempt.refused));
            if let Some(attempt) = open {
                attempt.refused = true;
            }
        }
    }

    /// Take back what `begin_attempt` counted.
    fn forgive(&self, keys: &[(String, usize)]) {
        let mut failures = lock(&self.failures);
        for (key, _) in keys {
            if let Some(attempts) = failures.get_mut(key)
                && let Some(open) = attempts.iter().rposition(|attempt| !attempt.refused)
            {
                attempts.remove(open);
            }
        }
    }

    fn cookie_name(&self) -> &'static str {
        // Browsers only accept the __Host- prefix over HTTPS, and then refuse to
        // let other hosts or plain HTTP set the cookie
        if self.https { "__Host-lauger" } else { "lauger" }
    }

    /// Start a session, in place of any earlier one. Returns its cookie.
    fn open_session(
        &self,
        headers: &HeaderMap,
        client: IpAddr,
        identity: Identity,
        auth: Auth,
        audit: &Audit,
        method: &str,
    ) -> Result<String> {
        let token = secret()?;
        let who = Who { name: Some(identity.name.clone()), owner: Some(identity.owner.clone()), address: Some(client) };
        audit
            .write(&who, Action::SignIn, Outcome::Success, json!({ "sign_in": method }))
            .context("could not write the audit log, so nobody can sign in")?;
        println!("{:?} signed in from {client}", identity.owner);
        let now = Instant::now();
        let analyst = self.new_analyst(identity, auth);
        let mut sessions = lock(&self.sessions);
        sessions.retain(|_, session| !session.is_over());
        if let Some(old) = cookie(headers, self.cookie_name()) {
            sessions.remove(old);
        }
        sessions.insert(token.clone(), Session { analyst: Arc::new(analyst), began: now, used: now, checked: now });
        Ok(self.cookie(&token, SESSION_LIFETIME.as_secs()))
    }

    fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        self.proxy.as_ref().map_or(peer.ip(), |proxy| proxy.client(peer.ip(), headers))
    }

    fn cookie(&self, token: &str, seconds: u64) -> String {
        let secure = if self.https { "; Secure" } else { "" };
        format!("{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}{secure}", self.cookie_name())
    }
}

/// A long random text that can't be guessed
fn secret() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok().context("no random numbers")?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn cookie<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    let cookies = headers.get_all(header::COOKIE).into_iter().filter_map(|value| value.to_str().ok());
    cookies
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find_map(|(name, value)| (name == wanted).then_some(value))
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
    fn method(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::ApiKey { .. } => "api_key",
        }
    }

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

fn address_key(address: IpAddr) -> String {
    match address.to_canonical() {
        // One computer can have any address in its /64 network
        IpAddr::V6(ip) => format!("{:x?}", &ip.segments()[..4]),
        ip => ip.to_string(),
    }
}

/// What failed sign-ins are counted by, and how many are allowed
fn limits(credentials: &Credentials, address: IpAddr) -> Vec<(String, usize)> {
    let mut limits = vec![(format!("address {}", address_key(address)), FAILURES_PER_ADDRESS)];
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
pub async fn session(
    Shared(access): Shared<Arc<Access>>,
    Extension(audit): Extension<Arc<Audit>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let analyst = access.caller(&headers, peer, &audit).await?;
    let user = analyst.as_ref().and_then(|analyst| analyst.name.as_deref());
    let id = analyst.as_ref().and_then(|analyst| analyst.owner.as_deref());
    let realms = match &*access {
        Access::SignIn(server) => server.sso.as_ref().map_or(&[][..], |sso| &sso.realms),
        Access::Local(_) => &[],
    };
    let realms: Vec<Value> = realms.iter().map(|realm| json!({ "name": realm.name, "label": realm.label })).collect();
    let admin = analyst.as_ref().is_some_and(|analyst| analyst.is_admin());
    // Not for whoever is not signed in
    let version = analyst.is_some().then_some(crate::VERSION);
    Ok(Json(json!({
        "sign_in": matches!(*access, Access::SignIn(_)), "user": user, "id": id, "admin": admin, "sso": realms, "version": version
    })))
}

fn too_many(wait: Duration) -> Response {
    let minutes = wait.as_secs().div_ceil(60).max(1);
    let mut reply =
        error(StatusCode::TOO_MANY_REQUESTS, format!("too many failed sign-ins; try again in {minutes} min"));
    reply.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait.as_secs().max(1)));
    reply
}

/// POST /api/sign-in
pub async fn sign_in(
    Shared(access): Shared<Arc<Access>>,
    Extension(audit): Extension<Arc<Audit>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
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
        Ok(auth) => Auth::Fixed(auth),
        Err(text) => return error(StatusCode::BAD_REQUEST, text),
    };
    let client = server.client(peer, &headers);
    let keys = limits(&credentials, client);
    if let Err(wait) = server.begin_in_turn(&keys).await {
        return too_many(wait);
    }
    let identity = match server.identify(&auth).await {
        Ok(identity) => identity,
        Err(problem) if is_refusal(&problem) => {
            server.refuse(&keys);
            println!("Sign-in from {client} refused: {problem:#}");
            // Without the user name, because people type passwords there by mistake
            let who = Who { address: Some(client), ..Default::default() };
            audit.try_write(&who, Action::SignIn, Outcome::Failure, json!({ "sign_in": credentials.method() }));
            return error(
                StatusCode::UNAUTHORIZED,
                "Elasticsearch did not accept that sign-in, or you have no role there",
            );
        }
        Err(problem) => {
            server.forgive(&keys);
            // The details can say where Elasticsearch is, and anyone can get here
            eprintln!("Could not check a sign-in from {client}: {problem:#}");
            return error(
                StatusCode::BAD_GATEWAY,
                "Elasticsearch could not check the sign-in. The server's output says why.",
            );
        }
    };
    server.forgive(&keys);
    for (key, _) in keys.iter().filter(|(key, _)| key.starts_with("user ")) {
        lock(&server.failures).remove(key);
    }

    let (user, id, admin) = (identity.name.clone(), identity.owner.clone(), identity.admin);
    match server.open_session(&headers, client, identity, auth, &audit, credentials.method()) {
        Ok(cookie) => (
            [(header::SET_COOKIE, cookie)],
            Json(json!({ "sign_in": true, "user": user, "id": id, "admin": admin, "version": crate::VERSION })),
        )
            .into_response(),
        Err(problem) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("{problem:#}")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmChoice {
    name: String,
}

/// POST /api/sso: where to send the browser to sign in
pub async fn begin_sso(
    Shared(access): Shared<Arc<Access>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<RealmChoice>, JsonRejection>,
) -> Response {
    let Access::SignIn(server) = &*access else {
        return error(StatusCode::CONFLICT, "this server runs without sign-in");
    };
    let (Some(sso), Ok(Json(choice))) = (&server.sso, body) else {
        return error(StatusCode::BAD_REQUEST, "single sign-on is not set up");
    };
    let Some(realm) = sso.realms.iter().find(|realm| realm.name == choice.name) else {
        return error(StatusCode::BAD_REQUEST, "no such realm");
    };
    let key = format!("sso {}", address_key(server.client(peer, &headers)));
    if let Err(wait) = server.begin_attempt(&[(key, UNFINISHED_PER_ADDRESS)]) {
        return too_many(wait);
    }
    let request = match tokio::time::timeout(CHECK_TIMEOUT, realm.prepare(&sso.service)).await {
        Ok(Ok(request)) => request,
        Ok(Err(problem)) => {
            eprintln!("Single sign-on with realm {} can't start: {problem:#}", realm.name);
            return error(
                StatusCode::BAD_GATEWAY,
                "Elasticsearch could not start the sign-in. The server's output says why.",
            );
        }
        Err(_) => return error(StatusCode::BAD_GATEWAY, "Elasticsearch took too long to answer"),
    };
    let Ok(token) = secret() else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "could not start the sign-in");
    };
    let reply = Json(json!({ "redirect": request.redirect }));
    {
        let mut begun = lock(&sso.begun);
        begun.retain(|_, (time, _, _)| time.elapsed() < SSO_LIFETIME);
        begun.insert(token.clone(), (Instant::now(), realm.clone(), request));
    }
    // SAML comes back as a form from another website, which browsers only send
    // cookies along with if they say SameSite=None
    let same_site = if realm.kind == Kind::Saml { "None" } else { "Lax" };
    let cookie = format!(
        "{SSO_COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite={same_site}; Max-Age={}",
        SSO_LIFETIME.as_secs()
    );
    ([(header::SET_COOKIE, cookie)], reply).into_response()
}

/// GET /sso/oidc: back from an OpenID Connect provider
pub async fn finish_oidc(
    Shared(access): Shared<Arc<Access>>,
    Extension(audit): Extension<Arc<Audit>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let origin = match access.proxy() {
        Some(proxy) => proxy.origin.clone(),
        None => format!("{}://{}", if access.https() { "https" } else { "http" }, host(&uri, &headers)),
    };
    let path = uri.path_and_query().map_or("", |path| path.as_str());
    finish_sso(&access, &audit, peer, &headers, Kind::Oidc, &format!("{origin}{path}")).await
}

#[derive(Deserialize)]
pub struct SamlForm {
    #[serde(rename = "SAMLResponse")]
    response: String,
}

/// POST /sso/saml: back from a SAML provider
pub async fn finish_saml(
    Shared(access): Shared<Arc<Access>>,
    Extension(audit): Extension<Arc<Audit>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SamlForm>,
) -> Response {
    finish_sso(&access, &audit, peer, &headers, Kind::Saml, &form.response).await
}

/// Always ends on the page, which explains what went wrong.
async fn finish_sso(
    access: &Access,
    audit: &Audit,
    peer: SocketAddr,
    headers: &HeaderMap,
    kind: Kind,
    answer: &str,
) -> Response {
    let Access::SignIn(server) = access else { return Redirect::to("/").into_response() };
    let Some(sso) = &server.sso else { return Redirect::to("/").into_response() };
    // Only the browser that began this sign-in can finish it, and only once.
    // Otherwise a link could sign an analyst in as someone else.
    let begun = cookie(headers, SSO_COOKIE).and_then(|token| lock(&sso.begun).remove(token));
    let begun = begun.filter(|(time, realm, _)| time.elapsed() < SSO_LIFETIME && realm.kind == kind);
    let Some((_, realm, request)) = begun else {
        return Redirect::to("/?sso=again").into_response();
    };
    let client = server.client(peer, headers);
    let sign_in = async {
        let token = realm.authenticate(sso.service.clone(), &request, answer).await?;
        let auth = Auth::Token(token);
        let identity = server.identify(&auth).await?;
        ensure!(identity.owner.starts_with(&format!("{}/", realm.name)), "the token is from another realm");
        server.open_session(headers, client, identity, auth, audit, "sso")
    };
    let end = format!("{SSO_COOKIE}=; Path=/; HttpOnly; Secure; Max-Age=0");
    match sign_in.await {
        Ok(cookie) => {
            server.forgive(&[(format!("sso {}", address_key(client)), UNFINISHED_PER_ADDRESS)]);
            (AppendHeaders([(header::SET_COOKIE, cookie), (header::SET_COOKIE, end)]), Redirect::to("/"))
                .into_response()
        }
        Err(problem) => {
            eprintln!("Single sign-on with realm {} from {client} failed: {problem:#}", realm.name);
            let who = Who { address: Some(client), ..Default::default() };
            audit.try_write(&who, Action::SignIn, Outcome::Failure, json!({ "sign_in": "sso", "realm": realm.name }));
            ([(header::SET_COOKIE, end)], Redirect::to("/?sso=failed")).into_response()
        }
    }
}

/// Someone who is signed in, maybe on several computers
#[derive(Debug, Serialize)]
pub struct SignedIn {
    pub id: String,
    pub name: Option<String>,
    sessions: usize,
    /// When the first of these sessions began
    since: String,
    /// When they last did something. What the page asks by itself doesn't count.
    used: String,
}

impl Access {
    /// Everyone with a session, by their id
    pub fn signed_in(&self) -> Vec<SignedIn> {
        let Access::SignIn(server) = self else { return Vec::new() };
        let mut people: BTreeMap<String, (Option<String>, usize, Duration, Duration)> = BTreeMap::new();
        for session in lock(&server.sessions).values().filter(|session| !session.is_over()) {
            let Some(owner) = &session.analyst.owner else { continue };
            let (began, used) = (session.began.elapsed(), session.used.elapsed());
            let person = people.entry(owner.clone()).or_insert((session.analyst.name.clone(), 0, began, used));
            *person = (person.0.take(), person.1 + 1, person.2.max(began), person.3.min(used));
        }
        let show = |(id, (name, sessions, began, used))| SignedIn {
            id,
            name,
            sessions,
            since: Time::ago(began).iso(),
            used: Time::ago(used).iso(),
        };
        people.into_iter().map(show).collect()
    }

    /// End every session of someone. Returns how many there were.
    pub fn end_sessions(&self, id: &str) -> usize {
        let Access::SignIn(server) = self else { return 0 };
        let is_theirs = |session: &Session| session.analyst.owner.as_deref() == Some(id);
        let ended: Vec<Session> =
            lock(&server.sessions).extract_if(|_, session| is_theirs(session)).map(|(_, session)| session).collect();
        let sessions = ended.len();
        ended.into_iter().for_each(end_token);
        sessions
    }
}

/// End the sign-in in Elasticsearch too, for single sign-on
fn end_token(session: Session) {
    let auth = session.analyst.elastic.auth.clone();
    drop(session); // it holds the token too
    if let Auth::Token(token) = auth {
        tokio::spawn(token.end());
    }
}

/// POST /api/sign-out. Running searches carry on.
pub async fn sign_out(
    Shared(access): Shared<Arc<Access>>,
    Extension(audit): Extension<Arc<Audit>>,
    Extension(around): Extension<Arc<Around>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let Access::SignIn(server) = &*access else {
        return error(StatusCode::CONFLICT, "this server runs without sign-in");
    };
    let session = cookie(&headers, server.cookie_name()).and_then(|token| lock(&server.sessions).remove(token));
    if let Some(session) = session {
        let analyst = &session.analyst;
        let who = analyst.who(server.client(peer, &headers));
        audit.try_write(&who, Action::SignOut, Outcome::Success, json!({}));
        analyst.owner.iter().for_each(|owner| around.leave(owner));
        end_token(session);
    }
    ([(header::SET_COOKIE, server.cookie("", 0))], Json(json!({ "sign_in": true, "user": null }))).into_response()
}

// Middleware

/// Let only signed-in analysts and API keys through, and tell the handler who it is.
pub async fn require(
    Shared(access): Shared<Arc<Access>>,
    Extension(audit): Extension<Arc<Audit>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    // An <img> can't say that the page asked for it by itself
    if request.uri().path().starts_with(profiles::PICTURES) {
        request.headers_mut().insert(BY_ITSELF, HeaderValue::from_static("1"));
    }
    let caller = match access.caller(request.headers(), peer, &audit).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return error(StatusCode::UNAUTHORIZED, "sign in first"),
        Err(refused) => return refused,
    };
    request.extensions_mut().insert(caller.analyst.clone());
    request.extensions_mut().insert(caller);
    next.run(request).await
}

/// Refuse requests that another website makes through the analyst's browser,
/// either directly (wrong Origin) or by pointing its own name at this computer
/// (wrong Host). With HTTPS the certificate already prevents the second.
pub async fn guard(Shared(access): Shared<Arc<Access>>, request: Request, next: Next) -> Response {
    if let Some(proxy) = access.proxy() {
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0.ip());
        let headers = request.headers();
        let https = headers.get("x-forwarded-proto").is_some_and(|scheme| scheme == "https");
        if !peer.is_some_and(|peer| proxy.trusts(peer)) || !https || host(request.uri(), headers) != proxy.host {
            return error(StatusCode::FORBIDDEN, format!("open {} instead", proxy.origin));
        }
    }
    // The identity provider's website sends this one. It has a check of its own.
    let from_elsewhere = request.method() == Method::POST && request.uri().path() == "/sso/saml";
    if !from_elsewhere && !is_same_site(request.method(), request.uri(), request.headers(), access.https()) {
        return error(StatusCode::FORBIDDEN, "requests from other websites are not allowed");
    }
    let mut reply = next.run(request).await;
    let headers = reply.headers_mut();
    // Searches and events must not stay in the browser's cache after signing out
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    reply
}

/// HTTP/2 has the host in the address instead of a header.
fn host<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> &'a str {
    let header = headers.get(header::HOST).and_then(|host| host.to_str().ok());
    header.or(uri.authority().map(|host| host.as_str())).unwrap_or_default()
}

fn is_same_site(method: &Method, uri: &Uri, headers: &HeaderMap, https: bool) -> bool {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let host = host(uri, headers);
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
        Web { listen: listen.parse().unwrap(), sign_in, tls, proxy: None, admin_role: None }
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
    fn proxies_are_trusted_only_where_they_are() {
        let network = |text| parse_network(text).unwrap();
        let proxy = || Proxy::new("https://lauger.example", vec![network("10.0.0.0/8"), network("192.0.2.9")]).unwrap();
        for bad in ["http://lauger.example", "https://lauger.example/x", "lauger.example"] {
            assert!(Proxy::new(bad, vec![]).is_err(), "{bad}");
        }
        let behind = Web { proxy: Some(proxy()), ..web("0.0.0.0:1", true, false) };
        assert!(behind.check("https://es.example").is_ok());
        assert!(Web { sign_in: false, ..behind }.check("https://es.example").is_err());

        let client = |peer: &str, forwarded: &str| {
            let headers = HeaderMap::from_iter([("x-forwarded-for".parse().unwrap(), forwarded.parse().unwrap())]);
            proxy().client(peer.parse().unwrap(), &headers).to_string()
        };
        assert_eq!(client("10.0.0.1", "203.0.113.5"), "203.0.113.5");
        assert_eq!(client("::ffff:10.0.0.1", "203.0.113.5:4711"), "203.0.113.5");
        assert_eq!(client("10.0.0.1", "1.1.1.1, 203.0.113.5, 192.0.2.9"), "203.0.113.5");
        assert_eq!(client("198.51.100.1", "203.0.113.5"), "198.51.100.1");
        assert_eq!(client("10.0.0.1", "nonsense"), "10.0.0.1");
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

    #[tokio::test]
    async fn what_the_page_asks_by_itself_keeps_no_session_open() {
        let elastic = crate::fake::fake(|_, _| (500, Value::Null)).await;
        let Access::SignIn(server) = Access::sign_in(elastic.share(), false, None, None).unwrap() else {
            panic!("no sign-in");
        };
        let analyst = Arc::new(Analyst::new(Some("bob".into()), Some("native1/bob".into()), false, elastic));
        let began = Instant::now();
        let session = Session { analyst, began, used: began, checked: began };
        lock(&server.sessions).insert("secret".into(), session);
        let used = || lock(&server.sessions)["secret"].used;
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("{}=secret", server.cookie_name()).parse().unwrap());
        tokio::time::sleep(Duration::from_millis(5)).await;
        headers.insert(BY_ITSELF, "1".parse().unwrap());
        assert!(server.analyst(&headers).await.is_some());
        assert_eq!(used(), began);
        headers.remove(BY_ITSELF);
        assert!(server.analyst(&headers).await.is_some());
        assert!(used() > began);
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
        let Access::SignIn(server) =
            Access::sign_in(crate::fake::fake(|_, _| (500, Value::Null)).await, false, None, None).unwrap()
        else {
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
    async fn a_team_can_sign_in_at_once_from_one_address() {
        let Access::SignIn(server) =
            Access::sign_in(crate::fake::fake(|_, _| (500, Value::Null)).await, false, None, None).unwrap()
        else {
            unreachable!()
        };
        let limit = [("address 192.0.2.1".to_string(), FAILURES_PER_ADDRESS)];
        // Only one of them has a wrong password
        let sign_in = async |n: usize| {
            let begun = server.begin_in_turn(&limit).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            if n == 0 {
                server.refuse(&limit)
            } else {
                server.forgive(&limit)
            }
            begun
        };
        let all = futures::future::join_all((0..3 * FAILURES_PER_ADDRESS).map(sign_in)).await;
        assert!(all.iter().all(Result::is_ok), "{all:?}");
        assert_eq!(lock(&server.failures)[&limit[0].0].len(), 1);

        // Guessing is still cut off, and at once
        for _ in 1..FAILURES_PER_ADDRESS {
            server.begin_in_turn(&limit).await.unwrap();
            server.refuse(&limit);
        }
        let start = Instant::now();
        assert!(server.begin_in_turn(&limit).await.unwrap_err() > 14 * MINUTE);
        assert!(start.elapsed() < CHECK_TIMEOUT);
    }

    #[tokio::test]
    async fn sessions_end_and_disabled_accounts_lose_them() {
        let status = Arc::new(Mutex::new(200));
        let answer = status.clone();
        let elastic = crate::fake::fake(move |_, _| {
            (
                *lock(&answer),
                json!({
                    "username": "bob", "authentication_type": "realm", "authentication_realm": { "name": "native1" }
                }),
            )
        })
        .await;
        let Access::SignIn(server) = Access::sign_in(elastic, false, None, None).unwrap() else { unreachable!() };
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("other=1; lauger=token"));
        // Ages in minutes since signing in, the last request and the last check
        let analyst = async |began: u32, used: u32, checked: u32| {
            let ago = |minutes: u32| Instant::now().checked_sub(minutes * MINUTE).expect("computer started recently");
            let analyst =
                Analyst::new(None, Some("native1/bob".into()), false, server.elastic.with_auth("x".to_string()));
            let session =
                Session { analyst: Arc::new(analyst), began: ago(began), used: ago(used), checked: ago(checked) };
            lock(&server.sessions).insert("token".into(), session);
            server.analyst(&headers).await.is_some()
        };
        assert!(analyst(0, 0, 0).await);
        assert!(analyst(10, 0, 6).await);
        assert!(!analyst(61, 61, 0).await);
        assert!(!analyst(12 * 60 + 1, 0, 0).await);
        *lock(&status) = 500;
        assert!(analyst(10, 0, 6).await, "Elasticsearch is only down");
        *lock(&status) = 401;
        assert!(analyst(10, 0, 4).await, "not checked yet");
        assert!(!analyst(10, 0, 6).await);
        assert!(lock(&server.sessions).is_empty());
    }

    #[tokio::test]
    async fn admins_have_the_role_until_it_is_taken_away() {
        let roles = Arc::new(Mutex::new(json!(["analyst", "admins"])));
        let answer = roles.clone();
        let elastic = crate::fake::fake(move |_, _| {
            (
                200,
                json!({
                    "username": "ann", "roles": *lock(&answer), "authentication_type": "realm",
                    "authentication_realm": { "name": "native1" }
                }),
            )
        })
        .await;
        let auth: Auth = "x".to_string().into();
        for (role, admin) in [(None, false), (Some("other"), false), (Some("Admins"), false), (Some("admins"), true)] {
            let access =
                Access::sign_in(elastic.share(), false, None, None).unwrap().with_admins(role.map(String::from));
            assert_eq!(access.admin_queue().is_some(), role.is_some());
            let Access::SignIn(server) = access else { unreachable!() };
            assert_eq!(server.identify(&auth).await.unwrap().admin, admin, "{role:?}");
        }

        // The session notices at its next check
        let access = Access::sign_in(elastic, false, None, None).unwrap().with_admins(Some("admins".into()));
        let Access::SignIn(server) = access else { unreachable!() };
        let identity = server.identify(&auth).await.unwrap();
        let dir = crate::store::TestDir::new("admins");
        let audit = Audit::open(dir.0.join("audit")).unwrap();
        let address = "192.0.2.1".parse().unwrap();
        let cookie = server.open_session(&HeaderMap::new(), address, identity, auth, &audit, "password").unwrap();
        let headers = HeaderMap::from_iter([(header::COOKIE, cookie.split(';').next().unwrap().parse().unwrap())]);
        assert!(server.analyst(&headers).await.unwrap().is_admin());
        *lock(&roles) = json!(["analyst"]);
        for session in lock(&server.sessions).values_mut() {
            session.checked = Instant::now().checked_sub(6 * MINUTE).expect("computer started recently");
        }
        assert!(!server.analyst(&headers).await.unwrap().is_admin());
    }

    #[tokio::test]
    async fn users_without_a_role_are_refused() {
        for (roles, allowed) in [(json!(["analyst"]), true), (json!([]), false)] {
            let elastic = crate::fake::fake(move |_, _| {
                (
                    200,
                    json!({
                        "username": "bob", "roles": roles, "authentication_type": "realm",
                        "authentication_realm": { "name": "native1" }
                    }),
                )
            })
            .await;
            let Access::SignIn(server) = Access::sign_in(elastic, false, None, None).unwrap() else { unreachable!() };
            let identity = server.identify(&"x".to_string().into()).await;
            assert_eq!(identity.is_ok(), allowed);
            assert!(identity.err().is_none_or(|error| is_refusal(&error)));
        }
    }

    #[tokio::test]
    async fn only_unfiltered_readers_can_read() {
        let role = Arc::new(Mutex::new(json!({ "names": ["logs"] })));
        let answer = role.clone();
        let elastic = crate::fake::fake(move |path, body| {
            let role = lock(&answer).clone();
            if path.ends_with("_has_privileges") {
                assert_eq!(body["index"][0]["privileges"], json!(["read"]));
                return (200, json!({ "index": { "logs": { "read": true }, "hr": { "read": false } } }));
            }
            (if role.is_null() { 400 } else { 200 }, json!({ "indices": [role] }))
        })
        .await;
        let set = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<BTreeSet<_>>();
        let can_read = async |names: &[&str]| {
            let analyst = Analyst::new(None, None, false, elastic.share());
            analyst.learn(set(names)).await;
            analyst.can_read(&Some("native1/bob".into()), &Data { names: set(names), ..Data::default() })
        };
        assert!(can_read(&["logs"]).await);
        assert!(!can_read(&["logs", "hr"]).await);
        assert!(!can_read(&[]).await);
        for limited in [json!({ "query": ["{}"] }), json!({ "field_security": [{ "grant": ["a"] }] }), Value::Null] {
            *lock(&role) = limited;
            assert!(!can_read(&["logs"]).await);
        }
    }

    #[tokio::test]
    async fn admins_can_share_matches_on_other_clusters() {
        let elastic = crate::fake::fake(|path, _| match path.ends_with("_has_privileges") {
            true => (200, json!({ "index": { "logs": { "read": true }, "hr": { "read": false } } })),
            false => (200, json!({ "indices": [{ "names": ["logs"] }] })),
        })
        .await;
        let dir = crate::store::TestDir::new("share-clusters");
        let store = crate::store::Store::open(&dir.0).unwrap();
        let sharing = Arc::new(Sharing::default());
        let analyst = Analyst::new(None, Some("native1/ann".into()), false, elastic).with_sharing(&sharing);
        let set = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<BTreeSet<_>>();
        analyst.learn(set(&["logs", "hr"])).await;
        let bob = Some("native1/bob".to_string());
        let can_read = |names: &[&str]| analyst.can_read(&bob, &Data { names: set(names), ..Data::default() });
        let share = |clusters: bool| {
            let rules = json!({ "rules": { "clusters": clusters, "lists": false, "timelines": true } });
            store.change_setting("sharing", &rules).unwrap();
            sharing.load(&store).unwrap();
        };
        assert!(can_read(&["logs"]) && !can_read(&["east:logs"]) && !can_read(&["logs", "east:logs"]));
        share(true);
        assert!(can_read(&["east:logs"]) && can_read(&["logs", "east:logs"]));
        assert!(!can_read(&["hr", "east:logs"]), "data on this cluster still needs its own access");
        assert!(!can_read(&[]));
        share(false);
        assert!(!can_read(&["east:logs"]), "it can be taken back");
    }

    #[tokio::test]
    async fn revoked_keys_stop_working_in_minutes() {
        let status = Arc::new(Mutex::new(200));
        let asked = Arc::new(Mutex::new(0));
        let (answer, count) = (status.clone(), asked.clone());
        let elastic = crate::fake::fake(move |path, _| {
            assert_eq!(path, "/_security/_authenticate");
            *lock(&count) += 1;
            let key = json!({ "id": "k1", "name": "nightly" });
            (*lock(&answer), json!({ "username": "bob", "authentication_type": "api_key", "api_key": key }))
        })
        .await;
        let Access::SignIn(server) = Access::sign_in(elastic, false, None, None).unwrap() else { unreachable!() };
        let dir = crate::store::TestDir::new("keys");
        let audit = Audit::open(dir.0.join("audit")).unwrap();
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        let try_from = async |key: &str, address: IpAddr| match server.key_analyst(key, address, &audit).await {
            Ok(analyst) => {
                assert_eq!((analyst.owner.as_deref(), analyst.user.as_str()), (Some("_es_api_key/k1"), "bob"));
                200
            }
            Err(reply) => reply.status().as_u16(),
        };
        let try_key = async |key: &str| try_from(key, address).await;
        assert_eq!((try_key("id:key").await, try_key("aWQ6a2V5").await), (200, 200));
        assert_eq!(*lock(&asked), 1, "both ways to write a key are the same one");
        *lock(&status) = 401;
        server.keys.age(4 * MINUTE);
        assert_eq!(try_key("id:key").await, 200);
        server.keys.age(MINUTE);
        assert_eq!((try_key("id:key").await, try_key("id:key").await), (401, 401));
        assert_eq!(*lock(&asked), 2);
        // One that can't be checked is not used either
        *lock(&status) = 200;
        server.keys.age(5 * MINUTE);
        assert_eq!(try_key("id:key").await, 200);
        *lock(&status) = 500;
        server.keys.age(5 * MINUTE);
        assert_eq!(try_key("id:key").await, 502);

        // Guessing is cut off, but not for a key that is known, or for signing in
        *lock(&status) = 200;
        assert_eq!(try_key("id:key").await, 200);
        *lock(&status) = 401;
        for n in 1..FAILURES_PER_ADDRESS {
            assert_eq!(try_key(&format!("wrong{n}")).await, 401);
        }
        assert_eq!((try_key("another").await, try_key("id:key").await), (429, 200));
        let password = Credentials::Password { username: "bob".into(), password: "x".into() };
        assert!(server.begin_attempt(&limits(&password, address)).is_ok());

        // Without the audit log, no key gets in
        std::fs::rename(dir.0.join("audit"), dir.0.join("aside")).unwrap();
        assert_eq!(try_from("id:key", "192.0.2.2".parse().unwrap()).await, 500);
    }

    #[tokio::test]
    async fn api_keys_with_limits_are_kept_apart_from_their_user() {
        let roles = Arc::new(Mutex::new(json!({})));
        let answer = roles.clone();
        let elastic = crate::fake::fake(move |path, _| {
            if path.contains("_authenticate") {
                let key = json!({ "id": "k1", "name": "laptop" });
                return (
                    200,
                    json!({
                        "username": "bob", "roles": ["admins"], "authentication_type": "api_key", "api_key": key
                    }),
                );
            }
            assert_eq!(path, "/_security/api_key?id=k1&owner=true");
            let roles = lock(&answer).clone();
            let status = if roles.is_null() { 403 } else { 200 };
            (status, json!({ "api_keys": [{ "realm": "native1", "role_descriptors": roles }] }))
        })
        .await;
        let access = Access::sign_in(elastic, false, None, None).unwrap().with_admins(Some("admins".into()));
        let Access::SignIn(server) = access else { unreachable!() };
        let bob = server.identify(&"x".to_string().into()).await.unwrap();
        assert_eq!((bob.owner.as_str(), bob.admin), ("native1/bob", false), "keys are never admins");
        for limited in [json!({ "only": {} }), Value::Null] {
            *lock(&roles) = limited;
            assert_eq!(server.identify(&"x".to_string().into()).await.unwrap().owner, "_es_api_key/k1");
        }
    }

    #[test]
    fn roles_that_hide_events_are_noticed() {
        let role = |names: Value| json!({ "names": names, "privileges": ["read"] });
        let query = |names: Value| json!({ "names": names, "query": ["{\"term\":{}}"] });
        let fields = |names: Value, except: Value| json!({ "names": names, "field_security": [{ "grant": ["*"], "except": except }] });
        let web = "partial-.ds-logs-web-prod-2026.01.01-000001";
        for (roles, index, is_hidden) in [
            (vec![role(json!(["logs-*"]))], web, false),
            (vec![query(json!(["logs-*"]))], web, true),
            (vec![query(json!(["partial-*"]))], web, true),
            (vec![query(json!(["other-*"])), role(json!(["*"]))], web, false),
            // Access adds up, so the other role shows everything
            (vec![query(json!(["logs-*"])), role(json!(["logs-web-*"]))], web, false),
            (vec![query(json!(["logs-*"])), role(json!(["logs-dns-*"]))], web, true),
            (vec![fields(json!(["logs-*"]), json!([]))], web, false),
            (vec![fields(json!(["logs-*"]), json!(["source.ip"]))], web, true),
            (vec![json!({ "names": ["logs-*"], "field_security": [{ "grant": ["host.*"] }] })], web, true),
            // Patterns that can't be read here only count if they hide something
            (vec![query(json!(["/logs-.*/"]))], web, true),
            (vec![query(json!(["logs-*"])), role(json!(["/logs-.*/"]))], web, true),
            // Access to an alias
            (vec![query(json!(["alias"]))], "web-1", true),
            (vec![role(json!(["alias"]))], "web-1", false),
            (vec![], web, false),
        ] {
            assert_eq!(is_limited(&roles, "alias,logs-web-prod", index), is_hidden, "{roles:?}");
        }
    }

    #[tokio::test]
    async fn api_keys_that_hide_events_are_noticed() {
        // What the key was given, how Elasticsearch answers a request to explain a query, and what is hidden
        let refused = "Validate with rewrite isn't supported if document level security is enabled";
        for (role, validate, hidden) in [
            (json!({ "names": ["*"] }), None, Some(0)),
            (json!({ "names": ["*"] }), Some((400, refused)), Some(2)),
            (json!({ "names": ["*"], "field_security": { "grant": ["host.*"] } }), None, Some(2)),
            (json!({ "names": ["*"] }), Some((403, "unauthorized")), None),
        ] {
            let elastic = crate::fake::fake(move |path, _| {
                let error = |status: u16, reason: &str| (status, json!({ "error": { "reason": reason } }));
                match path.split('?').next().unwrap() {
                    "/_security/user/_privileges" => error(400, "Cannot retrieve privileges for API keys"),
                    "/_security/_authenticate" => (200, json!({ "api_key": { "id": "k1" } })),
                    "/_security/api_key" => {
                        (200, json!({ "api_keys": [{ "role_descriptors": { "r": { "indices": [role] } } }] }))
                    }
                    "/a,b/_validate/query" => {
                        validate.map_or((200, json!({})), |(status, reason)| error(status, reason))
                    }
                    other => panic!("{other}"),
                }
            })
            .await;
            let found = limited(&elastic, "a,b", ["a", "b"].into_iter()).await;
            assert_eq!(found.ok().map(|found| found.len()), hidden);
        }
    }
}
