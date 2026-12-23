//! Messages to a team channel, such as in Slack or Mattermost, when a search ends.
//!
//! Whoever reads the channel may have no access to the data. So a message says which search
//! it is, how it ended and where to find it, and never whether something matched.
//!
//! An admin sets the address on the page, but only on a site that whoever runs the server
//! allowed with `--webhook-site`. Otherwise an admin of lauger could make the server send
//! requests to anything it can reach. Whoever has the address can write to the
//! channel, so it is a secret: it is only in the database, and never in a reply, the
//! audit log, an error or the output.

use crate::api::{Entry, Reply, Server, State, bad, broken, failure, owner_name};
use crate::audit::{Action, Outcome};
use crate::auth::{Caller, is_this_computer};
use crate::journal::{Scope, iso};
use crate::store;
use crate::time::Time;
use anyhow::{Result, anyhow};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use axum::http::{HeaderMap, StatusCode, header};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Semaphore;

const SETTING: &str = "webhook";
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait before each further try
const WAITS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
/// Messages that may wait for the ones before them. More are dropped.
const MOST_WAITING: usize = 100;
const MAX_ADDRESS: usize = 2_000;
const MAX_NAME: usize = 200;

/// Not `Debug`, so that the address can't end up in the output
#[derive(Clone, Serialize, Deserialize)]
struct Setting {
    address: String,
    /// Where analysts open lauger, for the links
    lauger: String,
    by: Option<String>,
    time: String,
}

pub struct Webhook {
    /// Such as https://chat.example.com. The address must be on one of these.
    sites: Vec<String>,
    waits: [Duration; 2],
    client: Client,
    /// Messages are sent one after another
    turn: tokio::sync::Mutex<()>,
    places: Arc<Semaphore>,
    /// When the last message was sent, and why that failed if it did
    last: Mutex<Option<(String, Option<String>)>>,
}

impl Webhook {
    pub fn new(sites: Vec<String>) -> Result<Self> {
        // A redirect could lead anywhere
        let client = Client::builder().redirect(redirect::Policy::none()).timeout(TIMEOUT).build()?;
        let places = Arc::new(Semaphore::new(MOST_WAITING));
        Ok(Self { sites, waits: WAITS, client, turn: Default::default(), places, last: Default::default() })
    }

    /// The site of an address, if messages may be sent there. The reasons never repeat it.
    fn site(&self, address: &str) -> Result<String, String> {
        let url = Url::parse(address).ok().filter(|_| address.len() <= MAX_ADDRESS);
        let url = url.ok_or("this is not a valid address")?;
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err("use an address without a user name, password or #".into());
        }
        let site = url.origin().ascii_serialization();
        if self.sites.contains(&site) {
            return Ok(site);
        }
        Err(match &self.sites[..] {
            [] => "whoever runs the server must first allow a site with --webhook-site".into(),
            sites => format!("the address must start with {}/", sites.join("/ or ")),
        })
    }

    /// Send a message once. The error says whether trying again could help.
    async fn send(&self, address: &str, text: &str) -> Result<(), (bool, String)> {
        self.site(address).map_err(|problem| (false, problem))?;
        let reply = self.client.post(address).json(&json!({ "text": text })).send().await;
        let result = match reply {
            Ok(reply) if reply.status().is_success() => Ok(()),
            // Only the status, because the rest of the reply could hold anything
            Ok(reply) => {
                let status = reply.status();
                let busy = status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
                Err((busy, format!("the site replied {}", status.as_u16())))
            }
            Err(error) if error.is_timeout() => Err((true, "the site did not answer in time".into())),
            Err(error) if error.is_connect() => Err((true, "the site can't be reached".into())),
            // The text of the error could hold the address
            Err(_) => Err((true, "the connection to the site broke off".into())),
        };
        let problem = result.as_ref().err().map(|(_, problem)| problem.clone());
        let now = iso(Time::now().millis());
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((now, problem));
        result
    }

    /// For the page. The address is not in it.
    pub fn record(&self, store: &store::Store) -> Result<Value> {
        // The details could hold the address
        let setting: Option<Setting> =
            store.setting(SETTING).map_err(|_| anyhow!("the setting {SETTING:?} can't be read"))?;
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner).clone();
        Ok(json!({
            "sites": self.sites,
            "set": setting.map(|set| json!({
                "site": Url::parse(&set.address).ok().map(|url| url.origin().ascii_serialization()),
                "by": set.by, "time": set.time
            })),
            "last": last.map(|(time, problem)| json!({ "time": time, "problem": problem }))
        }))
    }
}

/// Read a site for `--webhook-site`.
pub fn parse_site(text: &str) -> Result<String, String> {
    let url = Url::parse(text).map_err(|_| "use an address such as https://chat.example.com")?;
    let local = url.host_str().is_some_and(is_this_computer) && url.scheme() == "http";
    if url.scheme() != "https" && !local {
        return Err("it must start with https://".into());
    }
    let plain = url.username().is_empty() && url.password().is_none() && url.query().is_none();
    if url.path() != "/" || !plain || url.fragment().is_some() {
        // Someone may have used the whole address, which is a secret
        return Err("use only the site, such as https://chat.example.com. An admin sets the rest on the page".into());
    }
    Ok(url.origin().ascii_serialization())
}

/// What to say about a state, or None if it is no news for a whole team. Partial must
/// never sound as if everything was searched.
/// `tiers` are those that were searched, if the rest was left out by choice. `not_chosen` are
/// the types of IOC that no data was chosen for, such as "hashes".
fn news(state: State, by_admin: bool, tiers: Option<&[String]>, not_chosen: &str) -> Option<String> {
    let types = if not_chosen.is_empty() { String::new() } else { format!(", {not_chosen} not searched") };
    Some(match state {
        State::Complete => "Search completed".into(),
        State::Partial if tiers.is_some_and(|tiers| !tiers.is_empty()) => {
            format!("Search completed in {}{types}", tiers.unwrap_or_default().join(", "))
        }
        State::Partial => "Search partial, not everything was searched".into(),
        State::Failed => "Search failed".into(),
        State::Ready => "Search needs a choice before it can go on".into(),
        State::Stopped if by_admin => "Search stopped by an admin".into(),
        _ => return None,
    })
}

/// Which search it is. One without a name is told apart by its data.
fn which(name: Option<&str>, owner: Option<&str>, target: &str) -> String {
    // As code, nothing in it can become a link or call everyone in the channel
    let code = |text: &str| {
        let text: String = text.chars().filter(|c| !c.is_control() && !"`<>".contains(*c)).collect();
        let long = text.chars().count() > MAX_NAME;
        format!("`{}{}`", text.chars().take(MAX_NAME).collect::<String>(), if long { "…" } else { "" })
    };
    let by = owner.map(|owner| format!(" by {}", code(owner))).unwrap_or_default();
    if let Some(name) = name {
        return format!("{}{by}", code(name));
    }
    let names: Vec<&str> = target.split(',').collect();
    let more = if names.len() > 3 { format!(" and {} more", names.len() - 3) } else { String::new() };
    format!("Untitled{by}, in {}{more}", code(&names[..names.len().min(3)].join(", ")))
}

/// Tell the channel how a search ended. This never waits, and never fails the search.
pub fn tell(server: &Arc<Server>, id: &str, entry: &Entry) {
    let not_chosen = Scope::not_chosen_text(&entry.scope.not_chosen());
    let tiers = entry.left_out_only().then(|| entry.tiers_searched());
    let Some(news) = news(entry.state, entry.stopped_by.is_some(), tiers.as_deref(), &not_chosen) else { return };
    let setting = match server.store.setting::<Option<Setting>>(SETTING) {
        Ok(Some(setting)) => setting,
        Ok(None) => return,
        // The details could hold the address
        Err(_) => return eprintln!("Could not read where to send messages about searches"),
    };
    let link = format!("{}/#/search/{id}", setting.lauger);
    let owner = entry.scope.owner.as_deref().and_then(owner_name);
    let text = format!("{news}: {}\n{link}", which(entry.name.as_deref(), owner.as_deref(), &entry.scope.target));
    let Ok(place) = server.webhook.places.clone().try_acquire_owned() else {
        return eprintln!("Too many messages are waiting to be sent, so there is none about {id}");
    };
    let (server, id) = (server.clone(), id.to_string());
    tokio::spawn(async move {
        let webhook = &server.webhook;
        let _place = place;
        let _turn = webhook.turn.lock().await;
        let mut waits = webhook.waits.iter();
        loop {
            // An admin may have removed or changed it while this was waiting
            let now: Option<Setting> = server.store.setting(SETTING).ok().flatten();
            if now.is_none_or(|now| now.address != setting.address) {
                return;
            }
            let Err((again, problem)) = webhook.send(&setting.address, &text).await else {
                return;
            };
            let Some(wait) = waits.next().filter(|_| again) else {
                return eprintln!("Could not send a message about {id}: {problem}");
            };
            tokio::time::sleep(*wait).await;
        }
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// Null turns the messages off
    address: Option<String>,
}

/// Set or remove the address. A new one is only saved once a test message got there. The
/// router in admin.rs lets only admins through.
pub async fn change(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Result<Json<Change>, JsonRejection>,
) -> Reply<Json<Value>> {
    // The usual text of this error repeats what was sent
    let Json(Change { address }) = body.map_err(|_| bad("send {\"address\": \"https://...\"}, or null"))?;
    let webhook = &server.webhook;
    let setting = match address {
        None => {
            server.record(&caller, Action::ChangeWebhook, json!({ "webhook": null }))?;
            None
        }
        Some(address) => {
            let address = address.trim().to_string();
            let site = webhook.site(&address).map_err(bad)?;
            // `auth::guard` has compared this with the host
            let lauger = headers.get(header::ORIGIN).and_then(|origin| origin.to_str().ok());
            let lauger = lauger.ok_or_else(|| bad("send an Origin header, as browsers do: it is used in the links"))?;
            let details = json!({ "webhook": { "site": site } });
            server.record(&caller, Action::ChangeWebhook, details.clone())?;
            let text = format!("lauger will say here when a search ends.\n{lauger}");
            if let Err((_, problem)) = webhook.send(&address, &text).await {
                server.audit.try_write(&caller.who, Action::ChangeWebhook, Outcome::Failure, details);
                let error = format!("not saved, because a test message did not get there: {problem}");
                return Err(failure(StatusCode::BAD_GATEWAY, error));
            }
            let time = iso(Time::now().millis());
            Some(Setting { address, lauger: lauger.into(), by: caller.name.clone(), time })
        }
    };
    server.store.change_setting(SETTING, &setting).map_err(broken)?;
    Ok(Json(webhook.record(&server.store).map_err(broken)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with, with_admins};
    use axum::http::{HeaderValue, Uri};
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};

    const SECRET: &str = "T0/s3cret";

    /// A chat that keeps what it is sent, and replies with `status`. 0 never replies.
    #[derive(Clone, Default)]
    struct Chat {
        status: Arc<AtomicU16>,
        /// How many requests it got, also the ones it did not take
        asked: Arc<AtomicUsize>,
        got: Arc<Mutex<Vec<String>>>,
    }

    impl Chat {
        async fn start(&self) -> String {
            let chat = self.clone();
            let app = axum::Router::new().fallback(async move |uri: Uri, body: String| {
                chat.asked.fetch_add(1, Ordering::SeqCst);
                let status = chat.status.load(Ordering::SeqCst);
                if status == 0 {
                    std::future::pending::<()>().await;
                }
                if status == 200 {
                    assert_eq!(uri.path(), format!("/{SECRET}"));
                    let body: Value = serde_json::from_str(&body).unwrap();
                    chat.got.lock().unwrap().push(body["text"].as_str().unwrap().into());
                }
                let headers = [(header::LOCATION, HeaderValue::from_static("/elsewhere"))];
                (StatusCode::from_u16(status).unwrap(), headers, SECRET).into_response()
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await });
            site
        }

        fn say(&self, status: u16) {
            self.status.store(status, Ordering::SeqCst);
        }

        async fn wait(&self, messages: usize) -> Vec<String> {
            for _ in 0..500 {
                let got = self.got.lock().unwrap().clone();
                if got.len() >= messages {
                    return got;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("only {:?}", self.got.lock().unwrap());
        }
    }

    fn with_site(site: &str) -> Webhook {
        Webhook { waits: [Duration::from_millis(1); 2], ..Webhook::new(vec![site.into()]).unwrap() }
    }

    #[tokio::test]
    async fn the_channel_hears_how_searches_end_but_not_what_they_found() {
        let chat = Chat::default();
        chat.say(200);
        let site = chat.start().await;
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let webhook = with_site(&site);
        let test = Test::with_server("webhook", with_admins(elastic), |server| server.webhook = webhook).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let address = json!({ "address": format!("{site}/{SECRET}") });
        let lauger = test.url.trim_end_matches("/api").to_string();

        // Off until an admin sets it
        let first = bob.begin().await;
        bob.wait(&first, "complete").await;
        assert_eq!(eve.get("admin").await["webhook"], json!({ "sites": [site], "set": null, "last": null }));
        assert_eq!(bob.post("admin/webhook", address.clone()).await.0, 403);
        assert_eq!(eve.post("admin/webhook", address.clone()).await.0, 400, "no address for the links");
        assert_eq!(chat.asked.load(Ordering::SeqCst), 0);

        // Nothing is saved until a message gets there, and redirects are not followed
        for status in [404, 307] {
            chat.say(status);
            let (code, reply) = eve.post_from(&lauger, "admin/webhook", address.clone()).await;
            assert_eq!((code, reply["error"].as_str().unwrap().contains(&status.to_string())), (502, true), "{reply}");
        }
        assert_eq!(chat.asked.load(Ordering::SeqCst), 2);
        assert_eq!(eve.get("admin").await["webhook"]["set"], Value::Null);
        for wrong in ["http://127.0.0.1:1/x", "http://169.254.169.254/", "nonsense", "http://a:b@127.0.0.1/"] {
            let (code, reply) = eve.post_from(&lauger, "admin/webhook", json!({ "address": wrong })).await;
            assert_eq!(code, 400, "{wrong}");
            assert!(!reply.to_string().contains(wrong), "{reply}");
        }
        assert_eq!(eve.post_from(&lauger, "admin/webhook", json!({ "address": [SECRET] })).await.0, 400);
        chat.say(200);
        let (code, reply) = eve.post_from(&lauger, "admin/webhook", address.clone()).await;
        assert_eq!((code, &reply["set"]["site"], &reply["set"]["by"]), (200, &json!(site), &json!("eve")), "{reply}");

        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        let got = chat.wait(2).await;
        assert_eq!(
            got[1],
            format!(
                "Search completed: Untitled by `bob`, in `logs`\n{lauger}/#/{}",
                search.replace("searches", "search")
            )
        );

        // The secret is only in the database
        assert!(!eve.get("admin").await.to_string().contains(SECRET));
        for file in std::fs::read_dir(test.dir.join("audit")).unwrap() {
            let log = std::fs::read_to_string(file.unwrap().path()).unwrap();
            assert!(log.contains("change-webhook") && !log.contains(SECRET));
        }

        // Off again
        assert_eq!(eve.post("admin/webhook", json!({ "address": null })).await.1["set"], Value::Null);
        let last = bob.begin().await;
        bob.wait(&last, "complete").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(chat.wait(2).await.len(), 2);
    }

    #[tokio::test]
    async fn a_channel_that_hangs_or_fails_does_not_slow_a_search() {
        let chat = Chat::default();
        chat.say(200);
        let site = chat.start().await;
        let elastic = elastic_with(Arc::default(), Arc::new(AtomicBool::new(false))).await;
        let webhook = with_site(&site);
        let test = Test::with_server("webhook-hangs", with_admins(elastic), |server| server.webhook = webhook).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let lauger = test.url.trim_end_matches("/api").to_string();
        eve.post_from(&lauger, "admin/webhook", json!({ "address": format!("{site}/{SECRET}") })).await;

        // One that is busy is asked three times, and the next message still arrives
        chat.say(503);
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        while chat.asked.load(Ordering::SeqCst) < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut last = Value::Null;
        for _ in 0..100 {
            last = eve.get("admin").await["webhook"]["last"]["problem"].clone();
            if last == "the site replied 503" {
                break;
            }
        }
        assert_eq!(last, "the site replied 503");
        chat.say(200);
        let search = bob.begin().await;
        bob.wait(&search, "complete").await;
        chat.wait(2).await;
        assert_eq!(chat.asked.load(Ordering::SeqCst), 5);

        chat.say(0);
        for _ in 0..3 {
            let search = bob.begin().await;
            bob.wait(&search, "complete").await; // sooner than the time a message may take
        }
        assert_eq!(chat.wait(2).await.len(), 2);
    }

    #[test]
    fn messages_say_no_more_than_the_state() {
        let say = |state| news(state, false, None, "");
        assert_eq!(say(State::Partial).unwrap(), "Search partial, not everything was searched");
        assert_eq!(
            news(State::Partial, false, Some(&["hot".into(), "warm".into()]), "hashes").unwrap(),
            "Search completed in hot, warm, hashes not searched"
        );
        assert_eq!(news(State::Partial, false, Some(&[]), ""), say(State::Partial), "it searched no tier in full");
        for state in [State::Planning, State::Waiting, State::Searching, State::Stopped] {
            assert_eq!(say(state), None, "{state:?}");
        }
        assert!(news(State::Stopped, true, None, "").unwrap().contains("by an admin"));

        assert_eq!(which(None, Some("bob"), "a,b,c,d,e"), "Untitled by `bob`, in `a, b, c` and 2 more");
        assert_eq!(which(Some("a`<!channel>\nb"), Some("bob"), "secret"), "`a!channelb` by `bob`");
        assert!(which(None, None, &"é".repeat(5_000)).chars().count() < 300);
    }

    #[test]
    fn sites_are_only_sites() {
        assert_eq!(parse_site("https://Chat.example").unwrap(), "https://chat.example");
        assert_eq!(parse_site("https://chat.example:8443/").unwrap(), "https://chat.example:8443");
        assert!(parse_site("http://localhost:9000").is_ok());
        for wrong in ["http://chat.example", "https://chat.example/hooks/x", "https://a@chat.example", "chat.example"] {
            let error = parse_site(wrong).unwrap_err();
            assert!(!error.contains("hooks/x"), "{error}");
        }
        let webhook = with_site("https://chat.example");
        assert!(webhook.site("https://chat.example/hooks/x").is_ok());
        for wrong in ["https://chat.example.evil.example/x", "https://chat.example:444/x", "http://chat.example/x"] {
            assert!(webhook.site(wrong).is_err(), "{wrong}");
        }
        assert!(Webhook::new(Vec::new()).unwrap().site("https://chat.example/x").is_err());
    }
}
