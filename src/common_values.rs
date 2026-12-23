//! Values that are in nearly every log, such as 8.8.8.8 or the team's own domain. An IOC
//! that would find one gets a warning before the search. That is all: it is still searched
//! and reported like any other, because attackers use common services too.
//!
//! Admins keep the list. It starts with the ones below.

use crate::admin::check_reason;
use crate::api::{Reply, Server, bad, broken, failure};
use crate::audit::Action;
use crate::auth::Caller;
use crate::ioc::{self, Ioc, Kind, Row};
use crate::journal::iso;
use crate::store::Store;
use crate::time::Time;
use anyhow::Result;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State as Shared};
use axum::http::StatusCode;
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

const MOST: usize = 1_000;

/// What the list starts with
const FIRST: &[(&str, &str)] = &[
    ("0.0.0.0/8", "Stands for no address"),
    ("10.0.0.0/8", "Private addresses"),
    ("100.64.0.0/10", "Shared addresses inside provider networks"),
    ("127.0.0.0/8", "The computer itself"),
    ("169.254.0.0/16", "Link-local addresses"),
    ("172.16.0.0/12", "Private addresses"),
    ("192.168.0.0/16", "Private addresses"),
    ("224.0.0.0/4", "Multicast"),
    ("255.255.255.255", "Broadcast"),
    ("::", "Stands for no address"),
    ("::1", "The computer itself"),
    ("fc00::/7", "Private addresses"),
    ("fe80::/10", "Link-local addresses"),
    ("ff00::/8", "Multicast"),
    ("1.0.0.1", "Cloudflare public DNS"),
    ("1.1.1.1", "Cloudflare public DNS"),
    ("8.8.4.4", "Google public DNS"),
    ("8.8.8.8", "Google public DNS"),
    ("9.9.9.9", "Quad9 public DNS"),
    ("149.112.112.112", "Quad9 public DNS"),
    ("208.67.220.220", "OpenDNS public DNS"),
    ("208.67.222.222", "OpenDNS public DNS"),
    ("2001:4860:4860::8844", "Google public DNS"),
    ("2001:4860:4860::8888", "Google public DNS"),
    ("2606:4700:4700::1001", "Cloudflare public DNS"),
    ("2606:4700:4700::1111", "Cloudflare public DNS"),
    ("2620:fe::fe", "Quad9 public DNS"),
    ("akamaiedge.net", "Akamai, which delivers many websites"),
    ("amazonaws.com", "Amazon Web Services"),
    ("apple.com", "Apple"),
    ("cloudflare.com", "Cloudflare"),
    ("cloudfront.net", "Amazon CloudFront, which delivers many websites"),
    ("digicert.com", "DigiCert certificate checks"),
    ("github.com", "GitHub"),
    ("google.com", "Google"),
    ("googleapis.com", "Google services"),
    ("gstatic.com", "Google services"),
    ("in-addr.arpa", "Reverse DNS lookups"),
    ("ip6.arpa", "Reverse DNS lookups"),
    ("live.com", "Microsoft"),
    ("microsoft.com", "Microsoft"),
    ("microsoftonline.com", "Microsoft sign-in"),
    ("office.com", "Microsoft 365"),
    ("office365.com", "Microsoft 365"),
    ("windows.com", "Microsoft Windows"),
    ("windows.net", "Microsoft Azure"),
    ("windowsupdate.com", "Windows Update"),
    ("d41d8cd98f00b204e9800998ecf8427e", "MD5 of an empty file"),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1 of an empty file"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256 of an empty file"),
];

/// For `store::STEPS`
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "-- 'by' and 'time' are empty for the ones that came with lauger
         CREATE TABLE common_value (value TEXT PRIMARY KEY, what TEXT NOT NULL, by TEXT, time TEXT) STRICT",
    )?;
    let mut add = db.prepare("INSERT INTO common_value (value, what) VALUES (?1, ?2)")?;
    for (value, what) in FIRST {
        add.execute([value, what])?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommonValue {
    pub value: String,
    pub what: String,
    pub by: Option<String>,
    pub time: Option<String>,
}

/// What an entry stands for
#[derive(Debug, PartialEq)]
enum Meaning {
    /// The first and last address. IPv4 and IPv6 are never compared.
    Addresses { v6: bool, first: u128, last: u128 },
    /// "corp.example" is that name, and "*.corp.example" every name below it too
    Domain { name: String, below: bool },
    /// A hash, an email address or a file name
    Exactly(Kind, String),
}

fn addresses(text: &str) -> Option<Meaning> {
    let (ip, bits) = text.split_once('/').map_or((text, None), |(ip, bits)| (ip, Some(bits)));
    let ip: IpAddr = ip.parse().ok()?;
    let (number, length) = match ip {
        IpAddr::V4(ip) => (u128::from(ip.to_bits()), 32),
        IpAddr::V6(ip) => (ip.to_bits(), 128),
    };
    let bits: u32 = bits.map_or(Some(length), |bits| bits.parse().ok()).filter(|bits| *bits <= length)?;
    // The bits that differ within the range
    let free = 1_u128.checked_shl(length - bits).map_or(u128::MAX, |size| size - 1);
    Some(Meaning::Addresses { v6: ip.is_ipv6(), first: number & !free, last: number | free })
}

impl Meaning {
    /// Read an entry. Also returns how to write it.
    fn read(text: &str) -> Result<(String, Self)> {
        let row = Row { ioc: text.into(), ..Row::default() };
        let ioc = ioc::check(&[row]).pop().map_or_else(|| anyhow::bail!("there is no value"), |row| row.ioc)?;
        // Otherwise a URL or a text after the value would be left out without a word
        anyhow::ensure!(
            ioc.comment.is_empty(),
            "{text:?} is not only an IP, IP range, domain, hash, email address or file name"
        );
        Ok(match ioc.group.kind {
            Kind::Domain | Kind::Subdomains => {
                let name = ioc.value.trim_start_matches("*.").to_string();
                let below = text.trim().starts_with("*.");
                (if below { ioc.value } else { name.clone() }, Meaning::Domain { name, below })
            }
            Kind::Ip | Kind::Cidr => match addresses(&ioc.value) {
                Some(meaning) => (ioc.value, meaning),
                None => anyhow::bail!("{text:?} is not a valid IP range"),
            },
            kind => (ioc.value.clone(), Meaning::Exactly(kind, ioc.value)),
        })
    }

    /// Would a search for this IOC find it?
    fn is_found_by(&self, ioc: &Ioc) -> bool {
        match (self, ioc.group.kind) {
            (Meaning::Addresses { v6, first, last }, Kind::Ip | Kind::Cidr) => match addresses(&ioc.value) {
                Some(Meaning::Addresses { v6: also_v6, first: from, last: to }) => {
                    *v6 == also_v6 && *first <= to && from <= *last
                }
                _ => false,
            },
            (Meaning::Domain { name, below }, Kind::Domain | Kind::Subdomains) => {
                let wanted = ioc.value.trim_start_matches("*.");
                let is_below =
                    |name: &str, parent: &str| name.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.'));
                name == wanted
                    || (*below && is_below(wanted, name))
                    || (ioc.group.kind == Kind::Subdomains && is_below(name, wanted))
            }
            (Meaning::Exactly(kind, value), wanted) => *kind == wanted && *value == ioc.value,
            _ => false,
        }
    }
}

pub fn all(store: &Store) -> rusqlite::Result<Vec<CommonValue>> {
    store.read(|db| {
        let read = |row: &rusqlite::Row| {
            Ok(CommonValue { value: row.get(0)?, what: row.get(1)?, by: row.get(2)?, time: row.get(3)? })
        };
        // What the team added comes first
        db.prepare("SELECT value, what, by, time FROM common_value ORDER BY time IS NULL, time DESC, rowid")?
            .query_map([], read)?
            .collect()
    })
}

/// The list, ready to compare IOCs with
pub struct List(Vec<(CommonValue, Meaning)>);

impl List {
    pub fn load(store: &Store) -> rusqlite::Result<Self> {
        let read = |entry: CommonValue| Meaning::read(&entry.value).ok().map(|(_, meaning)| (entry, meaning));
        Ok(Self(all(store)?.into_iter().filter_map(read).collect()))
    }

    /// The first entry that a search for this IOC would find, or null
    pub fn found_by(&self, ioc: &Ioc) -> Value {
        let found = self.0.iter().find(|(_, meaning)| meaning.is_found_by(ioc));
        found.map_or(Value::Null, |(entry, _)| json!({ "value": entry.value, "what": entry.what }))
    }
}

// Request handlers. `admin::router` makes sure that only admins get here.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    value: String,
    what: String,
}

/// Add a value, or say something else about one that is there.
pub async fn add(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<New>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(New { value, what }) = body?;
    let (value, _) = Meaning::read(&value).map_err(bad)?;
    let what = check_reason(&what)?;
    let entry = CommonValue { value, what, by: caller.name.clone(), time: Some(iso(Time::now().millis())) };
    let list = all(&server.store).map_err(broken)?;
    if list.len() >= MOST && list.iter().all(|old| old.value != entry.value) {
        return Err(bad(format!("the list can hold {MOST} values: remove one first")));
    }
    let details = json!({ "common_value": { "saved": entry.value, "what": entry.what } });
    server.record(&caller, Action::ChangeCommonValues, details)?;
    let CommonValue { value, what, by, time } = &entry;
    server.store.write(|db| {
        db.execute(
            "INSERT OR REPLACE INTO common_value (value, what, by, time) VALUES (?1, ?2, ?3, ?4)",
            params![value, what, by, time],
        )
    })?;
    Ok(Json(json!(entry)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Old {
    value: String,
}

pub async fn remove(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Old>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Old { value }) = body?;
    if all(&server.store).map_err(broken)?.iter().all(|entry| entry.value != value) {
        return Err(failure(StatusCode::NOT_FOUND, "this value is not on the list"));
    }
    server.record(&caller, Action::ChangeCommonValues, json!({ "common_value": { "removed": value } }))?;
    server.store.write(|db| db.execute("DELETE FROM common_value WHERE value = ?1", [&value]))?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ioc(text: &str) -> Ioc {
        ioc::check(&ioc::read_text(text)).pop().unwrap().ioc.unwrap()
    }

    #[test]
    fn the_first_list_can_be_read() {
        for (value, _) in FIRST {
            assert_eq!(Meaning::read(value).unwrap().0, *value);
        }
    }

    #[test]
    fn iocs_that_would_find_a_common_value_are_noticed() {
        for (entry, text, found) in [
            ("8.8.8.8", "8.8.8.8", true),
            ("8.8.8.8", "8[.]8[.]8[.]8", true),
            ("8.8.8.8", "8.8.8.0/24", true),
            ("8.8.8.8", "8.8.8.9", false),
            ("8.8.8.8", "0.0.0.0/0", true),
            ("8.8.8.8", "::/0", false),
            ("10.0.0.0/8", "10.200.0.1", true),
            ("10.0.0.0/8", "11.0.0.0", false),
            ("10.0.0.0/8", "9.255.255.255", false),
            ("172.16.0.0/12", "172.31.255.0/24", true),
            ("172.16.0.0/12", "172.32.0.0/16", false),
            ("fc00::/7", "fd00::1", true),
            ("fc00::/7", "::/0", true),
            ("fc00::/7", "2001:db8::1", false),
            // Without "*." only the name itself is common, not everything below it
            ("corp.example", "corp.example", true),
            ("corp.example", "corp.example,domain+exact", true),
            ("corp.example", "evil.corp.example", false),
            ("www.corp.example", "corp.example", true),
            ("www.corp.example", "corp.example,domain+exact", false),
            ("*.corp.example", "evil.corp.example,domain+exact", true),
            ("*.corp.example", "corp.example", true),
            ("*.corp.example", "notcorp.example", false),
            ("d41d8cd98f00b204e9800998ecf8427e", "D41D8CD98F00B204E9800998ECF8427E", true),
            ("d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427f", false),
        ] {
            assert_eq!(Meaning::read(entry).unwrap().1.is_found_by(&ioc(text)), found, "{entry} and {text}");
        }
    }

    #[test]
    fn entries_must_be_one_value() {
        for text in ["", "nonsense", "8.8.8.8 is Google", "https://corp.example/login", "10.0.0.0/33"] {
            assert!(Meaning::read(text).is_err(), "{text:?}");
        }
        assert_eq!(Meaning::read(" *.Corp.Example ").unwrap().0, "*.corp.example");
    }
}
