//! Reading an IOC list, and turning each IOC into an Elasticsearch query.

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Ip,
    Cidr,
    Domain,
    Md5,
    Sha1,
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ioc {
    pub kind: Kind,
    pub value: String,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Ip => "ip",
            Kind::Cidr => "cidr",
            Kind::Domain => "domain",
            Kind::Md5 => "md5",
            Kind::Sha1 => "sha1",
            Kind::Sha256 => "sha256",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Kind::Ip, Kind::Cidr, Kind::Domain, Kind::Md5, Kind::Sha1, Kind::Sha256]
            .into_iter()
            .find(|kind| kind.name() == name)
    }

    /// What to call this kind's fields in a report.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Ip | Kind::Cidr => "IP",
            Kind::Domain => "domain",
            Kind::Md5 => "MD5",
            Kind::Sha1 => "SHA-1",
            Kind::Sha256 => "SHA-256",
        }
    }

    /// The ECS fields that can hold this kind of IOC.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            Kind::Ip | Kind::Cidr => &[
                "source.ip",
                "destination.ip",
                "client.ip",
                "server.ip",
                "source.nat.ip",
                "destination.nat.ip",
                "dns.resolved_ip",
                "related.ip",
            ],
            Kind::Domain => &[
                "dns.question.name",
                "dns.question.registered_domain",
                "url.domain",
                "url.registered_domain",
                "source.domain",
                "destination.domain",
                "client.domain",
                "server.domain",
                "tls.client.server_name",
                "related.hosts",
            ],
            Kind::Md5 => &[
                "file.hash.md5",
                "process.hash.md5",
                "process.parent.hash.md5",
                "dll.hash.md5",
                "email.attachments.file.hash.md5",
                "related.hash",
            ],
            Kind::Sha1 => &[
                "file.hash.sha1",
                "process.hash.sha1",
                "process.parent.hash.sha1",
                "dll.hash.sha1",
                "email.attachments.file.hash.sha1",
                "related.hash",
            ],
            Kind::Sha256 => &[
                "file.hash.sha256",
                "process.hash.sha256",
                "process.parent.hash.sha256",
                "dll.hash.sha256",
                "email.attachments.file.hash.sha256",
                "related.hash",
            ],
        }
    }

    /// The Elasticsearch field type these IOCs can be matched against.
    pub fn field_type(self) -> &'static str {
        match self {
            Kind::Ip | Kind::Cidr => "ip",
            _ => "keyword",
        }
    }
}

/// A line of an IOC list that was not understood
pub struct Rejected {
    pub line: usize,
    pub text: String,
    pub error: anyhow::Error,
}

/// One IOC per line. Blank lines and lines starting with # are ignored.
pub fn check_list(text: &str) -> (Vec<Ioc>, Vec<Rejected>) {
    let mut iocs = BTreeSet::new(); // also removes duplicates
    let mut rejected = Vec::new();
    for (number, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse(line) {
            Ok(ioc) => {
                iocs.insert(ioc);
            }
            Err(error) => rejected.push(Rejected { line: number + 1, text: line.to_string(), error }),
        }
    }
    (iocs.into_iter().collect(), rejected)
}

/// Like `check_list`, but anything not understood is an error, so no IOC is
/// ever silently dropped.
pub fn parse_list(text: &str) -> Result<Vec<Ioc>> {
    let (iocs, rejected) = check_list(text);
    if let Some(bad) = rejected.into_iter().next() {
        return Err(bad.error.context(format!("IOC list, line {}", bad.line)));
    }
    ensure!(!iocs.is_empty(), "the IOC list is empty");
    Ok(iocs)
}

fn parse(text: &str) -> Result<Ioc> {
    // Reports often write IOCs as 203[.]0[.]113[.]7 so they can't be clicked
    let value = text.replace("[.]", ".").to_lowercase();

    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(Ioc { kind: Kind::Ip, value: ip.to_string() });
    }
    if let Some((ip, bits)) = value.split_once('/')
        && let (Ok(ip), Ok(bits)) = (ip.parse::<IpAddr>(), bits.parse::<u8>())
    {
        ensure!(bits <= if ip.is_ipv4() { 32 } else { 128 }, "{text:?} is not a valid IP range");
        return Ok(Ioc { kind: Kind::Cidr, value: format!("{ip}/{bits}") });
    }
    if value.chars().all(|c| c.is_ascii_hexdigit()) {
        let kind = match value.len() {
            32 => Kind::Md5,
            40 => Kind::Sha1,
            64 => Kind::Sha256,
            _ => bail!("{text:?} is not an IP, domain, MD5, SHA-1 or SHA-256"),
        };
        return Ok(Ioc { kind, value });
    }
    let domain = value.trim_end_matches('.');
    if is_domain(domain) {
        return Ok(Ioc { kind: Kind::Domain, value: domain.to_string() });
    }
    bail!("{text:?} is not an IP, IP range, domain, MD5, SHA-1 or SHA-256")
}

fn is_domain(text: &str) -> bool {
    let labels: Vec<&str> = text.split('.').collect();
    labels.len() >= 2
        && text.len() <= 253
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        // The last label is never a number, so a mistyped IP is not a domain
        && labels.last().is_some_and(|label| !label.chars().all(|c| c.is_ascii_digit()))
}

impl Ioc {
    /// Matches events holding this IOC in any of the given fields.
    pub fn query(&self, fields: &[&str]) -> Value {
        let any: Vec<Value> = fields
            .iter()
            .map(|&field| match self.kind {
                _ if field == "message" => json!({ "match_phrase": { field: self.value } }),
                Kind::Ip | Kind::Cidr => json!({ "term": { field: self.value } }),
                // Some tools log hashes and domains in upper or mixed case
                _ => json!({ "term": { field: { "value": self.value, "case_insensitive": true } } }),
            })
            .collect();
        json!({ "bool": { "should": any, "minimum_should_match": 1 } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(text: &str) -> Kind {
        parse(text).unwrap().kind
    }

    #[test]
    fn each_kind_is_recognised() {
        assert_eq!(kind("203.0.113.7"), Kind::Ip);
        assert_eq!(kind("2001:db8::1"), Kind::Ip);
        assert_eq!(kind("203.0.113.0/24"), Kind::Cidr);
        assert_eq!(kind("bad.example.com"), Kind::Domain);
        assert_eq!(kind(&"a".repeat(32)), Kind::Md5);
        assert_eq!(kind(&"b".repeat(40)), Kind::Sha1);
        assert_eq!(kind(&"C".repeat(64)), Kind::Sha256);
    }

    #[test]
    fn values_are_tidied() {
        assert_eq!(parse("203[.]0[.]113[.]7").unwrap().value, "203.0.113.7");
        assert_eq!(parse("Bad.Example.COM.").unwrap().value, "bad.example.com");
    }

    #[test]
    fn unknown_values_are_errors_with_a_line_number() {
        for bad in ["http://bad.example/x", "203.0.113", "203.0.113.0/33", "abc123", "word", "a b.com"] {
            assert!(parse(bad).is_err(), "{bad} should be rejected");
        }
        let error = parse_list("# list\n203.0.113.7\nnonsense\n").unwrap_err();
        assert!(format!("{error:#}").contains("line 3"));
        assert!(parse_list("# only a comment\n").is_err());
    }

    #[test]
    fn duplicates_are_removed() {
        assert_eq!(parse_list("203.0.113.7\r\n\r\n203[.]0.113.7\r\n").unwrap().len(), 1);
    }

    #[test]
    fn hashes_and_domains_ignore_case() {
        let query = parse("bad.example").unwrap().query(&["url.domain", "message"]);
        let any = &query["bool"]["should"];
        assert_eq!(any[0]["term"]["url.domain"]["case_insensitive"], json!(true));
        assert_eq!(any[1]["match_phrase"]["message"], json!("bad.example"));
        let query = parse("203.0.113.0/24").unwrap().query(&["source.ip"]);
        assert_eq!(query["bool"]["should"][0]["term"]["source.ip"], json!("203.0.113.0/24"));
    }
}
