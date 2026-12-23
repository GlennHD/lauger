//! Reading an IOC list, and turning each IOC into an Elasticsearch query.

use crate::fields::{AUTOMATIC, Field, How, check_pattern};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Ip,
    Cidr,
    Domain,
    /// A domain and everything below it. The value starts with `*.`
    Subdomains,
    Md5,
    Sha1,
    Sha256,
    Email,
    Filename,
}

/// How some of the IOCs are searched for. Coverage is tracked for each group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group {
    pub kind: Kind,
    /// `*` for the ones lauger finds in each index, and any names or patterns
    /// that the analyst chose for this IOC
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ioc {
    pub group: Group,
    pub value: String,
    /// The analyst's own note. It never changes what is searched.
    pub comment: String,
}

impl Group {
    /// Searched by the fields that each index has
    pub fn automatic(kind: Kind) -> Self {
        Self { kind, fields: vec![AUTOMATIC.into()] }
    }

    pub fn is_automatic(&self) -> bool {
        self.fields == [AUTOMATIC]
    }

    /// The name used in results files, such as `ip:*` or `ip:source.ip,client.ip`
    pub fn name(&self) -> String {
        format!("{}:{}", self.kind.name(), self.fields.join(","))
    }

    pub fn from_name(name: &str) -> Option<Self> {
        // Older files call an exact domain just "domain"
        let kind_named = |kind| if kind == "domain" { Some(Kind::Domain) } else { Kind::from_name(kind) };
        match name.split_once(':') {
            Some((kind, fields)) => {
                Some(Self { kind: kind_named(kind)?, fields: fields.split(',').map(String::from).collect() })
            }
            // Older files have only the type
            None => kind_named(name).map(|kind| {
                let fields = if kind == Kind::Domain { WITH_REGISTERED } else { kind.fields() };
                Self { kind, fields: fields.iter().map(|field| field.to_string()).collect() }
            }),
        }
    }

    /// What to call the fields in a report
    pub fn label(&self) -> String {
        let is_wide =
            self.fields.len() >= self.kind.fields().len() && self.fields.iter().all(|field| self.kind.is_ours(field));
        let automatic = self.fields.iter().any(|field| field == AUTOMATIC);
        if automatic || is_wide { self.kind.label().into() } else { self.fields.join("/") }
    }
}

const WITH_REGISTERED: &[&str] = &[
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
];

pub const KINDS: [Kind; 9] = [
    Kind::Ip,
    Kind::Cidr,
    Kind::Domain,
    Kind::Subdomains,
    Kind::Md5,
    Kind::Sha1,
    Kind::Sha256,
    Kind::Email,
    Kind::Filename,
];

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Ip => "ip",
            Kind::Cidr => "cidr",
            Kind::Domain => "domain+exact",
            Kind::Subdomains => "domain+subdomains",
            Kind::Md5 => "md5",
            Kind::Sha1 => "sha1",
            Kind::Sha256 => "sha256",
            Kind::Email => "email",
            Kind::Filename => "filename",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        KINDS.into_iter().find(|kind| kind.name() == name)
    }

    /// What to call this kind's fields in a report.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Ip | Kind::Cidr => "IP",
            Kind::Domain | Kind::Subdomains => "domain",
            Kind::Md5 => "MD5",
            Kind::Sha1 => "SHA-1",
            Kind::Sha256 => "SHA-256",
            Kind::Email => "email address",
            Kind::Filename => "file name",
        }
    }

    /// Did lauger choose this field, now or in an older version? Then it doesn't
    /// have to exist. Registered domain fields used to be searched for exact ones.
    pub fn is_ours(self, field: &str) -> bool {
        self.fields().contains(&field) || (self == Kind::Domain && WITH_REGISTERED.contains(&field))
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
            // Registered domain fields hold the parent of the name that was
            // seen, so they would make an exact match find subdomains too
            Kind::Domain => &[
                "dns.question.name",
                "url.domain",
                "source.domain",
                "destination.domain",
                "client.domain",
                "server.domain",
                "tls.client.server_name",
                "related.hosts",
            ],
            Kind::Subdomains => WITH_REGISTERED,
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
            Kind::Email => &[
                "email.from.address",
                "email.sender.address",
                "email.reply_to.address",
                "email.to.address",
                "email.cc.address",
                "email.bcc.address",
                "user.email",
                "source.user.email",
                "destination.user.email",
                "client.user.email",
                "server.user.email",
            ],
            // Only names. Fields with the whole path can't match one
            Kind::Filename => &[
                "file.name",
                "process.name",
                "process.parent.name",
                "dll.name",
                "email.attachments.file.name",
                "file.pe.original_file_name",
                "process.pe.original_file_name",
                "process.parent.pe.original_file_name",
                "dll.pe.original_file_name",
            ],
        }
    }

    /// The most characters an IOC of this kind can have in an event
    pub fn longest(self) -> u64 {
        match self {
            Kind::Ip | Kind::Cidr => 45,
            Kind::Domain | Kind::Subdomains => 253,
            Kind::Md5 => 32,
            Kind::Sha1 => 40,
            Kind::Sha256 => 64,
            Kind::Email => 64 + 1 + 253,
            Kind::Filename => MAX_FILENAME as u64,
        }
    }

    /// Is it something that notes about another IOC often have? Then it isn't taken for an
    /// IOC of its own there.
    pub fn is_often_said(self) -> bool {
        matches!(self, Kind::Email | Kind::Filename)
    }

    /// Free text is split into words, so only whole values can be found in it.
    pub fn in_text(self) -> bool {
        !matches!(self, Kind::Cidr | Kind::Subdomains)
    }
}

/// Elasticsearch refuses patterns over 1,000 characters, and in `any_case` each letter takes four
const MAX_FILENAME: usize = 240;

/// One row of an IOC list. Only the IOC is needed; the rest is worked out.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Row {
    pub ioc: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub fields: Vec<String>,
    pub comment: String,
}

/// A row, and what it was understood to be
pub struct Checked {
    pub line: usize,
    pub text: String,
    pub ioc: Result<Ioc>,
}

/// One IOC per line. Blank lines and lines starting with # are ignored. A type
/// and a comment can follow the IOC, separated by commas or tabs.
pub fn read_text(text: &str) -> Vec<Row> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(|line| {
            if line.trim_start().starts_with('#') {
                return Row::default();
            }
            let mut cells = line.splitn(3, [',', '\t']).map(|cell| cell.trim().to_string());
            let mut next = || cells.next().unwrap_or_default();
            Row { ioc: next(), kind: next(), comment: next(), fields: Vec::new() }
        })
        .collect()
}

/// Work out each row that is not blank.
pub fn check(rows: &[Row]) -> Vec<Checked> {
    rows.iter()
        .enumerate()
        .filter(|(_, row)| !(row.ioc.trim().is_empty() && row.kind.is_empty() && row.comment.trim().is_empty()))
        .map(|(i, row)| Checked { line: i + 1, text: row.ioc.clone(), ioc: check_row(row) })
        .collect()
}

fn check_row(row: &Row) -> Result<Ioc> {
    let text = row.ioc.trim();
    ensure!(!text.is_empty(), "there is no IOC on this row");
    let mut comment = row.comment.trim().to_string();
    let (kind, value) = if !row.kind.is_empty() {
        let kind = match row.kind.to_lowercase().as_str() {
            // Subdomains are included unless the analyst asks for an exact match
            "domain" => Kind::Subdomains,
            name => Kind::from_name(name).with_context(|| format!("{:?} is not a type of IOC", row.kind))?,
        };
        parse_as(text, kind)?
    } else if let Some((first, rest)) = text.split_once(char::is_whitespace)
        && let Ok(found) = parse(first)
    {
        // Text after an IOC is a comment, but it must not hide another IOC
        let words = rest.split(|c: char| c.is_whitespace() || ",;".contains(c));
        // Who sent it, or the name of its file, is what comments often say
        let hides = |word: &&str| parse(word).is_ok_and(|(kind, _)| !kind.is_often_said() || found.0.is_often_said());
        if let Some(other) = words.map(|word| word.trim_matches(['(', ')', '"', '\''])).find(hides) {
            bail!("{other:?} is also an IOC. Put it on a row of its own, or move it to the comment");
        }
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || "#-–—:|".contains(c));
        comment = join(rest, &comment);
        found
    } else {
        match (parse(text), url_host(text)) {
            (Err(_), Some(found)) => {
                // Only the host can be searched for, so keep the rest in view
                comment = join(&format!("URL: {text}"), &comment);
                found
            }
            (found, _) => found?,
        }
    };

    let mut group = Group::automatic(kind);
    if !row.fields.is_empty() {
        row.fields.iter().filter(|field| *field != AUTOMATIC).try_for_each(|field| check_pattern(field))?;
        group.fields = in_order(kind, row.fields.iter().cloned().collect());
    }
    Ok(Ioc { group, value, comment })
}

/// ECS fields first, so that the same fields always make the same group
fn in_order(kind: Kind, mut fields: BTreeSet<String>) -> Vec<String> {
    let known = std::iter::once(&AUTOMATIC).chain(kind.fields());
    let mut ordered: Vec<String> =
        known.filter(|field| fields.remove(**field)).map(|field| field.to_string()).collect();
    ordered.extend(fields);
    ordered
}

fn join(a: &str, b: &str) -> String {
    if a.is_empty() || b.is_empty() || a == b {
        format!("{}{}", a, if a == b { "" } else { b })
    } else {
        format!("{a}; {b}")
    }
}

/// The IOCs, sorted and without duplicates. A duplicate adds its fields and
/// comment to the first one.
pub fn merge(iocs: impl IntoIterator<Item = Ioc>) -> Vec<Ioc> {
    // The fields and comments are joined at the end. A list can repeat one IOC very
    // often, and copying them each time would take minutes.
    let mut merged: BTreeMap<(Kind, String), (BTreeSet<String>, Vec<String>)> = BTreeMap::new();
    for Ioc { value, group, comment } in iocs {
        let (fields, comments) = merged.entry((group.kind, value)).or_default();
        fields.extend(group.fields);
        comments.push(comment);
    }
    let whole = |((kind, value), (fields, comments)): (_, (_, Vec<String>))| {
        let mut seen = BTreeSet::from([""]);
        let comments: Vec<&str> = comments.iter().map(String::as_str).filter(|comment| seen.insert(comment)).collect();
        Ioc { value, group: Group { kind, fields: in_order(kind, fields) }, comment: comments.join("; ") }
    };
    merged.into_iter().map(whole).collect()
}

/// Read a list for a search. Anything not understood is an error, so no IOC is
/// ever silently dropped.
pub fn parse_list(text: &str) -> Result<Vec<Ioc>> {
    let mut iocs = Vec::new();
    for row in check(&read_text(text)) {
        iocs.push(row.ioc.with_context(|| format!("IOC list, line {}", row.line))?);
    }
    ensure!(!iocs.is_empty(), "the IOC list is empty");
    Ok(merge(iocs))
}

/// Endings of file names that are not also top-level domains
const FILE_ENDINGS: &[&str] = &[
    "7z", "apk", "asp", "aspx", "bat", "bin", "bmp", "bz2", "cfg", "chm", "cmd", "conf", "cpl", "csv", "dat", "dll",
    "dmg", "doc", "docm", "docx", "elf", "exe", "gif", "gz", "hta", "htm", "html", "img", "ini", "iso", "jar", "jpeg",
    "jpg", "js", "jse", "json", "jsp", "lnk", "log", "msi", "ocx", "pdf", "php", "pif", "png", "ppt", "pptm", "pptx",
    "ps1", "rar", "rtf", "scr", "sys", "tar", "tgz", "tmp", "txt", "vbe", "vbs", "vhd", "vhdx", "wsf", "xls", "xlsb",
    "xlsm", "xlsx", "xml",
];

/// Reports often write IOCs as 203[.]0[.]113[.]7 so they can't be clicked
pub fn refang(text: &str) -> String {
    let mut value = text.to_lowercase();
    for at in ["[@]", "(@)", "[at]", "(at)"] {
        value = value.replace(at, "@");
    }
    for dot in ["[.]", "(.)", "[dot]", "(dot)"] {
        value = value.replace(dot, ".");
    }
    value.replace("[:]", ":").trim_end_matches('.').to_string()
}

/// Work out what kind of IOC this is
fn parse(text: &str) -> Result<(Kind, String)> {
    let value = refang(text);

    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok((Kind::Ip, ip.to_string()));
    }
    if let Some((ip, bits)) = value.split_once('/')
        && let (Ok(ip), Ok(bits)) = (ip.parse::<IpAddr>(), bits.parse::<u8>())
    {
        ensure!(bits <= if ip.is_ipv4() { 32 } else { 128 }, "{text:?} is not a valid IP range");
        return Ok((Kind::Cidr, format!("{ip}/{bits}")));
    }
    if value.chars().all(|c| c.is_ascii_hexdigit()) {
        let kind = match value.len() {
            32 => Kind::Md5,
            40 => Kind::Sha1,
            64 => Kind::Sha256,
            _ => bail!("{text:?} is not an MD5, SHA-1 or SHA-256"),
        };
        return Ok((kind, value));
    }
    if value.strip_prefix("*.").is_some_and(is_domain) {
        return Ok((Kind::Subdomains, value));
    }
    if is_domain(&value) {
        if has_file_ending(&value) {
            return Ok((Kind::Filename, filename(text)?));
        }
        return Ok((Kind::Subdomains, format!("*.{value}")));
    }
    if is_email(&value) {
        return Ok((Kind::Email, value));
    }
    // Spaces are fine in a file name, but this can be a sentence that ends with one
    if has_file_ending(&value) && !value.contains(['/', '@']) {
        ensure!(
            !value.contains(char::is_whitespace),
            "{text:?} has spaces. If it is a file name, set its type to that"
        );
        return Ok((Kind::Filename, filename(text)?));
    }
    bail!("{text:?} is not an IP, IP range, domain, MD5, SHA-1, SHA-256, email address or file name")
}

fn has_file_ending(text: &str) -> bool {
    text.rsplit_once('.').is_some_and(|(name, ending)| !name.is_empty() && FILE_ENDINGS.contains(&ending))
}

/// A file name as it was written, because Elasticsearch only ignores the case of A to Z
fn filename(text: &str) -> Result<String> {
    let name = text.replace("[.]", ".").replace("(.)", ".").trim().to_ascii_lowercase();
    ensure!(!name.contains(['/', '\\']), "use only the name of the file, without its folder");
    ensure!(!name.contains(char::is_control), "{text:?} is not a file name");
    ensure!(!name.is_empty() && name.chars().count() <= MAX_FILENAME, "a file name has 1 to {MAX_FILENAME} characters");
    Ok(name)
}

fn is_email(text: &str) -> bool {
    let fits = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~.-".contains(c);
    text.split_once('@')
        .is_some_and(|(name, domain)| (1..=64).contains(&name.len()) && name.chars().all(fits) && is_domain(domain))
}

/// The host in a URL, if it is one
fn url_host(text: &str) -> Option<(Kind, String)> {
    let value = refang(text);
    let address = value.split_once("://").map_or(value.as_str(), |(_, rest)| rest);
    let (host, _path) = address.split_once(['/', '?', '#']).unwrap_or((address, ""));
    let host = host.rsplit_once('@').map_or(host, |(_user, host)| host);
    let host = host.rsplit_once(':').map_or(host, |(host, _port)| host);
    parse(host).ok().filter(|(kind, _)| value != host && matches!(kind, Kind::Ip | Kind::Subdomains))
}

/// Read an IOC whose type was given
fn parse_as(text: &str, kind: Kind) -> Result<(Kind, String)> {
    if matches!(kind, Kind::Domain | Kind::Subdomains) {
        let value = refang(text);
        let domain = value.strip_prefix("*.");
        ensure!(is_domain(domain.unwrap_or(&value)), "{text:?} is not a domain");
        return Ok(match (kind, domain) {
            // Writing "*." asks for subdomains, whatever the type says
            (_, Some(_)) => (Kind::Subdomains, value),
            (Kind::Subdomains, None) => (kind, format!("*.{value}")),
            (_, None) => (kind, value),
        });
    }
    if kind == Kind::Filename {
        return Ok((kind, filename(text)?));
    }
    // A range is an IP too
    let fits = |found: Kind| found == kind || (kind, found) == (Kind::Ip, Kind::Cidr);
    parse(text).ok().filter(|(found, _)| fits(*found)).with_context(|| {
        let name = if kind == Kind::Cidr { "IP range" } else { kind.label() };
        format!("{text:?} is not a valid {name}")
    })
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
    /// Matches events holding this IOC in any of the given fields. None if none of
    /// them can match it, because an empty query would match every event.
    pub fn query(&self, fields: &[Field]) -> Option<Value> {
        let any: Vec<Value> = fields
            .iter()
            .flat_map(|field| {
                self.clauses(field).into_iter().map(|clause| match &field.nested {
                    Some(path) => json!({ "nested": { "path": path, "query": clause, "ignore_unmapped": true } }),
                    None => clause,
                })
            })
            .collect();
        (!any.is_empty()).then(|| json!({ "bool": { "should": any, "minimum_should_match": 1 } }))
    }

    fn clauses(&self, field: &Field) -> Vec<Value> {
        let name = &field.name;
        // Some tools log hashes in upper case
        let term = |value: &str| match field.how {
            How::Runtime => json!({ "regexp": { name: { "value": any_case(value) } } }),
            _ => json!({ "term": { name: { "value": value, "case_insensitive": true } } }),
        };
        match (self.group.kind, field.how) {
            (kind, How::Text) if !kind.in_text() => Vec::new(),
            (_, How::Text) => self.spellings().iter().map(|value| json!({ "match_phrase": { name: value } })).collect(),
            (Kind::Ip | Kind::Cidr, How::Ip) => vec![json!({ "term": { name: self.value } })],
            (Kind::Ip, _) if !self.value.contains(':') => vec![json!({ "term": { name: self.value } })],
            (_, How::Ip) => Vec::new(),
            (Kind::Cidr, _) => range_pattern(&self.value)
                .map(|pattern| json!({ "regexp": { name: { "value": pattern } } }))
                .into_iter()
                .collect(),
            (Kind::Domain | Kind::Subdomains, how) => {
                let (start, domain) = match self.value.strip_prefix("*.") {
                    Some(domain) => (BELOW, domain),
                    None => ("", self.value.as_str()),
                };
                vec![match how {
                    How::Runtime => {
                        json!({ "regexp": { name: { "value": format!("{start}{}{DOT}", any_case(domain)) } } })
                    }
                    _ => {
                        let pattern = format!("{start}{}{DOT}", domain.replace('.', "\\."));
                        json!({ "regexp": { name: { "value": pattern, "case_insensitive": true } } })
                    }
                }]
            }
            _ => self.spellings().iter().map(|value| term(value)).collect(),
        }
    }

    /// The ways this IOC can be written as text. An IPv6 address has more than one:
    /// 2001:db8::1, 2001:db8:0:0:0:0:0:1 and 2001:0db8:0000:0000:0000:0000:0000:0001.
    /// So has a file name with letters such as É, whose case Elasticsearch doesn't ignore.
    fn spellings(&self) -> BTreeSet<String> {
        let mut all = BTreeSet::from([self.value.clone()]);
        if let Ok(ip) = self.value.parse::<Ipv6Addr>() {
            let parts = |write: fn(&u16) -> String| ip.segments().iter().map(write).collect::<Vec<_>>().join(":");
            all.extend([parts(|part| format!("{part:x}")), parts(|part| format!("{part:04x}"))]);
        }
        if self.group.kind == Kind::Filename && !self.value.is_ascii() {
            all.extend([self.value.to_lowercase(), self.value.to_uppercase()]);
        }
        all
    }
}

/// In a pattern for a domain: anything below it, or nothing
pub const BELOW: &str = "(.*\\.)?";
/// Many DNS servers and resolvers log a domain with a dot at the end
pub const DOT: &str = "\\.?";

/// A pattern that matches this value in upper, lower or mixed case. Elasticsearch
/// has an option for that, but refuses it on runtime fields.
fn any_case(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphabetic() => format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase()),
            c => escape(c.encode_utf8(&mut [0; 4])),
        })
        .collect()
}

/// A pattern that matches only this text
pub fn escape(value: &str) -> String {
    let mut pattern = String::new();
    for c in value.chars() {
        if ".?+*|{}[]()\"\\#@&<>~^$".contains(c) {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern
}

/// Matches the IPv4 addresses in a range that are stored as text. An IPv6 address
/// can be written in too many ways for this.
fn range_pattern(range: &str) -> Option<String> {
    let (ip, bits) = range.split_once('/')?;
    let (ip, bits) = (ip.parse::<Ipv4Addr>().ok()?, bits.parse::<usize>().ok()?);
    let parts: Vec<String> = ip
        .octets()
        .iter()
        .enumerate()
        .map(|(i, &octet)| match bits.saturating_sub(i * 8) {
            0 => "[0-9]{1,3}".into(),
            fixed if fixed >= 8 => octet.to_string(),
            fixed => {
                let size = 1_u16 << (8 - fixed);
                let first = u16::from(octet) / size * size;
                format!("({})", (first..first + size).map(|n| n.to_string()).collect::<Vec<_>>().join("|"))
            }
        })
        .collect();
    Some(parts.join("\\."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(text: &str) -> Kind {
        parse(text).unwrap().0
    }

    fn one(text: &str) -> Ioc {
        parse_list(text).unwrap().remove(0)
    }

    fn error(text: &str) -> String {
        parse(text).unwrap_err().to_string()
    }

    #[test]
    fn a_repeated_ioc_takes_no_longer() {
        let text: String = (0..200_000).map(|n| format!("198.51.100.1,ip,comment {n}\n")).collect();
        let start = std::time::Instant::now();
        let iocs = parse_list(&text).unwrap();
        assert!(iocs.len() == 1 && iocs[0].comment.ends_with("; comment 199999"));
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn each_kind_is_recognised() {
        assert_eq!(kind("203.0.113.7"), Kind::Ip);
        assert_eq!(kind("2001:db8::1"), Kind::Ip);
        assert_eq!(kind("203.0.113.0/24"), Kind::Cidr);
        assert_eq!(kind("bad.example.com"), Kind::Subdomains);
        assert_eq!(kind(&"a".repeat(32)), Kind::Md5);
        assert_eq!(kind(&"b".repeat(40)), Kind::Sha1);
        assert_eq!(kind(&"C".repeat(64)), Kind::Sha256);
    }

    #[test]
    fn values_are_tidied() {
        assert_eq!(parse("203[.]0[.]113[.]7").unwrap().1, "203.0.113.7");
        assert_eq!(parse("Bad.Example.COM.").unwrap().1, "*.bad.example.com");
    }

    #[test]
    fn a_type_can_be_given() {
        let types =
            |text| parse_list(text).unwrap().into_iter().map(|ioc| (ioc.group.kind, ioc.value)).collect::<Vec<_>>();
        assert_eq!(types("invoice.exe,domain"), [(Kind::Subdomains, "*.invoice.exe".into())]);
        assert_eq!(types("bad.example,domain+exact"), [(Kind::Domain, "bad.example".into())]);
        assert_eq!(types("bad.example\tdomain+subdomains"), [(Kind::Subdomains, "*.bad.example".into())]);
        assert_eq!(types("*.bad.example, Domain"), [(Kind::Subdomains, "*.bad.example".into())]);
        assert_eq!(types("203.0.113.7,ip"), [(Kind::Ip, "203.0.113.7".into())]);
        assert_eq!(types("203.0.113.0/24,ip"), [(Kind::Cidr, "203.0.113.0/24".into())]);
        for bad in
            ["203.0.113.7,md5", "203.0.113.7,domain", "bad.example,ip", "bad.example,email", "a/b.exe,filename", ",ip"]
        {
            assert!(parse_list(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn email_addresses_and_file_names() {
        assert_eq!(parse("Ann.Lee+x[@]Bad[.]Example").unwrap(), (Kind::Email, "ann.lee+x@bad.example".into()));
        assert_eq!(parse("Invoice.EXE").unwrap(), (Kind::Filename, "invoice.exe".into()));
        assert_eq!(parse("rechnung_März-2026.pdf").unwrap().0, Kind::Filename);
        // The ending can be a top-level domain too, so the type decides
        assert_eq!(one("setup.zip").group.kind, Kind::Subdomains);
        assert_eq!(one("Setup.zip,filename").value, "setup.zip");
        assert_eq!(one("My Invoice (1),filename").value, "my invoice (1)");
        assert!(error("seen in evil.exe").contains("has spaces"));
        assert!(error("C:\\Temp\\evil.exe").contains("without its folder"));
        assert!(error("ann@bad").contains("is not an IP"));

        // Notes about an IOC may name them, but one after another is hidden
        assert_eq!(
            one("203.0.113.7 sent by ann@corp.example as evil.exe").comment,
            "sent by ann@corp.example as evil.exe"
        );
        for hidden in ["evil.exe and worse.exe", "ann@bad.example bob@bad.example", "evil.exe 203.0.113.7"] {
            assert!(parse_list(hidden).unwrap_err().root_cause().to_string().contains("is also an IOC"), "{hidden}");
        }

        let field = |how| [Field { name: "file.name".into(), how, nested: None }];
        // Elasticsearch ignores the case of A to Z only, and never on runtime fields
        let query = one("März.pdf,filename").query(&field(How::Keyword)).unwrap().to_string();
        for spelling in ["märz.pdf", "MÄRZ.PDF"] {
            assert!(query.contains(spelling), "{query}");
        }
        let query = one("a+b (1).exe,filename").query(&field(How::Runtime)).unwrap().to_string();
        assert!(query.contains(r"[aA]\\+[bB] \\(1\\)\\.[eE][xX][eE]"), "{query}");
    }

    #[test]
    fn urls_are_explained() {
        for (url, host) in [
            ("hxxps://bad[.]example:8443/a.php", "*.bad.example"),
            ("http://user@203.0.113.7/x", "203.0.113.7"),
            ("bad.example/a", "*.bad.example"),
        ] {
            let ioc = one(url);
            assert_eq!((ioc.value.as_str(), ioc.comment), (host, format!("URL: {url}")));
        }
        assert!(parse_list("https://bad/x").is_err());
    }

    #[test]
    fn exact_domains_leave_out_registered_domain_fields() {
        let registered = |group: &Group| group.fields.iter().any(|field| field.ends_with("registered_domain"));
        // Searches from before this carry on with the fields they started with
        assert!(registered(&Group::from_name("domain").unwrap()));
        assert_eq!(Group::from_name("domain:url.domain").unwrap().kind, Kind::Domain);
        for group in [one("bad.example,domain+exact").group, one("203.0.113.0/24").group] {
            assert!(group.is_automatic());
            assert_eq!(Group::from_name(&group.name()), Some(group));
        }
    }

    fn field(name: &str, how: How) -> Field {
        Field { name: name.into(), how, nested: None }
    }

    #[test]
    fn ips_stored_as_text_are_matched() {
        let query = |list: &str, how| one(list).query(&[field("dst_ip", how)]);
        assert_eq!(
            query("203.0.113.7", How::Keyword).unwrap()["bool"]["should"][0]["term"]["dst_ip"],
            json!("203.0.113.7")
        );
        let v6 = query("2001:db8::1", How::Keyword).unwrap()["bool"]["should"].as_array().unwrap().len();
        assert_eq!(v6, 3);
        for (range, pattern) in [
            ("203.0.113.0/24", "203\\.0\\.113\\.[0-9]{1,3}"),
            ("203.0.113.7/32", "203\\.0\\.113\\.7"),
            ("203.0.114.9/23", "203\\.0\\.(114|115)\\.[0-9]{1,3}"),
            ("10.0.0.0/8", "10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}"),
            ("10.0.0.130/30", "10\\.0\\.0\\.(128|129|130|131)"),
        ] {
            assert_eq!(range_pattern(range).unwrap(), pattern);
        }
        assert!(range_pattern("0.0.0.0/1").unwrap().len() < 1_000);
        // Nothing to look for is not the same as looking for everything
        assert_eq!(query("2001:db8::/32", How::Keyword), None);
        assert_eq!(query("203.0.113.0/24", How::Text), None);
        let nested = Field { nested: Some("net".into()), ..field("net.ip", How::Ip) };
        assert_eq!(one("203.0.113.7").query(&[nested]).unwrap()["bool"]["should"][0]["nested"]["path"], json!("net"));
    }

    #[test]
    fn subdomains_are_searched_unless_exact_is_asked_for() {
        assert_eq!(one("*.bad.example").value, one("bad.example").value);
        let fields = [field("url.domain", How::Keyword)];
        assert!(!one("bad.example,domain+exact").query(&fields).unwrap().to_string().contains(".*"));
        let query = one("*[.]Bad.example").query(&fields).unwrap();
        // With or without a dot at the end
        let pattern = json!({ "value": "(.*\\.)?bad\\.example\\.?", "case_insensitive": true });
        assert_eq!(query["bool"]["should"], json!([{ "regexp": { "url.domain": pattern } }]));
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
    fn comments_are_kept() {
        assert_eq!(one("203.0.113.7,,C2, seen twice").comment, "C2, seen twice");
        assert_eq!(one("203[.]0.113.7 - C2 server").comment, "C2 server");
        assert_eq!(one("203.0.113.7,,first\n203[.]0.113.7,,second").comment, "first; second");
        // A second IOC must not disappear into a comment
        assert!(parse_list("203.0.113.7 (198.51.100.1)").is_err());
        assert!(parse_list(",,no IOC here").is_err());
    }

    #[test]
    fn fields_can_be_changed() {
        let row = |fields: &[&str]| Row {
            ioc: "203.0.113.7".into(),
            fields: fields.iter().map(|field| field.to_string()).collect(),
            ..Row::default()
        };
        let read = |fields: &[&str]| check(&[row(fields)]).remove(0).ioc;
        let group = read(&["custom.ip", "source.ip", "custom.ip"]).unwrap().group;
        assert_eq!(group.name(), "ip:source.ip,custom.ip");
        assert_eq!(Group::from_name(&group.name()), Some(group));
        assert!(read(&["*"]).unwrap().group.is_automatic());
        assert_eq!(read(&["dst_ip", "*"]).unwrap().group.name(), "ip:*,dst_ip");
        for bad in ["", "a b", "a,b", "a*", "message"] {
            assert!(read(&[bad]).is_err(), "{bad:?} should be rejected");
        }
        let merged = merge([read(&["source.ip"]).unwrap(), read(&["custom.ip"]).unwrap()]);
        assert_eq!(merged[0].group.name(), "ip:source.ip,custom.ip");
    }

    #[test]
    fn duplicates_are_removed() {
        assert_eq!(parse_list("203.0.113.7\r\n\r\n203[.]0.113.7\r\n").unwrap().len(), 1);
    }

    #[test]
    fn hashes_and_domains_ignore_case() {
        let fields = [field("url.domain", How::Keyword), field("message", How::Text)];
        let query = one("bad.example,domain+exact").query(&fields).unwrap();
        let any = &query["bool"]["should"];
        assert_eq!(any[0]["regexp"]["url.domain"]["case_insensitive"], json!(true));
        assert_eq!(any[1]["match_phrase"]["message"], json!("bad.example"));
        let query = one("203.0.113.0/24").query(&[field("source.ip", How::Ip)]).unwrap();
        assert_eq!(query["bool"]["should"][0]["term"]["source.ip"], json!("203.0.113.0/24"));
    }

    #[test]
    fn runtime_fields_get_patterns_without_the_any_case_option() {
        let query = one("bad-1.example").query(&[field("query_name", How::Runtime)]).unwrap();
        let options = &query["bool"]["should"][0]["regexp"]["query_name"];
        assert_eq!(options, &json!({ "value": "(.*\\.)?[bB][aA][dD]-1\\.[eE][xX][aA][mM][pP][lL][eE]\\.?" }));
        // The whole of a flattened field is searched like a keyword
        let flattened = one("bad.example").query(&[field("event", How::Flattened)]);
        assert_eq!(flattened, one("bad.example").query(&[field("event", How::Keyword)]));
    }
}
