//! Finding IOCs in ordinary text, such as a threat report, an email or a web page that
//! someone pasted.
//!
//! Text also holds harmless links, names of ordinary files and numbers of versions. So
//! whatever isn't clearly meant as an IOC is listed but not selected, and says why.

use super::{About, Import, MAX_ENTRIES, clean, kind_of};
use crate::ioc::Kind;
use anyhow::{Result, ensure};
use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::Range;

/// Stands behind each dot, colon or @ that was written so that nobody can click it. No
/// text has it, because it is for private use.
const MARK: char = '\u{e000}';
const DEFANGED: [(&str, &str); 18] = [
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[dot]", "."),
    ("(dot)", "."),
    ("{dot}", "."),
    ("[DOT]", "."),
    ("(DOT)", "."),
    ("[:]", ":"),
    ("[://]", "://"),
    ("[@]", "@"),
    ("(@)", "@"),
    ("[at]", "@"),
    ("(at)", "@"),
    ("[AT]", "@"),
    ("(AT)", "@"),
    // Only one side of the dot, and as in a pattern
    ("[.", "."),
    ("\\.", "."),
];
/// Endings of domains that are also those of files with code or notes
const ALSO_FILES: &[&str] = &["cc", "cs", "md", "mm", "pl", "pm", "ps", "py", "rs", "sh", "so", "zip", "app"];
/// The longer endings that most domains have. Two letters are always a country.
const USUAL: &[&str] = &[
    "com",
    "net",
    "org",
    "info",
    "biz",
    "edu",
    "gov",
    "mil",
    "int",
    "name",
    "pro",
    "xyz",
    "top",
    "online",
    "site",
    "shop",
    "store",
    "club",
    "live",
    "life",
    "icu",
    "vip",
    "app",
    "dev",
    "cloud",
    "tech",
    "space",
    "website",
    "work",
    "click",
    "link",
    "fun",
    "buzz",
    "win",
    "bid",
    "loan",
    "zip",
    "mov",
    "today",
    "world",
    "news",
    "email",
    "support",
    "services",
    "digital",
    "agency",
    "company",
    "network",
    "solutions",
    "center",
    "group",
    "host",
    "press",
    "rest",
    "cyou",
    "sbs",
    "lol",
    "monster",
    "quest",
    "bond",
    "asia",
    "mobi",
    "page",
    "example",
    "test",
    "onion",
];

/// A word of the text that can be an IOC
struct Word<'a> {
    /// Without the marks
    text: String,
    defanged: bool,
    /// The word before it on its line
    before: &'a str,
}

impl Import {
    pub(super) fn report(&mut self, text: &str) -> Result<()> {
        self.format = "text";
        let mut text = text.replace(MARK, " ");
        for (written, meant) in DEFANGED {
            text = text.replace(written, &format!("{meant}{MARK}"));
        }
        let is_defanged =
            |word: &str| word.contains(MARK) || word.get(..4).is_some_and(|start| start.eq_ignore_ascii_case("hxxp"));
        // If the writer took care to defang, whatever isn't defanged is most likely harmless
        let careful = text.split(ends_word).any(|word| is_defanged(word) && find(&word.replace(MARK, "")).is_some());

        let mut known: HashMap<(String, &'static str), usize> = HashMap::new();
        for (i, line) in text.lines().enumerate() {
            let at = format!("line {}", i + 1);
            let words: Vec<&str> = line.split(ends_word).filter(|word| !word.is_empty()).collect();
            for (n, &word) in words.iter().enumerate() {
                let before = if n > 0 { words[n - 1] } else { "" };
                let start = word.as_ptr() as usize - line.as_ptr() as usize;
                let place = start..start + word.len();
                let word = Word { text: word.replace(MARK, ""), defanged: is_defanged(word), before };
                let Some((value, kind)) = find(&word.text) else {
                    if let Some(reason) = near_miss(&word) {
                        self.problem(&at, &word.text, reason);
                    }
                    continue;
                };
                let mut about = About::default();
                if words.len() > 1 || value.contains('/') {
                    about.comment.push(around(line, place));
                }
                about.marks.extend(doubt(&word, value, kind, careful).map(String::from));
                let (iocs, problems) = (self.iocs.len(), self.problems.len());
                self.add(&at, value, "", &about);
                ensure!(problems <= MAX_ENTRIES && iocs <= MAX_ENTRIES, "the text holds more than {MAX_ENTRIES} IOCs");
                if self.iocs.len() == iocs {
                    continue;
                }
                // Without the address once more, which could be clicked
                self.iocs[iocs].comment = about.comment.concat();
                // A report names the same one again and again. Where it is clearest counts.
                let Some(new) = self.iocs.last() else { continue };
                let key = (new.ioc.clone(), new.ioc_type);
                match known.get(&key) {
                    None => {
                        known.insert(key, iocs);
                    }
                    Some(&first) => {
                        let new = self.iocs.pop();
                        if let Some(new) = new.filter(|new| new.selected && !self.iocs[first].selected) {
                            self.iocs[first] = new;
                        }
                    }
                }
            }
        }
        ensure!(!(self.iocs.is_empty() && self.problems.is_empty()), "no IOCs were found in this text");
        Ok(())
    }
}

fn ends_word(c: char) -> bool {
    c.is_whitespace() || c.is_control() || "\"'`<>|,;()[]{}“”‘’«»…→•".contains(c)
}

/// What can stand around an IOC, and isn't a part of it
const AROUND: &str = ".:!?=/\\-–—_*#~&";

/// The part of a word that is an IOC, and its type
fn find(word: &str) -> Option<(&str, Kind)> {
    let trimmed = word.trim_matches(|c| AROUND.contains(c));
    let below = word.find("*.").map(|start| word[start..].trim_end_matches(|c| AROUND.contains(c))); // "*.bad.example"
    if let Some(found) = below.and_then(whole).or_else(|| whole(trimmed)) {
        return Some(found);
    }
    // "md5=...", "IP:198.51.100.7"
    let named = trimmed.split_once(['=', ':']).map(|(_, rest)| rest.trim_matches(|c| AROUND.contains(c)));
    // "C:\Users\Public\update.exe", "/tmp/update.sh"
    let in_folder = trimmed.rsplit(['/', '\\']).next().filter(|name| name.len() < trimmed.len());
    let is_no_name = |(_, kind): &(&str, Kind)| *kind != Kind::Subdomains;
    named.and_then(whole).or_else(|| in_folder.and_then(whole).filter(is_no_name))
}

fn whole(text: &str) -> Option<(&str, Kind)> {
    let kind = kind_of(text)?;
    // "e.g" and "3.x" would be domains too
    let ending = host(text).rsplit('.').next().unwrap_or_default();
    let is_ending = ending.len() >= 2 && ending.chars().all(|c| c.is_ascii_alphabetic());
    (kind != Kind::Subdomains || is_ending || ending.starts_with("xn--")).then_some((text, kind))
}

fn host(text: &str) -> &str {
    let text = text.split_once("://").map_or(text, |(_, rest)| rest);
    let text = text.split(['/', '?', '#']).next().unwrap_or_default();
    match text.split_once(':') {
        Some((host, port)) if !port.contains(':') => host,
        _ => text,
    }
}

/// Looks like an IOC that lauger can't search, so it must be said
fn near_miss(word: &Word) -> Option<String> {
    let text = word.text.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let hex = text.rsplit([':', '=']).next().unwrap_or_default();
    if hex.len() >= 24 && hex.chars().all(|c| c.is_ascii_hexdigit()) && hex.contains(|c: char| c.is_ascii_digit()) {
        return Some(match hex.len() {
            56 | 96 | 128 => "only MD5, SHA-1 and SHA-256 hashes can be searched".into(),
            length => format!("this looks like part of a hash, with {length} characters"),
        });
    }
    (word.defanged && text.contains('.')).then(|| "it was not understood".into())
}

/// Why it may not be meant as an IOC
fn doubt(word: &Word, value: &str, kind: Kind, careful: bool) -> Option<&'static str> {
    match kind {
        Kind::Ip | Kind::Cidr => {
            let address = host(value).parse::<IpAddr>().ok();
            let private = address.is_some_and(|ip| match ip {
                IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified(),
                IpAddr::V6(ip) => {
                    ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local() || ip.is_unspecified()
                }
            });
            let before = word.before.trim_end_matches([':', '.']).to_lowercase();
            if private {
                Some("a private address")
            } else if !word.defanged
                && ["version", "versions", "v", "ver", "build", "release"].contains(&before.as_str())
            {
                Some("can be the number of a version")
            } else {
                None
            }
        }
        _ if word.defanged => None,
        Kind::Domain | Kind::Subdomains => {
            let (name, ending) = host(value).rsplit_once('.')?;
            let lower = ending.to_ascii_lowercase();
            let sentence = ending.starts_with(|c: char| c.is_ascii_uppercase())
                && name.ends_with(|c: char| c.is_ascii_lowercase());
            if careful {
                Some("not defanged, unlike others")
            } else if sentence || !(lower.len() == 2 || lower.starts_with("xn--") || USUAL.contains(&lower.as_str())) {
                Some("may not be a domain")
            } else if !value.contains("://") && ALSO_FILES.contains(&lower.as_str()) {
                Some("can be a file")
            } else {
                None
            }
        }
        Kind::Email => Some("not defanged, so it can be a contact"),
        Kind::Filename => Some("can be a harmless file"),
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 => None,
    }
}

/// What the text says next to it, written as it was, so that nobody can click it
fn around(line: &str, place: Range<usize>) -> String {
    const EACH_SIDE: usize = 60;
    let from = line[..place.start].char_indices().rev().nth(EACH_SIDE).map(|(i, _)| i);
    let to = line[place.end..].char_indices().nth(EACH_SIDE).map(|(i, _)| place.end + i);
    let (mut before, mut after) = (&line[from.unwrap_or(0)..place.start], &line[place.end..to.unwrap_or(line.len())]);
    // Only whole words
    if from.is_some() {
        before = before.split_once(' ').map_or(before, |(_, rest)| rest);
    }
    if to.is_some() {
        after = after.rsplit_once(' ').map_or(after, |(rest, _)| rest);
    }
    let part = format!("{before}{}{after}", &line[place]);
    let marked = [("://", "[://]"), (".", "[.]"), (":", "[:]"), ("@", "[@]")];
    let text = marked.iter().fold(part, |text, (meant, safe)| text.replace(&format!("{meant}{MARK}"), safe));
    let cut = |is_cut: bool| if is_cut { "…" } else { "" };
    format!("{}{}{}", cut(from.is_some()), clean(&text, 280), cut(to.is_some()))
}
