//! The report of an investigation as a file to hand on: a web page that needs nothing
//! else and prints well, or a table of the IOCs as CSV. Both say what was not searched.
//!
//! IOCs, comments and names of data are untrusted, so everything goes through `esc`.

use crate::api::csv_cell;
use serde_json::{Value, json};
use std::fmt::Write;

const STYLE: &str = "
body { font: 14px/1.5 'Segoe UI', system-ui, sans-serif; color: #182126; max-width: 1100px; margin: 32px auto; padding: 0 20px; }
h1 { font-size: 24px; margin: 0 0 4px; } h2 { font-size: 17px; margin: 28px 0 8px; }
p { margin: 6px 0; } .dim { color: #586670; } .text { white-space: pre-wrap; overflow-wrap: anywhere; }
table { width: 100%; border-collapse: collapse; margin: 8px 0; }
th, td { text-align: left; vertical-align: top; padding: 5px 10px 5px 0; border-bottom: 1px solid #d3dade; overflow-wrap: break-word; }
th { color: #586670; font-size: 13px; } .num { text-align: right; white-space: nowrap; } .mono { font-family: ui-monospace, Consolas, monospace; font-size: 13px; }
.long { display: inline-block; min-width: 9em; overflow-wrap: anywhere; }
.match { color: #1f7a3d; font-weight: 600; } .partial { color: #8a5300; font-weight: 600; }
.box { padding: 10px 14px; border: 1px solid #d3dade; border-left-width: 5px; margin: 14px 0; } .box.warn { border-color: #8a5300; } .box.good { border-color: #1f7a3d; }
.note { border-top: 1px solid #d3dade; padding: 8px 0; }
@media print { body { margin: 0; max-width: none; } tr, .note, .box { break-inside: avoid; } }
";

/// Text for a web page
fn esc(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn text(value: &Value) -> String {
    esc(value.as_str().unwrap_or_default())
}

/// "2026-07-01T10:00:00.123+00:00" becomes "2026-07-01 10:00"
fn time(value: &Value) -> String {
    text(value).chars().take(16).collect::<String>().replace('T', " ")
}

fn day(value: &Value) -> String {
    text(value).chars().take(10).collect()
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What each reason in the report means, for someone who has never seen lauger. The
/// page has the same in `WHY`.
fn reason(name: &str) -> &str {
    match name {
        "not asked" => "some data was not searched for it",
        "other times" => "some times were not searched for it",
        "filters" => "some data was only searched with filters",
        "fields" => "some data was only searched in fewer fields",
        "not searched" => "some data could not be searched, or was left out",
        "timed out" => "some requests timed out",
        "failed" => "some requests failed",
        "excluded" => "some data was excluded by choice",
        "not searchable" => "some fields can't be searched",
        "limited by a role" => "a role hid events or fields from whoever searched",
        "not checked" => "events without a time were not checked",
        "no @timestamp" => "a matching event has no time",
        "unmapped" => "the data has no fields for it",
        "not chosen" => "no data was chosen for this type of IOC",
        "no data" => "there was no data to search",
        "hidden" => "some searches are hidden from whoever made this report",
        "running" => "a search is still running",
        "nothing searched" => "a search did not search anything",
        "older version" => "an older version of lauger missed some ways to log this",
        "lost" => "the results of a search are gone",
        other => other,
    }
}

fn reasons(row: &Value) -> String {
    let mut names: Vec<&str> = list(&row["reasons"]).filter_map(Value::as_str).collect();
    // The others say more exactly why
    let exact =
        ["timed out", "failed", "excluded", "not searchable", "limited by a role", "older version", "not chosen"];
    if names.iter().any(|name| exact.contains(name)) {
        names.retain(|name| *name != "not searched");
    }
    names.into_iter().map(reason).collect::<Vec<_>>().join("; ")
}

fn events(row: &Value) -> String {
    let minimum = if row["events_minimum"] == true { "+" } else { "" };
    format!("{}{minimum}", number(&row["events"]))
}

fn ioc_type(name: &Value) -> &'static str {
    match name.as_str().unwrap_or_default() {
        "ip" => "IP",
        "cidr" => "IP range",
        "domain+exact" => "Exact domain",
        "domain+subdomains" => "Domain and subdomains",
        "md5" => "MD5",
        "sha1" => "SHA-1",
        "sha256" => "SHA-256",
        _ => "",
    }
}

fn filter(filter: &Value) -> String {
    let values: Vec<String> = list(&filter["values"]).map(text).collect();
    let operator = match filter["operator"].as_str().unwrap_or_default() {
        "is" => "is",
        "is_not" => "is not",
        "exists" => "exists",
        _ => "does not exist",
    };
    format!("{} {operator} {}", text(&filter["field"]), values.join(" or ")).trim_end().into()
}

fn table(out: &mut String, headings: &[&str], rows: impl Iterator<Item = Vec<String>>) {
    let headings: String = headings.iter().map(|heading| format!("<th>{heading}</th>")).collect();
    let _ = write!(out, "<table><thead><tr>{headings}</tr></thead><tbody>");
    for row in rows {
        let cells: String = row.iter().map(|cell| format!("<td>{cell}</td>")).collect();
        let _ = write!(out, "<tr>{cells}</tr>");
    }
    out.push_str("</tbody></table>");
}

/// Whether nothing matched, and only tiers are missing that were left out by choice
fn is_by_choice(row: &Value) -> bool {
    row["result"] == "partial" && row["left_out"].is_array()
}

/// The first thing to read: how far "no match" can be trusted
fn verdict(report: &Value) -> String {
    let [matches, none, until, partial, hidden] =
        ["matches", "no_matches", "no_matches_until", "partial", "hidden_searches"].map(|name| number(&report[name]));
    let by_choice = list(&report["results"]).filter(|row| is_by_choice(row)).count() as u64;
    let partial = partial.saturating_sub(by_choice);
    let until = if until > 0 { format!(" {until} had no match until a certain time,") } else { String::new() };
    let mut out = format!(
        "<p><strong>{} matched, {none} had no match,{until} and {partial} can't be ruled out.</strong></p>",
        count(matches, "IOC", "IOCs")
    );
    if by_choice > 0 {
        let _ = write!(
            out,
            "<p>{} no match in the tiers that were searched. The other tiers were left out by choice, and could have one.</p>",
            count(by_choice, "more IOC had", "more IOCs had")
        );
    }
    let complete = report["coverage"] == "complete";
    out.push_str(if complete {
        "<p>Coverage is complete: all the data below was searched for every IOC.</p>"
    } else {
        "<p>Coverage is partial: not all of the data was searched for every IOC.</p>"
    });
    if partial > 0 {
        out.push_str("<p>Where it says \"partial\", an IOC may still be there.</p>");
    }
    if hidden > 0 {
        let _ = write!(
            out,
            "<p>{} left out, because whoever made this report has no access to the data. What {} found is not in here, \
             and someone with more access can see more.</p>",
            count(hidden, "search is", "searches are"),
            if hidden == 1 { "it" } else { "they" }
        );
    }
    if !report["filters"].as_array().is_none_or(Vec::is_empty) {
        let filters: Vec<String> = list(&report["filters"]).map(filter).collect();
        let _ = write!(out, "<p>Only events where {}. This says nothing about others.</p>", filters.join(" and "));
    }
    if !report["left_out"].as_array().is_none_or(Vec::is_empty) {
        let fields: Vec<String> = list(&report["left_out"]).map(text).collect();
        let _ = write!(out, "<p>These fields were not searched: {}.</p>", fields.join(", "));
    }
    if report["no_data_before"].is_string() {
        let _ = write!(out, "<p>At least one search found no data before {}.</p>", time(&report["no_data_before"]));
    }
    if report["events_removed_at"].is_string() {
        let _ = write!(
            out,
            "<p>Copies of some matching events were removed from lauger by {}, because they had expired. The results \
             and counts here are from when the data was searched, and are unchanged.</p>",
            day(&report["events_removed_at"])
        );
    }
    format!("<div class=\"box {}\">{out}</div>", if complete { "good" } else { "warn" })
}

fn results(out: &mut String, report: &Value) {
    let of = |result: &'static str| list(&report["results"]).filter(move |row| row["result"] == result);
    let ioc = |row: &Value| format!("<span class=\"mono long\">{}</span>", text(&row["ioc"]));
    let searched = |row: &Value| {
        let indices = &row["indices"];
        format!("{} of {}", number(&indices["searched"]), number(&indices["total"]) - number(&indices["unmapped"]))
    };
    let fields = |row: &Value| {
        let only = list(&row["fields"]).map(text).collect::<Vec<_>>().join(", ");
        if list(&row["fields"]).any(|field| field == "*") { String::new() } else { format!("Only searched in {only}") }
    };
    if number(&report["matches"]) > 0 {
        out.push_str("<h2>Matches</h2>");
        table(
            out,
            &["IOC", "Type", "Comment", "Events", "First match", "Last match", "Found in", "Assessment"],
            of("match").map(|row| {
                let mark = &row["mark"];
                let mark = match mark["mark"].as_str() {
                    Some(name @ ("expected" | "suspicious")) => {
                        let by =
                            if mark["by"].is_string() { format!(" ({})", text(&mark["by"])) } else { String::new() };
                        format!("<strong>{name}</strong>: {}{by}", text(&mark["reason"]))
                    }
                    _ => "not assessed".into(),
                };
                let found =
                    row["matched_fields"].as_array().map(|all| all.iter().map(text).collect::<Vec<_>>().join(", "));
                vec![
                    ioc(row),
                    ioc_type(&row["ioc_type"]).into(),
                    text(&row["comment"]),
                    events(row),
                    time(&row["first_match"]),
                    time(&row["last_match"]),
                    found.unwrap_or_default(),
                    mark,
                ]
            }),
        );
        if of("match").any(|row| row["events_minimum"] == true) {
            out.push_str(
                "<p class=\"dim\">A plus sign means at least that many: not everything was searched for the IOC, or \
                 several searches found it and may have counted the same events.</p>",
            );
        }
    }
    if of("partial").any(|row| !is_by_choice(row)) {
        out.push_str("<h2>Partial: can't be ruled out</h2>");
        table(
            out,
            &["IOC", "Type", "Comment", "Indices searched", "Why"],
            of("partial").filter(|row| !is_by_choice(row)).map(|row| {
                vec![
                    ioc(row),
                    ioc_type(&row["ioc_type"]).into(),
                    text(&row["comment"]),
                    searched(row),
                    esc(&reasons(row)),
                ]
            }),
        );
    }
    if number(&report["no_matches_until"]) > 0 {
        out.push_str(
            "<h2>No match until a certain time</h2><p>Everything up to that time was searched for these IOCs. \
             They may be in later events, because not all of those were searched.</p>",
        );
        table(
            out,
            &["IOC", "Type", "Comment", "No match until", "Why not later"],
            of("no match until").map(|row| {
                vec![
                    ioc(row),
                    ioc_type(&row["ioc_type"]).into(),
                    text(&row["comment"]),
                    time(&row["until"]),
                    esc(&reasons(row)),
                ]
            }),
        );
    }
    if of("partial").any(is_by_choice) {
        out.push_str("<h2>No match in the tiers that were searched</h2>");
        table(
            out,
            &["IOC", "Type", "Comment", "Indices searched", "Tiers searched", "Left out by choice"],
            of("partial").filter(|row| is_by_choice(row)).map(|row| {
                let tiers = |name: &str| list(&row[name]).map(text).collect::<Vec<_>>().join(", ");
                vec![
                    ioc(row),
                    ioc_type(&row["ioc_type"]).into(),
                    text(&row["comment"]),
                    searched(row),
                    tiers("tiers"),
                    tiers("left_out"),
                ]
            }),
        );
    }
    if number(&report["no_matches"]) > 0 {
        out.push_str("<h2>No match</h2>");
        table(
            out,
            &["IOC", "Type", "Comment", "Indices searched", ""],
            of("no match").map(|row| {
                vec![ioc(row), ioc_type(&row["ioc_type"]).into(), text(&row["comment"]), searched(row), fields(row)]
            }),
        );
    }
}

/// Who the matching events are about. The page has all of them.
fn affected(out: &mut String, affected: &Value) {
    const MOST: usize = 100;
    if list(&affected["affected"]).next().is_none() {
        return;
    }
    out.push_str("<h2>Computers, users and addresses in the matches</h2>");
    let mut notes = Vec::new();
    if affected["complete"] != true {
        notes.push("There may be more, because not every matching event was searched for or saved.".to_string());
    }
    if number(&affected["expected"]) > 0 {
        let expected = count(number(&affected["expected"]), "IOC", "IOCs");
        notes.push(format!("Without the matches of {expected} that someone called expected."));
    }
    if number(&affected["total"]) > MOST as u64 {
        notes.push(format!("The first {MOST} of {}.", number(&affected["total"])));
    }
    if !notes.is_empty() {
        let _ = write!(out, "<p>{}</p>", notes.join(" "));
    }
    table(
        out,
        &["Name", "Type", "IOCs", "Events", "First", "Last"],
        list(&affected["affected"]).take(MOST).map(|row| {
            let iocs: Vec<String> = list(&row["iocs"]).map(text).collect();
            let more = if iocs.len() > 5 { format!(" and {} more", iocs.len() - 5) } else { String::new() };
            let iocs = format!("{}{more}", iocs[..iocs.len().min(5)].join(", "));
            let events = number(&row["events"]).to_string();
            let address =
                if row["address"].is_string() { format!(" ({})", text(&row["address"])) } else { String::new() };
            let name = format!("{}{address}", text(&row["name"]));
            vec![name, text(&row["kind"]), iocs, events, time(&row["first"]), time(&row["last"])]
        }),
    );
}

/// Which data was not searched, and for how many of the IOCs
fn gaps(out: &mut String, report: &Value) {
    let mut all: Vec<(&Value, Vec<&Value>)> = list(&report["gaps"]).map(|gaps| (gaps, Vec::new())).collect();
    for row in list(&report["results"]) {
        if let Some(group) = row["gaps"].as_u64().and_then(|n| all.get_mut(n as usize)) {
            group.1.push(row);
        }
    }
    all.retain(|(gaps, rows)| list(gaps).next().is_some() && !rows.is_empty());
    if all.is_empty() {
        return;
    }
    out.push_str("<h2>What was not searched</h2>");
    for (gaps, rows) in all {
        let names: Vec<String> = rows.iter().take(5).map(|row| text(&row["ioc"])).collect();
        let more = if rows.len() > 5 { format!(" and {} more", rows.len() - 5) } else { String::new() };
        let _ = write!(out, "<p>For <span class=\"mono\">{}</span>{more}:</p>", names.join(", "));
        table(
            out,
            &["Data", "Indices", "From", "To", "Why"],
            list(gaps).map(|gap| {
                let why = esc(reason(gap["reason"].as_str().unwrap_or_default()));
                let indices = number(&gap["indices"]).to_string();
                vec![
                    format!("<span class=\"long\">{}</span>", text(&gap["data"])),
                    indices,
                    day(&gap["from"]),
                    day(&gap["to"]),
                    why,
                ]
            }),
        );
    }
}

/// A web page in one file
pub fn html(investigation: &Value, report: &Value) -> String {
    let title = text(&investigation["title"]);
    let mut out = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>{title}</title><style>{STYLE}</style></head><body><h1>{title}</h1>"
    );
    let mut facts = vec![format!("Investigation {}, {}", investigation["id"], text(&investigation["status"]))];
    let name = |person: &Value| text(&person["name"]);
    if investigation["owner"].is_object() {
        facts.push(format!("led by {}", name(&investigation["owner"])));
    }
    let people: Vec<String> = list(&investigation["people"]).map(name).collect();
    if !people.is_empty() {
        facts.push(format!("with {}", people.join(", ")));
    }
    let tags: Vec<String> = list(&investigation["tags"]).map(text).collect();
    if !tags.is_empty() {
        facts.push(format!("tags: {}", tags.join(", ")));
    }
    let made_for = match report["made_for"].as_str() {
        Some(name) => format!(" by {}, with their access to the data", esc(name)),
        None => String::new(),
    };
    let _ = write!(
        out,
        "<p class=\"dim\">{}. Opened {}. All times are in UTC.</p><p class=\"dim\">Report made {}{made_for}, by lauger.</p>",
        facts.join(", "),
        day(&investigation["created"]),
        time(&report["made"])
    );
    if investigation["link"] != "" {
        let link = text(&investigation["link"]);
        let _ = write!(out, "<p>See also <a href=\"{link}\" rel=\"noreferrer\">{link}</a></p>");
    }
    for (name, heading) in [("conclusion", "Conclusion"), ("summary", "Summary")] {
        if investigation[name] != "" {
            let _ = write!(out, "<h2>{heading}</h2><p class=\"text\">{}</p>", text(&investigation[name]));
        }
    }
    out.push_str("<h2>Results</h2>");
    out.push_str(&verdict(report));
    if report["from"].is_string() {
        let _ = write!(
            out,
            "<p>The data is {}, with events from {} to {}.</p>",
            count(number(&report["indices"]), "index", "indices"),
            time(&report["from"]),
            time(&report["to"])
        );
    }
    results(&mut out, report);
    affected(&mut out, &report["affected"]);
    gaps(&mut out, report);

    out.push_str("<h2>Searches</h2>");
    let part = |id: &Value| list(&report["searches"]).find(|search| search["id"] == *id).map(|search| &search["part"]);
    table(
        &mut out,
        &["Name", "Made", "Analyst", "Data", "From", "To", "Filters", "IOCs", "State"],
        list(&investigation["searches"]).map(|search| {
            let state = match part(&search["id"]).and_then(Value::as_str) {
                Some("hidden") => format!("{}, results hidden", text(&search["state"])),
                Some("lost") => "results are gone".into(),
                _ => text(&search["state"]),
            };
            let filters: Vec<String> = list(&search["filters"]).map(filter).collect();
            let name = if search["name"].is_string() { text(&search["name"]) } else { "Untitled".into() };
            vec![
                name,
                time(&search["created"]),
                text(&search["owner"]),
                text(&search["target"]).replace(',', ", "),
                time(&search["from"]),
                time(&search["to"]),
                filters.join("; "),
                number(&search["ioc_count"]).to_string(),
                state,
            ]
        }),
    );

    let entries: Vec<&Value> = list(&investigation["timeline"]).collect();
    if !entries.is_empty() {
        out.push_str("<h2>What happened</h2>");
        let row = |entry: &&Value| vec![time(&entry["time"]), text(&entry["text"]), text(&entry["author"])];
        table(&mut out, &["Time (UTC)", "What happened", "Written by"], entries.iter().map(row));
    }

    if investigation["timeline"].is_null() {
        out.push_str("<h2>What happened</h2><p>Only the people on this investigation can see its timeline.</p>");
    }

    let steps: Vec<&Value> = list(&investigation["steps"]).collect();
    if !steps.is_empty() {
        out.push_str("<h2>Next steps</h2>");
        table(
            &mut out,
            &["Step", "Who", "Done"],
            steps.iter().map(|step| {
                let by =
                    if step["done_by"].is_string() { format!(" by {}", text(&step["done_by"])) } else { String::new() };
                let done =
                    if step["done"].is_string() { format!("{}{by}", time(&step["done"])) } else { "not yet".into() };
                vec![text(&step["text"]), text(&step["person"]["name"]), done]
            }),
        );
    }

    let notes: Vec<&Value> = list(&investigation["notes"]).filter(|note| note["text"] != "").collect();
    if !notes.is_empty() {
        out.push_str("<h2>Notes</h2>");
    }
    for note in notes {
        let edited = if note["edited"].is_object() {
            format!(", edited {}", time(&note["edited"]["time"]))
        } else {
            String::new()
        };
        let author = if note["author"].is_string() { format!("{}, ", text(&note["author"])) } else { String::new() };
        let _ = write!(
            out,
            "<div class=\"note\"><p class=\"dim\">{author}{}{edited}</p><p class=\"text\">{}</p></div>",
            time(&note["time"]),
            text(&note["text"])
        );
    }
    out.push_str(
        "<h2>How to read this</h2><ul>\
         <li>\"No match\" means that all of the data was searched for the IOC, by one search or by several together, and that none of its events matched. It says nothing about other data, or about whether the IOC is harmless.</li>\
         <li>\"No match until\" a time means the same for all of the data up to then, and nothing about later events.</li>\
         <li>\"Partial\" means that nothing has matched so far, but not everything was searched.</li>\
         <li>Each search covers events that were in Elasticsearch when it ran, as far as its analyst could read them. Events that arrived later are not covered.</li>\
         <li>Indices without a field for an IOC's type don't count as searched.</li></ul></body></html>",
    );
    out
}

/// One line for each IOC
pub fn csv(report: &Value) -> String {
    let mut out = String::from(
        "ioc,ioc_type,comment,result,coverage,reasons,events,events_minimum,first_match,last_match,matched_fields,\
         indices,indices_searched,indices_unmapped,assessment,assessment_reason,hidden_searches,made\r\n",
    );
    for row in list(&report["results"]) {
        let join = |name: &str| json!(list(&row[name]).filter_map(Value::as_str).collect::<Vec<_>>().join(" "));
        let matched = row["result"] == "match";
        // The time belongs to the answer, so it stays when somebody copies only this cell
        let result = match row["result"].as_str() {
            Some(result @ "no match until") => json!(format!("{result} {} UTC", time(&row["until"]))),
            _ => row["result"].clone(),
        };
        let cells = [
            row["ioc"].clone(),
            row["ioc_type"].clone(),
            row["comment"].clone(),
            result,
            row["coverage"].clone(),
            json!(reasons(row)),
            if row["coverage"] == "partial" && !matched { Value::Null } else { row["events"].clone() },
            if matched { row["events_minimum"].clone() } else { Value::Null },
            row["first_match"].clone(),
            row["last_match"].clone(),
            join("matched_fields"),
            row["indices"]["total"].clone(),
            row["indices"]["searched"].clone(),
            row["indices"]["unmapped"].clone(),
            row["mark"]["mark"].clone(),
            row["mark"]["reason"].clone(),
            // On every line, so that they are still there after sorting or cutting
            report["hidden_searches"].clone(),
            report["made"].clone(),
        ];
        out.push_str(&cells.iter().map(csv_cell).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_match_until_always_says_the_time() {
        let row = json!({
            "ioc": "198.51.100.7", "ioc_type": "ip", "comment": "", "result": "no match until", "coverage": "partial",
            "until": "2026-07-01T10:00:59.999+00:00", "reasons": ["other times"], "events": 0
        });
        let report = json!({
            "coverage": "partial", "matches": 0, "no_matches": 0, "no_matches_until": 1, "partial": 0, "results": [row]
        });
        let csv = csv(&report);
        assert!(csv.contains("\"no match until 2026-07-01 10:00 UTC\",\"partial\""), "{csv}");
        let html = html(&json!({}), &report);
        assert!(html.contains("1 had no match until a certain time, and 0 can't be ruled out"), "{html}");
        assert!(html.contains("<td>2026-07-01 10:00</td><td>some times were not searched for it</td>"), "{html}");
        assert!(!html.contains("<h2>No match</h2>") && !html.contains("<h2>Partial"));
    }

    #[test]
    fn a_tier_that_was_left_out_is_named() {
        let row = json!({
            "ioc": "198.51.100.7", "ioc_type": "ip", "comment": "", "result": "partial", "coverage": "partial",
            "tiers": ["hot", "warm"], "left_out": ["frozen"], "reasons": ["excluded"], "events": 0
        });
        let report = json!({
            "coverage": "partial", "matches": 0, "no_matches": 0, "no_matches_until": 0, "partial": 1, "results": [row]
        });
        let html = html(&json!({}), &report);
        assert!(html.contains("0 had no match, and 0 can't be ruled out"), "{html}");
        assert!(html.contains("1 more IOC had no match in the tiers that were searched"), "{html}");
        assert!(html.contains("<td>hot, warm</td><td>frozen</td>") && !html.contains("<h2>Partial"), "{html}");
    }
}
