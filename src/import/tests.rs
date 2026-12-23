use super::*;

fn now() -> Time {
    Time::parse("2026-06-01T00:00:00Z").unwrap()
}

fn import(text: &str) -> Import {
    read(text, None, now()).unwrap()
}

/// "value type" of each IOC, with "- " before those that are not selected
fn iocs(import: &Import) -> Vec<String> {
    let line = |f: &Found| format!("{}{} {}", if f.selected { "" } else { "- " }, f.ioc, f.ioc_type);
    import.iocs.iter().map(line).collect()
}

const MISP: &str = include_str!("samples/misp.json");
const STIX: &str = include_str!("samples/stix.json");

#[test]
fn misp_events_keep_every_attribute() {
    let found = import(MISP);
    assert_eq!(found.format, "MISP JSON");
    assert_eq!(
        iocs(&found),
        [
            "203.0.113.7 ip",
            "- 203.0.113.8 ip",
            "- 203.0.113.9 ip",
            "*.bad.example domain+subdomains",
            "198.51.100.1 ip",
            "198.51.100.2 ip",
            "- *.url.example domain+subdomains",
            "someone@bad.example email",
            "44d88612fea8a8f36de82e1278abb02f md5",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709 sha1",
        ]
    );
    let comment = |i: usize| (found.iocs[i].comment.as_str(), found.iocs[i].mark.as_str());
    assert_eq!(comment(0), ("C2; MISP: Phishing wave", ""));
    assert_eq!(comment(1).1, "not for detection (to_ids is off)");
    assert_eq!(comment(2).1, "deleted in MISP");
    assert!(comment(5).0.contains("port 443"), "{:?}", comment(5));
    // One for the value that is no IP, the item that is no
    // attribute and the proposal
    let problems: Vec<&str> = found.problems.iter().map(|p| p.text.as_str()).collect();
    assert_eq!(problems, ["not-an-ip", "7", "203.0.113.66"]);
}

#[test]
fn misp_search_replies_are_read() {
    let attribute = r#"{"type": "ip-dst", "value": "203.0.113.7", "to_ids": true, "Event": {"info": "Wave"}}"#;
    for reply in [
        format!(r#"{{"response": {{"Attribute": [{attribute}]}}}}"#),
        format!(r#"{{"response": [{{"Event": {{"info": "Wave", "Attribute": [{attribute}]}}}}]}}"#),
        format!(r#"[{{"Event": {{"info": "Wave", "Attribute": [{attribute}]}}}}]"#),
    ] {
        let found = import(&reply);
        assert_eq!(iocs(&found), ["203.0.113.7 ip"], "{reply}");
        assert_eq!(found.iocs[0].comment, "MISP: Wave");
    }
}

#[test]
fn misp_csv_is_read_as_misp() {
    let found = import(concat!(
        "uuid,event_id,category,type,value,comment,to_ids,timestamp,object_relation,attribute_tag\n",
        "\"a\",1,\"Network activity\",\"ip-dst\",\"203.0.113.7\",\"C2, seen\",1,1767225600,\"\",\"\"\n",
        "\"b\",1,\"Network activity\",\"domain\",\"bad.example\",\"\",0,1767225600,\"\",\"\"\n",
        "\"c\",1,\"Payload delivery\",\"filename|sha1\",\"a.exe|da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"\",1,1,\"\",\"\"\n",
        "\"d\",1,\"Other\",\"text\",\"hello\",\"\",0,1,\"\",\"\"\n",
        "\"e\",1\n",
    ));
    assert_eq!(found.format, "MISP CSV");
    assert_eq!(
        iocs(&found),
        ["203.0.113.7 ip", "- *.bad.example domain+subdomains", "da39a3ee5e6b4b0d3255bfef95601890afd80709 sha1"]
    );
    assert_eq!(found.iocs[0].comment, "C2, seen");
    assert_eq!(found.problems.iter().map(|p| p.at.as_str()).collect::<Vec<_>>(), ["line 5", "line 6"]);
}

#[test]
fn stix_indicators_are_read_or_explained() {
    let found = import(STIX);
    assert_eq!(found.format, "STIX 2");
    assert_eq!(
        iocs(&found),
        [
            "203.0.113.7 ip",
            "198.51.100.0/24 cidr",
            "*.bad.example domain+subdomains",
            "a.exe filename",
            "44d88612fea8a8f36de82e1278abb02f md5",
            "- 203.0.113.50 ip",
            "- 203.0.113.51 ip",
            "203.0.113.52 ip",
            "- 203.0.113.53 ip",
        ]
    );
    let marks: Vec<&str> = found.iocs[5..].iter().map(|f| f.mark.as_str()).collect();
    assert_eq!(marks, ["expired 2026-01-01", "revoked", "expires 2027-01-01", "an observable, not an indicator"]);
    assert_eq!(found.iocs[0].comment, "C2 address; Seen in March");
    let reasons: Vec<&str> = found.problems.iter().map(|p| p.reason.as_str()).collect();
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert!(reasons[0].contains("AND"), "{reasons:?}");
    assert!(reasons[1].contains("REPEATS"), "{reasons:?}");
    assert!(reasons[2].contains("snort"), "{reasons:?}");
    assert_eq!(found.notes, ["Objects that are not indicators were not read: 1 malware, 1 relationship."]);
}

#[test]
fn stix_patterns() {
    let values = |pattern: &str| {
        stix_pattern(pattern)
            .map(|values| values.into_iter().map(|v| v.map(|v| v.1).unwrap_or_else(|_| "?".into())).collect::<Vec<_>>())
    };
    assert_eq!(values("[domain-name:value = 'a.example']").unwrap(), ["a.example"]);
    assert_eq!(values("[ipv4-addr:value IN ('203.0.113.1', '203.0.113.2')] /* note */").unwrap().len(), 2);
    assert_eq!(
        values("([ipv4-addr:value = 'a'] OR [ipv6-addr:value = 'b']) OR [url:value = 'it\\'s']").unwrap(),
        ["a", "b", "it's"]
    );
    assert_eq!(values("[file:hashes.'SHA-256' = 'x' OR file:hashes.\"MD5\" = 'y']").ok(), None);
    assert_eq!(
        values("[network-traffic:dst_ref.value = 'a' OR email-message:to_refs[0].value = 'b']").unwrap(),
        ["a", "?"]
    );
    for refused in [
        "[ipv4-addr:value = 'a' AND ipv4-addr:value = 'b']",
        "[ipv4-addr:value = 'a'] FOLLOWEDBY [ipv4-addr:value = 'b']",
        "[ipv4-addr:value = 'a'] START t'2026-01-01T00:00:00Z' STOP t'2026-02-01T00:00:00Z'",
        "[ipv4-addr:value = 'a'",
        "[ipv4-addr:value = 'a']]",
        "[ipv4-addr:value = 'a] ",
        "",
    ] {
        assert!(values(refused).is_err(), "{refused}");
    }
    for unsupported in [
        "[ipv4-addr:value != 'a']",
        "[ipv4-addr:value NOT = 'a']",
        "[domain-name:value LIKE '%.example']",
        "[domain-name:value MATCHES '.*']",
        "[file:size = 5]",
        "[domain-name:value ISSUBSET 'a']",
    ] {
        assert_eq!(values(unsupported).unwrap(), ["?"], "{unsupported}");
    }
    let deep = format!("{}ipv4-addr:value = 'a'{}", "(".repeat(100_000), ")".repeat(100_000));
    assert!(values(&deep).unwrap_err().contains("deeply"));
}

#[test]
fn csv_columns_are_guessed_and_can_be_chosen() {
    let text =
        "Indicator;Kind;Note;Seen by\n203.0.113.7;IPv4;C2;ann\nsetup.exe;Domain;\"a; b\"\n\nnonsense;;odd\n;;no ioc\n";
    let found = import(text);
    assert_eq!(iocs(&found), ["203.0.113.7 ip", "*.setup.exe domain+subdomains"]);
    assert_eq!(
        found.columns.iter().map(|c| c.used_as).collect::<Vec<_>>(),
        [Use::Ioc, Use::Type, Use::Comment, Use::Comment]
    );
    assert_eq!(found.iocs[0].comment, "C2; Seen by: ann");
    assert_eq!(found.iocs[1].comment, "a; b");
    assert_eq!(found.problems.iter().map(|p| p.at.as_str()).collect::<Vec<_>>(), ["line 5", "line 6"]);

    let chosen = read(text, Some(&[Use::Ioc, Use::Ignore, Use::Comment, Use::Ignore]), now()).unwrap();
    assert_eq!(iocs(&chosen), ["203.0.113.7 ip", "setup.exe filename"]);
    assert!(chosen.notes.contains(&"Kind was left out.".to_string()), "{:?}", chosen.notes);
    assert!(read(text, Some(&[Use::Ioc]), now()).is_err());
}

#[test]
fn email_addresses_and_file_names_next_to_other_iocs_are_about_those() {
    let found = import("hash,name,reporter\n44d88612fea8a8f36de82e1278abb02f,eicar.exe,ann@corp.example\n");
    assert_eq!(iocs(&found), ["44d88612fea8a8f36de82e1278abb02f md5"]);
    assert!(found.iocs[0].comment.contains("eicar.exe"), "{}", found.iocs[0].comment);
    assert!(found.notes.iter().any(|note| note.contains("look like IOCs")), "{:?}", found.notes);
    let found = import("sender,attachment\nann@bad.example,invoice.docm\n");
    assert_eq!(iocs(&found), ["ann@bad.example email", "invoice.docm filename"]);
}

#[test]
fn plain_lists_and_two_columns_of_iocs() {
    // No heading, so the first line is data, and a mistake on it is not lost
    let found = import("203.0.113\n203[.]0[.]113[.]7\nhxxp://url.example/a.php\n");
    assert_eq!(iocs(&found), ["203.0.113.7 ip", "- *.url.example domain+subdomains"]);
    assert_eq!(found.problems[0].at, "line 1");
    assert!(found.iocs[1].comment.starts_with("URL: "));
    let found = import("src,dst,label\n203.0.113.1,203.0.113.2,x\n203.0.113.3,,y\n");
    assert_eq!(found.iocs.len(), 3);
    let found = import("[.] is used here\n");
    assert_eq!((found.format, found.problems.len()), ("CSV", 1));
}

#[test]
fn the_list_can_be_searched_and_text_cannot_break_out_of_a_comment() {
    let found = import(
        r#"{"Event": {"info": "x\n198.51.100.9", "Attribute": [
            {"type": "ip-dst", "value": "203.0.113.7", "comment": "a\r\nb\u001b[2J", "to_ids": true},
            {"type": "ip-dst", "value": "203.0.113.8", "to_ids": false},
            {"type": "text", "value": "y\n198.51.100.10"}]}}"#,
    );
    let list = found.as_list();
    let iocs = ioc::parse_list(&list).unwrap();
    assert_eq!(iocs.iter().map(|ioc| ioc.value.as_str()).collect::<Vec<_>>(), ["203.0.113.7"]);
    assert!(!list.contains('\u{1b}'));
    assert!(list.contains("# 203.0.113.8,ip,"), "{list}");
    let samples = [import(MISP), import(STIX)];
    for found in samples {
        ioc::parse_list(&found.as_list()).unwrap();
    }
}

#[test]
fn bad_files_are_refused() {
    let deep = format!("{}{}", "[{\"a\":".repeat(1000), "}]".repeat(1000));
    for (text, reason) in [
        ("", "empty"),
        ("<stix:STIX_Package/>", "XML"),
        ("{\"a\": 1}", "neither"),
        ("{\"a\": ", "JSON"),
        (deep.as_str(), "deeply"),
        ("a\0b", "UTF-8"),
    ] {
        let error = format!("{:#}", read(text, None, now()).unwrap_err());
        assert!(error.contains(reason), "{error}");
    }
    assert!(read(&"a".repeat(MAX_BYTES + 1), None, now()).is_err());
    let many: String = (0..=MAX_ENTRIES).map(|n| format!("10.0.{}.{}\n", n / 256, n % 256)).collect();
    assert!(read(&many, None, now()).is_err());
}
