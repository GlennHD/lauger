"""Several analysts who use each other's searches, and lose access.

    python3 team.py

Compares what lauger says with what lab.py planted. Needs the lab to be running and
seeded (see README.md).
"""

import json
import sys
import threading
import time
import urllib.parse

import check
import lab
from check import NAMES, PRIVILEGES, Analyst, Server, counts, expected, ioc_list

WEB = "logs-web.lab-default"


def set_access(name, *names, **more):
    lab.call("PUT", f"_security/role/lab-{name}", {"indices": [{"names": names, "privileges": PRIVILEGES, **more}]})


def total():
    return len(lab.tiers_now())


def assert_claims(rows, truth):
    """Nothing may be missing without saying so."""
    for row in rows:
        events, there = row["events"] or 0, truth[row["ioc"]]
        assert events <= there, (row, there)
        if events < there:
            assert row["result"] == "partial" or row["events_minimum"], (row, there)
        assert row["result"] != "no match" or not there, (row, there)


def no_claims(rows):
    assert not [row for row in rows if row["result"] == "no match"], rows


def begin(analyst, slow, watcher=None):
    """Start a search, and return in the middle of it. The watcher asks how far it is."""
    id, _ = analyst.plan()
    slow.set()
    analyst.json("POST", f"/api/searches/{id}/start", {"tiers": {"frozen": "search"}}, 202)

    def done():
        report = (watcher or analyst).json("GET", f"/api/searches/{id}")["report"] or {}
        return (report.get("progress") or {}).get("done", 0)

    lab.wait_for("some progress", lambda: done() > 5)
    return id


def again(analyst, id):
    """Search new data, or carry on with someone else's search."""
    new = analyst.json("POST", f"/api/searches/{id}/again", {}, 201)["id"]
    analyst.wait(new, "ready")
    return new, analyst.start(new, "search", "complete", "partial")


def investigate(analyst, *searches):
    return analyst.json("POST", "/api/investigations", {"title": "Check", "searches": searches}, 201)["id"]


def combined(analyst, investigation):
    report = analyst.json("GET", f"/api/investigations/{investigation}/report")
    return report, {row["ioc"]: row for row in report["results"]}


def history(analyst, row):
    kind = urllib.parse.quote(row["ioc_type"], safe="")
    return analyst.json("GET", f"/api/history?ioc={row['ioc']}&ioc_type={kind}")["searches"]


def assert_hidden(analyst, id, secrets):
    """Nothing about what a search found may reach this analyst."""
    search = analyst.json("GET", f"/api/searches/{id}")
    text = json.dumps(search) + analyst.ask("GET", f"/api/searches/{id}/query")[2]
    listed = {one["id"]: one for one in analyst.json("GET", "/api/searches?limit=200")["searches"]}[id]
    assert listed["can_read"] is False and listed["matches"] is None, listed
    for path in ("events", "events.csv", "timeline", "file"):
        status, _, body = analyst.ask("GET", f"/api/searches/{id}/{path}")
        assert status == 403, f"{path}: {status}"
        text += body
    for ioc in search["iocs"]:
        page = history(analyst, ioc)
        text += json.dumps(page)
        one = next((one for one in page if one["id"] == id), None)
        assert one and one["result"] is None and one["events"] is None and not one["can_read"], one
    for news in analyst.json("GET", "/api/notifications")["notifications"]:
        if news["search"]["id"] == id:
            assert news["search"]["matches"] is None and news["kind"] != "match", news
    investigation = investigate(analyst, id)
    report, rows = combined(analyst, investigation)
    assert report["searches"][0]["part"] == "hidden" and report["coverage"] == "partial", report
    assert all(row["result"] == "partial" and not row["events"] for row in rows.values()), rows
    text += json.dumps(report)
    text += analyst.ask("GET", f"/api/investigations/{investigation}/report.html")[2]
    text += analyst.ask("GET", f"/api/investigations/{investigation}/report.csv")[2]
    assert not [secret for secret in secrets if secret in text]


def carry_on(alice, dave, erin, slow):
    """dave carries on with what alice left out, and with one that was stopped."""
    frozen = sum(nodes == {"frozen"} for nodes in lab.tiers_now().values())
    first, _ = alice.plan()
    search = alice.start(first, "exclude", "partial")
    assert counts(search["report"]) == expected(["hot", "warm", "cold"])
    taken, search = again(dave, first)
    earlier = search["report"]["earlier"]
    assert (earlier["indices"], earlier["owner"], earlier["unfinished"]) == (total() - frozen, "alice", frozen), earlier
    assert search["state"] == "complete" and search["owner"] == "dave" and counts(search["report"]) == expected()
    events = dave.json("GET", f"/api/searches/{taken}/events?limit=1000")["events"]
    assert len({(event["ioc"], event["id"]) for event in events}) == len(events) == sum(expected().values())
    assert alice.json("GET", f"/api/searches/{first}")["state"] == "partial", "her own search changed"
    print(f"  carried on with {earlier['indices']} of {total()} indices")

    stopped = begin(alice, slow)
    erin.json("POST", f"/api/admin/searches/{stopped}/stop", {"reason": "check"}, 202)
    search = alice.wait(stopped, "stopped")
    slow.clear()
    assert_claims(search["report"]["results"], expected())
    no_claims(search["report"]["results"])
    carried, search = again(dave, stopped)
    earlier = search["report"]["earlier"]
    assert 0 < earlier["indices"] < total() and counts(search["report"]) == expected(), earlier
    print(f"  carried on with {earlier['indices']} of a stopped search")

    fetched = check.frozen_fetched()
    same, search = again(dave, taken)
    assert search["report"]["earlier"]["indices"] == total() and counts(search["report"]) == expected()
    assert {row["new_events"] for row in search["report"]["results"]} == {0}
    assert check.frozen_fetched() == fetched, "frozen data was read again"
    return first, taken, stopped, carried, same, events


def searched_before(dave, rows, newest, whole):
    asked = [{"ioc": row["ioc"], "ioc_type": row["ioc_type"]} for row in rows]
    known = {one["ioc"]: one for one in dave.json("POST", "/api/history", {"iocs": asked})["iocs"]}
    for row in rows:
        one, there = known[row["ioc"]], expected()[row["ioc"]]
        assert one["searches"] == 5 and not one["hidden_results"], one
        assert one["latest"]["id"] == newest and (one["latest"]["events"] or 0) == there, one["latest"]
        assert (one["latest_match"] is None) == (there == 0), one["latest_match"]
        for search in history(dave, row):
            assert_claims([search], expected())
            assert search["result"] != "no match" or search["id"] in whole, search


def investigations(alice, dave, first, taken):
    """Searches only add up to "no match" if together they covered everything."""
    absent = [ioc for ioc, there in expected().items() if not there]
    rest, _ = dave.plan()
    search = dave.start(rest, "search", "partial", hot="exclude", warm="exclude", cold="exclude")
    assert counts(search["report"]) == expected(["frozen"])
    two = investigate(alice, first, rest)
    for investigation, whole in ((investigate(alice, first), False), (two, True)):
        report, rows = combined(dave, investigation)
        assert_claims(rows.values(), expected())
        assert {rows[ioc]["result"] for ioc in absent} == {"no match" if whole else "partial"}, rows
        assert report["coverage"] == ("complete" if whole else "partial"), report["coverage"]

    # Split by data, and the last IOC is only in one of them
    web, _ = dave.plan(WEB)
    dave.start(web, "search", "complete")
    others, _ = dave.plan("logs-endpoint.lab-default,logs-dns.lab-default,lab-firewall-*", ioc_list()[:-1])
    dave.start(others, "search", "complete")
    _, rows = combined(dave, investigate(dave, web, others))
    assert_claims(rows.values(), expected())
    assert rows["203.0.113.250"]["result"] == "no match", rows["203.0.113.250"]
    last = rows[ioc_list()[-1]]
    assert last["result"] == "partial" and "not asked" in last["reasons"], last

    # Filters and a shorter time cover less
    filtered, _ = dave.plan(filters=[{"field": "host.name", "operator": "is", "values": ["nowhere"]}])
    dave.start(filtered, "search", "complete", "partial")
    short, _ = dave.plan(last="20d")
    dave.start(short, "search", "complete")
    for searches in ((filtered, first), (first, short), (filtered, short, web)):
        _, rows = combined(dave, investigate(dave, *searches))
        assert_claims(rows.values(), expected())
        no_claims(rows.values())
    return two


def limited(bob, carol, dave, erin, searches, secrets):
    for analyst in (bob, carol, erin):
        for id in searches:
            assert_hidden(analyst, id, secrets)
            analyst.json("POST", f"/api/searches/{id}/again", {}, 403)
    own, _ = bob.plan(WEB)
    assert counts(bob.start(own, "search", "complete")["report"]) == expected(data="logs-web")
    _, rows = combined(bob, investigate(bob, own, searches[0]))
    assert_claims(rows.values(), expected())
    no_claims(rows.values())
    part, _ = carol.plan(WEB)
    report = carol.start(part, "search", "partial")["report"]
    seen = counts(report)
    assert 0 < sum(seen.values()) < sum(expected(data="logs-web").values()), seen
    for analyst in (carol, dave):
        # Nobody may take it for a search of all events
        assert_claims(report["results"], expected(data="logs-web"))
        assert_claims([one for row in report["results"] for one in history(analyst, row) if one["id"] == part],
                      expected(data="logs-web"))
    _, rows = combined(dave, investigate(dave, part))
    assert_claims(rows.values(), expected(data="logs-web"))
    assert "limited by a role" in rows["203.0.113.250"]["reasons"], rows["203.0.113.250"]
    _, search = again(dave, part)
    assert counts(search["report"]) == expected(data="logs-web"), search["report"]["earlier"]
    assert search["state"] == "complete"
    # With a search of everything next to it, hers takes nothing away
    whole, rows = combined(dave, investigate(dave, part, search["id"]))
    assert whole["coverage"] == "complete" and rows["203.0.113.250"]["result"] == "no match", rows["203.0.113.250"]


def late_event(alice, taken):
    """An event for a time that was searched before"""
    now = sorted(lab.tiers_now().items())
    index = next(name for name, nodes in now if nodes == {"hot"} and name.startswith(".ds-logs-web"))
    old = lab.call("GET", f"{index}/_search?q=@timestamp:*&size=1&sort=@timestamp")["hits"]["hits"][0]["_source"]
    id = lab.call("POST", f"{WEB}/_doc?refresh=true", {**old, "source": {"ip": "203.0.113.250"}})["_id"]
    try:
        truth = {**expected(), "203.0.113.250": 1}
        newest, search = again(alice, taken)
        assert search["report"]["earlier"]["indices"] == total() - 1, search["report"]["earlier"]
        assert counts(search["report"]) == truth
        _, rows = combined(alice, investigate(alice, taken, newest))
        assert_claims(rows.values(), truth)
        return newest
    finally:
        lab.call("DELETE", f"{index}/_doc/{id}?refresh=true")


def losing_access(server, alice, dave, slow, searches, secrets):
    running = begin(alice, slow)
    set_access("alice", WEB)
    slow.clear()
    state = alice.wait(running, "partial", "failed", "complete")["state"]
    search = dave.json("GET", f"/api/searches/{running}")
    print(f"  a search that lost access while it ran is {state}, with {search['report']['not_searched_count']} gaps")
    assert state in ("partial", "failed")
    assert_claims(search["report"]["results"], expected())
    no_claims(search["report"]["results"])
    alice = Analyst(server, "alice")
    for id in (*searches, running):
        assert_hidden(alice, id, secrets)

    # What she can still read, she searches herself
    new = alice.json("POST", f"/api/searches/{searches[0]}/again", {}, 201)["id"]
    search = alice.wait(new, "ready", "failed")
    print(f"  searching again without access: {search['state']}, {search['message']}")
    if search["state"] == "ready":
        report = alice.start(new, "search", "complete", "partial")["report"]
        print(f"    {report['earlier']}, {report['coverage']}")
        assert_claims(report["results"], expected(data="logs-web"))
        assert not report["earlier"]["indices"], report["earlier"]

    # She sees all of the data, but not every event
    set_access("alice", *NAMES, query={"term": {"host.name": "web-1"}})
    alice = Analyst(server, "alice")
    own, _ = alice.plan()
    alone = alice.start(own, "search", "partial")["report"]
    no_claims(alone["results"])
    alone = counts(alone)
    _, search = again(alice, searches[0])
    print(f"  seeing {sum(alone.values())} of {sum(expected().values())} events: {search['report']['earlier']}")
    assert counts(search["report"]) == alone, "it has events that she can't see"


def run():
    check.users()
    slow = threading.Event()
    delay = check.Proxy(lambda path, body: time.sleep(0.5) if slow.is_set() and "/_search?" in f"{path}?" else None)
    options = ["--admin-role", "lab-admin", "--dir", "team"]
    try:
        with Server(*options, elastic=delay.url) as server:
            alice, bob, carol, dave, erin = (Analyst(server, name) for name in ("alice", "bob", "carol", "dave", "erin"))
            first, taken, stopped, carried, same, events = carry_on(alice, dave, erin, slow)
            secrets = {event["id"] for event in events} | {event["index"] for event in events}
            rows = dave.json("GET", f"/api/searches/{same}")["report"]["results"]
            searched_before(dave, rows, same, {taken, carried, same})
            two = investigations(alice, dave, first, taken)
            print("  history and investigations are right")
            limited(bob, carol, dave, erin, (first, taken, stopped), secrets)
            newest = late_event(alice, taken)
            print("  a late event was found")
            losing_access(server, alice, dave, slow, (newest, first), secrets)
        # A restart changes none of it
        with Server(*options) as server:
            dave, bob = Analyst(server, "dave"), Analyst(server, "bob")
            assert counts(dave.json("GET", f"/api/searches/{taken}")["report"]) == expected()
            report, rows = combined(dave, two)
            assert report["coverage"] == "complete"
            assert_claims(rows.values(), expected())
            assert_hidden(bob, taken, secrets)
    finally:
        check.users()


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit(__doc__)
    began = time.time()
    run()
    print(f"ok ({time.time() - began:.0f}s)")
