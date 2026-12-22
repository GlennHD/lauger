"""Scripts that use lauger with real Elasticsearch API keys.

    python3 keys.py

Compares what lauger says with what lab.py planted. Needs the lab to be running and
seeded (see README.md).
"""

import base64
import sys
import threading
import time

import check
import lab
from check import NAMES, PRIVILEGES, WORK, Analyst, Server, counts, expected
from team import WEB, assert_claims, assert_hidden, begin, no_claims, total

secrets = []


def make_key(owner, *names, expiration=None, **more):
    """A key of this user, with less access if there are names"""
    body = {"name": f"lab-{owner}"}
    if expiration:
        body["expiration"] = expiration
    if names:
        body["role_descriptors"] = {"lab": {"indices": [{"names": names, "privileges": PRIVILEGES, **more}]}}
    key = lab.call("POST", "_security/api_key", body, auth=f"{owner}:{lab.PASSWORD}")
    secrets.extend([key["api_key"], key["encoded"]])
    return key


def revoke(key):
    lab.call("DELETE", "_security/api_key", {"ids": [key["id"]]})


class Script(Analyst):
    """Sends a key with each request, and uses only what API.md promises to keep"""

    def __init__(self, server, key):
        self.server, self.key = server, key

    def headers(self):
        return {"Authorization": f"ApiKey {self.key['encoded']}"}

    def ask(self, method, path, body=None):
        return super().ask(method, path.replace("/api/", "/api/v1/", 1), body)


def search(script, state, target=check.TARGET):
    id, _ = script.plan(target)
    return id, script.start(id, "search", state)["report"]


def full_access(server, alice, bob):
    script = Script(server, make_key("alice", *NAMES))
    id, report = search(script, "complete")
    assert counts(report) == expected(), counts(report)
    events = script.json("GET", f"/api/searches/{id}/events?limit=1000")["events"]
    assert len(events) == sum(expected().values())
    assert counts(alice.json("GET", f"/api/searches/{id}")["report"]) == expected(), "its user can read the same data"
    alice.json("POST", f"/api/searches/{id}/start", {"tiers": {}}, 403)
    assert_hidden(bob, id, {event["id"] for event in events})

    # Nothing is read twice, also not by a new key that can read the results
    again = script.json("POST", f"/api/searches/{id}/again", {}, 201)["id"]
    script.wait(again, "ready")
    report = script.start(again, "search", "complete")["report"]
    assert report["earlier"]["indices"] == total() and counts(report) == expected(), report["earlier"]
    heir = Script(server, make_key("alice"))
    again = heir.json("POST", f"/api/searches/{id}/again", {}, 201)["id"]
    heir.wait(again, "ready")
    report = heir.start(again, "search", "complete")["report"]
    assert report["earlier"]["indices"] == total() and counts(report) == expected(), report["earlier"]
    return id


def limited(server, dave, others):
    """What a key can't see is never said to be absent."""
    web = expected(data="logs-web")
    script = Script(server, make_key("alice", WEB))
    id, report = search(script, "complete", WEB)
    assert counts(report) == web
    assert script.json("GET", f"/api/searches/{others}")["can_read"] is False
    status, _, _ = script.ask("GET", f"/api/searches/{others}/events")
    assert status == 403, status
    # It can't see that the other data exists, but a name without any data is an error
    new = script.json("POST", "/api/searches", {"target": check.TARGET, "iocs": "203.0.113.1", "last": "365d"}, 201)["id"]
    assert script.wait(new, "ready", "failed")["state"] == "failed"

    hidden = {"query": {"term": {"host.name": "web-1"}}}
    fields = {"field_security": {"grant": ["*"], "except": ["source.*"]}}
    for what, key in {
        "a key that hides events": make_key("alice", WEB, **hidden),
        "a key that hides fields": make_key("alice", WEB, **fields),
        "a key with the role of a user who can't see all events": make_key("carol"),
        "a key with more access than such a user": make_key("carol", "*"),
    }.items():
        script = Script(server, key)
        id, report = search(script, "partial", WEB)
        seen = counts(report)
        assert sum(seen.values()) < sum(web.values()), (what, seen)
        assert_claims(report["results"], web)
        no_claims(report["results"])
        assert_claims(dave.json("GET", f"/api/searches/{id}")["report"]["results"], web)
        print(f"  {what}: partial, {sum(seen.values())} of {sum(web.values())} events")


def ends(server, dave, slow, what, key, end):
    """The key stops working in the middle of a search."""
    script = Script(server, key)
    id = begin(script, slow, dave)
    end()
    slow.clear()
    search = dave.wait(id, "partial", "failed", "complete", "stopped")
    assert search["state"] in ("partial", "failed"), search["state"]
    report = search["report"]
    assert_claims(report["results"], expected())
    no_claims(report["results"])
    print(f"  {what}: {search['state']}, {report['not_searched_count']} gaps, {search['message']}")
    # Another key can carry on
    heir = Script(server, make_key("alice"))
    new = heir.json("POST", f"/api/searches/{id}/again", {}, 201)["id"]
    heir.wait(new, "ready")
    report = heir.start(new, "search", "complete")["report"]
    assert counts(report) == expected(), counts(report)
    print(f"    another key carried on with {report['earlier']['indices']} of {total()} indices")
    return script


def refused(server):
    gone, late = make_key("alice"), make_key("alice", expiration="1s")
    revoke(gone)
    time.sleep(2)
    wrong = {"encoded": base64.b64encode(f"{gone['id']}:wrong".encode()).decode()}
    for key in (gone, late, wrong):
        for method, path in (("GET", "/api/searches"), ("POST", "/api/searches"), ("GET", "/api/session")):
            status, _, text = Script(server, key).ask(method, path, {} if method == "POST" else None)
            assert status == 401, f"{method} {path}: {status} {text}"


def assert_kept_secret():
    files = [path for path in (WORK / "keys").rglob("*") if path.is_file()] + [WORK / "server.log"]
    for path in files:
        data = path.read_bytes()
        assert not [secret for secret in secrets if secret.encode() in data], f"a key is in {path}"
    print(f"  no key is in any of {len(files)} files")


def run():
    check.users()
    lab.call("PUT", "_security/role/lab-keys", {"cluster": ["manage_own_api_key"]})
    for name in ("alice", "carol"):
        lab.call("PUT", f"_security/user/{name}", {"password": lab.PASSWORD, "roles": [f"lab-{name}", "lab-keys"]})
    slow = threading.Event()
    delay = check.Proxy(lambda path, body: time.sleep(0.5) if slow.is_set() and "/_search?" in f"{path}?" else None)
    try:
        with Server("--dir", "keys", elastic=delay.url) as server:
            alice, bob, dave = (Analyst(server, name) for name in ("alice", "bob", "dave"))
            others = full_access(server, alice, bob)
            print("  a key with full access found everything")
            limited(server, dave, others)
            refused(server)
            print("  revoked, expired and wrong keys are refused")
            key = make_key("alice")
            script = ends(server, dave, slow, "revoked during a search", key, lambda: revoke(key))
            key = make_key("alice", expiration="12s")
            ends(server, dave, slow, "expired during a search", key, lambda: time.sleep(12))
            lab.wait_for("lauger to refuse the revoked key", lambda: script.ask("GET", "/api/session")[0] == 401, 330)
            print("  lauger refuses the revoked key")
        assert_kept_secret()
    finally:
        check.users()


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit(__doc__)
    began = time.time()
    run()
    print(f"ok ({time.time() - began:.0f}s)")
