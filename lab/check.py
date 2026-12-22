"""Run lauger against the lab and compare it with what was planted.

    python3 check.py            all checks except sso
    python3 check.py NAME...    only some of them, such as sso

Build lauger first (cargo build --release), and fill the lab (lab.py seed).
"""

import functools
import html
import http.client
import http.cookiejar
import http.server
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

import lab

LAUGER = pathlib.Path(__file__).parent.parent / "target/release/lauger"
TARGET = "logs-*.lab-default,lab-firewall-*"
FROZEN = "partial-.ds-logs-web.lab-default-*"
COMPOSE = ["docker", "compose", "-f", str(pathlib.Path(__file__).with_name("compose.yaml"))]
WORK = pathlib.Path(tempfile.mkdtemp(prefix="lauger-check-"))
PRIVILEGES = ["read", "view_index_metadata", "monitor"]
# ILM renames standalone indices, and access goes by name
NAMES = ["logs-*", "lab-*", "partial-*", "restored-*"]


def ioc_list():
    lines = []
    for n in range(1, 5):
        lines += [f"203.0.113.{n}", f"tier{n}.bad.example", lab.planted_hash(n)]
    return lines + ["203.0.113.99", "203.0.113.250", "absent.example", lab.planted_hash(9)]


def expected(tiers=None, data=""):
    """Events that each IOC should have, if only these tiers or this data are searched"""
    counts = dict.fromkeys(ioc.replace("tier", "*.tier").replace("absent", "*.absent") for ioc in ioc_list())
    counts = {ioc: 0 for ioc in counts}
    for name, tier in lab.planted_tiers().items():
        if data in name and (tiers is None or lab.tiers_now()[name] <= set(tiers)):
            n = lab.TIERS.index(tier) + 1
            for ioc in (f"203.0.113.{n}", f"*.tier{n}.bad.example", lab.planted_hash(n)):
                counts[ioc] += 3
            counts["203.0.113.99"] += 1
    return counts


@functools.cache
def api_key():
    """One for all searches, because results are not used again for another key"""
    role = {"index": [{"names": NAMES, "privileges": PRIVILEGES}]}
    return lab.call("POST", "_security/api_key", {"name": "check", "role_descriptors": {"lauger": role}})["encoded"]


def environment(url=lab.URL):
    return {**os.environ, "ELASTIC_URL": url, "ELASTIC_API_KEY": api_key()}


def start(*args, url=lab.URL):
    (WORK / "iocs.txt").write_text("\n".join(ioc_list()))
    return subprocess.Popen(
        [LAUGER, *args], cwd=WORK, env=environment(url), text=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def lauger(*args, **more):
    process = start(*args, **more)
    text = process.communicate(timeout=1800)[0]
    return process.returncode, text


def search(out, *args, **more):
    return lauger("search", TARGET, "--iocs", "iocs.txt", "--last", "365d", "--out", out, *args, **more)


def report(out):
    last = (WORK / out).read_text().splitlines()[-1]
    record = json.loads(last)
    assert record["type"] == "report", "the search did not finish"
    return record["report"]


def counts(report):
    return {row["ioc"]: row["events"] for row in report["results"]}


def assert_complete(code, out):
    result = report(out)
    assert code == 0 and result["coverage"] == "complete", result["problem"]
    assert counts(result) == expected(), counts(result)
    for row in result["results"]:
        assert row["result"] == ("match" if row["events"] else "no match"), row
    saved = [json.loads(line) for line in (WORK / out).read_text().splitlines()]
    saved = [(e["ioc"], e["id"]) for e in saved if e["type"] == "event"]
    assert len(saved) == len(set(saved)) == sum(expected().values()), "wrong saved events"


def assert_honest(out):
    """Whatever went wrong, nothing may be claimed that isn't so."""
    result = report(out)
    truth = expected()
    assert result["coverage"] == "partial"
    for row in result["results"]:
        assert row["events"] <= truth[row["ioc"]], row
        if row["events"] < truth[row["ioc"]]:
            assert row["result"] == "partial" or row["events_minimum"], row
    return result


class Proxy:
    """Passes requests on to the real Elasticsearch, and calls `before(path,
    body)` first, so that something can happen in the middle of a search."""

    def __init__(self, before):
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                before(self.path, body)
                headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "accept-encoding")}
                upstream = http.client.HTTPConnection("127.0.0.1", 9200, timeout=170)
                upstream.request(self.command, self.path, body, headers)
                reply = upstream.getresponse()
                data = reply.read()
                self.send_response(reply.status)
                self.send_header("Content-Type", reply.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except BrokenPipeError:
                    pass  # lauger was killed

            do_POST = do_GET

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def once(match, action):
    """Do something just before the first search of a matching index."""
    lock, done = threading.Lock(), []

    def before(path, body):
        with lock:
            if not done and "/_search" in path and "_search_shards" not in path and match in path:
                done.append(path)
                action()

    return Proxy(before), done


def frozen_fetched():
    """Bytes read from the snapshots into the frozen node's cache"""
    nodes = lab.call("GET", "_searchable_snapshots/cache/stats")["nodes"].values()
    return sum(node["shared_cache"]["bytes_written_in_bytes"] for node in nodes)


# Checks


def check_plan():
    before = frozen_fetched()
    code, text = lauger("plan", TARGET, "--last", "365d")
    assert code == 0, text
    rows = [line.split() for line in text.split("Totals by")[0].splitlines() if "lab-" in line][1:]
    truth = lab.tiers_now()
    for row in rows:
        assert truth[row[-1]] == {row[1]}, row
    total = [line.split() for line in text.splitlines() if line.startswith("total")][0]
    assert total[1:4] == ["25", "39", str(25 * lab.EVENTS)], total
    size = lab.call("GET", f"{TARGET}/_stats/store")["_all"]["primaries"]["store"]["total_data_set_size_in_bytes"]
    assert abs(float(total[4]) - size / 2**20) < 0.1, (total, size)
    print(f"  read {frozen_fetched() - before} bytes of frozen data; sizes: {total[4]} MB")


def check_search():
    before = frozen_fetched()
    code, _ = search("full.ndjson", "--yes")
    assert_complete(code, "full.ndjson")
    print(f"  read {(frozen_fetched() - before) / 2**20:.1f} MB of frozen data")


def check_asks_first():
    code, text = search("asks.ndjson")
    assert code != 0 and "--yes" in text and not (WORK / "asks.ndjson").exists(), text


def check_decline_then_add():
    paths = []
    proxy = Proxy(lambda path, body: paths.append(path))
    before = frozen_fetched()
    code, _ = search("add.ndjson", "--no", url=proxy.url)
    result = assert_honest("add.ndjson")
    assert code == 1 and paths and not any("/_search?" in f"{path}?" and "partial-" in path for path in paths)
    assert frozen_fetched() == before, "frozen data was read"
    assert counts(result) == expected(["hot", "warm", "cold"])
    assert all(row["result"] == "partial" for row in result["results"] if not row["events"])
    assert {gap["reason"] for gap in result["not_searched"]} == {"excluded"}
    code, text = lauger("search", "--resume", "add.ndjson", "--yes")
    assert "Resuming: 0 of" not in text and "Resuming: " in text, text
    assert_complete(code, "add.ndjson")


def check_kill_and_resume():
    seen = threading.Event()
    proxy, _ = once("partial-.ds-logs-endpoint", seen.set)
    process = start("search", TARGET, "--iocs", "iocs.txt", "--last", "365d", "--out", "kill.ndjson", "--yes", url=proxy.url)
    assert seen.wait(60)
    process.kill()
    process.communicate()
    code, _ = lauger("search", "--resume", "kill.ndjson", "--yes")
    assert_complete(code, "kill.ndjson")


SLOW = "lab-slow-000001"


def check_again():
    """Search again after a late event, a move to the frozen tier and a force merge.
    It moves an index for good, so after some runs it needs a new lab."""
    assert_complete(search("first.ndjson", "--yes")[0], "first.ndjson")

    def again(earlier, out):
        """Search again, and count the requests that reach frozen data"""
        code, text = lauger("search", "--again", earlier, "--out", out, "--yes")
        assert code == 0, text
        return report(out)["earlier"]

    total = len(lab.tiers_now())
    same = again("first.ndjson", "same.ndjson")
    assert (same["indices"], same["new"], same["changed"]) == (total, 0, 0), same
    assert_complete(0, "same.ndjson")
    assert all(row["new_events"] == 0 for row in report("same.ndjson")["results"])

    now = sorted(lab.tiers_now().items())
    # Not the write index, because ILM can't move that one
    merged = next(name for name, nodes in now if nodes == {"warm"} and name.startswith(".ds-logs-"))
    moved = next(name for name, nodes in now if nodes == {"warm"} and name.startswith(".ds-logs-endpoint"))
    lab.call("POST", f"{merged}/_forcemerge?max_num_segments=1")
    lab.move(moved, "frozen")
    lab.wait_for(f"{moved} to move", lambda: lab.tiers_now().get(f"partial-{moved}") == {"frozen"})
    after = again("same.ndjson", "moved.ndjson")
    print(f"  after a merge of {merged} and a move of {moved}: {after}")
    assert after["indices"] == total, after
    assert_complete(0, "moved.ndjson")

    # An event for a time that was searched long ago
    late = next(name for name, nodes in now if nodes == {"hot"} and name.startswith(".ds-logs-web"))
    old = lab.call("GET", f"{late}/_search?q=@timestamp:*&size=1&sort=@timestamp")["hits"]["hits"][0]["_source"]
    event = {**old, "source": {"ip": "203.0.113.250"}}
    id = lab.call("POST", "logs-web.lab-default/_doc?refresh=true", event)["_id"]
    try:
        found = again("moved.ndjson", "late.ndjson")
        assert (found["indices"], found["changed"]) == (total - 1, 1), found
        new = {row["ioc"]: row["new_events"] for row in report("late.ndjson")["results"] if row["new_events"]}
        assert new == {"203.0.113.250": 1}, new
    finally:
        lab.call("DELETE", f"{late}/_doc/{id}?refresh=true")


def slow_index():
    """A frozen index with a million different host names. Domains are looked up
    with their subdomains, so a search has to go through all of the names."""
    if lab.call("GET", f"_resolve/index/{SLOW}?expand_wildcards=all", ok=(404,)).get("aliases"):
        return
    fields = {"@timestamp": {"type": "date"}, "dns": {"properties": {"question": {"properties": {"name": {"type": "keyword"}}}}}}
    settings = {"number_of_replicas": 0, "refresh_interval": "60s", "index.lifecycle.name": "lab"}
    settings |= {"index.lifecycle.rollover_alias": "lab-slow", "index.lifecycle.indexing_complete": True}
    lab.call("PUT", SLOW, {"settings": settings, "mappings": {"properties": fields}})
    first, step = int(time.time() * 1000) - 40 * 86_400_000, 30 * 86_400_000 // 1_000_000

    def rows():
        for n in range(1_000_000):
            name = "x.slow.example" if n % 250_000 == 7 else f"{lab.hashlib.md5(str(n).encode()).hexdigest()}.cdn.example"
            yield {"@timestamp": first + n * step, "dns": {"question": {"name": name}}}

    lab.fill(SLOW, rows())
    lab.call("POST", f"{SLOW}/_forcemerge?max_num_segments=1")
    time.sleep(3)
    lab.move(SLOW, "frozen")
    lab.wait_for("the slow index to freeze", lambda: "frozen" in str(lab.call("GET", f"_cat/shards/{SLOW}?format=json&h=node")))


def check_timeouts():
    """With little processor time, searches on the frozen node really time out."""
    slow_index()
    domains = [f"absent{n}.example" for n in range(40)] + ["slow.example"]
    (WORK / "slow.txt").write_text("\n".join(domains))

    def slow_search(out, cpus):
        limit = ["docker", "update", "--cpus", str(cpus), "lauger-lab-frozen-1"]
        subprocess.run(limit, check=True, capture_output=True)
        began = time.time()
        code, text = lauger("search", "lab-slow-*", "--iocs", "slow.txt", "--last", "60d", "--yes", "--timeout", "1", "--out", out)
        result = report(out)
        cuts, took = text.count("in half"), time.time() - began
        print(f"  {cpus} processors: {cuts} slices cut in half, {result['not_searched_count']} gaps, {took:.0f}s, exit code {code}")
        return code, result

    def check(code, result):
        for row in result["results"]:
            truth = 4 if row["ioc"] == "*.slow.example" else 0
            assert row["events"] <= truth, row
            if code == 0:
                assert row["events"] == truth, row
            else:
                assert row["result"] != "no match" and (row["result"] == "partial" or row["events_minimum"]), row

    try:
        for cpus in (0.5, 0.1):
            check(*slow_search(f"slow{cpus}.ndjson", cpus))
    finally:
        subprocess.run(["docker", "update", "--cpus", str(os.cpu_count()), "lauger-lab-frozen-1"], check=True, capture_output=True)
    code, _ = lauger("search", "--resume", "slow0.1.ndjson", "--yes")
    assert code == 0
    check(0, report("slow0.1.ndjson"))


def healthy():
    health = lab.call("GET", "_cluster/health")
    return health["number_of_nodes"] == 4 and health["status"] == "green"


def check_node_stopped():
    proxy, _ = once("partial-.ds-logs-endpoint", lambda: subprocess.run([*COMPOSE, "stop", "-t", "2", "frozen"], check=True, capture_output=True))
    try:
        began = time.time()
        code, text = search("stopped.ndjson", "--yes", "--parallel", "4", url=proxy.url)
        print(f"  search with a stopped node took {time.time() - began:.0f}s, exit code {code}")
        result = assert_honest("stopped.ndjson")
        assert code == 1 and result["not_searched_count"] > 0
    finally:
        subprocess.run([*COMPOSE, "start", "frozen"], check=True, capture_output=True)
    lab.wait_for("the frozen node", healthy)
    code, _ = lauger("search", "--resume", "stopped.ndjson", "--yes")
    assert_complete(code, "stopped.ndjson")


def check_renamed_during_search():
    """These use up warm and cold indices, so each run needs a new lab."""
    now = lab.tiers_now()

    def find(tier, start):
        return next(name for name, nodes in sorted(now.items()) if nodes == {tier} and lab.original(name).startswith(start))

    def move(index, phase):
        lab.move(index, phase)

        def moved():
            names = [name for name in lab.tiers_now() if lab.original(name) == lab.original(index) and name != index]
            return names and not any(index == name for name in lab.tiers_now())

        lab.wait_for(f"{index} to move", moved)

    moves = [("warm", ".ds-logs-web", "cold"), ("cold", ".ds-logs-dns", "frozen"), ("warm", "lab-firewall", "frozen")]
    for n, (tier, name, phase) in enumerate(moves):
        index = find(tier, name)
        proxy, done = once(index, lambda index=index, phase=phase: move(index, phase))
        code, _ = search(f"moved{n}.ndjson", "--yes", url=proxy.url)
        assert done, f"{index} was never searched"
        names = [name for name in lab.tiers_now() if lab.original(name) == lab.original(index)]
        print(f"  {index} became {names[0]} during the search")
        assert_complete(code, f"moved{n}.ndjson")


class Analyst:
    """Someone signed in to lauger's web server"""

    def __init__(self, server, name):
        self.server = server
        self.cookie = ""
        status, headers, _ = self.ask("POST", "/api/sign-in", {"username": name, "password": lab.PASSWORD})
        assert status == 200, f"{name} could not sign in"
        self.cookie = headers["Set-Cookie"].split(";")[0]

    def headers(self):
        return {"Cookie": self.cookie}

    def ask(self, method, path, body=None):
        connection = http.client.HTTPSConnection("localhost", self.server.port, timeout=60, context=self.server.trust)
        body = None if body is None else json.dumps(body)
        connection.request(method, path, body, {**self.headers(), "Content-Type": "application/json"})
        reply = connection.getresponse()
        return reply.status, reply.headers, reply.read().decode()

    def json(self, method, path, body=None, status=200):
        code, _, text = self.ask(method, path, body)
        assert code == status, f"{method} {path}: {code} {text[:300]}"
        return json.loads(text)

    def wait(self, id, *states):
        end = time.time() + 120
        while time.time() < end:
            search = self.json("GET", f"/api/searches/{id}")
            if search["state"] in states:
                return search
            assert search["state"] in ("planning", "searching"), (search["state"], search["message"])
            time.sleep(0.1)
        raise AssertionError(f"still {search['state']}")

    def plan(self, target=TARGET, iocs=None, **more):
        body = {"target": target, "iocs": "\n".join(iocs or ioc_list()), "last": "365d", **more}
        id = self.json("POST", "/api/searches", body, 201)["id"]
        return id, self.wait(id, "ready")

    def start(self, id, frozen, *states, **tiers):
        self.json("POST", f"/api/searches/{id}/start", {"tiers": {"frozen": frozen, **tiers}}, 202)
        return self.wait(id, *states)


class Server:
    """lauger serve, with sign-in and HTTPS"""

    def __init__(self, *args, port=8443, elastic=lab.URL, **variables):
        self.port = port
        cert, key = WORK / "cert.pem", WORK / "key.pem"
        if not cert.exists():
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert], check=True, capture_output=True)
        self.trust = ssl.create_default_context(cafile=cert)
        self.log = open(WORK / "server.log", "a")
        self.process = subprocess.Popen(
            [LAUGER, "serve", "--sign-in", "--port", str(port), "--tls-cert", cert, "--tls-key", key, *args],
            cwd=WORK, env={**os.environ, "ELASTIC_URL": elastic, **variables}, stdout=self.log, stderr=self.log)
        lab.wait_for("lauger", self.answers, 20)

    def answers(self):
        with socket.create_connection(("localhost", self.port), 1):
            return True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.kill()
        self.process.wait()


def users():
    """alice can read everything, and so can dave, through another role. bob reads one data
    stream, and carol only some of its events. erin is an admin who can read nothing."""
    web = "logs-web.lab-default"
    roles = {
        "alice": {"names": NAMES, "privileges": PRIVILEGES},
        "bob": {"names": [web], "privileges": PRIVILEGES},
        "carol": {"names": [web], "privileges": PRIVILEGES, "query": {"term": {"host.name": "web-1"}}},
        "dave": {"names": NAMES, "privileges": PRIVILEGES},
    }
    lab.call("PUT", "_security/role/lab-admin", {})
    lab.call("PUT", "_security/user/erin", {"password": lab.PASSWORD, "roles": ["lab-admin"]})
    for name, index in roles.items():
        lab.call("PUT", f"_security/role/lab-{name}", {"indices": [index]})
        lab.call("PUT", f"_security/user/{name}", {"password": lab.PASSWORD, "roles": [f"lab-{name}"]})


def allow_sso():
    """alice and bob have the same access as with a password. mallory has none.
    lauger's own account has only the privileges that docs/server.md lists."""
    realms = ["lauger-saml", "lauger-oidc"]
    for name in ("alice", "bob"):
        rules = {"all": [{"field": {"realm.name": realms}}, {"field": {"username": name}}]}
        lab.call("PUT", f"_security/role_mapping/lab-{name}", {"enabled": True, "roles": [f"lab-{name}"], "rules": rules})
    lab.call("PUT", "_security/role/lab-sso", {"cluster": ["manage_saml", "manage_oidc", "manage_token"]})
    lab.call("PUT", "_security/user/lauger-sso", {"password": lab.PASSWORD, "roles": ["lab-sso"]})


class SsoAnalyst(Analyst):
    """Signs in at Keycloak, doing what a browser would do"""

    def __init__(self, server, name, realm):
        self.server, self.cookie = server, ""
        # Like browsers, trust plain HTTP on this computer with secure cookies
        jar = http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(secure_protocols=("http", "https")))
        browser = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=server.trust))
        site = f"https://localhost:{server.port}"
        start = urllib.request.Request(f"{site}/api/sso", json.dumps({"name": realm}).encode(), {"Content-Type": "application/json"})
        page = browser.open(json.loads(browser.open(start).read())["redirect"]).read().decode()
        page = self.submit(browser, page, username=name, password=lab.PASSWORD)
        if "SAMLResponse" in page.read_text:
            page = self.submit(browser, page.read_text)
        self.landed = page.url
        self.cookie = "; ".join(f"{cookie.name}={cookie.value}" for cookie in jar if cookie.name == "__Host-lauger")

    @staticmethod
    def submit(browser, page, **fields):
        """Fill in the form on a page and send it."""
        action = html.unescape(re.search(r'<form[^>]*action="([^"]+)"', page, re.I)[1])
        for tag in re.findall(r"<input[^>]*hidden[^>]*>", page, re.I):
            field = {name.lower(): html.unescape(value) for name, value in re.findall(r'(\w+)="([^"]*)"', tag)}
            fields.setdefault(field.get("name", ""), field.get("value", ""))
        reply = browser.open(action, urllib.parse.urlencode(fields).encode())
        reply.read_text = reply.read().decode()
        return reply


def check_sso():
    """Needs the lab with compose.sso.yaml. Access tokens there last 40 seconds."""
    users()
    allow_sso()
    account = {"ELASTIC_SSO_USER": "lauger-sso", "ELASTIC_SSO_PASSWORD": lab.PASSWORD}
    delay = Proxy(lambda path, body: time.sleep(0.8) if "/_search" in path and "partial-" in path else None)
    with Server("--admin-role", "lab-admin", "--sso", "saml:lauger-saml=SAML", "--sso", "oidc:lauger-oidc=OIDC", elastic=delay.url, **account) as server:
        running = {}
        for realm in ("lauger-saml", "lauger-oidc"):
            alice = SsoAnalyst(server, "alice", realm)
            session = alice.json("GET", "/api/session")
            assert session["user"] == "alice", session
            id, search = alice.plan()
            alice.json("POST", f"/api/searches/{id}/start", {"tiers": {"frozen": "search"}}, 202)
            running[id] = alice, time.time()
            # Access comes from the role mapping
            bob = SsoAnalyst(server, "bob", realm)
            seen = {search["id"]: search for search in bob.json("GET", "/api/searches")["searches"]}[id]
            assert seen["can_read"] is False and seen["owner"] == "alice", seen
            bob.json("GET", f"/api/searches/{id}/events", status=403)
            assert bob.plan("logs-web.lab-default")[1]["plan"]["total"]["indices"] == 7
            print(f"  signed in with {realm}")
            mallory = SsoAnalyst(server, "mallory", realm)
            assert "sso=failed" in mallory.landed and not mallory.cookie, "someone without a role got in"
        for id, (alice, began) in running.items():
            search = alice.wait(id, "complete")
            assert counts(search["report"]) == expected()
            print(f"  a search with single sign-on took {time.time() - began:.0f}s, with tokens that last 40s")

        # The same person with another way to sign in is a colleague, until an admin links the names
        first, (alice, _) = next(iter(running.items()))
        other = SsoAnalyst(server, "alice", "lauger-oidc")
        assert not other.json("GET", f"/api/searches/{first}")["yours"]
        id = other.json("POST", f"/api/searches/{first}/again", {}, 201)["id"]
        other.wait(id, "ready")
        report = other.start(id, "search", "complete")["report"]
        assert report["earlier"]["indices"] == len(lab.tiers_now()) and counts(report) == expected(), report["earlier"]
        SsoAnalyst(server, "bob", "lauger-oidc").json("POST", f"/api/searches/{first}/again", {}, 403)
        erin = Analyst(server, "erin")
        link = {"old": "lauger-saml/alice", "new": "lauger-oidc/alice"}
        assert {*link.values()} <= {*erin.json("GET", "/api/admin")["owners"]}
        erin.json("POST", "/api/admin/names", {**link, "reason": "lab"})
        search = other.json("GET", f"/api/searches/{first}")
        assert search["yours"] and search["can_read"] and counts(search["report"]) == expected()
        print("  the same analyst through SAML and OpenID Connect was linked by an admin")

        for alice, _ in running.values():
            alice.json("POST", "/api/sign-out")
            alice.json("GET", "/api/searches", status=401)


def check_web():
    users()
    slow = threading.Event()
    delay = Proxy(lambda path, body: time.sleep(0.5) if slow.is_set() and "/_search?" in f"{path}?" else None)
    with Server(elastic=delay.url) as server:
        alice = Analyst(server, "alice")
        id, search = alice.plan()
        assert search["plan"]["needs_choice"] == ["frozen"] and search["plan"]["total"]["indices"] == 25, search["plan"]
        alice.json("POST", f"/api/searches/{id}/start", {}, 409)
        search = alice.start(id, "exclude", "partial")
        assert counts(search["report"]) == expected(["hot", "warm", "cold"])
        assert all(row["result"] == "partial" for row in search["report"]["results"] if not row["events"])
        search = alice.start(id, "search", "complete")
        assert counts(search["report"]) == expected()
        events = alice.json("GET", f"/api/searches/{id}/events?limit=1000")["events"]
        assert len(events) == sum(expected().values())

        # Stop one in the middle, and carry on after a restart
        stopped, _ = alice.plan()
        slow.set()
        alice.json("POST", f"/api/searches/{stopped}/start", {"tiers": {"frozen": "search"}}, 202)
        lab.wait_for("some progress", lambda: ((alice.json("GET", f"/api/searches/{stopped}")["report"] or {}).get("progress") or {}).get("done", 0) > 2)
        alice.json("POST", f"/api/searches/{stopped}/stop", status=202)
        assert alice.wait(stopped, "stopped", "complete")["state"] == "stopped", "it finished before it could be stopped"
    with Server() as server:
        alice = Analyst(server, "alice")
        assert counts(alice.start(stopped, "search", "complete")["report"]) == expected()
        shared, _ = alice.plan("logs-web.lab-default")
        alice.start(shared, "search", "complete")

        secrets = {event["id"] for event in events} | {event["index"] for event in events}
        for name in ("bob", "carol"):
            analyst = Analyst(server, name)
            listed = {search["id"]: search for search in analyst.json("GET", "/api/searches")["searches"]}
            assert set(listed) == {id, stopped, shared}, "everyone should see every search"
            assert listed[id]["can_read"] is False and listed[id]["matches"] is None
            assert listed[shared]["can_read"] is (name == "bob"), f"{name}: {listed[shared]}"
            closed = [id, stopped] + ([shared] if name == "carol" else [])
            for search in closed:
                text = json.dumps(analyst.json("GET", f"/api/searches/{search}"))
                text += analyst.ask("GET", f"/api/searches/{search}/query")[2]
                for path in ("events", "events.csv", "timeline", "file"):
                    status, _, body = analyst.ask("GET", f"/api/searches/{search}/{path}")
                    assert status == 403, f"{name} got {path}: {status}"
                    text += body
                assert not [secret for secret in secrets if secret in text]
                for action in ("start", "stop"):
                    analyst.json("POST", f"/api/searches/{search}/{action}", {}, 403)
        bob = Analyst(server, "bob")
        web = [event for event in events if "logs-web" in event["index"]]
        assert len(bob.json("GET", f"/api/searches/{shared}/events?limit=1000")["events"]) == len(web)
        # Bob can't see anything behind one of the two patterns, and must be told
        body = {"target": TARGET, "iocs": "198.51.100.1", "last": "7d"}
        failed = bob.wait(bob.json("POST", "/api/searches", body, 201)["id"], "failed", "ready")
        assert "no indices match lab-firewall-*" in (failed["message"] or ""), failed
        # A single pattern covers only what bob can read
        own, search = bob.plan("logs-*.lab-default")
        assert search["plan"]["total"]["indices"] == 7, search["plan"]
        assert sum(counts(bob.start(own, "search", "complete")["report"]).values()) == len(web)
        # Someone who loses access also loses their old results
        path = f"/api/searches/{own}/events"
        assert bob.ask("GET", path)[0] == 200
        lab.call("PUT", "_security/role/lab-bob", {"indices": [{"names": ["something-else"], "privileges": PRIVILEGES}]})
        assert Analyst(server, "bob").ask("GET", path)[0] == 403
        users()
        lab.wait_for("access again", lambda: Analyst(server, "bob").ask("GET", path)[0] == 200)


def check_admins():
    """Taking over searches, and what admins can do, with real roles"""
    users()
    with Server("--admin-role", "lab-admin", "--dir", "admins") as server:
        alice, bob, carol, dave, erin = (Analyst(server, name) for name in ("alice", "bob", "carol", "dave", "erin"))

        # dave carries on where alice left out the frozen data
        first, _ = alice.plan()
        alice.start(first, "exclude", "partial")
        for analyst in (bob, carol, erin):
            analyst.json("POST", f"/api/searches/{first}/again", {}, 403)
        id = dave.json("POST", f"/api/searches/{first}/again", {}, 201)["id"]
        plan = dave.wait(id, "ready")["plan"]
        assert plan["earlier"]["owner"] == "alice" and plan["earlier"]["indices"] > 0, plan["earlier"]
        assert plan["earlier"]["changed"] == 0 and plan["earlier"]["unfinished"] > 0, plan["earlier"]
        print(f"  {plan['earlier']['indices']} indices used again, {plan['left']['total']['indices']} searched")

        # Outside the hours, the frozen part waits
        hour = time.gmtime().tm_hour
        hours = {"from": (hour + 2) % 24, "to": (hour + 3) % 24}
        erin.json("POST", "/api/admin/limits", {"frozen_hours": hours})
        dave.json("POST", f"/api/searches/{id}/start", {"tiers": {"frozen": "search"}}, 202)
        lab.wait_for("the search to rest", lambda: dave.json("GET", f"/api/searches/{id}")["rests_until"] == hours["from"])
        erin.json("POST", "/api/admin/limits", {})
        assert counts(dave.wait(id, "complete")["report"]) == expected()

        # carol sees only some events, so an index where alice sees more is searched again
        web = "logs-web.lab-default"
        some, _ = carol.plan(web)
        few = sum(counts(carol.start(some, "search", "partial")["report"]).values())
        whole, _ = alice.plan(web)
        many = counts(alice.start(whole, "search", "complete")["report"])
        assert few < sum(many.values()), "carol should miss some"
        carol.json("POST", f"/api/searches/{whole}/again", {}, 403)
        id = alice.json("POST", f"/api/searches/{some}/again", {}, 201)["id"]
        alice.wait(id, "ready")
        assert counts(alice.start(id, "search", "complete")["report"]) == many

        # An admin links a name to themselves and still sees nothing
        owners = erin.json("GET", "/api/admin")["owners"]
        old = next(name for name in owners if name.endswith("/alice"))
        me = old.replace("/alice", "/erin")
        erin.json("POST", "/api/admin/names", {"old": old, "new": me, "reason": "lab"})
        search = erin.json("GET", f"/api/searches/{first}")
        assert search["yours"] and not search["can_read"] and search["matches"] is None, search
        for path in ("events", "file"):
            erin.json("GET", f"/api/searches/{first}/{path}", None, 403)
        erin.json("POST", f"/api/searches/{first}/again", {}, 403)
        erin.json("POST", "/api/admin/names/remove", {"old": old})

        taken = erin.json("GET", f"/api/admin/audit?action=take-over-search&search={first}")["entries"]
        who = [(entry["user"].split("/")[1], entry["refused"]) for entry in taken]
        assert who == [("erin", True), ("dave", False), ("erin", True), ("carol", True), ("bob", True)], who
        dave.json("GET", "/api/admin/audit", None, 403)


CHECKS = [check_plan, check_asks_first, check_search, check_decline_then_add, check_kill_and_resume, check_again,
          check_web, check_admins, check_timeouts, check_node_stopped, check_renamed_during_search]

EVERY_LAB = [check.__name__.removeprefix("check_") for check in CHECKS]
CHECKS.append(check_sso)

if __name__ == "__main__":
    failed = 0
    for check in CHECKS:
        name = check.__name__.removeprefix("check_")
        if name not in (sys.argv[1:] or EVERY_LAB):
            continue
        print(name, flush=True)
        began = time.time()
        try:
            check()
            print(f"  ok ({time.time() - began:.0f}s)", flush=True)
        except AssertionError as error:
            failed += 1
            print(f"  FAILED: {str(error)[-3000:]}", flush=True)
    print(f"Results files are in {WORK}")
    sys.exit(failed > 0)
