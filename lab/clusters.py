"""Check searches of another cluster (cross-cluster search) against two throwaway clusters.

    python3 clusters.py http://127.0.0.1:9210 http://127.0.0.1:9220 127.0.0.1:9320

These are the cluster that lauger uses, the other one, and the other one's transport address.
Both need the user "elastic" with the password in LAB_PASSWORD ("lauger-lab" by default).
Everything it makes starts with "ccs-" and is deleted first, so never use this on real clusters.

Build lauger first (cargo build --release).
"""

import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

LAUGER = pathlib.Path(os.environ.get("LAUGER", pathlib.Path(__file__).parent.parent / "target/release/lauger"))
HERE, OTHER, TRANSPORT = sys.argv[1:4]
PASSWORD = os.environ.get("LAB_PASSWORD", "lauger-lab")
WORK = pathlib.Path(tempfile.mkdtemp(prefix="lauger-clusters-"))
HOUR = 3_600_000
DAY = 24 * HOUR
IP, LOCAL_ONLY, ABSENT, IGNORED = "203.0.113.7", "203.0.113.8", "203.0.113.9", "bad.example"
OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(url, method, path, body=None, user="elastic"):
    data = body if isinstance(body, bytes) else body and json.dumps(body).encode()
    auth = base64.b64encode(f"{user}:{PASSWORD}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/x-ndjson" if data is body else "application/json"}
    request = urllib.request.Request(f"{url}/{path}", data, headers, method=method)
    try:
        return json.load(OPEN.open(request))
    except urllib.error.HTTPError as error:
        if method == "DELETE" and error.code == 404:
            return None
        raise SystemExit(f"{method} {path}: {error.read().decode()[:500]}")


def now():
    return int(time.time() * 1000)


def fill(url, index, events, op="index"):
    lines = [line for event in events for line in ({op: {"_index": index}}, event)]
    reply = call(url, "POST", "_bulk?refresh=true", "".join(json.dumps(line) + "\n" for line in lines).encode())
    assert not reply["errors"], str(reply)[:500]


def event(age, ip="10.0.0.1", **more):
    return {"@timestamp": now() - age, "destination": {"ip": ip}, "host": {"name": "PC-1"}, **more}


def seed():
    mapping = {"dynamic": False, "properties": {
        "@timestamp": {"type": "date"}, "host": {"properties": {"name": {"type": "keyword"}}},
        "destination": {"properties": {"ip": {"type": "ip"}, "domain": {"type": "keyword"}}}}}
    settings = {"number_of_replicas": 0}
    for url in (HERE, OTHER):
        call(url, "DELETE", "_data_stream/ccs-stream")
        for index in ("web-2026.01", "alias", "hidden", "closed"):
            call(url, "DELETE", f"ccs-{index}")
        call(url, "PUT", "_index_template/ccs-stream", {
            "index_patterns": ["ccs-stream*"], "data_stream": {}, "priority": 700,
            "template": {"settings": settings, "mappings": {**mapping, "dynamic": True}}})
        call(url, "PUT", "ccs-web-2026.01", {"settings": {**settings, "number_of_shards": 2}, "mappings": mapping})
    fill(HERE, "ccs-web-2026.01", [event(2 * DAY), event(2 * DAY, LOCAL_ONLY), event(3 * DAY, IP)])
    fill(OTHER, "ccs-web-2026.01", [event(n * HOUR) for n in range(1, 60)] + [event(2 * DAY, IP)] * 3)
    fill(OTHER, "ccs-stream", [event(n * HOUR) for n in range(1, 60)] + [event(DAY, IP)] * 2, "create")
    call(OTHER, "POST", "ccs-stream/_rollover")
    # A value that Elasticsearch ignored, in the field behind an alias
    call(OTHER, "PUT", "ccs-alias", {"settings": settings, "mappings": {"properties": {
        "@timestamp": {"type": "date"}, "f1": {"type": "keyword", "ignore_above": 5},
        "destination": {"properties": {"domain": {"type": "alias", "path": "f1"}}}}}})
    fill(OTHER, "ccs-alias", [{"@timestamp": now() - DAY, "f1": IGNORED}])
    # A field that isn't mapped
    call(OTHER, "PUT", "ccs-hidden", {"settings": settings, "mappings": {
        "dynamic": False, "properties": {"@timestamp": {"type": "date"}, "source": {"properties": {"ip": {"type": "ip"}}}}}})
    fill(OTHER, "ccs-hidden", [{"@timestamp": now() - DAY, "source": {"ip": "10.0.0.1"}, "destination": {"ip": IP}}])
    call(OTHER, "PUT", "ccs-closed", {"settings": settings, "mappings": mapping})
    call(OTHER, "POST", "ccs-closed/_close")
    remotes = {"east": {"seeds": [TRANSPORT]}, "gone": {"seeds": ["127.0.0.1:1"]}}
    call(HERE, "PUT", "_cluster/settings", {"persistent": {"cluster": {"remote": remotes}}})
    reads = {"names": ["*"], "privileges": ["read", "read_cross_cluster", "view_index_metadata", "monitor"]}
    for role, more in {
        "ccs-all": {}, "ccs-events": {"query": {"term": {"host.name": "PC-1"}}},
        "ccs-fields": {"field_security": {"grant": ["*"], "except": ["destination.ip"]}},
    }.items():
        # A key brings its roles from here. A user has the roles with the same names over there.
        rules = {"cluster": ["monitor", "manage_own_api_key"], "indices": [{**reads, **more}]}
        for url in (HERE, OTHER):
            call(url, "PUT", f"_security/role/{role}", rules)
        call(HERE, "PUT", f"_security/user/{role}", {"password": PASSWORD, "roles": [role]})


def search(number, target, iocs, user):
    """The exit code, what was printed, and the report"""
    (WORK / f"{number}.txt").write_text("\n".join(iocs))
    out = WORK / f"{number}.ndjson"
    key = call(HERE, "POST", "_security/api_key", {"name": "ccs"}, user)["encoded"]
    env = {**os.environ, "ELASTIC_URL": HERE, "NO_PROXY": "*", "ELASTIC_API_KEY": key}
    run = subprocess.run(
        [LAUGER, "search", target, "--iocs", f"{number}.txt", "--last", "30d", "--out", out, "--yes"],
        cwd=WORK, env=env, text=True, capture_output=True, timeout=300)
    text = run.stdout + run.stderr
    if not out.exists():
        return run.returncode, text, None
    last = json.loads(out.read_text().splitlines()[-1])
    return run.returncode, text, last.get("report")


def main():
    seed()
    iocs = [IP, LOCAL_ONLY, ABSENT]
    cases = [
        ("ccs-web-*,*:ccs-web-*,-gone:*", iocs, "elastic", 0, "",
         {IP: ("match", 4), LOCAL_ONLY: ("match", 1), ABSENT: ("no match", 0)}),
        ("east:ccs-stream", iocs, "elastic", 0, "",
         {IP: ("match", 2), LOCAL_ONLY: ("no match", 0), ABSENT: ("no match", 0)}),
        # A cluster that is down, and names that find nothing
        ("ccs-web-*,gone:ccs-*", iocs, "elastic", 1, "gone", None),
        ("*:ccs-web-*", iocs, "elastic", 1, "gone", None),
        ("gone:ccs-web-2026.01", iocs, "elastic", 1, "gone", None),
        ("ccs-web-*,east:nothing", iocs, "elastic", 1, "nothing", None),
        ("ccs-web-*,east:nothing-*", iocs, "elastic", 1, "nothing", None),
        ("east:nothing-*", iocs, "elastic", 1, "nothing", None),
        ("nope:ccs-*", iocs, "elastic", 1, "nope", None),
        # Values and data that no search finds
        ("east:ccs-alias", [IGNORED], "elastic", 1, "did not index", {f"*.{IGNORED}": ("partial", 0)}),
        ("east:ccs-hidden", [ABSENT], "elastic", 1, "not mapped", {ABSENT: ("partial", 0)}),
        ("east:ccs-web-*,east:ccs-c*", [ABSENT], "elastic", 1, "closed", {ABSENT: ("partial", 0)}),
        # Roles that hide something there
        ("east:ccs-web-*", [ABSENT], "ccs-all", 0, "", {ABSENT: ("no match", 0)}),
        ("east:ccs-web-*", [ABSENT], "ccs-events", 1, "role", {ABSENT: ("partial", 0)}),
        ("east:ccs-web-*", [ABSENT], "ccs-fields", 1, "role", {ABSENT: ("partial", 0)}),
    ]

    def check(number, case):
        target, iocs, user, code, word, wanted = case
        got_code, text, report = search(number, target, iocs, user)
        got = report and {one["ioc"]: (one["result"], one["events"]) for one in report["results"]}
        good = (got_code != 0) == (code != 0) and word in text and got == wanted
        print(f"{'ok  ' if good else 'FAIL'} {target} as {user}" + ("" if good else f": {got_code} {got}\n{text[-900:]}"))
        return good

    with ThreadPoolExecutor(4) as pool:
        good = list(pool.map(check, range(len(cases)), cases))
    print(f"{sum(good)} of {len(good)} checks passed")
    sys.exit(not all(good))


main()
