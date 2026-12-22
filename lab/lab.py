"""Fill the throwaway Elasticsearch in compose.yaml with made-up events, and
move them through hot, warm, cold and frozen with real ILM steps.

    python3 lab.py seed          create everything
    python3 lab.py move INDEX PHASE   move one more index, such as during a search

It only ever talks to this computer. Needs nothing but Python.
"""

import base64
import datetime as dt
import hashlib
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request

URL = "http://127.0.0.1:9200"
PASSWORD = os.environ.get("LAB_PASSWORD", "lauger-lab")
TIERS = ["hot", "warm", "cold", "frozen"]
STREAMS = ["logs-web.lab-default", "logs-dns.lab-default", "logs-endpoint.lab-default"]
DAYS = 30  # covered by each index
EVENTS = int(os.environ.get("LAB_EVENTS", 20_000))  # in each index
# The tier of each index of a stream, oldest first
AGES = ["frozen"] * 4 + ["cold", "warm", "hot"]


def call(method, path, body=None, auth=None, ok=(200, 201)):
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    token = base64.b64encode((auth or f"elastic:{PASSWORD}").encode()).decode()
    kind = "application/x-ndjson" if path.startswith("_bulk") else "application/json"
    request = urllib.request.Request(
        f"{URL}/{path}", method=method, data=body.encode() if body else None,
        headers={"Authorization": f"Basic {token}", "Content-Type": kind},
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as reply:
            return json.loads(reply.read() or "{}")
    except urllib.error.HTTPError as error:
        if error.code in ok:
            return json.loads(error.read() or "{}")
        raise OSError(f"{method} {path}: {error.code} {error.read().decode()[:600]}") from None


def wait_for(what, check, seconds=300):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if check():
                return
        except OSError:
            pass  # not ready yet
        time.sleep(1)
    raise SystemExit(f"gave up waiting for {what}")


# Planted IOCs. `n` says which tier: 1 is hot and 4 is frozen.
def planted_hash(n):
    return hashlib.sha256(f"lauger lab {n}".encode()).hexdigest()


def plants(n):
    """Events planted in every index on a tier: 3 of its own, 1 of a shared IP."""
    own = {
        "source": {"ip": f"203.0.113.{n}"},
        "dns": {"question": {"name": f"www.tier{n}.bad.example"}},
        "file": {"hash": {"sha256": planted_hash(n)}},
    }
    return [own] * 3 + [{"source": {"ip": "203.0.113.99"}}]


def events(rng, start, days, tier):
    planted = plants(TIERS.index(tier) + 1)
    step = days * 86_400_000 // EVENTS
    spots = set(rng.sample(range(EVENTS), len(planted)))
    for i in range(EVENTS):
        event = {
            "source": {"ip": f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}"},
            "dns": {"question": {"name": f"host{rng.randrange(5000)}.good.example"}},
            "file": {"hash": {"sha256": f"{rng.getrandbits(256):064x}"}},
            "message": " ".join(rng.choice(WORDS) for _ in range(12)),
        }
        if i in spots:
            event |= planted.pop()
        time = start + dt.timedelta(milliseconds=i * step)
        event["@timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S.") + f"{time.microsecond // 1000:03}Z"
        event["host"] = {"name": f"web-{i % 5}"}
        yield event


WORDS = [f"word{n}" for n in range(3000)]


def fill(target, rows):
    lines = []

    def send():
        reply = call("POST", "_bulk?filter_path=errors,items.*.error", "".join(lines))
        if reply["errors"]:
            raise SystemExit(f"bulk failed: {reply['items'][:1]}")
        lines.clear()

    for row in rows:
        lines.append(json.dumps({"create": {"_index": target}}) + "\n" + json.dumps(row) + "\n")
        if len(lines) == 5000:
            send()
    if lines:
        send()


def move(index, phase):
    """Ask ILM to do now what it would do when the index is old enough."""
    state = call("GET", f"{index}/_ilm/explain")["indices"]
    (name, state), = state.items()
    current = {"phase": state["phase"], "action": state["action"], "name": state["step"]}
    call("POST", f"_ilm/move/{name}", {"current_step": current, "next_step": {"phase": phase}})


def tiers_now():
    """Which nodes hold each index. Nodes are named after their tier."""
    nodes = {}
    shards = call("GET", "_cat/shards/logs-*.lab-default,lab-firewall-*?format=json&h=index,node,state")
    for row in shards:
        nodes.setdefault(row["index"], set()).add(row["node"] if row["state"] == "STARTED" else "?")
    return nodes


def original(index):
    return index.removeprefix("partial-").removeprefix("restored-")


def planted_tiers():
    """The tier each index was filled for, by its name now. Moving it later
    doesn't change what was planted in it."""
    planted = {}
    for name in tiers_now():
        number = int(name.rsplit("-", 1)[1])
        planted[name] = AGES[::-1][:4][4 - number] if "firewall" in name else AGES[number - 1]
    return planted


def set_up():
    """The license, the snapshots and the ILM policy"""
    wait_for("Elasticsearch", lambda: call("GET", "_cluster/health")["number_of_nodes"] == 4)
    # Frozen data and single sign-on need a license. A new cluster makes itself a trial.
    wait_for("the trial license", lambda: call("GET", "_license", ok=(404,)).get("license", {}).get("type") == "trial")
    call("PUT", "_snapshot/lab", {"type": "fs", "settings": {"location": "/snapshots"}})
    never = "3650d"
    snapshot = {"searchable_snapshot": {"snapshot_repository": "lab"}}
    call("PUT", "_ilm/policy/lab", {"policy": {"phases": {
        "hot": {"actions": {"rollover": {"max_age": never}}},
        "warm": {"min_age": never, "actions": {"set_priority": {"priority": 50}}},
        "cold": {"min_age": never, "actions": snapshot},
        "frozen": {"min_age": never, "actions": snapshot},
    }}})


def seed():
    set_up()
    keyword = {"type": "keyword"}
    mappings = {"properties": {
        "@timestamp": {"type": "date"}, "message": {"type": "text"},
        "host": {"properties": {"name": keyword}},
        "source": {"properties": {"ip": {"type": "ip"}}},
        "dns": {"properties": {"question": {"properties": {"name": keyword}}}},
        "file": {"properties": {"hash": {"properties": {"sha256": keyword}}}},
    }}
    settings = {"number_of_replicas": 0, "index.lifecycle.name": "lab"}
    template = {"settings": settings, "mappings": mappings}
    call("PUT", "_index_template/lab-streams", {
        "index_patterns": ["logs-*.lab-default"], "data_stream": {}, "priority": 500, "template": template})
    # The endpoint stream has more than one shard per index
    call("PUT", "_index_template/lab-shards", {
        "index_patterns": ["logs-endpoint.lab-default"], "data_stream": {}, "priority": 600,
        "template": {**template, "settings": {**settings, "number_of_shards": 3}}})
    call("PUT", "_index_template/lab-firewall", {
        "index_patterns": ["lab-firewall-*"], "priority": 500,
        "template": {**template, "settings": {**settings, "index.lifecycle.rollover_alias": "lab-firewall"}}})

    rng = random.Random(1)
    newest = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - dt.timedelta(hours=1)
    first = newest - dt.timedelta(days=DAYS * len(AGES))
    wanted = {}
    for stream in STREAMS:
        for n, tier in enumerate(AGES):
            call("PUT", f"_data_stream/{stream}") if n == 0 else call("POST", f"{stream}/_rollover")
            fill(stream, events(rng, first + dt.timedelta(days=DAYS * n), DAYS, tier))
            indices = call("GET", f"_data_stream/{stream}")["data_streams"][0]["indices"]
            wanted[indices[-1]["index_name"]] = tier
        print(f"filled {stream}")
    for n, tier in enumerate(TIERS[::-1]):
        name = f"lab-firewall-{n + 1:06}"
        call("PUT", name, {"aliases": {"lab-firewall": {"is_write_index": n == 3}}})
        fill(name, events(rng, first + dt.timedelta(days=DAYS * (n + 3)), DAYS, tier))
        # ILM would otherwise wait for a rollover that never comes
        call("PUT", f"{name}/_settings", {"index.lifecycle.indexing_complete": n < 3})
        wanted[name] = tier
    print("filled lab-firewall-*")
    call("POST", "_refresh")

    time.sleep(5)  # let ILM take the new indices in
    for name, tier in wanted.items():
        if tier != "hot":
            move(name, tier)

    def settled():
        now = {original(name): nodes for name, nodes in tiers_now().items()}
        waiting = [name for name, tier in wanted.items() if now.get(name) != {tier}]
        print(f"{len(waiting)} indices are still moving")
        return not waiting

    wait_for("ILM", lambda: settled() or time.sleep(4), 900)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["seed"]:
            seed()
        case ["move", index, phase]:
            move(index, phase)
        case _:
            raise SystemExit(__doc__)
