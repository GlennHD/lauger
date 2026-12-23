"""Data streams that store the same kind of events in very different mappings.

    python3 schemas.py seed     one index per tier in each data stream
    python3 schemas.py check    search each one, and compare with what was planted

Needs the lab to be running (see README.md), but not its other data.
"""

import concurrent.futures
import datetime as dt
import hashlib
import json
import random
import sys
import time

import check
import lab

EVENTS = 1_000  # in each index
TARGET = "logs-*.mixed-default"
IP = {"type": "ip"}
WORD = {"type": "keyword"}
TEXT = {"type": "text"}
BOTH = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}


def obj(**properties):
    return {"properties": properties}


def nested(**properties):
    return {"type": "nested", "properties": properties}


def flat(ip, domain, sha):
    return {"dst_ip": ip, "query_name": domain, "file_sha256": sha}


def ecs(ip, domain, sha):
    return {"source": {"ip": ip}, "dns": {"question": {"name": domain}}, "file": {"hash": {"sha256": sha}}}


ECS = {"source": obj(ip=IP), "dns": obj(question=obj(name=WORD)), "file": obj(hash=obj(sha256=WORD))}
UNINDEXED = {"index": False, "doc_values": True}
script = 'if (doc["%s"].size() > 0) emit(doc["%s"].value)'


def wide():
    """3,000 fields, 300 of them IPs"""
    apps = {}
    for n in range(300):
        words = {f"field{m}": WORD for m in range(8)}
        apps[f"app{n:03}"] = obj(peer=IP, query_name=WORD, **words) if n % 10 == 0 else obj(peer=IP, **words)
    return {"apps": obj(**apps), "file_sha256": WORD}


# Name: (properties, how to write an event, more index settings, more mapping)
SCHEMAS = {
    "ecs": (ECS, ecs),
    "typed": (dict(dst_ip=IP, query_name=WORD, file_sha256=WORD), flat),
    "keyword": (dict(dst_ip=WORD, query_name=WORD, file_sha256=WORD), flat),
    "text": (dict(dst_ip=TEXT, query_name=TEXT, file_sha256=TEXT), flat),
    "dynamic": (dict(dst_ip=BOTH, query_name=BOTH, file_sha256=BOTH), flat),
    # The IP field is only known by its type here
    "nestedip": (dict(flows=nested(peer=IP), answers=nested(query_name=WORD), files=nested(sha256=WORD)),
                 lambda i, d, s: {"flows": [{"peer": "10.0.0.1"}, {"peer": i}], "answers": [{"query_name": d}], "files": [{"sha256": s}]}),
    "nestedword": (dict(flows=nested(dst_ip=WORD, dns=nested(query_name=WORD)), files=nested(sha256=WORD)),
                   lambda i, d, s: {"flows": [{"dst_ip": i, "dns": [{"query_name": d}]}], "files": [{"sha256": s}]}),
    "flattened": (dict(event_data={"type": "flattened"}), lambda i, d, s: {"event_data": flat(i, d, s)}),
    # Something else can be searched, so the flattened field is easy to overlook
    "ecsflat": ({**ECS, "event_data": {"type": "flattened"}},
                lambda i, d, s: {**ecs("10.0.0.1", "a.good.example", "0" * 64), "event_data": flat(i, d, s)}),
    "alias": (dict(f1=IP, f2=WORD, f3=WORD, dst_ip={"type": "alias", "path": "f1"}, query_name={"type": "alias", "path": "f2"},
                   file_sha256={"type": "alias", "path": "f3"}), lambda i, d, s: {"f1": i, "f2": d, "f3": s}),
    "runtime": (dict(f1=WORD, f2=WORD, f3=WORD), lambda i, d, s: {"f1": i, "f2": d, "f3": s}, {},
                {"runtime": {"dst_ip": {"type": "ip", "script": script % ("f1", "f1")},
                             "query_name": {"type": "keyword", "script": script % ("f2", "f2")},
                             "file_sha256": {"type": "keyword", "script": script % ("f3", "f3")}}}),
    "unmapped": (ECS, lambda i, d, s: {**ecs("10.0.0.1", "a.good.example", "0" * 64), **flat(i, d, s)}, {}, {"dynamic": False}),
    "multi": (dict(dst={**WORD, "fields": {"ip": IP}}, query_name={**WORD, "fields": {"text": TEXT}}, file_sha256={**TEXT, "fields": {"raw": WORD}}),
              lambda i, d, s: {"dst": i, "query_name": d, "file_sha256": s}),
    # Elastic's own templates for logs ignore values that don't fit the mapping
    "malformed": (ECS, lambda i, d, s: ecs(f"{i}:443", d, s), {"index.mapping.ignore_malformed": True}),
    "toolong": (dict(source=obj(ip=IP), url_domain={**WORD, "ignore_above": 12}, file_sha256={**WORD, "ignore_above": 32}),
                lambda i, d, s: {"source": {"ip": i}, "url_domain": d, "file_sha256": s}),
    "wide": (wide(), lambda i, d, s: {"apps": {"app130": {"peer": i, "query_name": d}}, "file_sha256": s},
             {"index.mapping.total_fields.limit": 5000}),
    "logsdb": (ECS, ecs, {"index.mode": "logsdb"}),
    "otel": (dict(attributes={"type": "passthrough", "dynamic": True, "priority": 10, "properties": {
                 "source.ip": IP, "dns.question.name": WORD, "file.hash.sha256": WORD}}),
             lambda i, d, s: {"attributes": {"source.ip": i, "dns.question.name": d, "file.hash.sha256": s}}),
    "docvalues": (dict(dst_ip={**IP, **UNINDEXED}, query_name={**WORD, **UNINDEXED}, file_sha256={**WORD, **UNINDEXED}), flat),
    "notindexed": (dict(dst_ip={**IP, "index": False, "doc_values": False}, query_name={**WORD, "index": False, "doc_values": False},
                        file_sha256={**WORD, "index": False, "doc_values": False}), flat),
    "number": (dict(dst_ip={"type": "long"}, query_name={"type": "wildcard"}, file_sha256={"type": "wildcard"}),
               lambda i, d, s: flat(int.from_bytes(bytes(map(int, i.split(".")))), d, s)),
    # Elasticsearch stops mapping new fields once there are too many
    "manyfields": (ECS, lambda i, d, s: {**ecs("10.0.0.1", "a.good.example", "0" * 64), "x1": 1, "x2": 2, "x3": 3, **flat(i, d, s)},
                   {"index.mapping.total_fields.limit": 12, "index.mapping.total_fields.ignore_dynamic_beyond_limit": True}),
    # Every event adds others, so that those with IOCs are lost among thousands
    "manyignored": (ECS, lambda i, d, s: {**ecs("10.0.0.1", "a.good.example", "0" * 64), **{f"x{s[n:n + 8]}": 1 for n in range(12)},
                                          **({} if d.startswith("host") else flat(i, d, s))},
                    {"index.mapping.total_fields.limit": 9, "index.mapping.total_fields.ignore_dynamic_beyond_limit": True}),
    "disabled": ({**ECS, "raw": {"type": "object", "enabled": False}},
                 lambda i, d, s: {**ecs("10.0.0.1", "a.good.example", "0" * 64), "raw": flat(i, d, s)}),
    # Values that are too long to be a domain are no reason to doubt the result
    "longvalues": ({**ECS, "dns": obj(question=obj(name={**WORD, "ignore_above": 1024}))},
                   lambda i, d, s: ecs(i, d.replace("host7.", "x" * 2000), s)),
}
# For these, lauger has to say that it could not look everywhere
NOT_ALL_SEARCHABLE = {"text", "flattened", "unmapped", "malformed", "toolong", "notindexed", "number", "manyfields", "manyignored", "disabled"}


def planted(name):
    n = 10 + list(SCHEMAS).index(name)
    # Kind: (IOC, value in the event)
    return {
        "ip": (f"203.0.113.{n}", f"203.0.113.{n}"),
        "cidr": (f"198.51.{n}.0/24", f"198.51.{n}.77"),
        "domain+subdomains": (f"*.{name}.bad.example", f"www.{name}.bad.example"),
        "domain+exact": (f"{name}.worse.example", f"{name}.worse.example"),
        "sha256": (hashlib.sha256(name.encode()).hexdigest(),) * 2,
    }


def events(name, rng, start, dot):
    write = SCHEMAS[name][1]
    values = {kind: value for kind, (_, value) in planted(name).items()}
    # One event per IOC, so that each has to be found on its own
    plants = {}
    for kind, value in values.items():
        if dot and kind.startswith("domain"):
            value += "."  # as DNS servers write it
        parts = ["10.9.9.9", "b.good.example", "1" * 64]
        parts[0 if kind in ("ip", "cidr") else 2 if kind == "sha256" else 1] = value
        plants[100 + 50 * len(plants)] = parts
    for i in range(EVENTS):
        parts = plants.get(i) or [f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}",
                                  f"host{rng.randrange(500)}.good.example", f"{rng.getrandbits(256):064x}"]
        time = start + dt.timedelta(minutes=i * 40)
        yield {"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z"), **write(*parts)}


def tiers():
    nodes = {}
    for row in lab.call("GET", f"_cat/shards/{TARGET}?format=json&h=index,node,state"):
        nodes[row["index"]] = row["node"] if row["state"] == "STARTED" else "?"
    return nodes


def seed():
    lab.set_up()
    lab.call("DELETE", f"_data_stream/{TARGET}")
    rng = random.Random(2)
    wanted = {}
    first = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - dt.timedelta(days=121)
    for name, (properties, _, *more) in SCHEMAS.items():
        settings, mapping = (more + [{}, {}])[:2]
        stream = f"logs-{name}.mixed-default"
        lab.call("PUT", f"_index_template/mixed-{name}", {
            "index_patterns": [stream], "data_stream": {}, "priority": 700, "template": {
                "settings": {"number_of_replicas": 0, "index.lifecycle.name": "lab", "index.mode": "standard", **settings},
                "mappings": {**mapping, "properties": {"@timestamp": {"type": "date"}, **properties}}}})
        for n, tier in enumerate(lab.TIERS[::-1]):
            lab.call("PUT", f"_data_stream/{stream}") if n == 0 else lab.call("POST", f"{stream}/_rollover")
            lab.fill(stream, events(name, rng, first + dt.timedelta(days=30 * n), dot=n % 2 == 1))
            indices = lab.call("GET", f"_data_stream/{stream}")["data_streams"][0]["indices"]
            wanted[indices[-1]["index_name"]] = tier
    lab.call("POST", "_refresh")
    time.sleep(5)
    for index, tier in wanted.items():
        if tier != "hot":
            lab.move(index, tier)
    lab.wait_for("ILM", lambda: {lab.original(name): tier for name, tier in tiers().items()} == wanted or time.sleep(4), 600)
    print(f"{len(wanted)} indices in {len(SCHEMAS)} data streams")


def search_one(name, target, *args):
    """What lauger says about each kind of IOC, and in which tiers it found it"""
    out = f"{name}.ndjson"
    (check.WORK / f"{name}.txt").write_text("\n".join(ioc_lines([name])))
    code, text = check.lauger("search", target, "--iocs", f"{name}.txt", "--last", "150d", "--yes", "--out", out, *args)
    return code, text, check.report(out)


def ioc_lines(names):
    lines = []
    for name in names:
        lines += [ioc + (",domain+exact" if kind == "domain+exact" else "") for kind, (ioc, _) in planted(name).items()]
    return lines


def run():
    def one(name):
        return name, search_one(name, f"logs-{name}.mixed-default")

    wrong = 0
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for name, (code, _, report) in pool.map(one, SCHEMAS):
            cells = []
            for row in report["results"]:
                found = row["events"]
                claim = row["result"]
                false = found > 4 or (found < 4 and (claim == "no match" or (claim == "match" and not row["events_minimum"])))
                false |= row["result"] == "partial" and name not in NOT_ALL_SEARCHABLE
                wrong += false
                cells.append(f"{claim if not found else found}{'+' if row['events_minimum'] else ''}{' WRONG' if false else ''}")
            print(f"{name:<11} exit {code}  " + "".join(f"{cell:<16}" for cell in cells))
            reasons = {(gap["reason"], gap["detail"][:150]) for gap in report["not_searched"]}
            for reason in sorted(reasons):
                print(f"{'':<12}{reason[0]}: {reason[1]}")
    print(f"{wrong} wrong claims. Results files are in {check.WORK}")
    return wrong


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["seed"]:
            seed()
        case ["check"]:
            sys.exit(run() > 0)
        case _:
            raise SystemExit(__doc__)
