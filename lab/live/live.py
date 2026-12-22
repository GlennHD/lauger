#!/usr/bin/env python3
"""Keep sending made-up log events to a lab Elasticsearch, with known IOCs planted in them.

    live.py console   the requests that prepare Elasticsearch, to paste in Kibana's Dev Tools
    live.py iocs      the planted IOCs, to paste in lauger
    live.py sample    a few events, without sending anything
    live.py check     check the address and the API key
    live.py run       send events until it is stopped

See README.md. `check` and `run` read these from the environment:

    ELASTIC_URL, ELASTIC_API_KEY
    EVENTS_PER_MINUTE   60 if not set
    MAX_MB_PER_DAY      10 if not set. After this it waits for the next day (UTC).

It can only add events: a key that could change or delete data is refused. Needs nothing but Python.
"""

import datetime as dt
import gzip
import hashlib
import http.client
import json
import os
import pathlib
import random
import sys
import time
import urllib.parse

POLICY = "lauger-live-ilm"
SNAPSHOT = {"searchable_snapshot": {"snapshot_repository": "found-snapshots"}}
# About an hour each in hot, warm and cold. ILM looks every 10 minutes, so 55m means after an hour,
# and 65m and 135m keep an index in warm and cold until the next one is there. Ages count from the
# rollover. Five streams make 120 indices a day, and one frozen node takes 3,000 by default.
PHASES = {
    "hot": {"actions": {"rollover": {"max_age": "55m"}}},
    "warm": {"min_age": "0ms", "actions": {"readonly": {}}},
    "cold": {"min_age": "65m", "actions": SNAPSHOT},
    "frozen": {"min_age": "135m", "actions": SNAPSHOT},
    "delete": {"min_age": "7d", "actions": {"delete": {}}},
}
SECONDS = 60  # between two requests
MAX_RATE = 6000  # events a minute
# Bytes added to each request for what HTTP, TLS and TCP send around the events (measured)
OVERHEAD = 2500

HOUR, DAY, WEEK = 3600, 86_400, 7 * 86_400
MONDAY = 4 * DAY  # 1 January 1970 was a Thursday


def hashes(text):
    return {name: hashlib.new(name, text.encode()).hexdigest() for name in ("md5", "sha1", "sha256")}


BAD_FILE = hashes("lauger live planted file")

# (IOC, what it is, every so many seconds, how far into that time, the sources that get one event each)
# None of these can be real: the addresses and names are reserved for documentation.
PLANTED = [
    ("203.0.113.50", "ip", HOUR, 7 * 60, ["firewall", "proxy", "windows"]),
    ("c2.live-beacon.example", "domain", HOUR, 23 * 60, ["dns", "proxy", "windows"]),
    ("2001:db8:bad::50", "ip", DAY, 14 * HOUR + 12 * 60, ["firewall", "windows"]),
    (BAD_FILE["sha256"], "file", DAY, 9 * HOUR + 41 * 60, ["endpoint", "windows"]),
    ("203.0.113.52", "message", DAY, 18 * HOUR + 5 * 60, ["proxy"]),
    ("203.0.113.51", "ip", WEEK, MONDAY + 3 * HOUR + 30 * 60, ["firewall"]),
]
NEVER = ["203.0.113.59", "live-never.example"]


# --- The sources. Each names and stores its fields differently, like real ones do. ---

WORD = {"type": "keyword"}
IP = {"type": "ip"}
NUMBER = {"type": "long"}
# How Elasticsearch maps text by default
TEXT = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}


def obj(**properties):
    return {"properties": properties}


def inside(rng):
    return f"10.20.{rng.randrange(4)}.{rng.randrange(1, 255)}"


def outside(rng):
    """Reserved for documentation and tests. 203.0.113.0/24 is left to the planted ones."""
    if rng.random() < 0.05:
        return f"2001:db8::{rng.randrange(1, 0xffff):x}"
    return f"192.0.2.{rng.randrange(1, 255)}" if rng.random() < 0.5 else f"198.18.{rng.randrange(20)}.{rng.randrange(1, 255)}"


def domain(rng):
    return f"{rng.choice(['www', 'api', 'cdn', 'mail', 'login'])}.site{rng.randrange(400)}.example"


def file(rng):
    """One of 300 ordinary programs, so that the same hashes come back"""
    name = f"app{rng.randrange(300):03}.exe"
    return name, hashes(name)


def firewall(rng, ip=None, **_):
    return {
        "source": {"ip": inside(rng), "port": rng.randrange(49152, 65536)},
        "destination": {"ip": ip or outside(rng), "port": rng.choice([443, 443, 443, 80, 53, 22])},
        "network": {"transport": "tcp", "bytes": rng.randrange(200, 90_000)},
        "event": {"action": "allowed" if ip or rng.random() < 0.9 else "denied"},
        "observer": {"name": f"fw-{rng.randrange(2)}"},
    }


def dns(rng, domain_=None, **_):
    return {
        "source": {"ip": inside(rng)},
        "dns": {"question": {"name": domain_ or domain(rng), "type": rng.choice(["A", "AAAA"])}, "resolved_ip": [outside(rng)]},
        "host": {"name": f"dns-{rng.randrange(2)}"},
    }


def endpoint(rng, file_=None, **_):
    name, hash_ = file_ or file(rng)
    return {
        "host": {"name": f"pc-{rng.randrange(60):02}"},
        "user": {"name": f"user{rng.randrange(60):02}"},
        "event": {"action": rng.choice(["start", "creation"])},
        "process": {"name": "explorer.exe", "pid": rng.randrange(1000, 30_000)},
        "file": {"name": name, "path": f"C:\\Users\\Public\\{name}", "hash": hash_},
    }


def proxy(rng, ip=None, domain_=None, message=None, **_):
    client, server, site = inside(rng), ip or outside(rng), domain_ or domain(rng)
    size, status = rng.randrange(300, 200_000), rng.choice([200, 200, 200, 304, 404])
    return {
        "client_ip": client, "dst_ip": server, "url_domain": site, "status": status, "bytes_out": size,
        "message": f"{client} GET https://{message or site}/ {status} {size}",
    }


def windows(rng, ip=None, domain_=None, file_=None, **_):
    name, hash_ = file_ or file(rng)
    return {
        "computer_name": f"PC-{rng.randrange(60):02}",
        "event_id": 3,
        "event_data": {
            "Image": f"C:\\Windows\\{name}", "SHA256": hash_["sha256"], "SourceIp": inside(rng),
            "DestinationIp": ip or outside(rng), "DestinationHostname": domain_ or domain(rng),
        },
    }


# Name: (how many of every 100 events, how to make one, its fields)
SOURCES = {
    "firewall": (40, firewall, {
        "source": obj(ip=IP, port=NUMBER), "destination": obj(ip=IP, port=NUMBER),
        "network": obj(transport=WORD, bytes=NUMBER), "event": obj(action=WORD), "observer": obj(name=WORD)}),
    "dns": (25, dns, {
        "source": obj(ip=IP), "dns": obj(question=obj(name=WORD, type=WORD), resolved_ip=IP), "host": obj(name=WORD)}),
    "endpoint": (10, endpoint, {
        "host": obj(name=WORD), "user": obj(name=WORD), "event": obj(action=WORD), "process": obj(name=WORD, pid=NUMBER),
        "file": obj(name=WORD, path=WORD, hash=obj(md5=WORD, sha1=WORD, sha256=WORD))}),
    "proxy": (15, proxy, {
        "client_ip": WORD, "dst_ip": WORD, "url_domain": TEXT, "status": NUMBER, "bytes_out": NUMBER, "message": {"type": "text"}}),
    "windows": (10, windows, {"computer_name": WORD, "event_id": NUMBER, "event_data": {"type": "flattened"}}),
}


# In every event, so that nobody takes one for real. In Kibana: tags : "lauger"
TAGS = ["lauger", "made-up"]


def stream(source):
    return f"logs-lauger.live.{source}-default"


# --- Making events ---


def due(every, offset, start, end):
    """The time after `start`, up to `end`, when something planted is due"""
    at = (int(end) - offset) // every * every + offset
    return at if at > start else None


def stamp(seconds):
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def make(rng, start, end, count):
    """Events between two times: (time, source, event, the planted IOC or None)"""
    names, weights = list(SOURCES), [weight for weight, _, _ in SOURCES.values()]
    events = []
    for source in rng.choices(names, weights, k=count):
        events.append((rng.uniform(start, end), source, SOURCES[source][1](rng), None))
    for ioc, kind, every, offset, sources in PLANTED:
        at = due(every, offset, start, end)
        if at is None:
            continue
        value = ("invoice.exe", BAD_FILE) if kind == "file" else ioc
        key = kind if kind in ("ip", "message") else f"{kind}_"
        events += [(at, source, SOURCES[source][1](rng, **{key: value}), ioc) for source in sources]
    return sorted(events, key=lambda event: event[0])


def bulk(events, end):
    """The body of a request. The ids make it safe to send twice."""
    lines = []
    for number, (at, source, event, _) in enumerate(events):
        lines.append(json.dumps({"create": {"_index": stream(source), "_id": f"{int(end * 1000):x}-{number}"}}))
        lines.append(json.dumps({"@timestamp": stamp(at), "tags": TAGS, **event}, separators=(",", ":")))
    return gzip.compress(("\n".join(lines) + "\n").encode())


# --- Sending them ---


class Stop(Exception):
    """Trying again would not help"""


class Elastic:
    def __init__(self):
        url = urllib.parse.urlsplit(os.environ.get("ELASTIC_URL", ""))
        key = os.environ.get("ELASTIC_API_KEY", "")
        here = url.hostname in ("127.0.0.1", "localhost")
        if not url.hostname or not (url.scheme == "https" or (url.scheme == "http" and here)):
            raise Stop("ELASTIC_URL must look like https://name:port")
        if not key or not key.isascii() or not key.isprintable():
            raise Stop("ELASTIC_API_KEY is missing, or is not the `encoded` value of an API key")
        kind = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        self.connection = kind(url.hostname, url.port, timeout=60)
        self.headers = {"Authorization": f"ApiKey {key}"}

    def post(self, path, body, **headers):
        try:
            self.connection.request("POST", path, body, {**self.headers, "Content-Type": "application/json", **headers})
            reply = self.connection.getresponse()
            text = reply.read()
        finally:
            # The next request opens it again. The other side would close it before that.
            self.connection.close()
        if reply.status in (400, 401, 403, 404):
            raise Stop(f"Elasticsearch refused it ({reply.status}): {text.decode(errors='replace')[:400]}")
        if reply.status != 200:
            raise OSError(f"HTTP {reply.status}")
        return json.loads(text)

    def check(self):
        streams = [stream(source) for source in SOURCES]
        ask = {"index": [{"names": streams, "privileges": ["create_doc", "write"]}]}
        found = self.post("/_security/user/_has_privileges", json.dumps(ask))["index"]
        missing = [name for name in streams if not found[name]["create_doc"]]
        if missing:
            raise Stop(f"the API key can't add events to {', '.join(missing)}")
        if any(found[name]["write"] for name in streams):
            raise Stop("the API key can also change or delete events. Make one with only create_doc, as in README.md")

    def send(self, body):
        """OSError means that it is worth trying again."""
        path = "/_bulk?filter_path=errors,items.*.status,items.*.error,items.*.failure_store"
        reply = self.post(path, body, **{"Content-Type": "application/x-ndjson", "Content-Encoding": "gzip"})
        for item in (item["create"] for item in reply["items"]):
            # 409: it arrived the first time
            if item["status"] == 409:
                continue
            problem = f"{item['status']} {json.dumps(item.get('error'))[:400]}"
            if item["status"] == 429 or item["status"] >= 500:
                raise OSError(problem)
            if item["status"] != 201 or item.get("failure_store") in ("used", "failed"):
                raise Stop(f"Elasticsearch refused an event: {problem}")


class Allowance:
    """What was sent today. It is kept in a file, so that a restart doesn't start again at zero."""

    def __init__(self, limit):
        self.limit = limit
        self.path = pathlib.Path(os.environ.get("STATE_DIRECTORY", ".")) / "sent.json"
        try:
            self.day, self.sent = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.day, self.sent = "", 0

    def take(self, size):
        """False if this would be too much for today"""
        today = stamp(time.time())[:10]
        if today != self.day:
            if self.day:
                print(f"{self.day}: sent {self.sent / 1e6:.1f} MB", flush=True)
            self.day, self.sent = today, 0
        if self.sent + size > self.limit:
            return False
        self.sent += size
        new = self.path.with_suffix(".tmp")
        new.write_text(json.dumps([self.day, self.sent]))
        new.replace(self.path)
        return True


def setting(name, default, most):
    try:
        value = float(os.environ.get(name) or default)
    except ValueError:
        value = 0
    if not 0 < value <= most:
        raise Stop(f"{name} must be a number above 0, up to {most}")
    return value


def run():
    rate = setting("EVENTS_PER_MINUTE", 60, MAX_RATE)
    limit = setting("MAX_MB_PER_DAY", 10, 1000)
    elastic, allowance, rng = Elastic(), Allowance(limit * 1e6), random.Random()
    print(f"sending {rate:g} events a minute, and at most {limit:g} MB a day", flush=True)
    start, owed, first, full = time.time(), 0.0, True, False
    while True:
        time.sleep(max(0, start + SECONDS - time.time()))
        # Time spent waiting for Elasticsearch, or for the next day, stays empty
        end = time.time()
        start = max(start, end - 2 * SECONDS)
        owed += (end - start) * rate / 60
        events = make(rng, start, end, int(owed))
        owed -= int(owed)
        start = end
        if not events:
            continue
        body, wait = bulk(events, end), SECONDS
        while allowed := allowance.take(len(body) + OVERHEAD):
            try:
                elastic.send(body)
                break
            except (OSError, http.client.HTTPException, ValueError) as error:
                print(f"trying again in {wait} seconds: {type(error).__name__} {error}", flush=True)
                time.sleep(wait)
                wait = min(wait * 2, 900)
        if not allowed:
            if not full:
                print(f"{limit:g} MB sent today, so nothing more until 00:00 UTC", flush=True)
            full = True
            continue
        full = False
        if first:
            print("the first events have arrived", flush=True)
            first = False
        for at, source, _, ioc in events:
            if ioc:
                print(f"planted {ioc} in {stream(source)} at {stamp(at)}", flush=True)


# --- Things to read or paste ---


def console():
    print(f"PUT _ilm/policy/{POLICY}\n{json.dumps({'policy': {'phases': PHASES}})}\n")
    for source, (_, _, properties) in SOURCES.items():
        template = {
            "index_patterns": [stream(source)], "data_stream": {}, "priority": 600,
            "_meta": {"description": "Made-up events for testing lauger"},
            "template": {
                "settings": {"index.lifecycle.name": POLICY},
                "mappings": {"dynamic": "strict", "properties": {"@timestamp": {"type": "date"}, "tags": WORD, **properties}},
            },
        }
        print(f"PUT _index_template/lauger-live-{source}\n{json.dumps(template)}\n")
        print(f"PUT _data_stream/{stream(source)}\n")
    # Another template with a higher priority would show up here
    print("GET _data_stream/logs-lauger.live.*?filter_path=data_streams.name,data_streams.template,data_streams.ilm_policy")


def iocs():
    for ioc, *_ in PLANTED:
        print(ioc)
    print(BAD_FILE["md5"], BAD_FILE["sha1"], *NEVER, sep="\n")


def main():
    try:
        match sys.argv[1:]:
            case ["console"]:
                console()
            case ["iocs"]:
                iocs()
            case ["sample"]:
                now = time.time()
                for at, source, event, _ in make(random.Random(), now - 60, now, 10):
                    print(stream(source), json.dumps({"@timestamp": stamp(at), "tags": TAGS, **event}))
            case ["check"]:
                Elastic().check()
                print("The address and the API key work.")
            case ["run"]:
                run()
            case _:
                raise SystemExit(__doc__)
    except (Stop, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        # 2 tells systemd not to start it again
        raise SystemExit(2 if isinstance(error, Stop) else 1) from None
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
