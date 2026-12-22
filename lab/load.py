"""Use a real lauger server as a large team would, against the simulated cluster.

    cargo build --release
    python3 load.py                     40 analysts, 4 scripts, 18,000 indices, no history
    python3 load.py --history 60000     the same after years of searches
    python3 load.py --quick             smaller, to try a change to this script

Analysts and scripts search for 100 IOCs each and use the page meanwhile. Partway, parts
of the cluster fail, the server is killed and started again, and the whole cluster is
away for a while. Old events expire at the same time. Afterwards the cluster compares
every results file with what it knows it was asked. It ends with an error if one claims
too much, or if a request failed. Nothing here needs or touches a real Elasticsearch.
"""

import argparse
import base64
import collections
import datetime
import http.client
import json
import multiprocessing
import os
import pathlib
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).parent.parent
LAUGER = pathlib.Path(os.environ.get("LAUGER_BIN", ROOT / "target/release/lauger"))
PORT = 8197

times = collections.defaultdict(list)  # by phase and kind of request
problems = []
phase = "start"
say = lambda *text: print(f"[{time.monotonic() - began:6.0f}s]", *text, flush=True)
began = time.monotonic()


def ioc_list(user):
    """The same as in `load_server` in src/scale.rs"""
    ips = [f"198.18.{user}.{n}" for n in range(40)]
    domains = [f"bad{n}.user{user}.example" for n in range(40, 80)]
    return ips + domains + [f"{user * 1000 + n:064x}" for n in range(80, 100)]


class Person:
    """An analyst with a browser, or a script with an API key"""

    def __init__(self, number, name, key=False):
        self.number, self.name, self.key = number, name, key
        self.headers = {"Content-Type": "application/json"}
        self.connection = None
        if key:
            secret = base64.b64encode(f"{name}:secret".encode()).decode()
            self.headers["Authorization"] = f"ApiKey {secret}"

    def ask(self, path, body=None, kind=None, wanted=(200, 201, 202), text=False):
        kind = kind or re.sub(r"\d{8}T\d+Z", "ID", path.split("?")[0])
        start = time.monotonic()
        try:
            self.connection = self.connection or http.client.HTTPConnection("127.0.0.1", PORT, timeout=300)
            data = None if body is None else json.dumps(body)
            self.connection.request("GET" if body is None else "POST", f"/api/{path}", data, self.headers)
            reply = self.connection.getresponse()
            content = reply.read()
        except (OSError, http.client.HTTPException) as error:
            self.connection = None
            raise ConnectionError(repr(error)) from error
        times[phase, kind].append(time.monotonic() - start)
        if reply.status not in wanted:
            problems.append(f"{self.name}: {path} gave {reply.status}: {content[:300]}")
            raise RuntimeError(problems[-1])
        if reply.getheader("set-cookie"):
            self.headers["Cookie"] = reply.getheader("set-cookie").split(";")[0]
        return content if text else json.loads(content)

    def sign_in(self):
        self.connection = None  # the server may have been started again since
        if not self.key:
            self.ask("sign-in", {"username": self.name, "password": "pw"})


class Server:
    def __init__(self, folder, url, options):
        self.folder, self.options = folder, options
        self.environment = {**os.environ, "ELASTIC_URL": url, "ELASTIC_API_KEY": "x"}
        self.process = None

    def start(self):
        start = time.monotonic()
        log = open(self.folder.parent / "server.log", "a")
        command = [LAUGER, "serve", "--port", str(PORT), "--dir", self.folder, "--sign-in", "--admin-role", "lauger_admin"]
        self.process = subprocess.Popen(command + self.options, env=self.environment, stdout=log, stderr=log, cwd=self.folder.parent)
        while True:
            try:
                connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
                connection.request("GET", "/ready")
                if connection.getresponse().status == 200:
                    break
            except OSError:
                pass
            if self.process.poll() is not None:
                sys.exit(f"the server ended: see {log.name}")
            time.sleep(0.05)
        say(f"the server was ready after {time.monotonic() - start:.1f} s, using {self.memory()} MB")

    def kill(self):
        """As in a crash or a power cut"""
        self.process.kill()
        self.process.wait()

    def memory(self):
        if os.name == "nt":
            line = subprocess.run(["tasklist", "/FO", "CSV", "/NH", "/FI", f"PID eq {self.process.pid}"], capture_output=True, text=True).stdout
            return int(re.sub(r"\D", "", line.split('","')[-1])) // 1024
        return int(subprocess.run(["ps", "-o", "rss=", "-p", str(self.process.pid)], capture_output=True, text=True).stdout) // 1024


class Cluster:
    def __init__(self, streams, frozen_ms, hits):
        command = ["cargo", "test", "--release", "load_server", "--", "--ignored", "--nocapture"]
        environment = {**os.environ, "LAUGER_STREAMS": str(streams), "LAUGER_FROZEN_MS": str(frozen_ms), "LAUGER_HITS": str(hits)}
        self.process = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=subprocess.PIPE, text=True)
        for line in self.process.stdout:
            if found := re.search(r"(http://127\S+) http://(127\S+)", line):
                self.url, self.control = found.groups()
                return
        sys.exit("the simulated cluster did not start")

    def tell(self, path, body=""):
        connection = http.client.HTTPConnection(self.control, timeout=600)
        connection.request("POST", path, body)
        reply = connection.getresponse()
        return json.loads(reply.read())


def make_history(folder, templates, count, analysts):
    """Copies of real results files, as if made over the last three years. One in 32 is
    of a search of everything."""
    with multiprocessing.Pool() as pool:
        pool.starmap(make_some, [(folder, templates, count, analysts, part) for part in range(32)])


def make_some(folder, templates, count, analysts, part):
    template = templates[part == 31]
    lines = template.read_text(encoding="utf-8")
    old_id = template.stem
    old_plan = re.search(r'"time":"([^"]+)","type":"plan"', lines).group(1)
    now = datetime.datetime.now(datetime.timezone.utc)
    pick = random.Random(part)
    for n in range(part, count, 32):
        user = pick.randrange(analysts)
        date = now - datetime.timedelta(days=1 + 1094 * (count - n) / count, milliseconds=pick.randrange(1000))
        text = lines.replace("198.18.0.", f"198.18.{user}.").replace(".user0.", f".user{user}.")
        text = re.sub(r"\b0{62}([89]\d)\b", lambda found: f"{user * 1000 + int(found[1]):064x}", text)
        text = text.replace("native1/analyst0", f"native1/analyst{user}")
        text = text.replace(old_plan, date.isoformat(timespec="milliseconds"))
        name = date.strftime("%Y%m%dT%H%M%S") + f"{date.microsecond // 1000:03}Z"
        (folder / f"{name}.ndjson").write_text(text.replace(old_id, name), encoding="utf-8", newline="\n")


def set_expiry(folder, days):
    """As if an admin had set a limit more than a week ago"""
    database = sqlite3.connect(folder / "lauger.db")
    setting = json.dumps({"days": days, "starts": 1, "by": "admin", "time": 1})
    database.execute("INSERT OR REPLACE INTO setting (name, value) VALUES ('expiry', ?)", [setting])
    database.commit()
    database.close()


def size(folder):
    # Expiry makes *.tmp files and removes them at any time
    files = [file.stat().st_size for file in os.scandir(folder) if not file.name.endswith(".tmp") and file.is_file()]
    return len(files), sum(files) / 1e6


class Work:
    """What one person does: a search from beginning to end, and looking at other pages"""

    def __init__(self, person):
        self.person, self.id, self.state, self.first, self.planned = person, None, None, None, None
        self.record = None
        self.start = time.monotonic()

    def begin(self, target=".ds-logs-*", last="180d"):
        self.start = time.monotonic()
        person = self.person
        body = {"target": target, "iocs": "\n".join(ioc_list(person.number)), "last": last}
        person.ask("iocs", {"iocs": body["iocs"]})
        self.id = person.ask("searches", body, "make a search")["id"]
        self.follow("ready")
        self.planned = time.monotonic() - self.start
        self.go()

    def go(self):
        self.person.ask(f"searches/{self.id}/start", {"tiers": {"frozen": "search"}})

    def look(self):
        self.record = self.person.ask(f"searches/{self.id}")
        self.state = self.record["state"]
        if self.first is None and (self.record["matches"] or 0) > 0:
            self.first = time.monotonic() - self.start
        return self.state

    def follow(self, *wanted):
        while self.look() not in wanted:
            if self.state == "failed":
                raise RuntimeError(f"{self.person.name}: {self.record['message']}")
            time.sleep(1.5 if self.state == "searching" else 0.7)

    def done(self):
        return ((self.record or {}).get("report") or {}).get("progress", {}).get("done", 0)


def browse(person, stop):
    """What the page asks while someone looks around"""
    pages = ["searches?limit=50", "interrupted", "notifications", "searches?find=user7", "metrics?days=30", "investigations"]
    if person.name == "admin":
        pages = ["admin", "admin/audit", "admin/expiry", "admin/expiry?days=100", "metrics"]
    n = person.number
    while not stop.is_set():
        try:
            # Nobody is signed in just after a restart
            person.ask(pages[n % len(pages)], wanted=(200, 401))
            if n % 7 == 0:
                wanted = [{"ioc": ioc, "ioc_type": "ip"} for ioc in ioc_list(person.number)[:40]]
                person.ask("history", {"iocs": wanted}, wanted=(200, 401))
        except ConnectionError:
            pass  # the server is being started again
        n += 1
        stop.wait(2 + random.random() * 2)


def together(works, action):
    failed = []

    def one(work):
        try:
            action(work)
        except Exception as error:
            failed.append(f"{work.person.name}: {error!r}")

    threads = [threading.Thread(target=one, args=[work], daemon=True) for work in works]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    for text in failed:
        say("PROBLEM:", text)
    problems.extend(failed)


def show_times():
    print(f"{'phase':10} {'request':34} {'count':>6} {'median':>8} {'99%':>8} {'slowest':>8}  (ms)")
    for (name, kind), all in sorted(times.items()):
        all = sorted(all)
        numbers = [all[len(all) // 2], all[len(all) * 99 // 100], all[-1]]
        print(f"{name:10} {kind:34} {len(all):6} " + " ".join(f"{number * 1000:8.0f}" for number in numbers))


def main():
    global phase
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--analysts", type=int, default=40)
    parser.add_argument("--scripts", type=int, default=4)
    parser.add_argument("--streams", type=int, default=200)
    parser.add_argument("--history", type=int, default=0)
    parser.add_argument("--frozen-ms", type=int, default=0, help="how long a search of frozen data takes")
    parser.add_argument("--made", type=pathlib.Path, metavar="FOLDER", help="keep the history here, to start from it the next time")
    parser.add_argument("--only-start", type=int, metavar="SECONDS", help="stop this long after starting the searches")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--keep", action="store_true", help="keep the folder")
    options = parser.parse_args()
    if options.quick:
        options.analysts, options.scripts, options.streams = 5, 1, 6
    work = pathlib.Path(tempfile.mkdtemp(prefix="lauger-load-"))
    folder = work / "searches"
    cluster = Cluster(options.streams, options.frozen_ms, 1 if options.streams > 50 else 5)
    server = Server(folder, cluster.url, ["--parallel", "8"])
    stop = threading.Event()
    try:
        run(options, cluster, server, folder, stop)
    finally:
        stop.set()
        server.process and server.kill()
        # cargo runs the test as a program of its own, which ends with its control address
        try:
            cluster.tell("/end")
        except (OSError, http.client.HTTPException):
            pass
        cluster.process.wait()
        show_times()
        for problem in list(dict.fromkeys(problems))[:40]:
            print("PROBLEM:", problem)
        if options.keep:
            print(work)
        else:
            shutil.rmtree(work, ignore_errors=True)
    sys.exit(f"{len(problems)} problems" if problems else 0)


def run(options, cluster, server, folder, stop):
    global phase
    people = [Person(n, f"analyst{n}") for n in range(options.analysts)]
    people += [Person(40 + n, f"script{n}", key=True) for n in range(options.scripts)]
    if options.made and options.made.exists():
        shutil.copytree(options.made, folder)
        set_expiry(folder, 365)
    server.start()
    if options.history and not (options.made and options.made.exists()):
        people[0].sign_in()
        templates = []
        for target in (".ds-logs-source000*,.ds-logs-source001*", ".ds-logs-*"):
            first = Work(people[0])
            first.begin(target)
            first.follow("complete", "partial")
            templates.append(folder / f"{first.id}.ndjson")
        say("searched for the templates of a history")
        server.kill()
        make_history(folder, templates, options.history, options.analysts)
        say("made %d results files, %d MB" % size(folder))
        server.start()  # reads them all
        server.kill()
        if options.made:
            shutil.copytree(folder, options.made)
        set_expiry(folder, 365)
        server.start()

    works = [Work(person) for person in people]
    together(works, lambda work: work.person.sign_in())
    browsers = []
    admin = Person(49, "admin")
    admin.sign_in()
    for person in [admin, *people[: options.analysts]]:
        other = Person(person.number, person.name)
        other.headers = person.headers  # another tab of the same browser
        browsers.append(threading.Thread(target=browse, args=[other, stop], daemon=True))
    [browser.start() for browser in browsers]

    phase = "plan"
    before = cluster.tell("/stats")["total"]
    together(works, lambda work: work.begin())
    say(f"all plans ready after {max(work.planned or 0 for work in works):.1f} s, {cluster.tell('/stats')['total'] - before} requests")
    phase = "search"
    before, start = cluster.tell("/stats")["total"], time.monotonic()

    def watch(seconds):
        """Look at every search now and then, until they all end or time is up."""
        end = time.monotonic() + seconds
        last = 0
        while time.monotonic() < end:
            together([work for work in works if work.state not in ("complete", "partial")], lambda work: work.look())
            if time.monotonic() - last > 30:
                last = time.monotonic()
                done = [work.done() for work in works]
                files, megabytes = size(folder)
                say(
                    f"{min(done)} to {max(done)} indices done, {server.memory()} MB of memory, {files} files of {megabytes:.0f} MB, "
                    f"{cluster.tell('/stats')['total'] - before} requests, {sum(work.state in ('complete', 'partial') for work in works)} finished"
                )
            if all(work.state in ("complete", "partial") for work in works):
                return True
            time.sleep(1.5)
        return False

    watch(options.only_start or (5 if options.quick else 60))
    if options.only_start:
        say(f"every search had a match after {max(work.first or 9999 for work in works):.1f} s")
        together(works, lambda work: work.person.ask(f"searches/{work.id}/stop", {}))
        time.sleep(30)
        say(f"{server.memory()} MB of memory after stopping them")
        return

    phase = "trouble"
    cluster.tell("/trouble")
    watch(3 if options.quick else 30)
    for how in ("killed", "killed", "away"):
        if how == "killed":
            say("killing the server")
            server.kill()
            server.start()
            admin.sign_in()
            together(works, lambda work: work.person.sign_in())

            def carry_on(work):
                listed = [search["id"] for search in work.person.ask("interrupted")["searches"]]
                if work.state not in ("complete", "partial") and work.id not in listed:
                    raise RuntimeError(f"{work.id} was {work.state}, and is not among those to carry on with")
                if listed:
                    work.person.ask("interrupted", {"action": "resume"})

            together(works, carry_on)
            watch(5 if options.quick else 60)
        else:
            say("the cluster is away")
            cluster.tell("/down")
            watch(5 if options.quick else 20)
            cluster.tell("/up")
    if not watch(7200):
        problems.append("the searches did not end")
    say(f"all ended {time.monotonic() - start:.0f} s after they were started")

    phase = "after"
    check(cluster, folder, works)
    cluster.tell("/recover")
    unfinished = [work for work in works if work.state == "partial"]
    say(f"{len(unfinished)} are partial: carrying on with them")
    together(unfinished, lambda work: (work.go(), work.follow("complete", "partial")))
    problems.extend(f"{work.id} is still partial: {work.record['report']['problem']}" for work in works if work.state != "complete")
    check(cluster, folder, works)

    phase = "again"
    before = cluster.tell("/stats")["total"]
    # Everyone goes on with the search of someone else. Scripts with their own.
    following = [Work(work.person) for work in works]

    def again(work):
        turn = following.index(work)
        earlier = works[(turn + 1) % options.analysts] if turn < options.analysts else works[turn]
        work.id = work.person.ask(f"searches/{earlier.id}/again", {})["id"]
        work.earlier = earlier
        work.follow("ready")
        work.go()
        work.follow("complete", "partial")

    together(following, again)
    say(f"searched again with {cluster.tell('/stats')['total'] - before} requests, {server.memory()} MB of memory")
    check(cluster, folder, following)
    for work in (one for one in following if one.state in ("complete", "partial")):
        old, new = work.earlier.record["report"], work.record["report"]
        for one, other in zip(old["results"], new["results"]):
            if (one["result"], one["events"]) != (other["result"], other["events"]):
                problems.append(f"{work.id}: {one['ioc']} was {one['result']} ({one['events']}), then {other['result']} ({other['events']})")
    phase = "report"
    title = {"title": "One incident", "searches": [work.id for work in works[:10]]}
    for _ in range(2):  # the second time, the files have been read before
        case = people[0].ask("investigations", title)["id"]
        people[0].ask(f"investigations/{case}/report", kind="investigations/N/report")
    expired = sqlite3.connect(folder / "lauger.db").execute("SELECT count(*) FROM expired").fetchone()[0]
    say(f"{expired} searches had their events removed. %d files of %d MB" % size(folder))


def check(cluster, folder, works):
    """Ask the cluster whether the results files are true."""
    counts = collections.Counter()
    for work in works:
        if work.state not in ("complete", "partial"):
            continue
        with open(folder / f"{work.id}.ndjson", encoding="utf-8") as file:
            first = last = next(file)
            for last in file:
                pass
        report = json.loads(last)["report"]
        users = {work.person.name} | ({work.earlier.person.name} if hasattr(work, "earlier") else set())
        wrong = cluster.tell("/check", json.dumps([json.loads(first), report, list(users)]))
        problems.extend(f"FALSE CLAIM in {work.id}: {text}" for text in wrong)
        counts.update(result["result"] for result in report["results"])
    say(f"checked {len(works)} results files: {dict(counts)}")


main()
