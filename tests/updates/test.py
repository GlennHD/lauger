"""Tries deploy/lauger-update with a made-up GitHub and made-up builds of lauger.

It changes the computer that it runs on: it adds a user and services, and replaces
/usr/local/bin/lauger. So only run it on one that is thrown away, as root:

    THROWAWAY=yes python3 tests/updates/test.py
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if os.environ.get("THROWAWAY") != "yes" or os.geteuid() != 0:
    sys.exit(__doc__)

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
WORK = Path("/var/lib/lauger-update")
DATA = Path("/var/lib/lauger/searches")
BACKUPS = Path("/var/backups/lauger")
PROGRAM = Path("/usr/local/bin/lauger")
TOKEN = "github_pat_test"

# As much of lauger as the updater sees. FORMAT is the version of its database.
BUILD = '''#!/usr/bin/python3 -I
import os, shutil, sqlite3, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
NAME, FORMAT, WORKS = {name!r}, {format}, {works}
FOLDER = "/var/lib/lauger/searches"
if sys.argv[1] == "--version":
    print("lauger", NAME)
    sys.exit()
if sys.argv[1] == "backup":
    shutil.copytree(FOLDER, sys.argv[2])
    sys.exit()
os.makedirs(FOLDER, exist_ok=True)
db = sqlite3.connect(FOLDER + "/lauger.db")
db.execute("PRAGMA journal_mode = wal")
db.execute("CREATE TABLE IF NOT EXISTS step (number INTEGER)")
db.execute("CREATE TABLE IF NOT EXISTS note (text TEXT)")
have = db.execute("SELECT count(*) FROM step").fetchone()[0]
if have > FORMAT:
    sys.exit("it is from a newer version")
db.executemany("INSERT INTO step VALUES (?)", [(n,) for n in range(have, FORMAT)])
db.commit()
if not WORKS:
    os._exit(1)  # like a crash, so that the write-ahead log stays
class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        busy = open("/tmp/lauger-busy").read() if os.path.exists("/tmp/lauger-busy") else "0 9999"
        searches, unused = busy.split()
        body = ("lauger_build_info{{version=\\"%s\\"}} 1\\nlauger_active_searches{{state=\\"searching\\"}} %s\\n"
                "lauger_unused_seconds %s\\n" % (NAME, searches, unused)).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_): pass
class Server(ThreadingHTTPServer):
    allow_reuse_address = True
threading.Thread(target=Server(("127.0.0.1", 9100), Page).serve_forever).start()
Server(("127.0.0.1", 8080), Page).serve_forever()
'''

builds = {}
newest = None
github = {"write": False, "damaged": False, "token_sent_to_storage": False, "downloads": 0}


def publish(number, format=1, works=True):
    global newest
    newest = f"build-{number}"
    builds[newest] = BUILD.format(name=newest, format=format, works=works).encode()


class GitHub(BaseHTTPRequestHandler):
    def answer(self, status, body=b"", **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/storage/"):
            github["token_sent_to_storage"] |= "Authorization" in self.headers
            github["downloads"] += 1
            body = builds[self.path.split("/")[-1]]
            return self.answer(200, b"#" + body if github["damaged"] else body)
        if self.headers["Authorization"] != f"Bearer {TOKEN}":
            return self.answer(401)
        if self.path == "/repos/me/lauger/releases/latest" and newest:
            digest = "sha256:" + hashlib.sha256(builds[newest]).hexdigest()
            asset = {"id": int(newest.split("-")[1]), "name": "lauger", "digest": digest}
            body = json.dumps({"tag_name": newest, "assets": [asset]}).encode()
            return self.answer(200, body, github_authentication_token_expiration="2027-12-22 10:00:00 UTC")
        if found := re.fullmatch("/repos/me/lauger/releases/assets/([0-9]+)", self.path):
            return self.answer(302, Location=f"http://127.0.0.1:9999/storage/build-{found[1]}")
        if self.path == "/repos/me/lauger/releases":
            return self.answer(200, b"[]")
        if self.path.startswith("/user/repos"):
            return self.answer(200, b'[{"full_name": "me/lauger"}, {"full_name": "me/other"}]')
        self.answer(404)

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.answer(422 if github["write"] else 403)

    def log_message(self, *_):
        pass


def run(*command, text=None):
    done = subprocess.run(command, capture_output=True, text=True, input=text)
    return done.returncode, done.stdout + done.stderr


def must(*command):
    code, output = run(*command)
    assert code == 0, output


def check():
    """As the timer does"""
    run("systemctl", "start", "lauger-update.service")
    return state()["news"]


def state():
    return json.loads((WORK / "state.json").read_text())


def is_now(name):
    for _ in range(20):
        try:
            page = urllib.request.urlopen("http://127.0.0.1:9100/metrics").read().decode()
            break
        except OSError:
            time.sleep(0.5)  # just started
    assert f'"{name}"' in page, f"{name} should run: {page}"
    assert not state().get("changing")


def notes():
    return [text for (text,) in sqlite3.connect(DATA / "lauger.db").execute("SELECT text FROM note")]


def write_note(text):
    code = f"import sqlite3; db = sqlite3.connect('{DATA}/lauger.db'); db.execute('INSERT INTO note VALUES (?)', ['{text}']); db.commit()"
    must("runuser", "-u", "lauger", "--", "/usr/bin/python3", "-c", code)


def set_up():
    run("useradd", "--system", "--no-create-home", "lauger")
    BACKUPS.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(exist_ok=True)
    config = Path("/etc/lauger-update")
    config.mkdir(exist_ok=True)
    (config / "config.json").write_text('{"repository": "me/lauger", "api": "http://127.0.0.1:9999"}')
    (config / "token").write_text(TOKEN)
    updater = (DEPLOY / "lauger-update").read_text()
    for name, value in {"STEADY": 2, "START_TIME": 40, "SPARE": 1}.items():
        updater, count = re.subn(rf"(?m)^{name} = [^#\n]*", f"{name} = {value}  ", updater)
        assert count == 1, name
    Path("/usr/local/sbin/lauger-update").write_text(updater)
    os.chmod("/usr/local/sbin/lauger-update", 0o755)
    for file in ("lauger.service", "lauger-update.service"):
        shutil.copy(DEPLOY / file, "/etc/systemd/system")
    Path("/etc/lauger").mkdir(exist_ok=True)
    Path("/etc/lauger/env").write_text("")
    more = Path("/etc/systemd/system/lauger.service.d")
    more.mkdir(exist_ok=True)
    # Also so that a build that fails is noticed sooner
    (more / "test.conf").write_text("[Service]\nRestartSec=1\nPrivateTmp=no\n")
    must("systemctl", "daemon-reload")


def test():
    # The version installed by hand has no name, and the first update replaces it
    publish(1)
    PROGRAM.write_bytes(builds["build-1"].replace(b'print("lauger", NAME)', b"sys.exit(2)"))
    PROGRAM.chmod(0o755)
    must("systemctl", "start", "lauger")
    time.sleep(2)
    write_note("first")

    print("a normal update, which waits for a quiet moment")
    publish(2)
    busy = Path("/tmp/lauger-busy")
    busy.write_text("1 9999")
    assert "1 search is running" in check()
    busy.write_text("0 30")
    assert "used lauger" in check()
    is_now("build-1")
    assert not list(BACKUPS.glob("update-*")), "no backup before it is needed"
    busy.unlink()
    assert check() == "build-2 is installed"
    is_now("build-2")
    assert check() == "build-2 is the newest" and notes() == ["first"]
    assert github["downloads"] == 1 and not github["token_sent_to_storage"]
    assert state()["token_ends"].startswith("2027")

    print("a build that changes the database and then fails")
    write_note("second")
    publish(3, format=2, works=False)
    news = check()
    assert news.startswith("build-3 did not work") and "build-2 is back" in news, news
    is_now("build-2")
    assert notes() == ["first", "second"], notes()
    assert "stays until there is a build after build-3" in check()
    assert github["downloads"] == 2

    print("the next one works, although it changes the database too")
    publish(4, format=2)
    assert check() == "build-4 is installed"
    is_now("build-4")
    write_note("third")
    assert len(list(BACKUPS.glob("update-*"))) <= 2

    print("going back by hand, which pauses updates")
    code, output = run("lauger-update", "back", text="n\n")
    assert code == 0 and "format has changed" in output, output
    is_now("build-4")
    code, output = run("lauger-update", "back", text="y\n")
    assert code == 0, output
    is_now("build-2")
    assert notes() == ["first", "second"]
    publish(5, format=2)
    check()
    is_now("build-2")
    must("lauger-update", "resume")
    assert check() == "build-5 is installed"
    assert "Can go back to: build-2" in run("lauger-update", "status")[1]

    print("switched off in the middle, before and after the program was replaced")
    publish(6, format=2)
    folder = Path(state()["previous"]["backup"])
    for replaced in (False, True):
        saved = state()
        must("systemctl", "stop", "lauger")
        saved["changing"] = {"from": "build-5", "to": "build-6", "backup": str(folder)}
        (WORK / "state.json").write_text(json.dumps(saved))
        if replaced:
            shutil.copy(PROGRAM, WORK / "previous")
            PROGRAM.unlink()
            PROGRAM.write_bytes(builds["build-6"])
            PROGRAM.chmod(0o755)
        else:
            must("lauger-update", "pause")
        check()
        is_now("build-6" if replaced else "build-5")
        must("lauger-update", "resume")

    print("things that must be refused")
    publish(7, format=2)
    github["damaged"] = True
    assert "damaged" in check()
    github["damaged"] = False
    publish(3, format=2)
    assert check() == "build-6 is the newest", "never an older one"
    publish(8, format=2)
    must("systemctl", "stop", "lauger")
    assert "stopped by hand" in check()
    must("systemctl", "start", "lauger")
    (Path("/etc/lauger-update") / "token").write_text("wrong")
    assert "no longer accepts" in check()
    assert TOKEN not in (WORK / "state.json").read_text()

    print("a new token")
    enter = ("setsid", "lauger-update", "token")  # without a terminal, it reads the input
    assert "not a fine-grained" in run(*enter, text="ghp_classic\n")[1]
    github["write"] = True
    assert "can change the repository" in run(*enter, text=f"{TOKEN}\n")[1]
    github["write"] = False
    code, output = run(*enter, text=f"{TOKEN}\n")
    assert code == 0 and TOKEN not in output, output
    assert (Path("/etc/lauger-update") / "token").stat().st_mode & 0o777 == 0o600
    time.sleep(2)
    assert "build-8 is installed" in run("lauger-update", "now")[1]
    is_now("build-8")


ThreadingHTTPServer.allow_reuse_address = True
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9999), GitHub).serve_forever, daemon=True).start()
set_up()
try:
    test()
except BaseException:
    print(run("journalctl", "-u", "lauger", "-u", "lauger-update", "-n", "60", "--no-pager")[1])
    raise
print("All of it works.")
