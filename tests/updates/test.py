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
WISHES = DATA / "updates.json"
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
github = {"other": False, "damaged": False, "token_sent_to_storage": False, "downloads": 0}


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
            return self.answer(200, b'[{"full_name": "me/lauger", "private": true}, {"full_name": "me/other", "private": true}]')
        if self.path == "/repos/me/other/contents/" and github["other"]:
            return self.answer(200, b"[]")
        self.answer(404)

    def log_message(self, *_):
        pass


def run(*command, text=None):
    done = subprocess.run(command, capture_output=True, text=True, input=text)
    return done.returncode, done.stdout + done.stderr


def must(*command):
    code, output = run(*command)
    assert code == 0, output


def idle():
    """Wait for a check that is going on, which could have read things before they changed"""
    while run("systemctl", "show", "lauger-update.service", "-P", "ActiveState")[1].strip() == "activating":
        time.sleep(0.1)


def check():
    """As the timer does"""
    idle()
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


def choose(automatic=True, hours=None, asked=None, text=None, wait=True):
    """As lauger does for an admin, in one step"""
    if wait:
        idle()
    text = text or json.dumps({"automatic": automatic, "hours": hours, "asked": asked})
    draft = WISHES.with_name("updates.tmp")
    must("runuser", "-u", "lauger", "--", "sh", "-c", 'printf %s "$1" > "$2" && mv "$2" "$3"', "sh", text, draft, WISHES)


def now():
    """A time that no earlier "Update now" had, because those of one second count as one"""
    while (second := int(time.time())) <= (state().get("asked") or 0):
        time.sleep(0.1)
    return second


def soon(name):
    """What an admin chooses must work without waiting for the timer"""
    for _ in range(60):
        # The check after it can be faster than this test
        if state().get("news") in (f"{name} is installed", f"{name} is the newest"):
            return is_now(name)
        time.sleep(0.5)
    raise AssertionError(f"{name} was not installed: {state()}")


def test_choices():
    print("an admin turns updates off")
    publish(9, format=2)
    choose(automatic=False)
    assert "build-9 waits, because automatic updates are off" == check()
    assert state()["newest"] == "build-9" and state()["settings"]["automatic"] is False
    assert "OFF, by an admin" in run("lauger-update", "status")[1]
    is_now("build-8")

    print("what makes no sense changes nothing")
    good = {"automatic": True, "hours": None, "asked": None}
    for odd in (
        "", "null", "[]", "[" * 900, "1" * 1000, '{"automatic": true}',
        json.dumps({**good, "automatic": 1}),
        json.dumps({**good, "hours": {"from": 1, "to": 24}}),
        json.dumps({**good, "hours": {"from": True, "to": 5}}),
        json.dumps({**good, "hours": [1, 2]}),
        json.dumps({**good, "asked": "now"}),
        json.dumps({**good, "asked": 1e400}),
        json.dumps({**good, "asked": 10**900}),
        json.dumps({**good, "more": "x" * 2000}),
    ):
        choose(text=odd or " ")
        assert "automatic updates are off" in check(), odd
    # Nor does a file that only root can read, or one that never ends
    secret = Path("/etc/lauger-update/secret.json")
    secret.write_text(json.dumps(good))
    secret.chmod(0o600)
    for trap in (("ln", "-s", secret), ("ln", "-s", "/dev/zero"), ("mkfifo",)):
        WISHES.unlink(missing_ok=True)
        must("runuser", "-u", "lauger", "--", *trap, WISHES)
        assert "automatic updates are off" in check(), trap
    WISHES.unlink()
    assert "automatic updates are off" in check(), "a file that is gone"
    # And lauger can't choose where builds come from
    choose(text=json.dumps({**good, "automatic": False, "repository": "evil/lauger", "api": "http://127.0.0.1:1"}))
    assert "automatic updates are off" in check()
    assert "evil" not in (WORK / "state.json").read_text()

    print("an admin checks for updates, which installs nothing")
    must("systemctl", "start", "lauger-update.path")
    idle()
    before = state()["checked"]
    choose(text=json.dumps({**good, "automatic": False, "look": int(time.time())}))
    for _ in range(60):
        if state()["checked"] > before:
            break
        time.sleep(0.5)
    idle()
    assert state()["checked"] > before and state()["newest"] == "build-9", state()
    is_now("build-8")

    print("an admin chooses to update now, although someone is searching")
    busy = Path("/tmp/lauger-busy")
    busy.write_text("1 0")
    choose(automatic=False, asked=int(time.time()) - 2 * 60 * 60)
    time.sleep(3)
    assert "automatic updates are off" in check(), "it was asked too long ago"
    choose(automatic=False, asked=now())
    soon("build-9")
    publish(10, format=2)
    assert "automatic updates are off" in check(), "it counts only once"
    busy.unlink()

    print("an admin chooses the hours")
    hour = time.gmtime().tm_hour
    choose(hours={"from": (hour + 2) % 24, "to": (hour - 1) % 24})
    assert "build-10 waits, because updates are only installed from" in check()
    choose(hours={"from": (hour - 1) % 24, "to": (hour + 2) % 24})
    soon("build-10")

    print("a pause on the server is stronger, and so is a build that failed")
    must("lauger-update", "pause")
    publish(11, format=2, works=False)
    choose(asked=now())
    assert check() == "build-11 waits, because updates are paused on the server"
    assert "They are on" in run("lauger-update", "resume")[1]
    assert "build-10 is back" in check()
    choose(asked=now())
    assert "stays until there is a build after build-11" in check()
    is_now("build-10")

    print("lauger changes its file all the time, and updates go on")
    for n in range(40):
        choose(automatic=n % 2 == 0, wait=False)
    choose()
    publish(12, format=2)
    choose(asked=now())
    soon("build-12")


def test_setup():
    print("the setup keeps options that were added by hand")
    setup = (DEPLOY / "gcp-setup.sh").read_text()
    function = re.search(r"(?ms)^added_options\(\) \{.*?^\}$", setup)[0]
    written = re.search(r"(?ms)^cat > \"\$service\" << END$.*?^END$", setup)[0]
    service = Path("/tmp/tailscale.conf")
    service.unlink(missing_ok=True)
    again = f'{function}\nset -eu\nservice={service} name=lauger.example.ts.net\nadded=$(added_options "$service")\n{written}'
    must("bash", "-c", again)
    fresh = service.read_text()
    assert "--monitor 127.0.0.1:9100\n" in fresh, fresh
    must("bash", "-c", again)
    assert service.read_text() == fresh
    service.write_text(fresh.replace("--sign-in", "--sign-in --admin-role superuser").replace("--dir", '--webhook-site "https://a b" --dir'))
    for _ in range(2):
        must("bash", "-c", again)
        kept = fresh.replace(":9100\n", ':9100 --admin-role superuser --webhook-site "https://a b"\n')
        assert service.read_text() == kept, service.read_text()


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
    Path("/usr/local/bin/lauger-update").write_text(updater)
    os.chmod("/usr/local/bin/lauger-update", 0o755)
    for file in ("lauger.service", "lauger-update.service", "lauger-update.path"):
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
    for other in (True, False):
        github["other"] = other
        code, output = run(*enter, text=f"{TOKEN}\n")
        assert code == 0 and TOKEN not in output and ("WARNING" in output) == other, output
    assert (Path("/etc/lauger-update") / "token").stat().st_mode & 0o777 == 0o600
    time.sleep(2)
    assert "build-8 is installed" in run("lauger-update", "now")[1]
    is_now("build-8")


ThreadingHTTPServer.allow_reuse_address = True
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9999), GitHub).serve_forever, daemon=True).start()
set_up()
try:
    test_setup()
    test()
    test_choices()
except BaseException:
    print(run("journalctl", "-u", "lauger", "-u", "lauger-update", "-n", "60", "--no-pager")[1])
    raise
print("All of it works.")
