#!/usr/bin/env bash
# Set up lauger on a small Debian 13 or Ubuntu 24.04 server, reached only through Tailscale.
# See gcp.md. Run it again to change the address of Elasticsearch, or this setup:
#
#   sudo ./gcp-setup.sh https://elasticsearch.example.com:9243
#
# Without an address it keeps the one it has, and it always keeps options that were added
# to lauger's service by hand. It needs the other files from its package next to it. It
# asks for a GitHub token that can only read, for automatic updates, and sends
# Elasticsearch one request without credentials, to check the address.
set -euo pipefail

fail() { echo "ERROR: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }
# Options for lauger that someone added to its service by hand, such as --admin-role
added_options() {
    [ ! -f "$1" ] || python3 -I - "$1" << 'END'
import re, sys
text = open(sys.argv[1]).read().replace("\\\n", " ")
for options in re.findall(r"(?m)^ExecStart=\S+ serve(.*)", text)[-1:]:
    ours = r"(?<!\S)--(sign-in|(port|public-url|proxy|dir|monitor)[ =]+\S+)(?!\S)"
    print(" ".join(re.sub(ours, "", options).split()))
END
}

here=$(cd "$(dirname "$0")" && pwd)
repository=GlennHD/lauger
url=${1:-}
if [ -z "$url" ] && [ -r /etc/lauger/env ]; then
    url=$(sed -n 's/^ELASTIC_URL=//p' /etc/lauger/env)
fi
url=${url%/}

[ "$(id -u)" = 0 ] || fail "run this with sudo"
[ -n "$url" ] || fail "add the address of Elasticsearch, such as https://elasticsearch.example.com:9243"
[[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || fail "the address must look like https://name:port, without a user name or path"
. /etc/os-release
case "$ID $VERSION_ID $(uname -m)" in
    "debian 13 x86_64" | "ubuntu 24.04 x86_64") ;;
    *) fail "this needs Debian 13 or Ubuntu 24.04 on x86/64" ;;
esac
# Later packages can leave the program out, because it updates itself
[ -f "$here/lauger" ] || [ -x /usr/local/bin/lauger ] || fail "lauger is missing next to this script"
for file in lauger.service lauger-update lauger-update.service lauger-update.timer lauger-update.path; do
    [ -f "$here/$file" ] || fail "$file is missing next to this script"
done

if ! command -v curl > /dev/null || ! command -v python3 > /dev/null; then
    step "Installing curl and Python"
    apt-get update -q
    apt-get install -y -q ca-certificates curl python3
fi

step "Checking $url"
reply=$(curl -sS --max-time 20 -w '\n%{http_code}' "$url/") || fail "no answer from $url"
code=${reply##*$'\n'}
if [ "$code" != 401 ] || [[ $reply != *security_exception* ]]; then
    fail "that is not Elasticsearch asking for a sign-in (HTTP $code). Kibana's address has .kb. in it, and Elasticsearch's has .es. instead. If the address is right, a network filter in Elastic Cloud may block this server."
fi
echo "Elasticsearch answers."

step "Installing Tailscale"
if ! command -v tailscale > /dev/null; then
    packages=https://pkgs.tailscale.com/stable/$ID/$VERSION_CODENAME
    curl -fsSL "$packages.noarmor.gpg" -o /usr/share/keyrings/tailscale-archive-keyring.gpg
    curl -fsSL "$packages.tailscale-keyring.list" -o /etc/apt/sources.list.d/tailscale.list
    apt-get update -q
    apt-get install -y -q tailscale
fi
echo "If a link appears, open it and sign in to Tailscale."
tailscale up --hostname=lauger
name=$(tailscale status --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
[ -n "$name" ] || fail "this server has no name in Tailscale: turn on MagicDNS under DNS in its admin console"

step "Installing lauger"
# Not in the middle of an update
systemctl stop lauger-update.timer lauger-update.path 2> /dev/null || true
flock /run/lauger-update.lock true
id lauger > /dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin lauger
install -d -m 700 /etc/lauger
touch /etc/lauger/env
chmod 600 /etc/lauger/env
sed -i '/^ELASTIC_URL=/d' /etc/lauger/env
echo "ELASTIC_URL=$url" >> /etc/lauger/env
install -m 644 "$here/lauger.service" /etc/systemd/system/lauger.service
install -d /etc/systemd/system/lauger.service.d
service=/etc/systemd/system/lauger.service.d/tailscale.conf
added=$(added_options "$service")
[ -z "$added" ] || echo "Keeping the options that were added by hand: $added"
# lauger only listens on this server, and Tailscale passes requests on to it. Passwords
# and events in its memory must not reach the disk as swap.
cat > "$service" << END
[Service]
ExecStart=
ExecStart=/usr/local/bin/lauger serve --sign-in --port 8080 \\
    --public-url https://$name --proxy 127.0.0.1 \\
    --dir /var/lib/lauger/searches --monitor 127.0.0.1:9100${added:+ $added}
MemorySwapMax=0
END
systemctl daemon-reload
# Stopped first, because a running program can't be replaced and saves its searches
systemctl stop lauger
# An older program can't open the database of a newer one
build() { "$1" --version 2> /dev/null | sed -n 's/^lauger build-//p'; }
if [ -f "$here/lauger" ]; then
    ours=$(build "$here/lauger")
    theirs=$(build /usr/local/bin/lauger)
    if [ "${ours:-0}" -ge "${theirs:-0}" ]; then
        install -m 755 "$here/lauger" /usr/local/bin/lauger
    else
        echo "build-$theirs is newer than the one in this package, so it stays."
    fi
fi
systemctl enable --quiet lauger
systemctl start lauger

step "Turning on HTTPS"
echo "If a link appears, open it and turn on HTTPS. This then goes on by itself."
tailscale serve --bg 8080

step "Checking lauger"
ready=
for _ in {1..30}; do
    # As Tailscale asks, so this also checks the name. The certificate is made at the first visit.
    if curl -fsS -o /dev/null -H "Host: $name" -H "X-Forwarded-Proto: https" http://127.0.0.1:8080/ready 2> /dev/null; then
        ready=yes
        break
    fi
    sleep 1
done
if [ -z "$ready" ]; then
    journalctl -u lauger -n 20 --no-pager
    fail "lauger did not start: see the lines above"
fi
echo "lauger is running."

step "Turning on automatic updates"
install -m 755 "$here/lauger-update" /usr/local/bin/lauger-update
rm -f /usr/local/sbin/lauger-update # where it was at first, which not everyone's PATH has
install -m 644 "$here"/lauger-update.{service,timer,path} /etc/systemd/system/
install -d -m 700 /etc/lauger-update
install -d -m 755 /var/lib/lauger-update
[ -f /etc/lauger-update/config.json ] || echo "{\"repository\": \"$repository\"}" > /etc/lauger-update/config.json
systemctl daemon-reload
updates=yes
until [ -f /etc/lauger-update/token ] || lauger-update token; do
    read -rp "Try again? [Y/n] " again || again=n
    if [[ $again == [Nn]* ]]; then
        updates=
        break
    fi
done
if [ -n "$updates" ]; then
    systemctl enable --quiet --now lauger-update.timer lauger-update.path
    lauger-update now || echo "That is tried again every 10 minutes."
    lauger-update status
else
    echo "Automatic updates are off. To turn them on, run this script again."
fi

echo
echo "Open https://$name"
echo "Sign in with your Elasticsearch user name and password, the same as in Kibana."
