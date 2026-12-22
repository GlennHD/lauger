#!/usr/bin/env bash
# Set up lauger on a small Debian 13 or Ubuntu 24.04 server, reached only through Tailscale.
# See gcp.md. Run it again to upgrade, or to change the address of Elasticsearch:
#
#   sudo ./gcp-setup.sh https://elasticsearch.example.com:9243
#
# It needs lauger and lauger.service next to it. It asks for no password or key, and
# only sends Elasticsearch one request without credentials, to check the address.
set -euo pipefail

fail() { echo "ERROR: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

here=$(cd "$(dirname "$0")" && pwd)
url=${1:-}
url=${url%/}

[ "$(id -u)" = 0 ] || fail "run this with sudo"
[ -n "$url" ] || fail "add the address of Elasticsearch, such as https://elasticsearch.example.com:9243"
[[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || fail "the address must look like https://name:port, without a user name or path"
. /etc/os-release
case "$ID $VERSION_ID $(uname -m)" in
    "debian 13 x86_64" | "ubuntu 24.04 x86_64") ;;
    *) fail "this needs Debian 13 or Ubuntu 24.04 on x86/64" ;;
esac
for file in lauger lauger.service; do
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
id lauger > /dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin lauger
install -d -m 700 /etc/lauger
echo "ELASTIC_URL=$url" > /etc/lauger/env
install -m 644 "$here/lauger.service" /etc/systemd/system/lauger.service
install -d /etc/systemd/system/lauger.service.d
# lauger only listens on this server, and Tailscale passes requests on to it. Passwords
# and events in its memory must not reach the disk as swap.
cat > /etc/systemd/system/lauger.service.d/tailscale.conf << END
[Service]
ExecStart=
ExecStart=/usr/local/bin/lauger serve --sign-in --port 8080 \\
    --public-url https://$name --proxy 127.0.0.1 \\
    --dir /var/lib/lauger/searches
MemorySwapMax=0
END
systemctl daemon-reload
# Stopped first, because a running program can't be replaced and saves its searches
systemctl stop lauger
install -m 755 "$here/lauger" /usr/local/bin/lauger
systemctl enable --quiet lauger
systemctl start lauger

step "Turning on HTTPS"
echo "If a link appears, open it and turn on HTTPS. This then goes on by itself."
tailscale serve --bg 8080

step "Checking lauger"
for _ in {1..30}; do
    # As Tailscale asks, so this also checks the name. The certificate is made at the first visit.
    if curl -fsS -o /dev/null -H "Host: $name" -H "X-Forwarded-Proto: https" http://127.0.0.1:8080/ready 2> /dev/null; then
        echo "lauger is running. Open https://$name"
        echo "Sign in with your Elasticsearch user name and password, the same as in Kibana."
        exit 0
    fi
    sleep 1
done
journalctl -u lauger -n 20 --no-pager
fail "lauger did not start: see the lines above"
