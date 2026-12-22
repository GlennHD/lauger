#!/usr/bin/env bash
# Install the generator of made-up events as a service. See README.md in this folder.
#
#   sudo ./setup.sh https://elasticsearch.example.com:9243
#   sudo ./setup.sh --remove
#
# Without an address it uses the one that lauger uses on this server. It asks for the API
# key, which only root can read afterwards. Run it again to upgrade or to change the key.
set -euo pipefail

fail() { echo "ERROR: $*" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
config=/etc/lauger-live
[ "$(id -u)" = 0 ] || fail "run this with sudo"

if [ "${1:-}" = --remove ]; then
    systemctl disable --now lauger-live || true
    rm -rf /etc/systemd/system/lauger-live.service /usr/local/lib/lauger-live /var/lib/private/lauger-live /var/lib/lauger-live "$config"
    systemctl daemon-reload
    echo "Removed from this server. The events in Elasticsearch are still there: see README.md."
    exit 0
fi

command -v python3 > /dev/null || fail "this needs Python: apt-get install python3"
url=${1:-}
for file in "$config/env" /etc/lauger/env; do
    if [ -z "$url" ] && [ -f "$file" ]; then url=$(sed -n 's/^ELASTIC_URL=//p' "$file"); fi
done
[ -n "$url" ] || fail "add the address of Elasticsearch, such as https://elasticsearch.example.com:9243"
echo "Elasticsearch: $url"

key=
[ ! -f "$config/env" ] || key=$(sed -n 's/^ELASTIC_API_KEY=//p' "$config/env")
read -rsp "Paste the encoded API key${key:+, or press Enter to keep the one it has}: " new
echo
key=${new:-$key}
ELASTIC_URL=$url ELASTIC_API_KEY=$key python3 -I "$here/live.py" check

install -d -m 700 "$config"
(umask 077 && printf 'ELASTIC_URL=%s\nELASTIC_API_KEY=%s\n' "$url" "$key" > "$config/env")
[ -f "$config/settings" ] || printf 'EVENTS_PER_MINUTE=60\nMAX_MB_PER_DAY=10\n' > "$config/settings"
chmod 644 "$config/settings"
install -D -m 644 "$here/live.py" /usr/local/lib/lauger-live/live.py
install -m 644 "$here/lauger-live.service" /etc/systemd/system/lauger-live.service
systemctl daemon-reload
systemctl enable --quiet lauger-live
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart lauger-live

echo "Waiting for the first events, which takes about a minute"
for _ in {1..100}; do
    if journalctl -u lauger-live --since "$since" -o cat | grep -q "first events have arrived"; then
        echo "It works. Events now arrive every minute, also after a restart of this server."
        exit 0
    fi
    systemctl is-active --quiet lauger-live || break
    sleep 1
done
journalctl -u lauger-live --since "$since" -n 10 --no-pager -o cat
fail "no events have arrived: see the lines above"
