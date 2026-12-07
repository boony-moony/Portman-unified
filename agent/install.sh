#!/bin/sh
set -eu
umask 077
src=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=/opt/portman-unified
web=/var/lib/portman-unified-web
network=/var/lib/portman-unified-net
test "$(id -u)" = 0 || { echo 'Run this installer as root on the Debian/Ubuntu VPS.' >&2; exit 1; }
test -d /run/systemd/system || { echo 'systemd is required.' >&2; exit 1; }
test -f "$src/shared/server.py"
for tool in python3 wg ip ss iptables iptables-save iptables-restore; do
    if ! command -v "$tool" >/dev/null; then
        apt-get update
        apt-get install -y python3 wireguard-tools iproute2 iptables ca-certificates
        break
    fi
done
python3 -c 'import sys; assert sys.version_info >= (3,10), "Python 3.10+ is required"'
getent group portman-unified >/dev/null || groupadd --system portman-unified
id portman-unified >/dev/null 2>&1 || useradd --system --no-create-home --gid portman-unified --shell /usr/sbin/nologin portman-unified
install -d -m 0755 "$base" "$base/releases"
install -d -m 0700 -o portman-unified -g portman-unified "$web"
install -d -m 0700 "$network"
install -m 0644 "$src/agent/portman-unified.conf" /etc/tmpfiles.d/portman-unified.conf
systemd-tmpfiles --create /etc/tmpfiles.d/portman-unified.conf
release=$(mktemp -d "$base/releases/review-XXXXXXXX")
chmod 0755 "$release"
for component in agent core shared; do
    cp -R "$src/$component" "$release/"
done
chmod -R a+rX "$release"
previous=$(readlink "$base/current" || true)
cd "$release"
if [ -f "$web/portman.sqlite" ]; then
    runuser -u portman-unified -- env PYTHONDONTWRITEBYTECODE=1 PORTMAN_DATA="$web" /usr/bin/python3 -m shared.server agent backup
fi
if [ ! -f "$web/portman.sqlite" ] || ! runuser -u portman-unified -- env PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c 'import sys; from shared.common import Database; sys.exit(0 if Database(sys.argv[1]).get("password") else 1)' "$web"; then
    runuser -u portman-unified -- env PYTHONDONTWRITEBYTECODE=1 PORTMAN_DATA="$web" /usr/bin/python3 -m shared.server agent password
fi
activate() {
    ln -s "$1" "$base/.switch-$$" || return 1
    mv -Tf "$base/.switch-$$" "$base/current" || return 1
    for unit in portman-unified-net portman-unified-agent; do
        install -m 0644 "$base/current/agent/$unit.service" "/etc/systemd/system/$unit.service" || return 1
    done
    systemctl daemon-reload || return 1
    systemctl enable portman-unified-net portman-unified-agent || return 1
    systemctl restart portman-unified-net portman-unified-agent
}
healthy() {
    n=0
    while [ "$n" -lt 15 ]; do
        if [ -S /run/portman-unified/net.sock ] && runuser -u portman-unified -- env PORTMAN_SOCKET=/run/portman-unified/net.sock PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c 'from shared.broker import rpc; rpc("status")' >/dev/null 2>&1 && /usr/bin/python3 -c 'from urllib.request import urlopen; urlopen("http://127.0.0.1:8781/",timeout=2).read()' >/dev/null 2>&1; then return 0; fi
        n=$((n+1))
        sleep 1
    done
    return 1
}
if activate "$release" && healthy; then
    [ -z "$previous" ] || printf '%s\n' "$previous" > "$base/previous-release"
    echo 'Agent ready on VPS loopback port 8781.'
else
    if [ -n "$previous" ]; then activate "$previous"; fi
    echo 'Installation failed. Inspect journalctl -u portman-unified-net -u portman-unified-agent.' >&2
    exit 1
fi
