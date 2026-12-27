#!/bin/sh
# Disposable CI runner only: verify installed package and real UID boundaries.
set -eu
pidfile=/run/fiere/test.pid
wrapper=
cleanup() {
    if sudo test -f "$pidfile"; then
        sudo kill -TERM "$(sudo cat "$pidfile")" 2>/dev/null || :
    fi
    if [ -n "$wrapper" ]; then wait "$wrapper" || :; fi
    sudo rm -f "$pidfile"
    sudo dpkg -r fiere >/dev/null || :
}
trap cleanup EXIT
sudo dpkg -i build/fiere_0.0.0~dev_amd64.deb
test "$(id -u fiere)" -ne 0
test "$(id -g fiere)" -ne 0
test "$(sudo stat -c '%U:%G:%a' /var/lib/fiere)" = fiere:fiere:700
if pgrep -x fiered; then
    echo "package installation started a daemon" >&2
    exit 1
fi
# A pre-existing trust fixture simulates durable state from an earlier pairing.
fingerprint=$(printf '%064d' 1)
fixture=$(printf '{"version":1,"peers":[{"fingerprint":"%s","name":"fixture"}]}' "$fingerprint")
sudo -u fiere sh -c 'umask 077; printf "%s\n" "$1" > /var/lib/fiere/known_peers' sh "$fixture"
MANPAGER=cat man -l /usr/share/man/man1/fiere.1.gz >/dev/null
MANPAGER=cat man -l /usr/share/man/man8/fiered.8.gz >/dev/null
sudo install -d -m 0750 -o fiere -g fiere /run/fiere
sudo -u fiere sh -c 'echo $$ > /run/fiere/test.pid; exec /usr/sbin/fiered -discovery-port 0 -listen 127.0.0.1:0' &
wrapper=$!
for i in $(seq 1 50); do
    if sudo /usr/bin/fiere peers > /tmp/fiere-smoke-status 2>/dev/null; then break; fi
    sleep 0.1
done
grep '^Local fingerprint: [0-9a-f]\{64\}$' /tmp/fiere-smoke-status
grep "trusted.*fixture.*$fingerprint" /tmp/fiere-smoke-status
sudo runuser -u nobody -g fiere -- /usr/bin/fiere peers
if sudo runuser -u nobody -- /usr/bin/fiere peers; then
    echo 'unrelated UID unexpectedly obtained status' >&2
    exit 1
fi
if sudo runuser -u nobody -g fiere -- /usr/bin/fiere forget "$(printf '%064d' 1)"; then
    echo 'application group unexpectedly administered trust' >&2
    exit 1
fi
# Root must never be able to run a second privileged daemon.
if sudo /usr/sbin/fiered -discovery-port 0 -listen 127.0.0.1:0; then
    echo 'root daemon unexpectedly succeeded' >&2
    exit 1
fi
sudo kill -TERM "$(sudo cat "$pidfile")"
wait "$wrapper"
wrapper=
sudo rm -f "$pidfile"
identity=$(sudo sha256sum /var/lib/fiere/identity.key)
trust=$(sudo sha256sum /var/lib/fiere/known_peers)
sudo dpkg -i build/fiere_0.0.0~dev_amd64.deb
test "$(sudo sha256sum /var/lib/fiere/identity.key)" = "$identity"
test "$(sudo sha256sum /var/lib/fiere/known_peers)" = "$trust"
if pgrep -x fiered; then
    echo "package upgrade started a daemon" >&2
    exit 1
fi
sudo dpkg -r fiere
sudo test -s /var/lib/fiere/identity.key
sudo test -s /var/lib/fiere/identity.crt
test "$(sudo sha256sum /var/lib/fiere/known_peers)" = "$trust"
id fiere
