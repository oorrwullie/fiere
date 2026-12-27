# Commissioning Fiere

The implementation can be verified in software before commissioning; the
following is the physical acceptance gate, not a report of measured results.
Do not enable services on production hosts until the operator approves.

## 1. Build and inspect

On Linux with Go 1.24 or newer:

```sh
make check
make install DESTDIR=/tmp/fiere-stage VERSION=0.0.0-dev
make deb GOARCH=arm64 VERSION=0.0.0-dev
dpkg-deb --info build/fiere_0.0.0~dev_arm64.deb
dpkg-deb --contents build/fiere_0.0.0~dev_arm64.deb
```

Confirm the actual target architecture with `uname -m` and, on Debian,
`dpkg --print-architecture`; do not infer it from the hardware model.
For Debian i386 use GOARCH=386, and for armhf use GOARCH=arm GOARM=7.
Use the same source revision and version for all three machines.
The package contains static Go executables, man pages and an optional
systemd unit. Installing it creates a dedicated account and private state
directory but does not start, enable or restart the daemon. Removal retains
identity, trust and the account. Stop the running daemon before removing
or upgrading, and explicitly restart after inspection. Do not install both
the staged Makefile and Debian versions into the same prefix.

## 2. Prepare the operating system

Check that TCP 45872 and UDP 45871 are available with `ss -lntup`. Restrict
inbound TCP to intended LAN peers and multicast UDP to the intended interface
and subnet. Fiere's discovery group is 239.255.77.77, TTL 1. Wi-Fi client
isolation, VLANs and multicast filtering may prevent discovery. Manual pairing
works with discovery disabled. Ensure clocks are correct and /proc is mounted.

On Debian, after inspecting the package and obtaining deployment approval:

```sh
sudo dpkg -i build/fiere_0.0.0~dev_arm64.deb
man fiere
man fiered
sudo systemctl daemon-reload
sudo systemctl start fiered
sudo systemctl status fiered
```

Enable across boot only after the acceptance procedure succeeds:
`sudo systemctl enable fiered`. The service preserves its runtime directory
on stop so application-owned sockets are not removed. Automatic restart is
intentionally not enabled: inspect failures, especially uncertain trust
persistence, before explicitly restarting.

On other Linux distributions, `make install PREFIX=/usr/local` installs the
two programs and man pages only. Create a dedicated system user and primary
group named fiere using the system's normal account tools. Neither may be root.
Create the directories as root (never change ownership of unexplained
pre-existing paths; inspect them first):

```sh
sudo install -d -m 0700 -o fiere -g fiere /var/lib/fiere
sudo install -d -m 0750 -o fiere -g fiere /run/fiere
sudo -u fiere /usr/local/sbin/fiered
```

For a non-systemd service supervisor, recreate the private runtime parent
at boot and run the daemon in the foreground under the dedicated account;
send SIGTERM on shutdown. No extra runtime service is required.
Use a separate application account, granting only intended applications
membership of the fiere group. Start a new login/process after modifying
group membership. Never share the daemon UID with applications.

## 3. Verify explicit bilateral trust

Use three independent physical Linux machines (Gary, Terry and a third
machine). Record names, OS/arch, Fiere version and full local fingerprints
from `sudo fiere peers` on each machine. Compare the entire 64-character
fingerprint via a trusted independent channel, not via multicast or a label.
On A and B respectively, run:

```sh
# A, using the independently verified fingerprint of B:
sudo fiere pair B_FINGERPRINT
# B, after the pending request appears:
sudo fiere accept A_FINGERPRINT
```

Check both peers become online. Repeat B-C while leaving A-C unpaired;
A and C must not see or access one another's reflected endpoints.
Then independently pair A-C. With Gary stopped, the remaining two
machines must continue to communicate; no coordinator is needed.

Manual fallback: A runs `sudo fiere pair B_FINGERPRINT@B_IPV4:45872`
and B accepts A's fingerprint. If a final acknowledgement is lost,
check trust on both sides; repeat the pinned pairing and obtain fresh
consent. Never delete identity state to repair a partial pairing.
For certificate-only corruption/expiry, stop the daemon and back up its
private state before operator-directed restoration. A missing certificate
can regenerate from its existing valid key without changing its fingerprint.
Do not restore an older trust file casually: it may reauthorize revoked peers.
If the daemon reports a trust persistence failure, it stops and withdraws
all authorizations. Before restarting, inspect known_peers, fix the storage
failure, and reconcile the failed administrative intent against durable state;
never treat an interrupted or failed revocation as successfully persisted.

## 4. Exercise the actual Unix socket boundary

An application listens on `/run/fiere/local/example.sock`, sets group
fiere and mode 0660, and owns the socket for its entire lifetime.
The directory is sticky/setgid. Socket filenames (including .sock) have
a 32-byte limit using letters, digits, dots, underscores and hyphens; a leading dot is not allowed.
Use production applications' native socket configuration if available.
For a temporary test only, the following Python 3 process as an application
group member echoes a stream; Python is not a Fiere dependency.

```sh
python3 - <<'PY'
import os, socket
path = "/run/fiere/local/example.sock"
with socket.socket(socket.AF_UNIX) as srv:
    srv.bind(path)
    os.chmod(path, 0o660)
    srv.listen()
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                while data := conn.recv(65536):
                    conn.sendall(data)
    finally:
        os.unlink(path)
PY
```

On a paired machine, find the matching peer directory under
`/run/fiere/peers`. Substitute the exact reflected path below:

```sh
python3 - /run/fiere/peers/PEER-DIRECTORY/example.sock <<'PY'
import socket, sys
payload = b"fiere\x00acceptance\xff"
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(5)
    s.connect(sys.argv[1])
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    result = b""
    while chunk := s.recv(4096):
        result += chunk
    assert result == payload, result
PY
```

Observe real traffic, then verify:

- An unrelated local UID without the fiere group cannot reach either
  application or status sockets; a group-only application account can
  read status but cannot reach the administrative socket or pair/forget.
- An unpaired third machine sees discovery but never receives endpoints.
- Publish a second local socket; its reflection appears without restarting
  Fiere. Remove it; its reflection withdraws. Symlinks, hard links and
  unsafe permissions never qualify.
- Hold an active stream and revoke its peer with `sudo fiere forget
  PEER_FINGERPRINT`. The stream closes, reflected listeners disappear,
  and new streams fail. The other machine's local trust record is not
  silently deleted; forget there if desired. Reconnect requires new
  explicit consent.
- Stop/restart one daemon while leaving its application running. The
  old stream ends; the same fingerprint returns and existing bilateral
  trust restores the reflections without re-pairing. An application must
  establish a new stream; Fiere does not replay bytes.
- Interrupt the network, restore it and observe control reconnect and
  endpoint reconciliation. TCP keepalive detection may take roughly a
  minute; allow for reconnect scheduling. A stale discovery record cannot
  redirect an authenticated control session.
- Run real target application pairs with their own authentication and
  authorization, including Smiddy/Holodeck and Woodpecker integrations
  where their installed versions actually support native Unix endpoints.
  Record any application-side changes separately.

## 5. Measure resource targets on Gary

Measure on actual Gary with its normal workload; record kernel, architecture,
Go version, Fiere commit, number of online peers and endpoint counts.
Measure after a settling period, first with no peers and then with idle
paired peers. Use the actual installed daemon path and PID.

```sh
pid=$(pgrep -xo fiered)
grep -E 'VmRSS|Threads' /proc/"$pid"/status
stat -c '%s' /usr/sbin/fiered
# /proc/PID/stat fields 14 and 15, after removing PID and comm:
ticks() { sed 's/^.*) //' /proc/"$pid"/stat | awk '{print $12+$13}'; }
before=$(ticks)
sleep 60
after=$(ticks)
awk -v a="$before" -v b="$after" -v hz="$(getconf CLK_TCK)" \
    'BEGIN {printf "Idle CPU: %.3f%% of one core\n", 100*(b-a)/(60*hz)}'
```

| Measure | Acceptance |
| --- | --- |
| Idle RSS | 10 MiB preferred; 20 MiB ceiling |
| Idle CPU | no more than 0.5% of one core |
| Installed daemon binary | no more than 10 MiB |
| Startup | no more than 1 second |
| Third-party Go modules | zero |

For startup, time from process launch to the first successful
`fiere peers` response using a monotonic clock, with a private test state
and runtime directory and unused TCP port. Repeat separately for cold
identity creation and existing identity. Record each result, including any
timeout; do not use systemd's Type=simple active timestamp as readiness.
Record throughput/latency under real application traffic and verify no
unacceptable interference with Routy or Homebridge on Gary. Record results
from Terry and the third machine as well, but Gary is the resource gate.

## 6. Sign-off

Record package version, source commit, machine identities, exact test
results, resource measurements, network/port conflicts and any deviations.
Do not claim readiness for production before the physical gate passes.
If an acceptance condition fails, preserve the logs and the identity state,
stop any affected service, and return to the Forge with evidence.
