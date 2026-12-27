# Fiere — architecture and implementation reference

> And there's a hand, my trusty fiere!
> And gie's a hand o' thine!
>
> — Robert Burns, *Auld Lang Syne*

**The beauty is in its simplicity.**

Fiere (feer, rhymes with deer) interconnects encrypted remote endpoints.
It is a decentralized Linux utility for secure machine-to-machine Unix socket
transport. Native applications publish sockets; explicitly paired machines
reflect them. No central registry, SDK, or extra runtime service.

**Development status:** Software implementation; physical commissioning required before production use.

See the [founding architecture and roadmap](https://chatgpt.com/space/page_6b30e484d8c4819183ba7e92642549f4).

## Development

Requires Go 1.24+ on Linux. No external modules.

```sh
make check
make build
make build GOARCH=arm64
make install DESTDIR=/tmp/fiere-stage
make deb GOARCH=arm64
```

For local
development on two machines (or two isolated runtime/state directories), run:

```sh
build/fiered -state-dir ./state -runtime-dir ./run
build/fiere -runtime-dir ./run peers
build/fiere -runtime-dir ./run pair <peer>
# On the other machine:
build/fiere -runtime-dir ./run accept <peer>
```

Run the daemon as a dedicated unprivileged service account. The default state
and runtime directories must have trusted parents and be owned by that account;
Makefile installation does not create users or start services. Debian packages
create a dedicated account and state directory, but never start or enable services. Never copy identity keys
between machines. Trust authority is restricted to root or the daemon UID;
application-group users can read status but cannot administer trust.

Peers can be specified by full SHA-256 fingerprint or an unambiguous hostname
(label selection prompts for the actual fingerprint). For manual fallback use
`pair <fingerprint>@<IPv4>:<TCP-port>`. Verify fingerprints independently to
avoid first-contact impersonation; discovery itself is unauthenticated.
`forget <peer>` removes local trust and cancels pending pairing. Pairing
expires after 90 seconds. Loss of the final acknowledgement after explicit
bilateral consent may leave one-sided trust; repeat the same pinned pairing.
Application sessions require trust on both machines.

The daemon listens on IPv4 TCP port 45872 by default. Discovery defaults:
239.255.77.77:45871/UDP, TTL 1, startup requests, 30-second announcements,
90-second locator leases, 128 candidates, and at most eight eligible IPv4
interfaces. `-interface` selects one interface; `-discovery-port 0` disables
discovery for manual pairing. Use a local-network firewall where appropriate;
the TCP listener is not intrinsically restricted to the multicast domain.
Hardware port conflict validation is still outstanding.

TLS handshakes have a five-second deadline; at most 32 remote connections and
16 pending pairs, with bounded 512-byte discovery packets and 64 KiB control
frames. Identity certificates are self-signed Ed25519 and valid for ten years;
expired/invalid state fails closed. Key-only recovery preserves fingerprint.
Trust writes are atomic. An uncertain persistence failure stops the daemon
and closes all sessions; inspect the durable trust state before restarting.


Trusted peers establish one persistent control channel (the lower
fingerprint initiates). Each side must independently trust the other's key.
Local publication is filesystem-authoritative: listen on
`/run/fiere/local/<name>.sock` with group write permission and the daemon's
group. The local directory is sticky/setgid, and native inotify reconciliation
publishes bounded, sorted name snapshots on change and every 60 seconds as a
failsafe. Names are limited to 32 bytes, with at most 64 endpoints per machine
and 256 directory entries; unsafe entries never publish. Up to 16 control
sessions are allowed. Revocation closes a peer's control connection.
Manual pairing retains its last explicitly paired locator as a fallback;
discovery may supply a fresher locator, never a new key.
Remote endpoints are reflected at
`/run/fiere/peers/<label>-<16 fingerprint hex>/<endpoint>.sock` (labels
truncated to 20 bytes, collisions fail closed). A reflected listener accepts
concurrent native streams, each backed by independent pinned TLS. Before
forwarding, the destination must be currently published; Linux O_PATH with
O_NOFOLLOW pins its Unix socket inode and /proc/self/fd is used to connect to
that inode rather than a replaceable name. Reflection is bounded at 128
listeners and 32 concurrent streams per daemon, and withdrawal closes the
reflected listener. Application authentication remains the application's
responsibility; trust is machine-level, not application-level. Physical
commissioning and hardware resource measurement remain outstanding.

Forget also closes active application streams; a lost authenticated control
channel closes its streams and withdraws its reflections. Reconnection
rebuilds the snapshot rather than resurrecting interrupted application data.
Each stream is bound to its exact control-session lifetime; a reconnect cannot
revive an old stream. Control peers exchange their listening ports over pinned
TLS; the authenticated connection source provides the IP for new streams.
Discovery cannot redirect an established session. Linux TCP keepalive uses
30 seconds idle, 10-second probes and three failed probes. Partial control
frames must finish within five seconds; snapshots are coalesced at 100 ms and
peers exceeding 32 snapshots per second are disconnected.

A cancelled or disconnected local pairing command abandons its pending remote
request. Repeating a pinned pairing after a lost final acknowledgement still
requires fresh remote consent. Socket publication rejects hard-linked entries
as well as symbolic links, and connection-time inode verification fails closed
if an application replaces the path. A missing endpoint at connect time
requests reconciliation through the same coalesced queue as inotify.

## Installation and commissioning

The conventional Makefile installs native executables and Unix manual pages
using PREFIX and DESTDIR. Build a Debian binary package using `make deb`
with the target GOARCH; an optional systemd service is included without
automatic activation. No init system is mandatory.

See [commissioning](docs/commissioning.md) for staged package inspection,
manual or service-managed startup, three-machine trust and recovery acceptance,
and the Gary hardware resource gate.


## Design rationale

Fiere deliberately uses TCP and TLS rather than QUIC or custom multiplexing: each accepted socket connection gets its own encrypted connection, with native flow control. The filesystem replaces a service registry; inotify is a hint to reconcile, not an event ledger. A successful connect is authoritative, not the existence of a pathname. Native bilateral trust avoids a central CA or SSH bootstrap. These choices remove mechanisms rather than moving complexity elsewhere. Applications retain their own authentication and authorization; Fiere does not preserve remote Unix credentials or provide a VPN. See [commissioning](commissioning.md) for acceptance procedures.
