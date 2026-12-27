# Fiere

> And there's a hand, my trusty fiere!
> And gie's a hand o' thine!
>
> — Robert Burns, *Auld Lang Syne*

**The beauty is in its simplicity.**

Fiere (feer, rhymes with deer) interconnects encrypted remote endpoints.
It is a decentralized Linux utility for secure machine-to-machine Unix socket
transport. Native applications publish sockets; explicitly paired machines
reflect them. No central registry, SDK, or extra runtime service.

**Development status:** Initial implementation. Not ready for production.

See the [founding architecture and roadmap](https://chatgpt.com/space/page_6b30e484d8c4819183ba7e92642549f4).

## Development

Requires Go 1.24+ on Linux. No external modules.

```sh
make check
make build
make build GOARCH=arm64
make install DESTDIR=/tmp/fiere-stage
```

The current slice implements only the foreground daemon and persistent machine
identity. For local development, run `build/fiered -state-dir ./state` (choose a
private, daemon-owned directory with a trusted parent). It prints the public-key
fingerprint and stops on SIGTERM or SIGINT. It does not listen on the network or
publish sockets yet. Never copy the private key between machines. The default
state directory must be owned by the dedicated service account; installation
does not create accounts or start services. Identity certificate validity is ten
years; expired or invalid identity material fails closed. Certificate recovery
from a valid private key preserves the public-key fingerprint.

The discovery and framing increment adds the internal, untrusted UDP inventory
and bounded control framing. It deliberately does not advertise a TCP service
before a TLS listener exists. The next increment will connect discovery to the
daemon. Proposed IPv4 discovery defaults are group 239.255.77.77, UDP 45871,
TTL 1, 30-second announcements and a 90-second lease; hardware multicast and
port conflict validation remain outstanding. At most 128 locators are retained.
Discovery packets are limited to 512 bytes; JSON control frames to 64 KiB.

The trust and TLS increment adds a versioned atomic `known_peers` store and
TLS 1.3 mutual Ed25519 proof of possession with exact public-key pinning.
Trust mutations are explicit, serialized and fail closed on uncertain storage
errors; hostname collisions convey no authority. These packages do not yet
expose a daemon network listener or pairing command.
