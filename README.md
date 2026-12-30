# Fiere

**Your Unix sockets. On another machine.**

Fiere lets Linux applications connect to Unix sockets on other computers through ordinary local Unix sockets. Connections are encrypted. There is no central server, VPN, SDK or service registry.

Have a service on a Raspberry Pi that another machine needs to reach? Instead of exposing another TCP port or maintaining an SSH tunnel, give it a Unix socket and let Fiere carry the connection.

## How it works

1. Start Fiere on two Linux machines. They discover each other on the local network.
2. Pair them explicitly: `sudo fiere pair terry` on Gary, then `sudo fiere accept gary` on Terry while the first command is pending. Verify the displayed fingerprints independently.
3. On Terry, have an application listen at `/run/fiere/local/example.sock` with the appropriate group permissions.
4. On Gary, find its reflected socket under `/run/fiere/peers/` and connect using an ordinary Unix socket client.

```text
Gary                         Terry
Application                  Application
    |                            |
Reflected socket             Published socket
    |                            |
  Fiere ===== encrypted ===== Fiere
```

Applications need no Fiere-specific code if they already support Unix stream sockets. Each accepted connection travels independently. Either machine can publish sockets, and neither needs a third machine to coordinate it.

## Small by design

- Around 2,750 lines of production Go at initial implementation completion.
- Approximately 5 MiB binaries across four Linux architectures.
- Zero third-party Go dependencies or additional runtime services.
- Explicit machine trust, mutual TLS 1.3 and immediate local revocation.
- Native Linux facilities, conventional Makefile and real Unix man pages.

Fiere is not a VPN or a replacement for application authentication. Paired machines can reach deliberately published sockets; applications must enforce their own access rules. First-contact fingerprints should be verified independently.

## Get started

Build on Linux with Go 1.24 or later:

```sh
make build
make deb
```

The Debian package creates the service account but does not start or enable the daemon. For other distributions, the Makefile supports staged installation with `PREFIX` and `DESTDIR`. No particular init system is required.

Read the [commissioning guide](docs/commissioning.md) for installation, permissions, pairing and verification. After installation, `man fiere` and `man 8 fiered` provide offline help.

**Status:** Three-machine ARM64 physical commissioning passed core discovery, bilateral pairing, encrypted transfer, revocation, re-pairing, endpoint lifecycle and restart recovery. On the Pi Zero 2 W, measured idle RSS was 7.27 MiB with two online peers and CPU was 0.033% of one core; isolated cold startup was at most 147 ms across three trials. Network-only interruption was not successfully induced; application integration and production adoption remain outstanding. Firewall configuration belongs to the operator.

## Dig deeper

- [Architecture and implementation reference](docs/architecture.md) — trust, protocol, socket lifecycle, resource limits and design tradeoffs.
- [Commissioning guide](docs/commissioning.md) — installation and real-world acceptance.
- [Forge Rules](AGENTS.md) — how we build and maintain Fiere.

## What's in a name?

Fiere (feer, rhymes with deer) — **Fiere Interconnects Encrypted Remote Endpoints**. A Scots word for a companion or friend.

> And there's a hand, my trusty fiere!
> And gie's a hand o' thine!
>
> — Robert Burns, *Auld Lang Syne*

**The beauty is in its simplicity.**

## Meet Mungo the Marten

<img src="docs/images/mungo.png" alt="Mungo the Marten, Fiere's mascot" width="220" />

Fiere's wee mascot. Curious, nimble, resourceful and fiercely independent.

## License

Fiere is licensed under the [Apache License 2.0](LICENSE).
