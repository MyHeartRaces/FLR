# FLR

OpenWrt firmware and a Go controller that turn a GL.iNet Flint 2 (GL-MT6000)
into a permanent home VPN router. It connects to your own VPS over
AmneziaWG (primary) and Hysteria2 (reserve) and is tuned for low, stable
latency in online games.

Кратко по-русски: прошивка и контроллер для домашнего VPN-роутера Flint 2;
основной канал — AmneziaWG в ядре, резерв — Hysteria2; документация в основном
на русском (`docs/*.ru.md`).

## Features

- Kernel AmneziaWG 3.1 as the primary path; no userspace hop for games.
- Hysteria2 reserve through FLR's patched sing-box, with a fresh random SNI on
  profiles that enable it.
- Session-preserving failover: healthy connections keep their channel, only new
  connections move; the reserve stays warm so switching is make-before-break.
- DoH DNS inside the tunnel, no silent fallback to the ISP resolver.
- The DNS broker uses the direct resolver for direct destinations and the VPN
  resolver for protected destinations.
- Kill switch: when every channel is down the VPN class is blocked while local
  and direct traffic keep working.
- LuCI Proxy offers Auto, protocol-only mode, and a specific connection. Auto
  compares through-tunnel latency on live healthy carriers and reuses the
  existing health probes.
- LuCI Routing offers Full proxy with essential-service direct exceptions,
  Tunnel with selected VPN destinations, and Direct with native ISP forwarding
  and DNS. The VPN kill switch covers protected traffic in both VPN modes.
- Tunnel can learn Discord voice and Go Live UDP destinations for its
  configured LAN clients.
- Compat-locked engine updates: a release that breaks a working connection is
  blocked and the last compatible version stays ([docs/ENGINE-UPDATES.md](docs/ENGINE-UPDATES.md)).
- Image builds resolve the current stable OpenWrt release and record the
  matching containers, feeds, kernel ABI and engine artifacts for that build.
- Local destinations stay local. Unlisted public traffic uses the VPN in Full
  proxy and the ISP in Tunnel. Each mode can use its own private routing lists.

## Build

Everything is built in GitHub Actions; nothing is installed on your computer.

- `.github/workflows/build.yml` builds the firmware image. Run it manually, or
  push a `main` commit whose message starts with `build: final image`.
- `.github/workflows/runtime.yml` ("Flint runtime") tests and builds the Go
  controller on every push.

Local checks that need no extra dependencies:

```sh
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s server/engine-update/tests -v
```

## Install

See [docs/INSTALL.ru.md](docs/INSTALL.ru.md) for fetching and verifying a build
and preparing the router, [docs/RUNTIME.ru.md](docs/RUNTIME.ru.md) for the
controller, and [docs/SERVER.ru.md](docs/SERVER.ru.md) for the VPS side. Back up
the router and keep a recovery path before flashing anything
([docs/RECOVERY-0.6.ru.md](docs/RECOVERY-0.6.ru.md)).

## Stock policies and private overlays

FLR 1.0 includes separate public routing defaults for Full proxy and Tunnel.
Both profiles support private overlays and local edits. Full proxy reads its
overlay from `/etc/flr-runtime/policy` and Tunnel from
`/etc/flr-runtime/routing-tunnel/policy`. Server profiles are imported on the
device. [Policy layout and management](policy/README.md)

## Documentation

- [Architecture](docs/architecture.ru.md) and [router 0.6](docs/ROUTER-0.6.ru.md)
- [Connection management and reserve](docs/PROXY-MANAGEMENT.ru.md)
- [Router controller API](docs/ROUTER-API.md)
- [Router/server architecture](docs/MAX-PACKAGE.md)
- [Relay resilience and performance](docs/RELAY-RESILIENCE.md)
- [Engine policy](docs/ENGINE-POLICY.ru.md) and [engine updates](docs/ENGINE-UPDATES.md)
- [Random-SNI sing-box client](client/sing-box-random-sni/README.md)
- [Third-party components](THIRD_PARTY.md)

## Status

The firmware and controller version is 1.0. The project grew out of the
author's earlier VPN projects and shares no code or infrastructure with them.
