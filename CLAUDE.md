# CLAUDE.md

Guidance for Claude Code in this repository. Private deployment details (the
home NAS, DNS, secrets, current state) live in `CLAUDE.local.md` and `local/`,
both git-ignored: read them before touching the running instance.

## What YTGate is

A transparent gateway that makes YouTube, for a whole LAN, leave from another
country. A DNS server (AdGuard Home, Pi-hole…) rewrites the YouTube names to
YTGate's IP. One Go binary then:

- proxies TLS on `:443` by SNI (it never decrypts) and HTTP on `:80` by `Host`;
- sends each connection out through an **SNI relay** (front-ends of a Smart
  DNS service that forward YouTube's TLS from the target country), a
  **WireGuard VPN** (Proton VPN or NordVPN, userspace `wireguard-go` +
  netstack: no `NET_ADMIN`, no `/dev/net/tun`, no iptables), or **directly**;
- serves the web UI, a JSON/SSE API and Prometheus `/metrics` on port 80 for
  any `Host` that is not a YouTube domain (optionally also on `LISTEN_WEB`).

YouTube never goes down because of YTGate: if nothing else works, it leaves
directly (and the UI says so in orange).

## Layout

| Path | What |
|---|---|
| `cmd/ytgate` | `main` and the `app` wiring: connect/restore, providers, priority and failover (`priority.go`), standby (`standby.go`), automatic server switch (`autoswitch.go`), per-connection egress (`egress.go`), loops (`loops.go`) |
| `cmd/webdemo` | the web UI with fake data, no network: `go run ./cmd/webdemo -addr 127.0.0.1:8099 -relays` |
| `internal/proxy` | SNI/Host proxy, connection tracking, handoff of non-YouTube HTTP to the web server |
| `internal/sni` | ClientHello parsing and the allowed-domain match |
| `internal/router` | VPN state machine: connected / connecting / fallback (tunnel down → direct) / disconnected / standby (relay carries YouTube) |
| `internal/tunnel` | userspace WireGuard tunnel |
| `internal/relay` | relay pool: DoH discovery, TLS health checks, speed/country/CAPTCHA measurement, single active relay |
| `internal/proton`, `internal/nordvpn` | provider APIs (Proton SRP login + certificates; Nord access token → NordLynx key), server lists and loads |
| `internal/geo` | exit check: Cloudflare `/cdn-cgi/trace` + YouTube's `INNERTUBE_CONTEXT_GL` |
| `internal/stats` | traffic per path/client, 14-day history (`stats.json`) |
| `internal/store` | JSON files in `DATA_DIR` (0600 in a 0700 dir) |
| `internal/web` | HTTP API, SSE, metrics, embedded UI (`static/index.html`, `app.js`, `style.css`) |
| `deploy/helm/ytgate` | Helm chart |
| `deploy/grafana-dashboard.py` | generates the Grafana dashboard |

## Behaviour worth knowing before changing code

- **Exit priority** (`priority.json`, Settings tab, drag to reorder): an order
  of `relay`, `nordvpn`, `proton`; going out directly is always last.
  Whatever ranks above the relay is used before it (and never rests). The
  provider in use is the first one with credentials; a tunnel down for 2 min
  fails over to the next provider (fastest server of the same country); the
  preferred one comes back when the VPN goes to standby or, while a backup is
  in use, every 30 min when nobody is watching. Pure decision:
  `decideProvider`.
- **Standby**: with a relay usable for 1 min the tunnel goes down
  (`router.Standby`) without changing `desired.json`; with no usable relay it
  reconnects to the last server. "Keep the VPN connected" (`keepvpn.json`)
  disables it.
- **One relay for the whole house**: googlevideo URLs are signed for the
  client IP, so all traffic uses the same relay. It moves to a faster one only
  if ≥30 % better twice in a row and nobody is watching; it moves at once if
  the active one fails.
- Only what the Smart DNS forwards goes through a relay (`relay.Supports`:
  `youtube.com`, `www`/`m.youtube.com`, `youtubei`/`youtube.googleapis.com`,
  `www.youtube-nocookie.com`, `*.googlevideo.com`, port 443). Thumbnails and
  avatars (`ytimg.com`, `ggpht.com`) leave directly while a relay is active;
  everything else uses the VPN route.
- **Smart Routing / virtual locations** (servers announced in one country but
  physically in another) are hidden and never picked: YouTube places you in
  the physical country.
- YouTube answers region `US` for countries without a local version (e.g.
  Albania); the UI then shows the Cloudflare country.
- Proton rejects old `x-pm-appversion` values (code 5003); YTGate uses
  `linux-vpn-gtk@<latest stable GitHub tag>`, refreshed automatically. Proton
  uses `UK`, not `GB`.

## Concurrency rules (a real deadlock was caught here)

- `app.mu` guards the app state. `connectLocked` holds it while calling
  `router.Connect`, and the router calls `onSwitch` (`egress.vpnSwitched`)
  synchronously. Anything reachable from `onSwitch` or `egress.Route` must not
  take `app.mu`: that is why `PreferVPN` reads an `atomic.Bool`
  (`vpnFirst`, refreshed by `syncVPNFirstLocked` whenever the priority or the
  provider changes). `TestConnectWhileRelayActiveDoesNotDeadlock` guards it.
- `router.Tick`, `standbyTick`, `providerTick` and `autoSwitchTick` only run
  from `tickLoop`, so they never overlap.

## Development

```bash
go test ./...            # all tests
go test -race ./cmd/ytgate/
go vet ./... && gofmt -l .
go run ./cmd/webdemo -addr 127.0.0.1:8099 -relays   # UI with fake data
```

- UI text is Spanish; code, comments, commits and release notes are English.
- The web UI uses relative API paths (`api/...`) so it works under a path
  prefix (Home Assistant Ingress). Keep it that way.
- Browsers cache the embedded static files: after changing them, reload with
  `fetch(url, {cache: 'reload'})` before judging the result.

## CI and releases

- GitHub Actions (`.github/workflows/docker.yml`): tests, Helm lint, and the
  image `ghcr.io/m4rt0s/ytgate:latest` (amd64 + arm64) on every push to
  `main`; on a `vX.Y.Z` tag also the image `X.Y.Z` and the chart
  `oci://ghcr.io/m4rt0s/charts/ytgate` `X.Y.Z`. Both packages are public.
- Release: `git tag -a vX.Y.Z -m "YTGate X.Y.Z" && git push origin vX.Y.Z`,
  then `gh release create vX.Y.Z -R m4rt0s/ytgate --title "YTGate X.Y.Z"
  --notes-file <notes.md> --verify-tag`.
- **Never commit a Smart DNS / NextDNS profile ID (`RELAY_DOH`) or real relay
  IPs**, not even in tests (use `203.0.113.x`). A force-push does not remove a
  commit from GitHub; the repo had to be recreated once.
