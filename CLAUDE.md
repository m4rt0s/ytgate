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
  **WireGuard VPN** (NordVPN, userspace `wireguard-go` +
  netstack: no `NET_ADMIN`, no `/dev/net/tun`, no iptables), or **directly**;
- serves the web UI, a JSON/SSE API and Prometheus `/metrics` on port 80 for
  any `Host` that is not a YouTube domain (optionally also on `LISTEN_WEB`).

YouTube never goes down because of YTGate: if nothing else works, it leaves
directly (and the UI says so in orange).

## Layout

| Path | What |
|---|---|
| `cmd/ytgate` | `main` and the `app` wiring: connect/restore, NordVPN token and lists (`nordvpn.go`), exit priority (`priority.go`), standby (`standby.go`), automatic server switch (`autoswitch.go`), per-connection egress (`egress.go`), DNS server sync wiring (`dnsserver.go`), loops (`loops.go`) |
| `cmd/webdemo` | the web UI with fake data, no network: `go run ./cmd/webdemo -addr 127.0.0.1:8099 -relays` (`-nokey` starts without a NordVPN token) |
| `internal/proxy` | SNI/Host proxy, connection tracking, handoff of non-YouTube HTTP to the web server |
| `internal/sni` | ClientHello parsing and the allowed-domain match |
| `internal/router` | VPN state machine: connected / connecting / fallback (tunnel down → direct) / disconnected / standby (relay carries YouTube) |
| `internal/tunnel` | userspace WireGuard tunnel |
| `internal/relay` | relay pool: DoH discovery, TLS health checks, speed/country/CAPTCHA measurement, single active relay |
| `internal/nordvpn` | NordVPN API: access token → NordLynx key, WireGuard server list and loads |
| `internal/serverlist` | the server list type and `Fastest` (lowest load, never a virtual location) |
| `internal/adguard` | AdGuard sync: an AdGuard DNS server's user rules point at the active relay (block between `! ytgate:begin` and `! ytgate:end`, devices away from home); AdGuard Home's DNS rewrites point at YTGate's own IP (`home.go`, the LAN) |
| `internal/geo` | exit check: Cloudflare `/cdn-cgi/trace` + YouTube's `INNERTUBE_CONTEXT_GL` |
| `internal/stats` | traffic per path/client, 14-day history (`stats.json`) |
| `internal/store` | JSON files in `DATA_DIR` (0600 in a 0700 dir) |
| `internal/web` | HTTP API, SSE, metrics, embedded UI (`static/index.html`, `app.js`, `style.css`) |
| `deploy/helm/ytgate` | Helm chart |
| `deploy/grafana-dashboard.py` | generates the Grafana dashboard |

## Behaviour worth knowing before changing code

- **Exit priority** (`priority.json`, Settings tab, drag to reorder): `relay`
  and `nordvpn` in some order; going out directly is always last. With NordVPN
  above the relay, a connected tunnel carries YouTube and never rests. Older
  files that list `proton` load without it.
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
- **Virtual locations** (servers announced in one country but
  physically in another) are hidden and never picked: YouTube places you in
  the physical country.
- YouTube answers region `US` for countries without a local version (e.g.
  Albania); the UI then shows the Cloudflare country.
- **DNS server sync** (Servidor DNS tab, `dnsserver.json` with the API key):
  YTGate rewrites, in one AdGuard DNS server, the names the relays forward to
  the active relay; with no usable relay the block is empty and devices leave
  directly. It reads the rules right before writing, writes only on change,
  re-checks every 5 min and does not empty the block during the first 2 min
  after a start. The syncer runs on its own goroutine and never takes
  `app.mu`.
- **AdGuard Home sync** (same tab, `adguardhome.json` with the password):
  every proxied suffix and `*.` suffix in AdGuard Home's DNS rewrites (all
  clients) answers YTGate's IP (detected from the route to AdGuard Home if
  left empty). Only entries for those domains are touched; it re-checks every
  5 min, turns the global rewrites switch on, and removes its entries when
  turned off.
- Proton VPN was removed; leftover `session.json`, `keys.json`,
  `manualkey.json` and `provider.json` in `DATA_DIR` are ignored.

## Concurrency rules (a real deadlock was caught here)

- `app.mu` guards the app state. `connectLocked` holds it while calling
  `router.Connect`, and the router calls `onSwitch` (`egress.vpnSwitched`)
  synchronously. Anything reachable from `onSwitch` or `egress.Route` must not
  take `app.mu`: that is why `PreferVPN` reads an `atomic.Bool`
  (`vpnFirst`, refreshed by `syncVPNFirstLocked` whenever the priority
  changes). `TestConnectWhileRelayActiveDoesNotDeadlock` guards it.
- `router.Tick`, `standbyTick` and `autoSwitchTick` only run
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
