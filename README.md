# YTGate

YTGate sends YouTube for a whole LAN out through another country, for market
research. Every device in the house sees YouTube as it is shown in the target
country (Albania in the reference setup) with nothing installed on it.

Your LAN DNS rewrites YouTube's names to YTGate. A single static Go binary then
proxies those connections by TLS SNI, without decrypting anything. It sends
them out through the best path available, in this order:

| Order | Path | When |
|---|---|---|
| 1 | **SNI relay** of a Smart DNS service | a relay is healthy, in the right country and without CAPTCHA |
| 2 | **WireGuard VPN** in userspace (NordVPN) | no relay is usable; the VPN waits in reserve otherwise |
| 3 | **Direct** | the VPN is down too, so YouTube never stops |

## Features

- **Relays found through DNS-over-HTTPS.** A Smart DNS profile (`RELAY_DOH`)
  is asked every 10 minutes for a `googlevideo.com` name that does not exist.
  A real resolver returns nothing, so every address it answers is a relay.
  Relays can also be added by hand.
- **Relay health checks.**
  - Every 30 s: a TLS handshake for `www.youtube.com`, with Google's
    certificate verified.
  - Every 10 minutes: a download of YouTube's home page through each relay,
    to measure speed, check the country YouTube assigns and detect Google's
    CAPTCHA.
- **One relay for the whole house**, because googlevideo URLs are signed for
  the IP that fetched the page. YTGate moves to a clearly faster relay only
  while nobody is watching, and leaves a relay at once if it fails.
- **VPN in reserve.** The tunnel stays down while a relay works and connects
  by itself when none is left. NordVPN uses an access token that returns the
  NordLynx key. Servers that are physically in another country (virtual
  locations) are hidden.
- **No privileges.** WireGuard runs in userspace (`wireguard-go` with
  netstack), so there is no `NET_ADMIN`, no `/dev/net/tun` and no iptables.
  The image is built `FROM scratch` and runs as user 65534.
- **Web UI on port 80** with six tabs: Ahora, Relays, VPN, Servidor DNS
  (keeps an AdGuard DNS server pointed at the active relay, for devices away
  from home), Estadísticas (14 days of history) and Ajustes (exit order). Port 80 also serves a JSON API and
  Prometheus metrics at `/metrics` (prefix `ytgate_`). The UI is in Spanish.

## DNS rewrites

Create these eight rewrites in your LAN DNS (AdGuard Home → Filters → DNS
rewrites, Pi-hole → Local DNS, …), all answering with the YTGate address:

| Rewrite | What it serves | How YTGate sends it |
|---|---|---|
| `youtube.com` | Bare domain; redirects to `www` | Relay |
| `*.youtube.com` | `www` (website), `m` (mobile website), `music`, `tv`, `accounts`… | Relay for `www` and `m`, VPN for the rest |
| `youtubei.googleapis.com` | InnerTube API: feeds, search and playback in the apps and the web player | Relay |
| `youtube.googleapis.com` | Older API used by embedded players and some TV apps | Relay |
| `*.googlevideo.com` | Video and audio streams (`rrN---sn-….googlevideo.com`) | Relay |
| `*.youtube-nocookie.com` | Videos embedded in other websites (`www.youtube-nocookie.com`) | Relay for `www`, VPN for the rest |
| `*.ytimg.com` | Thumbnails (`i.ytimg.com`) and player scripts and styles (`s.ytimg.com`) | Direct |
| `*.ggpht.com` | Channel avatars and banners (`yt3.ggpht.com`) | Direct |

- **Two entries for `youtube.com`.** `*.youtube.com` does not match the bare
  domain, so `youtube.com` needs its own entry.
- **What "Relay" and "Direct" mean.** Relay names are the ones the Smart DNS
  service forwards. Direct names do not depend on the country, so they skip
  the slower VPN while a relay is active. When no relay is usable, every name
  uses the VPN, and the direct line if the VPN is down too.
- **Not worth rewriting.** The service does not forward `youtu.be` (a
  redirect to `www.youtube.com`), `youtubekids.com` or the bare
  `youtube-nocookie.com`.
- **Devices that bypass the LAN DNS.** Devices with their own encrypted DNS
  (Chrome "Secure DNS", Android "Private DNS") skip the rewrites and keep
  seeing YouTube from home.

## Run it with Docker Compose

```bash
cp .env.example .env              # fill in RELAY_DOH at least
cp compose.example.yaml compose.yaml
# edit the macvlan network: parent interface, subnet and the YTGate IP
docker compose up -d
```

YTGate needs its own LAN address (macvlan in the example) because it listens on
80 and 443. Open `http://<that IP>/` to log in to the VPN.

## Run it on Kubernetes (Helm)

```bash
helm install ytgate deploy/helm/ytgate -n ytgate --create-namespace \
  --set service.loadBalancerIP=192.168.1.5 \
  --set secretEnv.RELAY_DOH=https://dns.nextdns.io/your-profile-id
```

- **Network.** The chart creates a `LoadBalancer` Service (MetalLB on bare
  metal) for the LAN IP your DNS points to. `hostNetwork=true` binds 80 and
  443 on the node instead.
- **Data.** Sessions and settings live on a PVC that survives an uninstall.
- **Options.** `serviceMonitor.enabled` scrapes the metrics and
  `ingress.enabled` publishes the web UI. See
  [`values.yaml`](deploy/helm/ytgate/values.yaml).
- **Single replica.** It always runs one replica with the `Recreate`
  strategy, because the state is on disk and it owns one address.
- **Published chart.** Tags `v*` also publish the chart as
  `oci://ghcr.io/m4rt0s/charts/ytgate`.

## Configuration

All settings are optional environment variables. See
[`.env.example`](.env.example) for details.

| Variable | Default | Purpose |
|---|---|---|
| `RELAY_DOH` | — | DoH URL of the Smart DNS profile used to discover relays |
| `RELAY_COUNTRIES` | `US,AL` | YouTube regions accepted for a relay; YouTube says US for Albania |
| `DIRECT_DNS` | `1.1.1.1:53` | Resolver for the direct path; never the DNS that rewrites YouTube |
| `TUNNEL_DNS` | `1.1.1.1:53` | Resolver inside the VPN tunnel |
| `ALLOWED_DOMAINS` | the seven above | Names proxied |
| `EXTRA_HTTP_PORTS` | none | Comma-separated extra plain-HTTP ports (e.g. `8080`) proxied by `Host` and forwarded to the same port. A redirect to another plain-HTTP host (e.g. an IPTV server sending you to a bare IP) is rewritten to come back through YTGate (`/__yt/<host:port>/…`), so the stream keeps using the exit path. Only hosts seen in such a redirect are reachable; private addresses are never proxied. These ports never serve the web UI |
| `DATA_DIR` | `/data` | Token, keys and settings |

## Development

```bash
go test ./...
go run ./cmd/webdemo -addr 127.0.0.1:8099 -relays   # the UI with fake data
docker build -t ytgate .
helm lint deploy/helm/ytgate
```

CI (GitHub Actions) runs the tests and lints the chart. It then builds
`ghcr.io/m4rt0s/ytgate` for linux/amd64 and linux/arm64, cross-compiled
without emulation. Images are published on every push to `main` (`latest`,
`sha-…`) and on `v*` tags.

## Notes

- YTGate talks to NordVPN's API the way its own clients do. Use it with your
  own account and within NordVPN's terms.
- `deploy/grafana-dashboard.py` prints a Grafana dashboard for the metrics
  (`GRAFANA_DS_UID`, `YTGATE_URL`).

## License

MIT, see [LICENSE](LICENSE). Third-party material is listed in [NOTICE](NOTICE).
