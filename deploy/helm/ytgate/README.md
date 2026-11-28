# YTGate Helm chart

Runs [YTGate](https://github.com/m4rt0s/ytgate) on Kubernetes. YTGate sends
YouTube for a whole LAN out through another country: through SNI relays of a
Smart DNS service first, with a WireGuard VPN (Proton VPN or NordVPN) in
reserve.

```bash
helm install ytgate deploy/helm/ytgate -n ytgate --create-namespace \
  --set service.loadBalancerIP=192.168.1.5 \
  --set secretEnv.RELAY_DOH=https://dns.nextdns.io/your-profile-id
```

Tags `v*` also publish the chart as `oci://ghcr.io/m4rt0s/charts/ytgate`.

## DNS rewrites

YTGate only receives YouTube traffic that your LAN DNS sends to it. In
AdGuard Home, Pi-hole or similar, add these eight rewrites. All of them answer
with the Service address (`service.loadBalancerIP`, or the node IP with
`hostNetwork`):

| Rewrite | What it serves | How YTGate sends it |
|---|---|---|
| `youtube.com` | Bare domain; redirects to `www` | Relay |
| `*.youtube.com` | `www` (website), `m` (mobile website), `music`, `tv`, `accounts`… | Relay for `www` and `m`, VPN for the rest |
| `youtubei.googleapis.com` | InnerTube API: feeds, search and playback in the apps and the web player | Relay |
| `youtube.googleapis.com` | Older API used by embedded players and some TV apps | Relay |
| `*.googlevideo.com` | Video and audio streams | Relay |
| `*.youtube-nocookie.com` | Videos embedded in other websites | Relay for `www`, VPN for the rest |
| `*.ytimg.com` | Thumbnails and player scripts and styles | Direct |
| `*.ggpht.com` | Channel avatars and banners | Direct |

`*.youtube.com` does not match the bare domain, so `youtube.com` needs its own
entry. Direct names do not depend on the country. When no relay is usable,
every name uses the VPN, and the direct line if the VPN is down too.

## Values

| Value | Default | Purpose |
|---|---|---|
| `service.type` | `LoadBalancer` | Service with the LAN address (MetalLB on bare metal) |
| `service.loadBalancerIP` | `""` | Fixed address the DNS rewrites point to |
| `service.externalTrafficPolicy` | `Local` | Keeps client IPs for the per-device stats |
| `hostNetwork` | `false` | Binds 80/443 on the node instead of a LoadBalancer |
| `secretEnv` | `{}` | Secret environment, such as `RELAY_DOH` |
| `existingSecret` | `""` | Use your own Secret instead of `secretEnv` |
| `env` | TZ, `RELAY_COUNTRIES`, DNS | Plain environment (see `.env.example` in the repository) |
| `persistence.*` | 64Mi PVC | Sessions, keys and settings; kept on uninstall |
| `ingress.enabled` | `false` | Ingress for the web UI only |
| `serviceMonitor.enabled` | `false` | Prometheus Operator scrape of `/metrics` |
| `image.repository` | `ghcr.io/m4rt0s/ytgate` | Public image, linux/amd64 and linux/arm64 |

YTGate always runs a single replica with the `Recreate` strategy, because it
keeps state on disk and owns one LAN address.
