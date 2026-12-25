<h1 align="center">
    <img width="120" height="120" src="assets/rabbitpot_icon.png" alt="RabbitPot"><br>
    RabbitPot (兔罐)
</h1>

<p align="center">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="License: MITNC-1.0"></a>
    <br>
    <b>English</b> | <a href="README_TW.md">繁體中文</a>
</p>

Go-based passive multi-decoy LAN honeypot for Linux hosts, VMs, and home NAS boxes.

Runs **5–10** low-interaction `macvlan` decoy containers on your L2 subnet (~5–12 MB RAM each, ~50–100 MB total) and sends alerts to Discord or Telegram when a source interacts with them.

## Features

- **Consistent archetype generator**: rolls hostname, IEEE vendor MAC OUI, ports, paired OS/SSH banner/`Server` header, and location together.
- **Pre-build roll**: preview and re-roll decoys before building images (`./scripts/roll.sh` or `init --dry-run`).
- **IP spreading**: places half of the decoys in the lower half of the available range on average; `--fix` assigns the lowest free IP to the first conflicting decoy and random free IPs to the rest.
- **Opt-in LAN scan (30m cache)**: `--scan` reads the OS ARP cache and runs bounded TCP hint probes to avoid IP/MAC collisions and align NAS vendor (`synology-nas` / `qnap-nas`). Cached at `<out>/.rabbitpot-scan-cache.json` (`0600`, gitignored).
- **Protocols**: `http`/`https` (embedded static login pages, `404` on unknown paths, random fake session cookie, in-memory self-signed TLS), `ssh` (in-memory Ed25519 key, always rejects auth), `rdp` (TPKT/X.224 Connection Confirm), `tcp-canary` (`23` Telnet prompt, `554` RTSP `401`, `5555` ADB `AUTH`, `445` passive peek). Handlers accept `net.Listener`.
- **Credential omission**: drops passwords, query strings, `Authorization` headers, cookies, and raw bodies immediately. Redacts webhook URLs and bot tokens from errors.

## Archetypes

| ID | Ports | Behavior |
|---|---|---|
| `synology-nas` | `5000`, `5001`, `22` (opt. `445`) | DSM-style login, SSH fake auth |
| `qnap-nas` | `8080`, `443`, `22` (opt. `445`) | QTS-style login, SSH fake auth (default without scan match) |
| `linux-server` | `22`, `80` or `8080` | Matched Ubuntu/Debian OS, SSH banner, `Server` header |
| `windows-pc` | `3389`, `445` | RDP X.224 (NLA/SSL), SMB canary *(manual only; excluded from random rolls due to Linux TTL=64)* |
| `ip-camera` | `80`, `554` | Camera login, ISAPI XML `401`, RTSP `401` |
| `android-tv` | `5555`, `8008` | ADB `AUTH`, `/setup/eureka_info` JSON |
| `home-router` | `80`, `23` | Router login, Telnet prompt |
| `raspberry-pi` | `22`, `80` | Matched Debian/Raspbian OS, SSH banner, `Server` header |

Excludes `office-printer` (`631`/`9100` noise on home LANs) and Apple/iOS devices. Emits no mDNS, Bonjour, or AirPlay broadcasts.

## Quickstart

### 1. Roll decoys

```bash
./scripts/roll.sh
```

Keys: `r` re-roll, `y` write `decoys.yaml`, `docker-compose.yml`, `.env.example`, `logs/<id>/`, `state/`, `q` quit.

Non-interactive preview:

```bash
go run ./cmd/rabbitpot init \
  --subnet 192.168.1.0/24 \
  --gateway 192.168.1.1 \
  --count 6 \
  --parent eth0 \
  --nas auto \
  --scan \
  --dry-run
```

After manual edits to `decoys.yaml`:

```bash
go run ./cmd/rabbitpot render --config decoys.yaml --out .
```

### 2. Pull image (or check conflicts & build locally)

By default, `docker-compose.yml` uses the prebuilt multi-arch image (`ghcr.io/underlotus/rabbitpot:latest`, `linux/amd64` + `linux/arm64`):

```bash
docker compose pull
```

To run a fresh live LAN conflict check (`rabbitpot check --fix`), refresh the 30m cache, re-roll only colliding IP/MAC values, and build locally instead:

```bash
./scripts/build.sh
```

Without Go on the target host, cross-compile first:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o rabbitpot ./cmd/rabbitpot
```

### 3. Configure alerts & start

```bash
cp .env.example .env
# Set DISCORD_WEBHOOK_URL and/or TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID
# Optional: DISCORD_MENTION_USER_IDS (default for both), DISCORD_MENTION_MEDIUM_USER_IDS (🟨), DISCORD_MENTION_HIGH_USER_IDS (🟥)
docker compose up -d
```

Only the `alert` container loads `.env`.

## Commands

| Command | Flags | Action |
|---|---|---|
| `init` | `--subnet`, `--pool`, `--exclude`, `--count`, `--nas auto\|bait\|synology\|qnap`, `--parent`, `--gateway`, `--seed`, `--scan`, `--scan-cache`, `--scan-refresh`, `--dry-run`, `--out` | Roll decoys and write config/compose files |
| `render` | `--config`, `--out`, `--image` | Regenerate `docker-compose.yml` and log dirs from `decoys.yaml` |
| `check` | `--config`, `--out`, `--fix`, `--scan-cache`, `--image` | Re-scan LAN for IP/MAC conflicts (`--fix` re-rolls collisions) |
| `decoy` | `--config`, `--id`, `--log-dir`, `--listen` | Run one decoy |
| `alert` | `--config`, `--log-dir`, `--state`, `--window`, `--poll` | Tail logs, aggregate, notify |
| `version` | — | Print version |

## Alerts

- **Log-only**: single-decoy TCP `connect`.
- **`medium` (immediate)**: first `http_request` or `probe` per `src_ip` in a 60s window.
- **`high` (immediate / one-time escalation)**: `auth_attempt` or `>= 2` decoys hit within 60s. Sends an immediate escalation alert (`🟥 Escalated | ...`) if `medium` was already sent.
- **60s summary**: subsequent events in the same window merge into a `📋 60s Summary` message.
- **Allowlist**: `alert.allowlist` in `decoys.yaml` suppresses pushes per IP/CIDR (and optional `services`) while keeping local logs.

## Deployment Notes

- **Parent NIC**: check `ip -br link` (e.g. `eth0`, `ens3`, or `ovs_eth0` if Open vSwitch is enabled).
- **Egress**: `rabbitpot_lan` sets `driver: macvlan` with `internal: true` (no default gateway). If your Docker version rejects `internal: true` on `macvlan`, drop it and block outbound traffic for the decoy range at the router firewall.
- **Isolation**: decoys run as the host `uid:gid` with `read_only: true`, `cap_drop: [ALL]`, `net.ipv4.ip_unprivileged_port_start=0`, `no-new-privileges:true`, top-level `mac_address`, no Docker socket, and no host data mounts. Each decoy writes only `./logs/<id>/<id>.jsonl`; `alert` mounts `./logs` read-only and `/etc/localtime` read-only (with explicit `UTC±N` offset in alert times) on the default bridge with `cap_drop: [ALL]`, storing `(inode, offset)` in `./state/state.json`.
- **Known limits**: containers share the host kernel (identical TCP/IP fingerprint and TTL=64), SSH/TLS keys regenerate on restart (TLS certs are RSA 2048 with randomized backdated 5–10y validity), and pure SYN scans are not detected.

## Test

```bash
go test -race -count=1 ./...
go vet ./...
go build ./...
```

See [DESIGN.md](DESIGN.md) for architecture details.

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`).
