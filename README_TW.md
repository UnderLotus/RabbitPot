<h1 align="center">
    <img width="120" height="120" src="assets/rabbitpot_icon.png" alt="RabbitPot"><br>
    兔罐（RabbitPot）
</h1>

<p align="center">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="License: MITNC-1.0"></a>
    <br>
    <a href="README.md">English</a> | <b>繁體中文</b>
</p>

用 Go 寫的被動式多誘餌內網蜜罐，適用於一般 Linux 主機、VM 或家用 NAS。

在同一個區域網段（L2）跑 **5–10 台**低互動 `macvlan` 誘餌容器（每台約 5–12 MB RAM，總計 50–100 MB），有人碰到就推送告警到 Discord 或 Telegram。

## 功能

- **原型一致性生成**：hostname、真實 IEEE 廠商 MAC OUI、port、成對的 OS / SSH banner / `Server` header 與位置標籤一起抽。
- **建置前先骰**：用 `./scripts/roll.sh`（或 `init --dry-run`）預覽與重骰，確認後才寫檔建置。
- **IP 分佈與補位**：平均一半誘餌會落在可用區間的後半段之前（低數字）；`check --fix` 遇到 IP 衝突時，第一台會補目前可用區間最低的 IP，其餘隨機。
- **選用內網嗅探（快取 30 分鐘）**：`--scan` 讀系統 ARP 表並做有限制的 TCP 探測，避開已佔用 IP/MAC 並對齊 NAS 廠牌（`synology-nas` / `qnap-nas`）。快取於 `<out>/.rabbitpot-scan-cache.json`（`0600`，已 gitignore）。
- **協議層**：`http`/`https`（內嵌靜態登入頁、未知路徑回 `404`、隨機假 session cookie、記憶體自簽 TLS）、`ssh`（記憶體 Ed25519 key、永遠拒絕登入）、`rdp`（TPKT/X.224 確認回應）、`tcp-canary`（`23` Telnet 提示、`554` RTSP `401`、`5555` ADB `AUTH`、`445` 靜音讀取）。所有 handler 只吃 `net.Listener`。
- **不留密碼與機密**：丟棄密碼、query string、`Authorization` header、cookie 與原始 body；錯誤訊息會遮蔽 webhook URL 與 bot token。

## 預設原型

| ID | Ports | 行為 |
|---|---|---|
| `synology-nas` | `5000`, `5001`, `22`（可選 `445`） | DSM 風格登入頁、SSH fake auth |
| `qnap-nas` | `8080`, `443`, `22`（可選 `445`） | QTS 風格登入頁、SSH fake auth（未掃描或未偵測到時預設） |
| `linux-server` | `22`, `80` 或 `8080` | Ubuntu/Debian OS、SSH banner、`Server` header 成組對應 |
| `windows-pc` | `3389`, `445` | RDP X.224 (NLA/SSL)、SMB canary *(僅手動選用；因共用 Linux TTL=64，預設隨機不抽)* |
| `ip-camera` | `80`, `554` | 攝影機登入頁、ISAPI XML `401`、RTSP `401` |
| `android-tv` | `5555`, `8008` | ADB `AUTH`、`/setup/eureka_info` JSON |
| `home-router` | `80`, `23` | 路由器登入頁、Telnet 提示 |
| `raspberry-pi` | `22`, `80` | Debian/Raspbian OS、SSH banner、`Server` header 成組對應 |

排除 `office-printer`（`631`/`9100` 家用誤報多）與 Apple/iOS 設備，且不廣播 mDNS / Bonjour / AirPlay。

## 快速開始

### 1. 先骰並確認設定

```bash
./scripts/roll.sh
```

按鍵：`r` 重骰、`y` 寫出 `decoys.yaml`、`docker-compose.yml`、`.env.example`、`logs/<id>/`、`state/`，`q` 取消。

非互動預覽：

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

手動編輯 `decoys.yaml` 後重產 Compose 與目錄：

```bash
go run ./cmd/rabbitpot render --config decoys.yaml --out .
```

### 2. 拉取映像檔（或衝突檢查並本地建置）

產出的 `docker-compose.yml` 預設使用多架構映像檔（`ghcr.io/underlotus/rabbitpot:latest`，支援 `linux/amd64` + `linux/arm64`）：

```bash
docker compose pull
```

若想先重掃一次內網檢查 IP/MAC 衝突（`rabbitpot check --fix`、刷新 30 分鐘快取、只重骰衝突項目）並改為本地建置：

```bash
./scripts/build.sh
```

目標主機沒裝 Go 時，先交叉編譯靜態執行檔丟過去：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o rabbitpot ./cmd/rabbitpot
```

### 3. 設定通知並啟動

```bash
cp .env.example .env
# 填入 DISCORD_WEBHOOK_URL 和／或 TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID
# 選填：DISCORD_MENTION_USER_IDS（預設兩者都 @）、DISCORD_MENTION_MEDIUM_USER_IDS（🟨）、DISCORD_MENTION_HIGH_USER_IDS（🟥）
docker compose up -d
```

只有 `alert` 容器會讀取 `.env`。

## 指令

| 指令 | 參數 | 用途 |
|---|---|---|
| `init` | `--subnet`、`--pool`、`--exclude`、`--count`、`--nas auto\|bait\|synology\|qnap`、`--parent`、`--gateway`、`--seed`、`--scan`、`--scan-cache`、`--scan-refresh`、`--dry-run`、`--out` | 骰出誘餌並產出設定與 Compose |
| `render` | `--config`、`--out`、`--image` | 依既有 `decoys.yaml` 重產 `docker-compose.yml` 與日誌目錄 |
| `check` | `--config`、`--out`、`--fix`、`--scan-cache`、`--image` | 重掃內網檢查 IP/MAC 衝突（`--fix` 只重骰衝突項目） |
| `decoy` | `--config`、`--id`、`--log-dir`、`--listen` | 啟動單一誘餌 |
| `alert` | `--config`、`--log-dir`、`--state`、`--window`、`--poll` | 讀取日誌、聚合、推播 |
| `version` | — | 顯示版本 |

## 告警規則

- **僅寫 log**：單台誘餌的純 TCP `connect`。
- **`medium`（立即）**：60 秒視窗內同一 `src_ip` 首次 `http_request` 或 `probe`。
- **`high`（立即 / 升級補推一次）**：出現 `auth_attempt` 或 60 秒內碰到 **≥ 2 台誘餌**；同視窗已推過 `medium` 時會立即補發 `🟥 Escalated | ...`。
- **60 秒摘要**：已通知後同視窗的後續事件合併為 `📋 60s Summary`。
- **白名單**：在 `decoys.yaml` 的 `alert.allowlist` 設定 IP/CIDR（可限定 `services`），保留本地 log 不推播。

## 部署注意事項

- **宿主網卡**：用 `ip -br link` 確認（如 `eth0`、`ens3`；有開 Open vSwitch 則通常是 `ovs_eth0`）。
- **禁連外網**：`rabbitpot_lan` 使用 `driver: macvlan` 並設 `internal: true`（無 default gateway）。若宿主 Docker 版本不支援，拿掉該行並在路由器防火牆封鎖誘餌 IP 區段出網。
- **隔離**：誘餌以宿主 `uid:gid` 執行，採 `read_only: true`、`cap_drop: [ALL]`、`net.ipv4.ip_unprivileged_port_start=0`、`no-new-privileges:true`、頂層 `mac_address`，不掛 Docker socket 或真實資料夾。每台只寫 `./logs/<id>/<id>.jsonl`；`alert` 留在預設 bridge、`cap_drop: [ALL]`、唯讀掛載 `./logs` 與 `/etc/localtime`（告警時間附帶 `UTC±N`），游標存 `./state/state.json`。
- **已知限制**：所有容器共用宿主核心（TCP/IP 指紋與 TTL=64 相同）、SSH/TLS 金鑰重啟會更換（TLS 憑證採 RSA 2048 並隨機回溯日期、效期 5–10 年）、不偵測純 SYN 掃描。

## 測試

```bash
go test -race -count=1 ./...
go vet ./...
go build ./...
```

設計細節見 [DESIGN.md](DESIGN.md)。

## 授權

採用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) 授權（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。
