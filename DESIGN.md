# 兔罐（RabbitPot）

家用 NAS 上的輕量 Go 被動式多誘餌蜜罐（Multi-Dummy Honeypot）。

透過一鍵隨機生成器建立 **5–10 台**特徵一致的假設備，與真實設備待在同一個區域網段（L2），提高入侵者先碰到誘餌的機率，並透過 Discord Webhook 或 Telegram 即時告警。

---

## 1. 架構

```mermaid
flowchart LR
    CLI[rabbitpot init] -->|選用: 本地嗅探對齊| LAN[家用內網]
    CLI -->|產出| CFG[decoys.yaml + docker-compose.yml]
    CFG --> D1[decoy-1<br/>macvlan]
    CFG --> D2[decoy-2<br/>macvlan]
    CFG --> DN[decoy-N<br/>macvlan]
    D1 & D2 & DN -->|獨立寫入| LOG[(logs/&lt;decoy_id&gt;/&lt;id&gt;.jsonl<br/>誘餌各掛自身目錄)]
    LOG -->|唯讀掛載| ALERT[alert 收集器<br/>60s 聚合 / 脫敏]
    ALERT --> DC[Discord Webhook]
    ALERT --> TG[Telegram Bot]
```

- **單一 Go 靜態執行檔**（搭配含 CA 憑證的 `scratch` image，確保 `alert` 可驗證 Discord/Telegram HTTPS 憑證）：以子命令區分 `init`、`decoy`、`alert`。
- **路線：1 誘餌 1 個 Docker `macvlan` 容器**：
  - 每台誘餌待機約 **2–12 MB RAM**，5–10 台總計遠低於多實例 Python 方案（適合一般 Linux 主機、輕量 VM 或低記憶體家用 NAS）。
  - 天然具備獨立 IP + 獨立 MAC（`docker-compose.yml` 採用 service 頂層 `mac_address` 以相容較舊的 Docker 版本），不需 `AF_PACKET` / raw socket / 特殊核心模組。
  - **解耦設計**：協議處理器只依賴 `net.Listener`，未來若真有 20–50+ 台需求，可再接 `AF_PACKET` + user-space TCP/IP（如 gVisor `netstack`），不重寫協議層。
  - **每誘餌獨立日誌目錄**：每台誘餌僅可寫入自己的 `./logs/<decoy_id>/`（避免多容器併發寫入與 `rename` 輪替競態，並隔離單一誘餌寫入範圍）；`alert` 容器僅以 `:ro` 掛載 `./logs`，並於 `./state` 記錄各檔案 `inode + offset` 以安全跨輪替與重啟續讀。

---

## 2. 目錄結構

```text
RabbitPot/
├── cmd/rabbitpot/       # CLI 入口（init / decoy / alert）
├── internal/
│   ├── archetype/       # 機器原型定義（名稱、OUI、port、banner、微變異）
│   ├── scan/            # 選用的本地內網嗅探（ARP + 輕量特徵辨識）
│   ├── gen/             # 隨機生成器（配對、IP 打散、輸出 YAML / Compose）
│   ├── proto/           # http / ssh / rdp / tcp-canary
│   ├── event/           # 統一事件結構、JSONL 讀寫、脫敏
│   └── notify/          # Discord Webhook / Telegram Bot
├── assets/              # go:embed 靜態偽裝頁面（自製簡約 HTML/CSS）
└── DESIGN.md
```

---

## 3. 核心功能：原型綁定與一鍵隨機生成器

隨機生成的原則是 **「原型一致性」**，所有欄位成套抽籤，避免出現「HP 印表機 MAC + Ubuntu SSH + Synology 網頁」這類破綻。

### 第一版原型清單

| 原型 ID | 假名稱範例 | 廠商 MAC OUI | 預設 Ports | 回應內容 |
|---|---|---|---|---|
| `synology-nas` | `ds-backup`、`nas-archive`、`storage02` | `00:11:32`、`90:09:D0` | `5000`, `5001`, `22`（可選 `445` canary） | 簡約 DSM 風格登入頁（`5001` 內存自簽 TLS）+ OpenSSH banner/fake auth |
| `qnap-nas` | `qnap-backup`、`nas-media`、`ts-storage` | `24:5E:BE`、`E8:43:B6`、`00:08:9B` | `8080`, `443`, `22`（可選 `445` canary） | 簡約 QTS 風格登入頁（`443` 內存自簽 TLS）+ OpenSSH banner/fake auth |
| `linux-server` | `build-01`、`lab-node`、`docker-host` | 常見網卡 OUI | `22`, `80` / `8080` | 對應 Debian/Ubuntu OpenSSH banner + 簡易管理頁 |
| `windows-pc` | `desktop-win11`、`office-pc`、`workstation` | 常見 PC/網卡 OUI | `3389`, `445` | RDP X.224 Connection Confirm + SMB TCP canary |
| `ip-camera` | `cam-porch`、`ipc-garage`、`nvr-01` | 常見監控設備 OUI | `80`, `554` | 簡易攝影機登入頁 + RTSP TCP canary |
| `android-tv` | `livingroom-tv`、`android-box`、`tv-stick` | 常見電視盒/網卡 OUI | `5555`, `8008` | ADB TCP canary（誤報低、常被掃）+ 簡易裝置狀態頁 |
| `home-router` | `ap-bedroom`、`mesh-node-02`、`router-backup` | 常見路由器/AP OUI | `80`, `23` | 簡約路由器登入頁 + Telnet TCP canary |
| `raspberry-pi` | `pi-home`、`rpi-dns`、`node-pi` | Raspberry Pi OUI | `22`, `80` | Debian/Pi OS OpenSSH banner + 簡易服務頁 |

> 偽裝頁面皆為自製簡約 HTML/CSS，透過 `go:embed` 內嵌，不搬原廠圖片素材。每個實例另帶微小變異（如 OpenSSH 小版本、假韌體版本號、位置標籤、頁面標題細節）。
>
> **預設排除的設備類型**：不放入 `office-printer`（家用系統常自動探測 `631`/`9100`，易產生誤報且吸引力較低）與 Apple/iOS 設備（不會開管理 port、行動裝置行為不合理、誘餌價值低）。

### NAS 策略與選用本地嗅探（`--scan`）

`rabbitpot init` **預設不掃描**，執行時可主動詢問使用者是否做一次唯讀的本地嗅探（或顯式帶 `--scan`）：

1. **嗅探內容**（僅執行於 `init` 階段、結果只存記憶體不落盤，免 root 權限）：
   - 讀取系統 ARP 快取（Linux `/proc/net/arp`、macOS `arp -an`）並搭配有上限的短逾時 TCP 連線探測，收集已佔用的 IP / MAC（自動排除，避免撞號）。
   - 比對 OUI 與少量常見 port 特徵（如是否有 Synology / QNAP / Windows / Linux）。
2. **對齊模式**：
   - `--nas auto`（預設，有開 `--scan` 時採用 **鏡像對齊**）：
     - 偵測到家裡有 Synology → 配 `synology-nas`（如 `ds-backup`），避免「用 Synology 卻突然多一台 QNAP」的違和感。
     - 偵測到家裡有 QNAP → 配 `qnap-nas`。
     - 沒偵測到或未開掃描 → 預設採用 **`qnap-nas`**（掃描與攻擊誘餌價值較高）。
   - `--nas bait`：優先使用高吸引力目標（如 `qnap-nas`、舊版攝影機、Linux SSH），無視環境對齊。
   - `--nas synology` / `--nas qnap`：手動指定。

### 生成流程

```bash
rabbitpot init \
  --subnet 192.168.1.0/24 \
  --pool 192.168.1.120-192.168.1.240 \
  --count 8 \
  --parent ovs_eth0 \
  --scan
```

- **加權抽籤**：依 `--preset home`（預設）控制組成，避免骰出一堆同類設備（例：1–2 台 NAS/伺服器、2–3 台 PC/攝影機/Pi、1–3 台 Android TV/副路由）。
- **IP 打散**：從可用區間隨機分散挑選，避免連號擠在網段尾巴。
- **鎖定身份**：支援 `--seed`，產出後固定寫入 `decoys.yaml` 與 `docker-compose.yml`。重啟容器不會變換 IP/MAC/名稱；主動重骰才會更新。
- 終端機先印出摘要表（ID、原型、名稱、IP、MAC、Ports，以及排除掉的已佔用數量），確認後再 `docker compose up -d`。

---

## 4. 低互動協議層與隱私

- 全程無狀態、不執行任何外部指令、無真實檔案分享、不驗證真密碼。
- **密碼明文不進通知，預設也不寫入 log**：
  - 假登入頁（HTTP POST / Basic Auth）與假 SSH 收到帳密時，目的只是偵測「有人嘗試登入」。
  - 家用環境最常見的風險是**自己人誤開假頁面輸入真實密碼**，推播到 Discord/Telegram 會造成外洩。
  - 預設只保留 `event_type: auth_attempt`、帳號名（可選）與次數；不存、不推密碼內容，亦不記錄原始 `Authorization` 標頭、query 參數或表單 body。

---

## 5. 事件、聚合降噪與通知

### 統一事件格式（JSONL）

```json
{
  "ts": "2026-12-24T00:35:00Z",
  "decoy_id": "ds-backup",
  "archetype": "synology-nas",
  "src_ip": "192.168.1.24",
  "dst_ip": "192.168.1.137",
  "dst_port": 22,
  "service": "ssh",
  "event_type": "auth_attempt",
  "meta": {"client": "OpenSSH_9.6", "user": "admin"}
}
```

`event_type`：`connect`（純 TCP 連線）、`probe`（交握/banner）、`http_request`、`auth_attempt`。

### 分級告警與降噪

- **僅寫本地 log**：純 `connect`（低頻或可能是區域掃描誤觸）。
- **立即推播**：
  1. `http_request`、`probe`（如 RDP 交握）、`auth_attempt`
  2. 同一 `src_ip` 在 **60 秒內接觸 ≥ 2 台誘餌**（視為掃描或橫向移動）
- **聚合**：同一 `src_ip` 60 秒內事件合併為一則摘要，附時間、各誘餌名稱、服務與次數。
- **白名單**：可依 `src_ip` + 服務忽略推播（路由器、Uptime Kuma 等），本地 log 照留。
- **防爆**：log 設輪替上限；通知失敗採有限重試，不阻塞、不撐爆磁碟。

### 通知渠道（第一版）

僅注入給 `alert` 容器（透過環境變數或 `.env`），不交給任何誘餌容器：

- **Discord Webhook**：`DISCORD_WEBHOOK_URL`
- **Telegram Bot**：`TELEGRAM_BOT_TOKEN`、`TELEGRAM_CHAT_ID`

---

## 6. 安全邊界與 Synology 部署

- **同網段 L2**：誘餌必須跟真實設備在同一個子網段，否則同網段 ARP／掃描看不到。
- **不廣播 mDNS / Bonjour / AirPlay**：預設關閉服務廣播（特別是 `_airplay._tcp` / `_raop._tcp`），避免塞滿家人手機與電腦的 AirPlay / Finder 清單。
- **容器硬化**：誘餌以宿主 `uid:gid` 執行，採 `read_only: true`、`security_opt: [no-new-privileges:true]`、`cap_drop: [ALL]`、`net.ipv4.ip_unprivileged_port_start=0`、SSH host key 與 HTTPS 自簽憑證皆在記憶體生成、不掛真實共享資料夾、不掛 Docker socket；`macvlan` 網路設 `internal: true` 使容器不配置 default gateway（僅限 L2 同網段通訊、禁止對外連線；若特定版本 Docker 不支援則改於路由器防火牆阻擋誘餌 IP 區段出網，絕不對誘餌開 `CAP_NET_ADMIN`）。
- **宿主與角色隔離**：`macvlan` 預設阻擋 NAS 本身直連誘餌容器，剛好減少誤觸；`alert` 容器不接 `macvlan`（走預設對外 bridge 網路發送 Discord/Telegram HTTPS 告警），權限全關（`cap_drop: [ALL]`），僅以唯讀掛載 `./logs` 與 `decoys.yaml`，狀態檔獨立存於 `./state`。
- **DSM 網卡確認**：有開 Open vSwitch 時 `--parent` 通常是 `ovs_eth0`（沒開則是 `eth0`）；若有閒置的第二網孔（`eth1`）亦可獨立指派。同一張父網卡在 Docker 中僅能建立一個 `macvlan` 網路。
- **搭配 Honeytoken（加分項）**：在常用裝置放假書籤、假 SSH config host 指向其中一台誘餌，可大幅提高比真實服務更早觸發的機率。

---

## 7. 開發順序

1. **核心協議與事件**：完成 `internal/event`、`internal/proto`（`http`、`ssh`、`rdp`、`tcp-canary`）與 `assets/` 內嵌模板。
2. **原型與生成器**：完成 `internal/archetype`、`internal/scan`、`internal/gen` 及 `rabbitpot init`。
3. **聚合與通知**：完成 `alert` 子命令、60 秒聚合、白名單、Discord Webhook 與 Telegram Bot。
4. **實機部署調校**：在目標主機或 VM 跑 5–8 台觀察一週，確認記憶體佔用與家用誤報白名單。
