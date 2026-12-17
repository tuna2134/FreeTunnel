# FreeTunnel

`TunnelFile` にドメインとローカルの転送先を定義するだけで、ローカルの HTTP / HTTPS サーバを簡単に公開できるマルチサーバ対応トンネリングシステムです。

- **VM 分離・複数トンネルサーバ・FW 透過（80 / 443 完結）のクラスタ設計**:
  - **Controller VM (`free-tunnel-controller`)**:
    - **公開 HTTP `:80` / HTTPS `:443`**: **一般ユーザー専用 API**（GitHub OAuth・トークン管理・ドメイン TXT 検証・トンネル管理）。**`/api/v1/admin/*` はデフォルトで完全に遮断**されているため、FW で非標準ポートが塞がれている環境からでも安全に一般ユーザーが利用できます。
    - **管理 / 内部 HTTP `:8000`**: 管理者 API (`/api/v1/admin/*`) を含む全 API（本番ではプライベート IP / VPN 経由に限定推奨）。
    - **内部 gRPC `:50051`**: Tunnel Server 群との ControlService 通信。
  - **Tunnel Server VM (`free-tunnel-server`)**:
    - **公開 HTTP `:80` / HTTPS `:443`**: 外部公開 HTTP/HTTPS リバースプロキシに加え、**`free-tunnel up` の `Upgrade: freetunnel` トンネル接続も `:80` / `:443` で直接受付**（FW 配下でも 443 のみでトンネル張設可能）。`--autocert` 時は自身の `FREETUNNEL_CNAME_DOMAIN` / `FREETUNNEL_TUNNEL_PUBLIC_URL` の TLS 証明書も自動取得します。
    - **HTTP `:8000` / 内部 gRPC `:50051`**: ヘルスチェック・フォールバック接続およびノード間透過転送 (`EdgeService.ProxyStream`)。
    - 環境変数 **`FREETUNNEL_CNAME_DOMAIN`** で利用者が CNAME に向けるドメインを指定可能。
- **管理者 (Admin)** は GitHub と独立した **ユーザー名＋bcrypt パスワード / 静的マスターキー** で管理し、**一般ユーザー (GitHub)** は自分のトンネル・ドメイン・有効期限付き複数トークンの管理のみに限定します。

## ポート & マルチサーバ・アーキテクチャ

```text
  [一般ユーザー: free-tunnel (FW 配下OK: 80/443 のみ)]     [管理者: free-tunnel-admin]
         |    |                                                     |
  HTTPS  |    | yamux (HTTP Upgrade on :443 / :80)                  | HTTP (:8000 / 内部)
  (:443) |    +------------------+----------------------------------+
         v                       |
  +----------------------------+ |   gRPC (:50051)   +---------------------------------+
  | Controller VM              |<|==================>| Tunnel Server VM #1 (edge-1)    |
  | - Public :80/:443 (一般のみ)| |                   | - Public :80/:443 (公開+connect)|
  | - Admin  :8000 (管理+全API)| |                   | - HTTP   :8000 (health/fallback)|
  | - gRPC   :50051 (Control)  | |                   | - gRPC   :50051 (EdgeService)   |
  | - bbolt / RBAC / TXT検証   | |                   | - FREETUNNEL_CNAME_DOMAIN       |
  +----------------------------+ |                   +---------------------------------+
               ^                 |                                  ^
               | gRPC (:50051)   |                                  | Peer gRPC (:50051)
               v                 |                                  | EdgeService.ProxyStream
  +---------------------------------+                               |
  | Tunnel Server VM #2 (edge-2)    |<------------------------------+
  | - Public :80/:443 (公開+connect)|
  | - HTTP :8000 / gRPC :50051      |
  | - FREETUNNEL_CNAME_DOMAIN       |
  +---------------------------------+
```

### ドメイン検証 (TXT) とトラフィック誘導 (CNAME)
- **所有確認（TXT レコード）**: `free-tunnel up` 実行時に未認証ドメインがある場合、`_freetunnel.<domain>` の **TXT レコード**（値: `freetunnel-verify=<token>`）を検証します。
- **トラフィック誘導（CNAME レコード）**: トンネルサーバ側で `FREETUNNEL_CNAME_DOMAIN`（例: `edge-1.tunnel.example.com`）を設定しておくと、gRPC 経由でコントローラーへ通知され、`free-tunnel up` 時にユーザーが設定すべき CNAME 先ドメインとして自動表示されます。

### 複数サーバ前提の設計ポイント
1. **ノード間 gRPC 透過プロキシ (`EdgeService.ProxyStream`)**:
   トンネルが `edge-1` に接続されている状態で外部リクエストが `edge-2` に届いても、`edge-2` が Controller 同期済みのクラスタ・ルートテーブルを参照して `edge-1:50051` へ gRPC で透過転送します。
2. **クラスタ全体の認証・トークン失効・期限切れ同期**:
   - 各トンネルは接続時に使用した `token_id` と有効期限を保持します。
   - `free-tunnel tokens revoke` / `logout` や管理者による `users disable` 時は、Controller が `DisconnectToken` / `DisconnectUser` を全トンネルサーバへ gRPC ブロードキャストし即座に切断します。
   - トークンの有効期限が接続中に切れた場合も、該当トンネルサーバ側で自動切断されます。
3. **最小負荷ノード選択 & クライアント自動フェイルオーバー**:
   - 各トンネルサーバが定期ハートビート（稼働トンネル数含む）を Controller へ送信し、`free-tunnel up` には最小負荷ノード優先の候補リストを返却。ノード障害時は自動で別ノードへフェイルオーバーします。
4. **ノードを跨いだドメイン再接続の重複排除**:
   - 同一ドメインで別ノードへ再接続した場合、Controller が旧ノードへ `RemoveDomain` を通知し、全ノードのルートテーブルを即時更新します。

## Docker Compose でのデプロイ

### 1. 別々の VM で動かす場合（本番推奨）

**Controller VM**（公開: 一般ユーザー用 `80`/`443`、内部・VPN 限定: 管理用 `8000` / gRPC `50051`）:
```bash
cp .env.example .env
# FREETUNNEL_INTERNAL_TOKEN, FREETUNNEL_ADMIN_PASSWORD (or FREETUNNEL_ADMIN_KEY),
# FREETUNNEL_CONTROL_URL=https://control.example.com, GITHUB_CLIENT_ID 等を設定
docker compose -f docker-compose.controller.yml build
docker compose -f docker-compose.controller.yml up -d
```

**Tunnel Server VM（1台目・2台目…）**（公開: `80`/`443`、内部: `8000`/`50051`）:
```bash
cp .env.example .env
# 以下を各 VM 固有の値に設定:
#   FREETUNNEL_NODE_ID=edge-tokyo-1
#   FREETUNNEL_CONTROLLER_GRPC=<Controller VM のプライベートIP>:50051
#   FREETUNNEL_GRPC_ADVERTISE_ADDR=<この VM のプライベートIP>:50051
#   FREETUNNEL_TUNNEL_PUBLIC_URL=https://edge-tokyo-1.tunnel.example.com
#   FREETUNNEL_CNAME_DOMAIN=edge-tokyo-1.tunnel.example.com
#   FREETUNNEL_INTERNAL_TOKEN=<Controller と同じ値>
docker compose -f docker-compose.server.yml build
docker compose -f docker-compose.server.yml up -d
```

本番で Let's Encrypt (`--autocert`) を使う場合は、`docker-compose.controller.yml` / `docker-compose.server.yml` の `--self-signed` を `--autocert` / `--autocert-email=you@example.com` に変更してください。Controller は `FREETUNNEL_CONTROL_URL` / `FREETUNNEL_AUTOCERT_HOSTS` のホスト名、Tunnel Server は自身の `FREETUNNEL_CNAME_DOMAIN` と所有確認済みドメインの証明書を自動発行します。

### 2. ローカルで Controller + 2 台の Tunnel Server を一括検証

```bash
cp .env.example .env
docker compose build
docker compose up -d
```
（ローカル Compose では衝突を避けるため Controller の公開 80/443 は `8088`/`8448`、Tunnel Server 1 は `8080`/`8443`、Tunnel Server 2 は `8081`/`8444` にマップされます。）

## 使い方

### 管理者 (`free-tunnel-admin`)

管理者 API は Controller の `:8000`（内部 / VPN ポート）でのみ公開されます（`:80`/`:443` では無効）。

```bash
# パスワード認証または静的 Admin Key でログイン（デフォルト接続先: http://127.0.0.1:8000）
./free-tunnel-admin login --server http://127.0.0.1:8000 --username admin
./free-tunnel-admin login --server http://127.0.0.1:8000 --admin-key "$FREETUNNEL_ADMIN_KEY"

# 接続中の複数トンネルサーバノード（gRPC アドレス・稼働数・ハートビート）を確認
./free-tunnel-admin nodes list
./free-tunnel-admin admins list
./free-tunnel-admin users list
./free-tunnel-admin domains list
./free-tunnel-admin tunnels list
```

### 一般ユーザー (`free-tunnel`)

一般ユーザーの全コマンド（`login` / `tokens` / `domains` / `tunnels` / `up`）は **標準ポート `443` (`https://...`) / `80` (`http://...`) のみ** で動作します。

```bash
# GitHub ログイン（--server 省略時はデフォルトで https://api.free-tunnel.tuna2134.dev に接続）
./free-tunnel login
# 独自 Controller を使う場合は --server で指定（開発時の自己署名証明書には --insecure を付与）
./free-tunnel login --server https://127.0.0.1:8448 --insecure

# 複数トークン管理（有効期限指定: 24h, 7d, 30d, never）
./free-tunnel tokens create --label ci-deploy --ttl 14d
./free-tunnel tokens list
./free-tunnel tokens revoke tok_xxxxxxxxxxxx

# TunnelFile を定義して公開（最小負荷のトンネルサーバへ HTTPS 443 等で自動接続・障害時フェイルオーバー）
./free-tunnel up
```
