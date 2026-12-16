# FreeTunnel

`TunnelFile` にドメインとローカルの転送先を定義するだけで、ローカルの HTTP / HTTPS サーバを簡単に公開できるマルチサーバ対応トンネリングシステムです。

- **VM 分離・複数トンネルサーバ前提のクラスタ設計**:
  - **Controller VM (`free-tunnel-controller`)**: **HTTP `:8000` + gRPC `:50051` の 2 ポートのみ**。`bbolt`・独立 Admin 認証・GitHub ユーザー認証・複数トークン TTL 管理・**TXT レコードによるドメイン所有確認**・クラスタ全体ルート管理を担当。
  - **Tunnel Server VM (`free-tunnel-server`)**: **HTTP `:8000` + gRPC `:50051` + 公開 HTTP `:80` / HTTPS `:443`**。環境変数 **`FREETUNNEL_CNAME_DOMAIN`** で利用者が CNAME に向けるドメインを指定可能。複数台起動でき、別ノードに接続されているトンネル宛てのトラフィックも **ノード間 gRPC (`EdgeService.ProxyStream`)** で透過転送します。
- **管理者 (Admin)** は GitHub と独立した **ユーザー名＋bcrypt パスワード / 静的マスターキー** で管理し、**一般ユーザー (GitHub)** は自分のトンネル・ドメイン・有効期限付き複数トークンの管理のみに限定します。

## ポート & マルチサーバ・アーキテクチャ

```text
  [一般ユーザー: free-tunnel]        [管理者: free-tunnel-admin]
         |    |                               |
  HTTP   |    | yamux (HTTP Upgrade on :8000) | HTTP (:8000)
  (:8000)|    +------------------+------------+
         v                       |
  +--------------------------+   |   gRPC (:50051)   +--------------------------------+
  | Controller VM            |<==|==================>| Tunnel Server VM #1 (edge-1)   |
  | - HTTP :8000 (API/OAuth) |   |                   | - HTTP :8000 (connect/health)  |
  | - gRPC :50051 ONLY       |   |                   | - gRPC :50051 (EdgeService)    |
  | - bbolt / RBAC / TXT検証 |   |                   | - Public :80 / :443 (HTTP/S)   |
  +--------------------------+   |                   | - FREETUNNEL_CNAME_DOMAIN      |
               ^                 |                   +--------------------------------+
               | gRPC (:50051)   |                                  ^
               v                 |                                  | Peer gRPC (:50051)
  +--------------------------------+                                | EdgeService.ProxyStream
  | Tunnel Server VM #2 (edge-2)   |<-------------------------------+
  | - HTTP :8000 / gRPC :50051     |
  | - Public :80 / :443 (HTTP/S)   |
  | - FREETUNNEL_CNAME_DOMAIN      |
  +--------------------------------+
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

**Controller VM**（開放ポート: HTTP `8000`, 内部 gRPC `50051` のみ）:
```bash
cp .env.example .env
# FREETUNNEL_INTERNAL_TOKEN, FREETUNNEL_ADMIN_PASSWORD (or FREETUNNEL_ADMIN_KEY), GITHUB_CLIENT_ID 等を設定
docker compose -f docker-compose.controller.yml build
docker compose -f docker-compose.controller.yml up -d
```

**Tunnel Server VM（1台目・2台目…）**（開放ポート: HTTP `8000`, 内部 gRPC `50051`, 公開 `80`/`443`）:
```bash
cp .env.example .env
# 以下を各 VM 固有の値に設定:
#   FREETUNNEL_NODE_ID=edge-tokyo-1
#   FREETUNNEL_CONTROLLER_GRPC=<Controller VM のプライベートIP>:50051
#   FREETUNNEL_GRPC_ADVERTISE_ADDR=<この VM のプライベートIP>:50051
#   FREETUNNEL_TUNNEL_PUBLIC_URL=http://<この VM の公開ホスト>:8000
#   FREETUNNEL_CNAME_DOMAIN=edge-tokyo-1.tunnel.example.com
#   FREETUNNEL_INTERNAL_TOKEN=<Controller と同じ値>
docker compose -f docker-compose.server.yml build
docker compose -f docker-compose.server.yml up -d
```

本番で Let's Encrypt (`--autocert`) を使う場合は、`docker-compose.server.yml` の `--self-signed` を `--autocert` / `--autocert-email=you@example.com` に変更してください。

### 2. ローカルで Controller + 2 台の Tunnel Server を一括検証

```bash
cp .env.example .env
docker compose build
docker compose up -d
```

## 使い方

### 管理者 (`free-tunnel-admin`)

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

```bash
# GitHub ログイン（デフォルト接続先: http://127.0.0.1:8000）
./free-tunnel login --server http://127.0.0.1:8000

# 複数トークン管理（有効期限指定: 24h, 7d, 30d, never）
./free-tunnel tokens create --label ci-deploy --ttl 14d
./free-tunnel tokens list
./free-tunnel tokens revoke tok_xxxxxxxxxxxx

# TunnelFile を定義して公開（最小負荷のトンネルサーバへ自動接続・障害時フェイルオーバー）
./free-tunnel up
```
