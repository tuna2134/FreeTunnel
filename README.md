# FreeTunnel

`TunnelFile` にドメインとローカルの転送先を定義するだけで、ローカルの HTTP / HTTPS サーバを簡単に公開できるトンネリングシステムです。

- **コントローラー (Control Plane)** と **トンネルサーバ (Data Plane)** を完全分離し、間を **gRPC** (`proto/control/v1/control.proto`) で接続します。
- **管理者 (`admin`)** と **一般ユーザー (`user`)** のロールおよび CLI を分離し、一般ユーザーは自分のトンネル・ドメインの管理のみを行えます。

## アーキテクチャ

```text
  [一般ユーザー: free-tunnel]        [管理者: free-tunnel-admin]
         |    |                               |
   HTTP  |    | yamux over HTTP Upgrade       | HTTP (Admin API)
         v    |                               v
  +-----------------------+    gRPC     +-----------------------------+
  |  Controller           |<===========>|  Tunnel Server (Edge Node)  |
  |  free-tunnel-controller|  (:50051)  |  free-tunnel-server         |
  |  - HTTP API (:4040)   |             |  - Tunnel Connect (:4041)   |
  |  - bbolt 永続化       |             |  - Public HTTP (:8080/:80)  |
  |  - GitHub OAuth / PAT |             |  - Public HTTPS (:8443/:443)|
  |  - CNAME ドメイン検証 |             |  - yamux 多重化プロキシ     |
  |  - RBAC (admin/user)  |             +-----------------------------+
  +-----------------------+                            ^
                                                       | Public HTTP(S)
                                                [外部クライアント]
```

### コントローラー ↔ トンネルサーバ間の gRPC (`ControlService`)
- `AuthorizeTunnel` (Unary): トンネル接続時のユーザートークン検証・`disabled` 確認・CNAME ドメイン所有確認をコントローラーへ委譲
- `CheckDomainVerified` (Unary): トンネルサーバの Let's Encrypt `--autocert` 証明書発行時に認証済みドメインかを確認
- `NodeChannel` (Bidirectional Stream):
  - トンネルサーバ → コントローラー: ノード登録 (`NodeHello`)、トンネル接続・切断イベント (`TunnelConnected` / `TunnelDisconnected`)
  - コントローラー → トンネルサーバ: トンネル切断 (`DisconnectTunnel`)、アカウント無効化時の強制切断 (`DisconnectUser`)、ドメイン削除反映 (`RemoveDomain`)

## バイナリ一覧

| バイナリ | 役割 |
| --- | --- |
| `free-tunnel` | **一般ユーザー向け CLI** — 自分の `TunnelFile` 公開 (`up`)、自分のトンネル確認・停止 (`tunnels`)、自分のドメイン管理 (`domains`)、GitHub 認証 (`login`/`logout`/`whoami`) のみ |
| `free-tunnel-admin` | **管理者向け CLI** — 全ユーザー管理・ロール変更・無効化 (`users`)、全ドメイン管理 (`domains`)、全トンネル強制切断 (`tunnels`)、gRPC 接続中ノード一覧 (`nodes`) |
| `free-tunnel-controller` | **コントローラーサーバ** — `bbolt`、GitHub 認証、CNAME 検証、RBAC HTTP API (`:4040`)、内部 gRPC サーバ (`:50051`) |
| `free-tunnel-server` | **トンネルサーバ** — コントローラーへ gRPC 接続し、`yamux` 終端 (`:4041`) と公開 HTTP (`:8080`) / HTTPS (`:8443`) リバースプロキシを担当 |

## Docker Compose でのビルド・起動

コントローラー (`controller`) とトンネルサーバ (`tunnel-server`) の 2 サービスが自動的に gRPC (`controller:50051`) で接続されます。

```bash
cp .env.example .env
# .env に FREETUNNEL_ADMIN_GITHUB_USERS=tuna2134、FREETUNNEL_INTERNAL_TOKEN、GITHUB_CLIENT_ID 等を設定

docker compose build
docker compose up -d
```

本番環境で Let's Encrypt (`--autocert`) を使う場合は、`docker-compose.yml` の `tunnel-server` で `--self-signed` を `--autocert` / `--autocert-email=you@example.com` に置き換え、ポート `80`/`443` を公開してください。

## ローカルビルド

```bash
go build -o free-tunnel            ./cmd/free-tunnel
go build -o free-tunnel-admin      ./cmd/free-tunnel-admin
go build -o free-tunnel-controller ./cmd/free-tunnel-controller
go build -o free-tunnel-server     ./cmd/free-tunnel-server
```

### Protobuf / gRPC コード再生成

```bash
protoc -I proto \
  --go_out=gen --go_opt=paths=source_relative \
  --go-grpc_out=gen --go-grpc_opt=paths=source_relative \
  proto/control/v1/control.proto
```

## 使い方

### 1. 一般ユーザー (`free-tunnel`)

```bash
# GitHub アカウントを紐付けてログイン（コントローラーへ接続）
./free-tunnel login --server http://127.0.0.1:4040

# または GitHub PAT を使って連携
./free-tunnel login --server http://127.0.0.1:4040 --github-token ghp_xxxxxxxxxxxx
```

`TunnelFile` を作成:
```yaml
app.example.com:
  to:
    host: 127.0.0.1
    port: 8080
```

起動（コントローラーで CNAME 所有確認を行い、接続先トンネルサーバを自動検出して公開）:
```bash
./free-tunnel up
```

自分のトンネル・ドメイン管理:
```bash
./free-tunnel tunnels list
./free-tunnel tunnels stop <tunnel-id>
./free-tunnel domains list
./free-tunnel domains verify app.example.com
./free-tunnel domains remove app.example.com
./free-tunnel whoami
./free-tunnel logout
```

### 2. 管理者 (`free-tunnel-admin`)

```bash
./free-tunnel-admin login --server http://127.0.0.1:4040
./free-tunnel-admin nodes list
./free-tunnel-admin users list
./free-tunnel-admin users set-role <user-id> admin
./free-tunnel-admin users disable <user-id>
./free-tunnel-admin domains list
./free-tunnel-admin tunnels list
./free-tunnel-admin tunnels disconnect <tunnel-id>
```
