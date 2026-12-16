# FreeTunnel

`TunnelFile` にドメインとローカルの転送先を定義するだけで、ローカルの HTTP / HTTPS サーバを簡単に公開できるトンネリングシステムです。

- **コントローラー (Control Plane)** と **トンネルサーバ (Data Plane)** を完全分離し、間を **gRPC** (`proto/control/v1/control.proto`) で接続。
- **管理者 (Admin)** は GitHub 連携とは完全に独立した **管理者アカウント（ユーザー名 + bcrypt パスワード）または静的管理者キー (`FREETUNNEL_ADMIN_KEY`)** で管理。
- **一般ユーザー (GitHub 連携)** は自分のトンネル・ドメイン・**有効期限付きの複数 API トークン**の管理のみに限定。

## アーキテクチャ

```text
  [一般ユーザー: free-tunnel]        [管理者: free-tunnel-admin]
         |    |                               |
   HTTP  |    | yamux over HTTP Upgrade       | HTTP (Admin Key / Password Session)
         v    |                               v
  +-----------------------+    gRPC     +-----------------------------+
  |  Controller           |<===========>|  Tunnel Server (Edge Node)  |
  |  free-tunnel-controller|  (:50051)  |  free-tunnel-server         |
  |  - HTTP API (:4040)   |             |  - Tunnel Connect (:4041)   |
  |  - bbolt 永続化       |             |  - Public HTTP (:8080/:80)  |
  |  - 独立 Admin 認証    |             |  - Public HTTPS (:8443/:443)|
  |  - GitHub ユーザー認証|             |  - yamux 多重化プロキシ     |
  |  - 複数トークン & TTL |             +-----------------------------+
  |  - CNAME ドメイン検証 |                            ^
  +-----------------------+                            | Public HTTP(S)
                                                [外部クライアント]
```

## バイナリ一覧

| バイナリ | 役割 |
| --- | --- |
| `free-tunnel` | **一般ユーザー向け CLI** — GitHub 認証 (`login`/`logout`/`whoami`)、自分の `TunnelFile` 公開 (`up`)、自分のトンネル確認・停止 (`tunnels`)、自分のドメイン管理 (`domains`)、自分の複数 API トークン発行・一覧・失効 (`tokens`) |
| `free-tunnel-admin` | **管理者向け CLI** — 独立したパスワード／管理者キー認証 (`login`/`logout`/`whoami`)、管理者アカウント管理 (`admins`)、GitHub ユーザー停止・復帰 (`users`)、全ドメイン削除 (`domains`)、全トンネル強制切断 (`tunnels`)、gRPC 接続中ノード一覧 (`nodes`) |
| `free-tunnel-controller` | **コントローラーサーバ** — `bbolt`、独立 Admin 認証、GitHub ユーザー認証、トークン TTL 管理、CNAME 検証、HTTP API (`:4040`)、内部 gRPC サーバ (`:50051`) |
| `free-tunnel-server` | **トンネルサーバ** — コントローラーへ gRPC 接続し、`yamux` 終端 (`:4041`) と公開 HTTP (`:8080`) / HTTPS (`:8443`) リバースプロキシを担当 |

## Docker Compose でのビルド・起動

```bash
cp .env.example .env
# .env に FREETUNNEL_ADMIN_PASSWORD または FREETUNNEL_ADMIN_KEY、
# FREETUNNEL_INTERNAL_TOKEN、GITHUB_CLIENT_ID 等を設定

docker compose build
docker compose up -d
```

## 管理者向け操作 (`free-tunnel-admin`)

管理者の認証情報は一般ユーザーとは別ファイル (`~/.config/free-tunnel/admin.json`) に保存され、GitHub ユーザートークンでは管理者 API へアクセスできません（`403 Forbidden`）。

```bash
# 1) ユーザー名 + パスワードでログイン（bcrypt 検証後に有効期限付き fta_... セッションを発行）
./free-tunnel-admin login --server http://127.0.0.1:4040 --username admin

# 2) または静的マスターキーでログイン / ワンショット実行
./free-tunnel-admin login --server http://127.0.0.1:4040 --admin-key "$FREETUNNEL_ADMIN_KEY"
./free-tunnel-admin --admin-key "$FREETUNNEL_ADMIN_KEY" nodes list

# 管理者アカウント自体の管理
./free-tunnel-admin admins list
./free-tunnel-admin admins create ops-admin
./free-tunnel-admin admins set-password ops-admin
./free-tunnel-admin admins delete ops-admin

# 全体管理
./free-tunnel-admin nodes list
./free-tunnel-admin users list
./free-tunnel-admin users disable <user-id>
./free-tunnel-admin users enable <user-id>
./free-tunnel-admin domains list
./free-tunnel-admin domains remove app.example.com
./free-tunnel-admin tunnels list
./free-tunnel-admin tunnels disconnect <tunnel-id>
```

## 一般ユーザー向け操作 (`free-tunnel`)

### 1. GitHub ログイン & 複数トークン管理

```bash
# GitHub OAuth (ブラウザ認証) — デフォルト 30 日有効期限のトークンを発行
./free-tunnel login --server http://127.0.0.1:4040

# または GitHub PAT で連携（--ttl で有効期限を指定可能: 24h, 7d, 30d, never）
./free-tunnel login --server http://127.0.0.1:4040 --github-token ghp_xxxxxxxxxxxx --ttl 7d

# 追加トークンの発行（CI や別端末向け）
./free-tunnel tokens create --label ci-deploy --ttl 14d
./free-tunnel tokens create --label backup-key --ttl never

# 発行済みトークンの一覧（有効期限・最終利用日時・現在のトークンに * 表示）
./free-tunnel tokens list

# 特定トークンの個別失効
./free-tunnel tokens revoke tok_xxxxxxxxxxxx

# 発行した追加トークンを使って別端末からログイン
./free-tunnel login --server http://127.0.0.1:4040 --token ft_xxxxxxxxxxxx
```

### 2. `TunnelFile` を作成して `free-tunnel up`

`TunnelFile`:
```yaml
app.example.com:
  to:
    host: 127.0.0.1
    port: 8080
```

```bash
./free-tunnel up
./free-tunnel tunnels list
./free-tunnel tunnels stop <tunnel-id>
./free-tunnel domains list
./free-tunnel domains verify app.example.com
./free-tunnel domains remove app.example.com
./free-tunnel whoami
./free-tunnel logout
```
