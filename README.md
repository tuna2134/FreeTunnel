# FreeTunnel (`free-tunnel` / `free-tunnel-admin`)

`TunnelFile` にドメインとローカルの転送先を定義するだけで、ローカルの HTTP / HTTPS サーバを簡単に公開できるトンネリングツールです。
**管理者 (`admin`)** と **一般ユーザー (`user`)** のロールと CLI を明確に分離しており、一般ユーザーは自分のトンネル・ドメインの管理のみを行えます。

## ロールとバイナリ分離

| ロール | バイナリ | できること |
| --- | --- | --- |
| **一般ユーザー (`user`)** | `free-tunnel` | GitHub 認証 (`login`/`logout`/`whoami`)、自分の `TunnelFile` による公開 (`up`)、自分の稼働中トンネル確認・停止 (`tunnels list`/`stop`)、自分のドメイン管理 (`domains list`/`verify`/`remove`) のみ |
| **管理者 (`admin`)** | `free-tunnel-admin` | サーバ起動・運用 (`server`)、全ユーザー一覧・ロール変更・アカウント無効化 (`users`)、全ドメイン一覧・強制削除 (`domains`)、全トンネル一覧・強制切断 (`tunnels`) |

サーバ側でも `bbolt` に保存されたロールを全エンドポイントで厳密に検証しており、一般ユーザーが `/api/v1/admin/*` や他ユーザーのトンネル・ドメインへアクセスした場合は `403 Forbidden` を返します。

## 主な機能

- **`TunnelFile` によるシンプルな宣言的定義**
  ```yaml
  app.example.com:
    to:
      host: 127.0.0.1
      port: 8080
  ```
- **`bbolt` (`go.etcd.io/bbolt`) による単一ファイル永続化**
  - GitHub 連携済みユーザー（`role`: `admin`/`user`, `disabled` 状態含む）、API トークン（SHA-256 ハッシュ）、認証済みドメイン、CNAME 検証チャレンジ、OAuth ログインセッションを永続化。
- **CNAME レコードによるドメイン所有確認**
  - `free-tunnel up` 実行時に未認証のドメインがある場合、DNS の CNAME レコード（`_freetunnel.<domain>` -> `<token>.verify.<verify-domain>`、または `<domain>` 直下の CNAME）を自動検証。
- **GitHub アカウント連携（ユーザー認証）**
  - ブラウザ経由の GitHub OAuth (`login`) および GitHub Personal Access Token (`login --github-token <token>`) に対応。
- **HTTP / HTTPS 公開（自動 TLS 対応）**
  - `yamux` 多重化ストリーム over HTTP Upgrade で HTTP / HTTPS / WebSocket を転送。
  - HTTPS は Let's Encrypt (`--autocert`: 所有確認済みドメインのみ発行許可)、カスタム証明書 (`--tls-cert`/`--tls-key`)、ローカル検証用自己署名 (`--self-signed`) をサポート。

## ビルド

```bash
# 一般ユーザー向け CLI（自分のトンネル管理専用）
go build -o free-tunnel ./cmd/free-tunnel

# 管理者・サーバ向け CLI
go build -o free-tunnel-admin ./cmd/free-tunnel-admin
```

### Docker Compose でのビルド・起動（管理者向けサーバ）

```bash
cp .env.example .env
# .env に FREETUNNEL_ADMIN_GITHUB_USERS=tuna2134 や GITHUB_CLIENT_ID 等を設定

docker compose build
docker compose up -d
```

本番環境で Let's Encrypt (`--autocert`) を使う場合は、`docker-compose.yml` の `--self-signed` を `--autocert` / `--autocert-email=you@example.com` に置き換え、ポート `80`/`443` を公開してください。

## 管理者向け操作 (`free-tunnel-admin`)

### 1. サーバ起動

```bash
export GITHUB_CLIENT_ID="your-github-oauth-client-id"
export GITHUB_CLIENT_SECRET="your-github-oauth-client-secret"
export FREETUNNEL_ADMIN_GITHUB_USERS="tuna2134"

./free-tunnel-admin server \
  --db ./free-tunnel.db \
  --control-addr :4040 \
  --control-url https://control.example.com \
  --http-addr :80 \
  --https-addr :443 \
  --verify-domain example.com \
  --autocert \
  --autocert-email you@example.com
```

### 2. 管理者ログイン・全体管理

```bash
./free-tunnel-admin login --server http://127.0.0.1:4040

# ユーザー管理
./free-tunnel-admin users list
./free-tunnel-admin users set-role <user-id> admin
./free-tunnel-admin users disable <user-id>
./free-tunnel-admin users enable <user-id>

# 全ドメイン・全トンネル管理
./free-tunnel-admin domains list
./free-tunnel-admin domains remove app.example.com
./free-tunnel-admin tunnels list
./free-tunnel-admin tunnels disconnect <tunnel-id>
```

## 一般ユーザー向け操作 (`free-tunnel`)

一般ユーザーは自分のアカウントに紐づくドメインとトンネルのみを管理します。

### 1. GitHub アカウントを紐付けてログイン

```bash
# GitHub OAuth (ブラウザ認証)
./free-tunnel login --server http://127.0.0.1:4040

# または GitHub PAT を使って連携
./free-tunnel login --server http://127.0.0.1:4040 --github-token ghp_xxxxxxxxxxxx

# ログイン状態・ロール確認
./free-tunnel whoami
```

### 2. `TunnelFile` を作成して `free-tunnel up`

`TunnelFile`:
```yaml
app.example.com:
  to:
    host: 127.0.0.1
    port: 8080
```

ローカルの転送先が HTTPS の場合はオプションで `scheme: https`（自己署名なら `insecure_skip_verify: true`）も指定できます。

```bash
./free-tunnel up
```

### 3. 自分のトンネル・ドメイン管理

```bash
./free-tunnel tunnels list
./free-tunnel tunnels stop <tunnel-id>
./free-tunnel domains list
./free-tunnel domains verify app.example.com
./free-tunnel domains remove app.example.com
./free-tunnel logout
```
