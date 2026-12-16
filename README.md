# FreeTunnel (`free-tunnel`)

`TunnelFile` にドメインとローカルの転送先を定義するだけで、ローカルの HTTP / HTTPS サーバを簡単に公開できるトンネリングツールです。

## 主な機能

- **`TunnelFile` によるシンプルな宣言的定義**
  ```yaml
  app.example.com:
    to:
      host: 127.0.0.1
      port: 8080
  ```
- **`bbolt` (`go.etcd.io/bbolt`) による単一ファイル永続化**
  - GitHub 連携済みユーザー、API トークン（SHA-256 ハッシュ）、認証済みドメイン、CNAME 検証チャレンジ、OAuth ログインセッションをすべて `bbolt` に永続化。
- **CNAME レコードによるドメイン所有確認**
  - `free-tunnel up` 実行時に `bbolt` で未認証のドメインがある場合、DNS の CNAME レコード（`_freetunnel.<domain>` -> `<token>.verify.<verify-domain>`、または `<domain>` 直下の CNAME）を自動検証。
  - 未設定の場合は追加すべき CNAME レコードを表示し、DNS 反映を自動待機してトンネルを起動します（`--no-wait` で即時終了も可能）。
- **GitHub アカウント連携（ユーザー認証）**
  - ブラウザ経由の GitHub OAuth フロー (`free-tunnel login`) と、GitHub Personal Access Token による即時連携 (`free-tunnel login --github-token <token>`) の両方に対応。
- **HTTP / HTTPS 公開（自動 TLS 対応）**
  - `yamux` 多重化ストリーム over HTTP Upgrade により NAT 越えで HTTP / HTTPS / WebSocket を転送。
  - HTTPS は Let's Encrypt (`--autocert`: `bbolt` 上で所有確認済みドメインのみ発行許可)、カスタム証明書 (`--tls-cert` / `--tls-key`)、ローカル検証用の自動自己署名証明書 (`--self-signed`) をサポート。

## ビルド

```bash
go build -o free-tunnel ./cmd/free-tunnel
```

### Docker Compose でのビルド・起動

```bash
# 必要に応じて環境変数を設定
cp .env.example .env

# イメージをビルド
docker compose build

# サーバを起動（bbolt DB は名前付きボリューム freetunnel-data:/data に永続化）
docker compose up -d
```

本番環境で Let's Encrypt (`--autocert`) を使う場合は、`docker-compose.yml` の `--self-signed` を `--autocert` / `--autocert-email=you@example.com` に置き換え、ポート `80`/`443` を公開してください。

## 使い方

### 1. FreeTunnel サーバを起動

```bash
export GITHUB_CLIENT_ID="your-github-oauth-client-id"
export GITHUB_CLIENT_SECRET="your-github-oauth-client-secret"

./free-tunnel server \
  --db ./free-tunnel.db \
  --control-addr :4040 \
  --control-url https://control.example.com \
  --http-addr :80 \
  --https-addr :443 \
  --verify-domain example.com \
  --autocert \
  --autocert-email you@example.com
```

ローカル検証（自己署名 HTTPS）の場合:
```bash
./free-tunnel server \
  --db ./free-tunnel.db \
  --control-addr :4040 \
  --http-addr :8080 \
  --https-addr :8443 \
  --self-signed
```

### 2. GitHub アカウントを紐付けてログイン

```bash
# GitHub OAuth (ブラウザ認証)
./free-tunnel login --server http://127.0.0.1:4040

# または GitHub PAT を使って連携
./free-tunnel login --server http://127.0.0.1:4040 --github-token ghp_xxxxxxxxxxxx

# ログイン状態確認
./free-tunnel whoami
```

### 3. `TunnelFile` を作成して `free-tunnel up`

`TunnelFile`:
```yaml
app.example.com:
  to:
    host: 127.0.0.1
    port: 8080
```

ローカルの転送先が HTTPS の場合はオプションで `scheme: https`（自己署名なら `insecure_skip_verify: true`）も指定できます。

起動:
```bash
./free-tunnel up
```

未認証ドメインの場合、以下のように必要な CNAME レコードが表示され、設定が反映されると自動的に認証されてトンネルが開通します。

```text
Domain ownership verification required.
Add the following DNS CNAME record(s) to verify ownership:
  DOMAIN           TYPE   HOST                         TARGET
  app.example.com  CNAME  _freetunnel.app.example.com  ft-xxxx.verify.freetunnel.local
```

### 4. その他のコマンド

```bash
./free-tunnel domains list
./free-tunnel domains verify app.example.com
./free-tunnel domains remove app.example.com
./free-tunnel logout
```
