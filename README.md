# Microsoft Foundry LLM Proxy

**OWASP ASVS v5.0 Level 2** 準拠を目標に設計した、Microsoft Foundry 専用軽量 LLM プロキシです。

- 設計・要件仕様: [docs/microsoft_foundry_llm_proxy.md](docs/microsoft_foundry_llm_proxy.md)
- OWASP ASVS v5.0（Level 2 / Level 3）ギャップ分析・対応表: [docs/asvs_v5_gap_analysis.md](docs/asvs_v5_gap_analysis.md)

## 主な機能
- **HTTPS (TLS 1.2/1.3) 単体終端 & 任意 mTLS**: `SIGHUP` による証明書・設定の無停止リロード対応
- **Microsoft Foundry マルチ形式・マルチエンドポイントルーティング**:
  - OpenAI v1 互換形式（`/v1/chat/completions`, `/v1/responses` → `<endpoint>/openai/v1/...`）
  - 従来 Azure OpenAI 形式（`<endpoint>/openai/deployments/{deployment}/...?api-version=...`）
  - モデルごとのエンドポイント／API 形式切替、`GET /v1/models` ローカル応答
- **SSE ストリーミング透過 & トークン数抽出**: バッファリングなしの即時フラッシュ、`/v1/chat/completions`（`stream_options.include_usage` 自動注入）および `/v1/responses` からの入出力トークン数抽出
- **個人 API キー (PAT) 認証 & レート／同時実行数制御**: `fpk_<key_id>_<secret>` 形式、SHA-256 定数時間比較、有効期限・即時失効、`golang.org/x/time/rate` による RPM 制限と同時実行数上限
- **2層分離監査ログ（改ざん検知・Fail-Closed 対応）**:
  - 層 1: `slog` JSON（Data Plane 正常・拒否・途中切断 + Control Plane 管理操作）
  - 層 2: 非同期／同期 gzip 圧縮本文スプール（`0700`/`0600`、`*.tmp` → `fsync` → `rename`、`.json.gz` の SHA-256 を層 1 へ記録）
  - 障害時モード: `graceful_fail_closed`（デフォルト）／`strict_fail_closed`／`fail_open`
- **Entra ID (OIDC) セルフサービス PAT 管理 Web UI**: `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2`（PKCE・nonce・CSRF・AES-256-GCM セッション保護・ローカル JSON アトミック永続化）
- **Azure Managed Identity (IMDS) 認証**: System/User-Assigned MI、`Transport.Proxy = nil` 強制、キャッシュ＋単一フライト更新＋期限前プロアクティブ更新

## ビルド・テスト・脆弱性検査

```bash
go build -o foundry-proxy ./cmd/foundry-proxy
CGO_ENABLED=1 go test -race -v ./...
govulncheck ./...
```

### 実 Microsoft Foundry 環境に対する E2E スモークテスト
`live` ビルドタグを付けることで、実環境の Microsoft Foundry エンドポイントに対して `/healthz`・`/readyz`・非ストリーミング／SSE `/v1/chat/completions`・SSE `/v1/responses`・トークン抽出・2層監査ログ突合を一括検証できます。

```bash
LIVE_FOUNDRY_ENDPOINT="https://<resource>.openai.azure.com" \
LIVE_FOUNDRY_DEPLOYMENT="<deployment-name>" \
LIVE_FOUNDRY_API_KEY="<api-key>" \
go test -tags=live -v -run TestLiveMicrosoftFoundryE2E ./internal/proxy
```

Foundry プロジェクトエンドポイント（`https://<resource>.services.ai.azure.com/api/projects/<project>`）や Managed Identity で検証する場合は、任意で `LIVE_FOUNDRY_AUTH_MODE=managed_identity`、`LIVE_FOUNDRY_MI_RESOURCE="https://ai.azure.com/"`、`LIVE_FOUNDRY_API_STYLE`、`LIVE_FOUNDRY_API_VERSION`、`LIVE_FOUNDRY_SKIP_RESPONSES=1` を指定できます。

## クイックスタート

### 1. 個人 API キーの生成
```bash
./foundry-proxy keygen --user alice --days 90
```

### 2. 設定ファイルの準備
`config.example.json` をコピーし、TLS 証明書・Foundry エンドポイント・モデルマッピング・スプール先・ユーザ設定を編集します。

### 3. 起動
```bash
export FOUNDRY_API_KEY="<your-foundry-api-key>"
./foundry-proxy serve --config config.json
```

### 4. 無停止リロード（設定・TLS 証明書）
```bash
kill -HUP <pid>
```

### 5. OpenCode v2 からの接続設定例（`opencode.json`）
OpenCode v2（`@opencode/cli`）からは `@ai-sdk/openai-compatible` プロバイダとして接続します（OpenCode 側には個人 PAT のみを渡し、Foundry マスターキーはプロキシ内部に隔離します）。

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "foundry-proxy/gpt-5",
  "provider": {
    "foundry-proxy": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Foundry LLM Proxy",
      "options": {
        "baseURL": "https://llm-proxy.internal.example.co.jp:8443/v1",
        "apiKey": "{env:PROXY_PAT}"
      },
      "models": {
        "gpt-5": {
          "name": "GPT-5 (Foundry Proxy)",
          "limit": { "context": 128000, "output": 16384 }
        }
      }
    }
  }
}
```

- 社内 CA や検証用 CA の証明書を利用する場合は `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE` に CA 証明書パスを指定してください。
- OpenCode の標準 `build` エージェントはツール定義スキーマを含め 1 リクエスト約 25〜30 KB（7,000〜10,000 トークン規模）と自動タイトル生成リクエストを並列送信するため、Foundry デプロイメント側の **TPM クォータ** を十分に確保してください（クォータ超過時はプロキシが上流 `429` と `Retry-After` を透過し監査記録します）。

## デプロイ資材
- `deploy/foundry-proxy.service`: `systemd` ハードニング済みユニットファイル
- `deploy/Dockerfile`: `distroless/static-debian12:nonroot` マルチステージ Dockerfile
