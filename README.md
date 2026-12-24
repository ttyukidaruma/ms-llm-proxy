# Microsoft Foundry LLM Proxy

**OWASP ASVS v5.0 Level 2** 準拠を目標に設計した、Microsoft Foundry 専用軽量 LLM プロキシです。

- 設計・要件仕様: [docs/microsoft_foundry_llm_proxy.md](docs/microsoft_foundry_llm_proxy.md)
- OWASP ASVS v5.0（Level 2 / Level 3）ギャップ分析・対応表: [docs/asvs_v5_gap_analysis.md](docs/asvs_v5_gap_analysis.md)

## 主な機能
- **HTTPS (TLS 1.2/1.3) 単体終端 & 任意 mTLS**: `SIGHUP` による証明書・設定の無停止リロード対応、`foundry-proxy validate` による事前設定検証
- **Microsoft Foundry マルチ形式・マルチデプロイメント ルーティング & フェイルオーバー**:
  - OpenAI v1 互換形式（`/v1/chat/completions`, `/v1/responses`, `/v1/embeddings` → `<endpoint>/openai/v1/...`）および従来 Azure OpenAI 形式（`<endpoint>/openai/deployments/{deployment}/...?api-version=...`）
  - 複数リージョン／デプロイメントのロードバランシング（`priority` / `round_robin` / `weighted` / `least_busy`）、自動リトライ（指数バックオフ・`Retry-After` 対応）、障害デプロイメントの自動クールダウン、ユーザ認可（`allowed_models`）を厳守したモデルフォールバック（`fallback_models`）
  - モデルエイリアス（`aliases`）、`GET /v1/models`・`GET /v1/models/{model}` ローカル応答、リクエストパラメータ統制（`drop_params` / `default_params` / `max_tokens_cap`）
- **SSE ストリーミング透過 & トークン数抽出**: バッファリングなしの即時フラッシュ、`/v1/chat/completions`（`stream_options.include_usage=true` 強制注入による課金・TPM バイパス防止）および `/v1/responses` からの入出力・キャッシュトークン数抽出
- **個人 API キー (PAT) 認証 & RPM / TPM / 同時実行数 / 利用限度額制御**:
  - `fpk_<key_id>_<secret>` 形式、SHA-256 定数時間比較、有効期限・即時失効、標準 `X-RateLimit-*` / `Retry-After` ヘッダ出力
  - `golang.org/x/time/rate` による RPM 制限・トークンバケットによる TPM 制限・同時実行数上限
  - モデル別単価（入力・キャッシュ入力・出力 / 1M トークン）に基づくユーザ別月次／日次利用限度額（USD、超過時は `429 insufficient_quota`）、モデル別内訳、セルフサービス利用状況 API（`GET /v1/me/usage`）
- **プリコール機微情報・PII ガードレール (DLP)**: Go RE2 線形時間正規表現（ReDoS 耐性）＋ Luhn チェックにより、秘密鍵・プロキシ PAT (`fpk_*`)・AWS/GitHub/Azure/OpenAI キー・メールアドレス・クレジットカード番号・カスタム正規表現を検出（`block` / `redact` / `audit_only`、層 2 スプールへのマスク保存対応、一致した秘密値自体はログ非出力）
- **2層分離監査ログ（改ざん検知・Fail-Closed 対応） & Prometheus メトリクス**:
  - 層 1: `slog` JSON（Data Plane 正常・拒否・途中切断・リトライ／フォールバック・ガードレール判定・推定コスト／月次累計 + Control Plane 管理操作・デプロイメントクールダウン遷移）
  - 層 2: 非同期／同期 gzip 圧縮本文スプール（`0700`/`0600`、`*.tmp` → `fsync` → `rename`、`.json.gz` の SHA-256 を層 1 へ記録）
  - 障害時モード: `graceful_fail_closed`（デフォルト）／`strict_fail_closed`／`fail_open`
  - 任意 Prometheus `/metrics`（外部依存なし・PII ラベル除外・非ループバック／メインポート公開時は Bearer 認証強制＋IP ブルートフォース対策）
- **Entra ID (OIDC) セルフサービス PAT 管理 Web UI**: `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2`（PKCE・nonce・CSRF・AES-256-GCM セッション保護・最小権限モデルスコープ指定・失効／期限切れ表示・当月／当日利用額およびモデル別内訳表示）
- **Azure Managed Identity (IMDS) 認証**: System/User-Assigned MI、`Transport.Proxy = nil` 強制、キャッシュ＋単一フライト更新＋期限前プロアクティブ更新

## ビルド・テスト・脆弱性検査

```bash
go build -o foundry-proxy ./cmd/foundry-proxy
CGO_ENABLED=1 go test -race -v ./...
govulncheck ./...
```

### GitHub Actions 自動検証
- **CI (`.github/workflows/ci.yml`)**: `main` 向け Pull Request・`main` への push・手動実行時に、`go mod verify` / `go mod tidy -diff`、`gofmt`、`go vet`、`golangci-lint`（`.golangci.yml`）、`go test -race`、ビルドおよび `live` タグのコンパイル検証を自動実行します。
- **Security Scan (`.github/workflows/security.yml`)**: 毎日 06:00 JST（UTC 21:00）の定期実行、依存ファイル変更 PR、および手動実行時に `govulncheck ./...` と `gosec` 静的セキュリティスキャンを実行します。
- **CodeRabbit Auto Review (`.github/workflows/coderabbit-auto-review.yml`)**: 30 分ごとにオープンな PR を確認し、CodeRabbit 無料 OSS プランの上限（1 回/時間）に合わせて直近 61 分以内のレビュー実行・進行中ジョブがない場合のみ、未レビューまたはレート制限でスキップされた最古の PR 1 件へ `@coderabbitai review` を自動投稿します（手動実行時は `pr_number` / `dry_run` / `force` 指定可）。利用するには対象リポジトリ限定の Fine-grained PAT（`Pull requests: Read and write`、`Metadata: Read-only` は自動付与）を Actions Secret `CODERABBIT_TRIGGER_TOKEN` に登録してください（CheckRun の参照には `GITHUB_TOKEN` の `checks: read` を使用します）。
- **Dependabot (`.github/dependabot.yml`)**: Go モジュール・GitHub Actions・Dockerfile の依存アップデートを週次で確認します。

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

### 2. 設定ファイルの準備・事前検証
`config.example.json` をコピーし、TLS 証明書・Foundry エンドポイント・モデルマッピング・スプール先・ユーザ設定を編集し、`validate` サブコマンドで検証します。
```bash
./foundry-proxy validate --config config.json
```

### 3. 起動
```bash
export FOUNDRY_API_KEY="<your-foundry-api-key>"
# config.example.json のセカンダリターゲット (gpt5-secondary) の api_key_env をそのまま利用する場合
export FOUNDRY_EASTUS2_API_KEY="<your-eastus2-foundry-api-key>"
./foundry-proxy serve --config config.json
```
※ すべてのターゲットで単一の Foundry API キーを共有する場合は、`config.json` 内の個別ターゲットの `api_key_env` を削除してください（起動時に `foundry.auth.api_key_env` およびアクティブなルートが参照するすべてのシークレットがプリロードされます）。

### 4. 無停止リロード（設定・TLS 証明書・動的シークレット）
```bash
kill -HUP <pid>
```
- `SIGHUP` 受信時、新しい設定ファイルが参照するすべての Foundry API キーを事前に検証・読み込みしたうえで設定と鍵を切り替え、失敗時は直前の正常な設定および鍵を維持します。
- **注意（systemd でのキーローテーション）**: `SIGHUP` による無停止 API キーローテーションが反映されるのは、`CREDENTIALS_DIRECTORY` 配下のファイルなど実行中プロセスから更新後の値を再読込できるシークレット供給方式を使用している場合です。標準の `deploy/foundry-proxy.service` における `EnvironmentFile` や起動時スナップショット型の `LoadCredential` を更新した場合は、`systemctl reload`（`SIGHUP`）ではプロセス環境や起動時のクレデンシャルコピーは更新されないため、`systemctl restart foundry-proxy`（またはローリング再起動）を実施し、対象ターゲットへの疎通確認後に旧キーを失効させてください。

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

## デプロイ資材・運用ツール
- `deploy/foundry-proxy.service`: `systemd` ハードニング済みユニットファイル
- `deploy/Dockerfile`: `distroless/static-debian12:nonroot` マルチステージ Dockerfile
- `scripts/agy_watcher.py` / `deploy/agy-watcher.service`: GitHub Issue / PR 上での許可ユーザによる `/agy` スラッシュコマンドや `agy` ラベル付与を監視し、ローカルの Antigravity CLI (`agy`) を自律起動する常駐ウォッチャー（詳細: [docs/agy_watcher.md](docs/agy_watcher.md)）

## ライセンス
本プロジェクトは [MIT License](LICENSE) のもとで公開されています。
