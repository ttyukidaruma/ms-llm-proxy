# Microsoft Foundry 専用 LLM プロキシ（InnerSource）設計・要件仕様書

本ドキュメントは、Linux サーバ上で動作する **Microsoft Foundry 専用軽量 LLM プロキシ** の設計・要件仕様書です。組織内利用（InnerSource）を主目的とし、**OWASP ASVS v5.0 Level 2** への準拠をセキュリティ目標として、全マイルストーン（Phase 1〜3）の実装・テストの一次仕様として使用します。

---

## 1. プロジェクト概要・コンセプト

Visual Studio Code からコーディングエージェントサーバ（**OpenCode**）経由で **Microsoft Foundry** の LLM を利用する開発環境において、API キー／トークンの秘匿、TLS 終端、利用者認証、レート・同時実行制御、および **OWASP ASVS v5.0 Level 2** を目標とした改ざん検知可能な証跡管理を実現する軽量プロキシを構築する。

### 設計原則
1. **Minimal & Audited Dependency（暗号・認証プロトコルの自前実装禁止）**
   - TLS・SHA-256・HMAC・CSPRNG・定数時間比較などの暗号プリミティブは **Go 標準ライブラリ `crypto/*`** を使用する。
   - **OIDC / OAuth2 / JWT / JWKS 検証などの暗号・認証プロトコルは自前実装を禁止**し、実績・監査実績のある信頼できる最小限の OSS ライブラリのみをホワイトリスト管理で採用する。
   - HTTP サーバ、リバースプロキシ、JSON 処理、gzip 圧縮、構造化ログ等の基盤部分は Go 標準ライブラリで実装し、サプライチェーンリスクと保守コストを極小化する。
2. **Single Binary & Self-Contained**
   - 外部 DB を不要とする単一バイナリ＋設定ファイル＋ローカル永続ストア構成とし、単一インスタンス（Active-Standby 含む）の Linux サーバ上で `systemd` サービスとして運用可能にする。
3. **Secret Isolation & Defense-in-Depth**
   - Microsoft Foundry の API キーおよび Azure Managed Identity トークンはプロキシ内部のみに保持し、OpenCode 側には一切露出させない。
   - OpenCode サーバとは別サーバ間通信を前提とし、プロキシ単体で **HTTPS (TLS 1.2/1.3)** 終端（および任意の **mTLS** クライアント証明書認証）を行う。
4. **Audit-First & 2-Tier Logging（完全性・Fail-Closed 対応）**
   - 検索用メタデータ／管理操作ログ（層 1）とプロンプト・レスポンス本文（層 2）を分離し、SIEM 課金・ログ破損を防ぎつつ原本証跡の完全性を担保する。
   - スプール異常時の挙動は設定で選択可能とし、デフォルトを **Graceful Fail-Closed**、厳格運用向けに **Strict Fail-Closed** を提供する。

---

## 2. システムアーキテクチャ

```text
[VS Code]
   │ (SSH / Remote / Web UI)
   ▼
[コーディングエージェントサーバ (OpenCode)]         [ブラウザ (開発者)]
   │ HTTPS (TLS 1.2/1.3 + 任意 mTLS)                    │ HTTPS (Entra ID OIDC ログイン)
   │ Authorization: Bearer fpk_<key_id>_<secret>        │ 個人 PAT の発行・一覧・失効
   ▼                                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                Foundry LLM Proxy (Go / Linux・単一 / Active-Standby)    │
│                                                                         │
│  1. TLS 終端 (SIGHUP 無停止証明書リロード / 任意 mTLS)                  │
│  2. 個人キー (PAT) 検証・ユーザ特定 (key_id 照合 + SHA-256 定数時間比較) │
│     └── ローカル PAT 永続ストア (JSON アトミック保存 / 静的設定と統合)  │
│  3. ユーザ別レート制限 (RPM) / 同時実行数制限 / モデル認可               │
│  4. モデル別ルーティング (OpenAI v1 互換 & 従来 Azure OpenAI 形式)      │
│  5. ヘッダ差し替え (Foundry API キー または Managed Identity トークン)   │
│  6. SSE ストリーミング透過 & トークン数抽出 (Chat Completions/Responses) │
│  7. 2層監査ログ出力 (デフォルト: Graceful Fail-Closed)                  │
│     ├── 層 1: メタデータ & Control Plane (slog JSON) ─▶ Fluent Bit ─▶ SIEM
│     └── 層 2: 本文 (非同期 gzip + fsync + rename)    ─▶ スプール ─▶ WORM
└─────────────────────────────────────────────────────────────────────────┘
   │ HTTPS (Private Endpoint / 任意で企業プロキシ・社内 CA 対応)
   ▼
[Microsoft Foundry (複数エンドポイント / モデル別ルーティング対応)]
   ▲
   │ Managed Identity トークン取得 (IMDS 169.254.169.254 / Proxy: nil 強制)
```

---

## 3. 技術スタック・制約・許可ライブラリ方針

- **言語**: Go（最新の安定版）
- **対象 OS**: Linux (amd64 / arm64)
- **設定ファイル形式**: JSON（`encoding/json`）＋ 環境変数（`os.Getenv`）
- **ログ出力**: `log/slog`（JSON 形式・標準出力）
- **圧縮**: `compress/gzip`
- **暗号・認証ライブラリ方針（ホワイトリスト管理）**:
  - 暗号プリミティブは Go 標準ライブラリ（`crypto/tls`, `crypto/sha256`, `crypto/hmac`, `crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/subtle`）のみを使用する。
  - 以下の外部モジュールのみホワイトリストとして採用を許可し、**暗号・OIDC・JWT/JWKS の自前実装を行わない**：
    - `github.com/coreos/go-oidc/v3`（OIDC Discovery・JWKS 自動更新・ID Token 署名／クレーム検証）
    - `golang.org/x/oauth2`（OAuth2 Authorization Code + PKCE フロー・トークン交換）
    - `golang.org/x/time`（`golang.org/x/time/rate` によるトークンバケットレート制限）
  - 上記ホワイトリスト外の外部モジュール追加は事前レビュー・承認を必須とし、`go.sum` 検証および `govulncheck ./...` で既知脆弱性がないことを確認する。
- **禁止事項**:
  - 独自暗号アルゴリズム、独自 JWT/JWS 署名検証、独自 OIDC プロトコル実装を行わないこと。
  - Foundry マスター API キー、Managed Identity アクセストークン、ユーザ PAT 平文、`Authorization` / `Cookie` / `api-key` ヘッダを、ログ・エラーメッセージ・レスポンスヘッダ・層 2 ペイロードファイルに絶対に出力しないこと。

---

## 4. 機能要件（全実装対象・実装マイルストーン）

すべてのマイルストーンを実装対象とし、以下の順序で段階的に構築・検証する。

### Milestone 1: コアプロキシ・TLS・認証・モデルルーティング・レート制限・2層監査ログ
1. **HTTPS (TLS) 終端 & ネットワーク制御**
   - プロキシ単体で HTTPS (TLS) を終端する（`tls.cert_file`, `tls.key_file`）。
   - 最小 TLS バージョンはデフォルト `1.3`（互換性が必要な場合のみ設定で `1.2` を許可。TLS 1.2 時は AEAD 暗号スイートのみに制限）。
   - 任意で mTLS（`tls.client_ca_file`）を有効化し、OpenCode サーバのクライアント証明書を検証可能にする。
   - `tls.Config.GetCertificate` により、`SIGHUP` 時のサーバ証明書無停止リロードに対応する。
   - **SSE 向けタイムアウト設計**:
     - `http.Server.WriteTimeout` は `0` とし、長時間の SSE ストリーミングが途中切断されないようにする。
     - `ReadHeaderTimeout`（Slowloris 対策）、`IdleTimeout`、上流への `ResponseHeaderTimeout`（TTFB 上限）、およびストリームのアイドルタイムアウトで安全に制御する。
   - 上流（Foundry）接続向けに、社内ルート CA（`root_ca_file`）および任意のプロキシ設定（`proxy_url` / 環境変数透過）をサポートする。

2. **リバースプロキシ & Microsoft Foundry マルチ形式モデルルーティング**
   - `net/http/httputil.ReverseProxy` によりリクエストを Microsoft Foundry へ転送する。
   - **2 つの Foundry API 形式を標準サポート**:
     - `openai_v1`: OpenAI v1 互換形式（`/v1/chat/completions` → `<endpoint>/openai/v1/chat/completions`、`/v1/responses` → `<endpoint>/openai/v1/responses`）。`*.openai.azure.com`・`*.services.ai.azure.com`・プロジェクトエンドポイント（`*.services.ai.azure.com/api/projects/<project>`）のいずれにも対応。リクエスト JSON の `model` フィールドをデプロイメント名へ書き換える。デフォルトは Implicit Versioning（`api-version` 省略）とし、モデルマッピングに `api_version`（例: `"preview"`）が明示指定された場合のみクエリ付与する。
     - `azure_openai_legacy`: 従来の Azure OpenAI 形式（`/v1/chat/completions` → `<endpoint>/openai/deployments/{deployment}/chat/completions?api-version={api_version}`。なお `/v1/responses` は `/openai/responses?api-version={api_version}` へ転送し JSON の `model` を書き換える）。
   - **モデル別エンドポイント切替**: モデルマッピング単位で `deployment` に加え、`endpoint`、`api_style`、`api_version`、`managed_identity_resource`（例: Foundry プロジェクトエンドポイント向け `https://ai.azure.com/`）を個別指定可能（省略時は `foundry` のデフォルト値を使用）。これによりリージョン分散や複数 Foundry リソースの透過的な使い分けを実現する。
   - **`GET /v1/models` ローカル応答**: 認証済みユーザの `allowed_models` に基づき OpenAI 互換形式のモデル一覧を返却する。
   - リクエストの `Authorization` ヘッダを完全削除し、Foundry 用認証ヘッダ（`api-key` または `Authorization: Bearer <MI token>`）へ差し替える。JSON 書き換え時は `Content-Length` を正確に再設定する。
   - リクエストサイズ上限を `http.MaxBytesReader` で強制する（デフォルト: `10MB`）。

3. **SSE ストリーミング透過・トークン数抽出・OOM 対策**
   - `ReverseProxy.FlushInterval = -1` を設定し、チャンクをバッファリングせず即座にクライアントへフラッシュする。
   - **`stream_options` のエンドポイント別制御**:
     - `/v1/chat/completions` で `stream: true` かつ `stream_options` 未指定の場合のみ `stream_options: {"include_usage": true}` を自動注入する。
     - `/v1/responses` には `stream_options` を注入しない（400 エラー防止）。
   - トークン数抽出:
     - `/v1/chat/completions`: 非ストリーミング応答の `usage` または SSE 最終チャンクの `usage` から抽出。
     - `/v1/responses`: 非ストリーミング応答の `usage` または SSE の `response.completed` イベント内 `usage` から抽出。
   - **メモリ保護・途中切断対応**:
     - 層 2 保存用のレスポンスキャプチャに最大サイズ上限（`max_response_capture_bytes`、デフォルト: `20MB`）を設け、超過時は以降のキャプチャを打ち切り `response_truncated: true` を記録する（クライアントへの転送自体は継続）。
     - クライアント途中切断（context canceled）時も取得済みチャンクを層 2 に保存し、層 1 に `aborted: true` を記録する。

4. **認証（プレフィックス付き個人 API キー / PAT）**
   - キー形式: `fpk_<key_id>_<secret>`（`key_id` は識別用の安全な英数字、`secret` は `crypto/rand` で生成した 256-bit ランダム値の Base64URL エンコード）。
   - `Authorization: Bearer <token>` から `key_id` と `secret` をパースし、保存済みの SHA-256 ハッシュ値と `crypto/subtle.ConstantTimeCompare` で照合する。
   - 1 ユーザがローテーション期間中に複数キーを保持できる構造とし、各キーに `expires_at`（有効期限）および `revoked`（即時失効フラグ）を持たせる。ユーザ単位で `allowed_models`、`rpm_limit`、`max_concurrent_requests` を紐付ける。
   - 無効・失効・期限切れキーは `401 Unauthorized`、未許可モデルは `403 Forbidden` を返し、いずれも層 1 監査ログへ記録する。

5. **レート制限 & 同時実行数制限**
   - `golang.org/x/time/rate` によるユーザ別トークンバケットで RPM 制限を行う。
   - ユーザ別の同時実行リクエスト数上限（`max_concurrent_requests`）を設け、長時間 SSE ストリームによるリソース枯渇・コスト暴走を防ぐ。超過時はいずれも `429 Too Many Requests` を返し、層 1 監査ログへ記録する。

6. **2層分離監査ログ**（詳細はセクション 5 を参照）

7. **ヘルスチェック & CLI サブコマンド**
   - `GET /healthz`: プロセスの生存確認（Liveness）。
   - `GET /readyz`: 監査スプール書き込み可否・ディスク空き容量・Foundry 認証状態を反映（異常時は `503`）。
   - `foundry-proxy serve --config config.json`: プロキシサーバ起動。
   - `foundry-proxy keygen --user <user_id> --days <有効日数>`: `fpk_<key_id>_<secret>` 生成と SHA-256 ハッシュ・設定用 JSON スニペット出力。

### Milestone 2: 無停止運用・デプロイ資材
- `SIGHUP` による設定ファイル・静的キーリスト・TLS 証明書の無停止リロード。新設定のバリデーションに失敗した場合は旧設定を維持し、成否を Control Plane 監査ログとして層 1 に記録する。
- `systemd` ユニットファイル（`LoadCredential` 対応、専用非特権ユーザ、`ProtectSystem=strict`、`ReadWritePaths` 最小化）および `Dockerfile`（`distroless` ベース）の提供。

### Milestone 3: Entra ID (OIDC) 連携・セルフサービス PAT 管理 & Managed Identity 完全キーレス化
1. **Entra ID (OIDC) セルフサービス Web UI & ローカル PAT 永続ストア**
   - `github.com/coreos/go-oidc/v3` と `golang.org/x/oauth2` を用い、Entra ID への Authorization Code + PKCE ログイン（`state`・`nonce`・ID Token 署名／`iss`／`aud`／`exp` 検証）を実装する。
   - セッション Cookie は Go 標準ライブラリ（`crypto/aes` + `cipher.NewGCM` または `crypto/hmac`）で認証付き暗号化／署名し、`HttpOnly; Secure; SameSite=Lax` と CSRF 保護を強制する。
   - ログイン済みユーザが自身の短期有効期限付き PAT（設定された `pat_max_ttl_days` 上限内）を発行（発行直後の 1 回のみ平文表示）・一覧確認（`key_id`, `created_at`, `expires_at`, `revoked` のみ）・即時失効できる軽量 Web UI を提供する。
   - **ローカル PAT 永続ストア**: 単一インスタンス（Active-Standby 含む）構成を前提とし、ローカル JSON ファイルへアトミック保存（`*.tmp` → `fsync` → `os.Rename`、パーミッション `0600`、プロセス内 `sync.RWMutex` 排他制御）する。静的設定ファイルの `users` と統合評価する。
   - PAT の発行・失効イベントはすべて Control Plane 監査ログとして層 1 に記録する。
2. **Azure Managed Identity (IMDS) 認証**
   - Foundry 接続認証として、静的 API キーに加えて Azure IMDS（`http://169.254.169.254/metadata/identity/oauth2/token`、`Metadata: true`、`api-version=2018-02-01`、`resource=https://cognitiveservices.azure.com/` またはプロジェクトエンドポイント向け `https://ai.azure.com/`）からのトークン取得・リソース別メモリキャッシュ・期限前プロアクティブ更新に対応する。
   - System-Assigned および User-Assigned（`managed_identity_client_id` 指定）の両方をサポートする。
   - **IMDS 専用 `http.Client` は `Transport.Proxy = nil` を明示設定**し、企業プロキシ環境変数（`HTTP_PROXY` 等）を経由しないことを保証する。
   - トークン更新時の同時スパイクを防ぐ排他制御（single-flight）と指数バックオフリトライを実装する。

---

## 5. 2層分離監査ログ設計（OWASP ASVS v5.0 V16 対応）

OpenCode 等のコーディングエージェントは 1 リクエストあたり 100KB〜数百KB のプロンプトを送信するため、ログ基盤の破損や SIEM 課金爆発を防ぎつつ証跡の完全性と改ざん検知を担保するため、以下の 2 層構造を採用する。

### 層 1: 監査メタデータ & Control Plane 監査ログ（`slog` JSON / 標準出力）
Fluent Bit 等で SIEM へ転送するための軽量ログ（1 件あたり約 1KB）。

#### 1) Data Plane 監査ログ（正常・エラー・401/403/429/503 拒否・途中切断を網羅）
```json
{
  "time": "2026-12-19T17:00:00.123Z",
  "level": "INFO",
  "msg": "llm_request",
  "event_type": "llm_request",
  "request_id": "req_01JFX9K2M4N6P8Q0R2S4T6V8W0",
  "user_id": "alice",
  "key_id": "k_9f2a1c4e",
  "remote_addr": "10.0.1.25:51432",
  "endpoint_path": "/v1/chat/completions",
  "model_requested": "gpt-5",
  "model_deployment": "foundry-gpt5-prod",
  "api_style": "openai_v1",
  "status_code": 200,
  "outcome": "ok",
  "latency_ms": 1420,
  "prompt_tokens": 24500,
  "completion_tokens": 850,
  "request_bytes": 112400,
  "response_bytes": 4200,
  "aborted": false,
  "response_truncated": false,
  "audit_status": "persisted",
  "payload_file": "2026/12/19/req_01JFX9K2M4N6P8Q0R2S4T6V8W0.json.gz",
  "payload_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```
- `request_id` はプロキシ側で生成する時系列ソート可能な ULID 互換 ID（タイムスタンプ＋`crypto/rand`）とし、パストラバーサルを構造的に防止する。

#### 2) Control Plane 監査ログ（特権操作・設定変更・PAT ライフサイクル）
サーバ起動・停止、`SIGHUP` 設定／証明書リロード成否、PAT 発行・失効、監査スプールヘルス状態遷移（`healthy` ⇄ `unhealthy`）を以下の形式で記録する。

```json
{
  "time": "2026-12-19T17:05:00.000Z",
  "level": "INFO",
  "msg": "control_event",
  "event_type": "control_event",
  "action": "pat_issued",
  "actor": "alice",
  "target_key_id": "k_3b8e7d1a",
  "result": "success",
  "detail": "ttl_days=30"
}
```

### 層 2: プロンプト／レスポンス本文（非同期 gzip 圧縮ファイル）
- **記録内容**: `request_id`, `timestamp`, `user_id`, `key_id`, `endpoint_path`, `model_requested`, `model_deployment`, `request_headers`（`Authorization` / `Cookie` / `api-key` 等の機密ヘッダを完全除外済み）, `request_body`, `response_status`, `response_body`（SSE チャンク結合結果）, `aborted`, `response_truncated`。
- **書き込み・ハッシュ突合フロー（完全性・原子性）**:
  1. 非同期ワーカー（有界チャネル + goroutine プール）が JSON を `compress/gzip` 圧縮しながら `*.tmp` ファイルへ書き出し、同時に書き込みバイト列の SHA-256 を算出する。
  2. `fsync` 実行後、`os.Rename` で最終パス（`<spool_dir>/YYYY/MM/DD/<request_id>.json.gz`）へアトミックに確定する。
  3. **`payload_sha256` はディスク上に確定した `.json.gz` ファイルそのものの SHA-256** とし、書き込み確定後にワーカーから層 1 の `slog` JSON を出力する（これにより、WORM ストレージ転送後も `sha256sum` による改ざん検証が可能かつ層 1 と層 2 の整合性が保証される）。
- **スプール保護**:
  - スプールディレクトリは `0700`、各ペイロードファイルは `0600` で作成する。
  - 監査要件（完全性）のため会話履歴の差分省略は行わず、圧縮して丸ごと保存する。WORM ストレージへの転送および転送確認後のローカルファイルローテーションは外部バッチ／転送エージェントと連携する。

### スプール異常時（ディスクフル・キュー溢れ・I/O 障害）の挙動ポリシー（`failure_mode`）
設定値 `audit.failure_mode` で以下 3 モードを選択可能とする。

1. **`graceful_fail_closed`（デフォルト）**
   - キューが満杯の場合、最大 `queue_wait_timeout_sec`（デフォルト: 5 秒）待機し、空きが出なければ上流へ転送せず `503 Service Unavailable` で遮断する。
   - ディスク空き容量が `min_free_bytes` を下回った場合、またはワーカーの書き込みエラーが `max_consecutive_errors` 回連続した場合、監査ヘルス状態を `unhealthy` へ遷移させ、Control Plane 監査ログ（`ERROR`）を発報し `/readyz` を `503` とする。
   - `unhealthy` 状態の間は新規の LLM リクエストを転送前に `503` で遮断する。進行中のリクエストは完了を試み、層 2 保存に失敗した場合は `audit_status: "write_failed"` として層 1 に `ERROR` ログを出力する。
2. **`strict_fail_closed`**
   - 証跡欠損を一切許容しない厳格モード。
   - リクエスト受付時にディスク空き容量・スプール状態を検査し異常時は待機せず即 `503` で遮断する。キュー満杯時も待機せず即 `503` とする。
   - ペイロードの書き込み完了（`fsync` + `os.Rename`）をリクエスト完了と同期して保証し、保存失敗時は `ERROR` 監査ログを発報して異常状態へ即時遷移する。
3. **`fail_open`**
   - 開発継続を優先するモード。キュー溢れや書き込み失敗時もプロキシ転送を継続し、`audit_status: "dropped"` / `"write_failed"` と警告ログを層 1 へ出力する。

---

## 6. 設定ファイルスキーマ（`config.example.json`）

```json
{
  "server": {
    "listen_addr": "0.0.0.0:8443",
    "tls": {
      "enabled": true,
      "cert_file": "/etc/foundry-proxy/tls/server.crt",
      "key_file": "/etc/foundry-proxy/tls/server.key",
      "min_version": "1.3",
      "client_ca_file": ""
    },
    "max_request_bytes": 10485760,
    "max_response_capture_bytes": 20971520,
    "read_header_timeout_sec": 10,
    "idle_timeout_sec": 120,
    "upstream_response_header_timeout_sec": 60,
    "stream_idle_timeout_sec": 120
  },
  "foundry": {
    "default_endpoint": "https://example-resource.openai.azure.com",
    "default_api_style": "openai_v1",
    "default_api_version": "2025-01-01-preview",
    "auth": {
      "mode": "api_key",
      "api_key_env": "FOUNDRY_API_KEY",
      "managed_identity_client_id": "",
      "managed_identity_resource": "https://cognitiveservices.azure.com/"
    },
    "root_ca_file": "",
    "proxy_url": "",
    "model_mappings": {
      "gpt-5": {
        "deployment": "foundry-gpt5-prod",
        "api_style": "openai_v1"
      },
      "gpt-4o": {
        "deployment": "foundry-gpt4o-japaneast",
        "endpoint": "https://japaneast-resource.openai.azure.com",
        "api_style": "azure_openai_legacy",
        "api_version": "2025-01-01-preview"
      }
    }
  },
  "audit": {
    "enable_payload_capture": true,
    "payload_spool_dir": "/var/spool/foundry-proxy/payloads",
    "async_queue_size": 256,
    "worker_count": 4,
    "failure_mode": "graceful_fail_closed",
    "queue_wait_timeout_sec": 5,
    "min_free_bytes": 1073741824,
    "max_consecutive_errors": 3
  },
  "oidc": {
    "enabled": false,
    "issuer_url": "https://login.microsoftonline.com/<tenant-id>/v2.0",
    "client_id": "<entra-app-client-id>",
    "client_secret_env": "ENTRA_CLIENT_SECRET",
    "redirect_url": "https://llm-proxy.internal.example.co.jp:8443/auth/callback",
    "session_key_env": "PROXY_SESSION_KEY",
    "pat_store_path": "/var/lib/foundry-proxy/pats.json",
    "pat_max_ttl_days": 90,
    "default_rpm_limit": 60,
    "default_max_concurrent_requests": 4,
    "default_allowed_models": ["gpt-5", "gpt-4o"]
  },
  "users": [
    {
      "user_id": "alice",
      "rpm_limit": 60,
      "max_concurrent_requests": 4,
      "allowed_models": ["gpt-5", "gpt-4o"],
      "keys": [
        {
          "key_id": "k_9f2a1c4e",
          "api_key_sha256": "<64-char-hex-sha256-of-secret>",
          "expires_at": "2027-03-31T23:59:59Z",
          "revoked": false
        }
      ]
    }
  ]
}
```

---

## 7. 想定ディレクトリ構成

```text
ms-llm-proxy/
├── cmd/
│   └── foundry-proxy/
│       └── main.go              # エントリポイント・サブコマンド (serve / keygen)・SIGHUP/SIGTERM ハンドリング
├── internal/
│   ├── audit/                   # 層1 slog 出力・層2 非同期/同期 gzip 保存・Fail-Closed ヘルス管理
│   ├── auth/                    # 個人 API キー (fpk_*) 検証・ハッシュ定数時間比較・統合ルックアップ
│   ├── config/                  # JSON 設定読み込み・バリデーション・無停止リロード管理
│   ├── foundry/                 # Foundry 認証プロバイダ (静的 API キー / IMDS Managed Identity)
│   ├── oidcui/                  # Entra ID (go-oidc + oauth2) ログイン・セッション管理・PAT 発行/失効 Web UI
│   ├── patstore/                # ローカル PAT 永続ストア (JSON アトミック保存・排他制御)
│   ├── proxy/                   # ReverseProxy・OpenAI v1/Legacy ルーティング・SSE 透過・トークン抽出
│   ├── ratelimit/               # ユーザ別 RPM (x/time/rate) & 同時実行数リミッタ
│   └── tlsutil/                 # TLS/mTLS 設定・SIGHUP 無停止証明書リロード
├── deploy/
│   ├── foundry-proxy.service    # systemd ユニットファイル (LoadCredential・ハードニング済み)
│   └── Dockerfile               # distroless ベースマルチステージビルド
├── config.example.json
├── go.mod                       # 許可ホワイトリストの最小依存のみ
├── go.sum
└── README.md
```

---

## 8. 実装ガイドライン・完了条件

### 実装時の注意点
- **テスト容易性**: `httptest.NewServer` / `httptest.NewTLSServer` を用い、モック Foundry サーバ（OpenAI v1 / Legacy Azure OpenAI / SSE）・モック IMDS サーバ・モック OIDC プロバイダを立てて、ユニットテストおよび結合テストを網羅的に実装すること。
- **グレースフルシャットダウン**: `SIGINT` / `SIGTERM` 受信時、HTTP サーバを安全に停止（進行中ストリームの猶予終了）し、非同期監査ワーカーのキューに残っているペイロードをすべてディスクへフラッシュ＆層 1 ログ出力してから終了すること。
- **セキュリティ**:
  - キー照合は必ず `crypto/subtle.ConstantTimeCompare` を使用する。
  - `request_id` はプロキシ側で安全に生成し、外部入力をファイルパスへ絶対に使用しない。
  - IMDS クライアントは `Transport.Proxy = nil` を必ず設定する。
  - 暗号・OIDC・JWT 検証は Go 標準ライブラリ `crypto/*` とホワイトリスト OSS（`go-oidc/v3`, `golang.org/x/oauth2`）に委譲し、自前実装しない。

### 完了条件（Acceptance Criteria）
- [ ] `go.mod` の外部依存が許可ホワイトリスト（`github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `golang.org/x/time` およびそれらの間接依存）のみであり、`govulncheck ./...` で既知脆弱性が検出されないこと。
- [ ] Proxy 単体で HTTPS (TLS 1.2/1.3) 終端・任意 mTLS・`SIGHUP` 無停止証明書／設定リロードが動作すること。
- [ ] `foundry-proxy keygen` で `fpk_<key_id>_<secret>` 形式のキーと SHA-256 ハッシュを生成できること。
- [ ] 無効・失効・期限切れキーで `401`、未許可モデルで `403`、RPM／同時実行数超過で `429` が返り、すべて層 1 監査ログへ記録されること。
- [ ] OpenAI v1 互換形式（`/v1/chat/completions`, `/v1/responses`）、従来 Azure OpenAI 形式、モデル別エンドポイント切替、および `GET /v1/models` が正しく動作すること。
- [ ] SSE ストリーミングレスポンスがバッファリングされず即座にクライアントへ届き、Chat Completions / Responses 双方から入出力トークン数が抽出されること。
- [ ] 層 1 メタデータと層 2 `.json.gz` ペイロードが `payload_sha256`（`.json.gz` 実ファイルハッシュ）で一致し、機密ヘッダが層 2 に含まれないこと。
- [ ] `graceful_fail_closed`（デフォルト）および `strict_fail_closed` がスプール異常・キュー満杯時に期待通り `503` 遮断および `/readyz` 異常応答を行うこと。
- [ ] Entra ID (OIDC) ログインによる個人 PAT の発行・ローカル JSON 永続化・失効・Control Plane 監査ログ記録が動作すること。
- [ ] Azure Managed Identity (IMDS) によるトークン取得・キャッシュ・自動更新・`Proxy: nil` がテストで検証されていること。
- [ ] `go test -race ./...` がすべてパスすること。
