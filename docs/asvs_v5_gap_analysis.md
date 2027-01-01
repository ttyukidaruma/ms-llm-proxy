# OWASP ASVS v5.0（Level 2 / Level 3）ギャップ分析・対応表

本ドキュメントは、`ms-llm-proxy`（Microsoft Foundry LLM Proxy）における **OWASP ASVS（Application Security Verification Standard）v5.0.0** の **Level 2（目標準拠レベル）** および **Level 3（参考・高保証レベル）** に対するギャップ分析と、実装・運用へのマッピング表です。

---

## 1. 評価方針とスコープ

- **基準バージョン**: OWASP ASVS v5.0.0（全 17 章: V1〜V17）
- **目標レベル**: **Level 2（Standard）** — 機密情報や企業データを扱う業務アプリケーション・API 向けの標準レベル（L1 + L2 の累積要件）
- **参考比較レベル**: **Level 3（Advanced）** — 金融コア基盤・重要インフラ等向けの最高保証レベル（L1 + L2 + L3 の累積要件）
- **責任境界**:
  - **App（本プロキシ実装）**: Go バイナリおよび同梱デプロイ資材で担保する領域
  - **Ops/Infra（運用・周辺インフラ）**: SIEM / WORM ストレージ、Entra ID テナント設定（MFA・条件付きアクセス）、OS・ネットワーク・KMS/HSM、CI/CD 運用等で担保する領域

### ステータス凡例
| ステータス | 意味 |
|---|---|
| **充足** | 本プロキシの既存実装およびテストで要件を満たしている |
| **充足（改修済み）** | 本ギャップ分析で抽出した L2 ギャップを実装・テスト追加により解消済み |
| **L3ギャップ（将来課題）** | Level 3 達成のために追加実装またはインフラ統合が必要 |
| **運用依存** | アプリ側サポートに加え、インフラ・運用規程側での担保が必要 |
| **対象外 (N/A)** | 本プロキシに該当機能が存在しない（例: SQL DB、ファイルアップロード、WebRTC 等） |

---

## 2. サマリ（章別 L2 / L3 評価概要）

| 章 | 名称 | 適用対象 | L2 ステータス | L3 ステータス | 主な根拠／L3 ギャップ概要 |
|---|---|---|---|---|---|
| **V1** | Encoding and Sanitization | 一部適用 | **充足** | **充足** | `html/template` 自動エスケープ、`encoding/json`、`slog` JSON。SQL/OSコマンド実行なし |
| **V2** | Validation and Business Logic | 適用 | **充足（改修済み）** | **一部 L3 充足** | PAT ラベル制御文字拒否、設定ファイル・API の厳格単一 JSON デコード、`/v1/models*`・`/v1/me/usage` 含む RPM/TPM/同時実行制限、月次・日次 USD 利用限度額、`max_tokens_cap`、および `stream_options.include_usage=true` 強制（課金バイパス防止）を実装済み |
| **V3** | Web Frontend Security | 適用（OIDC UI） | **充足（改修済み）** | **充足（改修済み）** | HSTS、`nosniff`、`Referrer-Policy`、`X-Frame-Options`、CSP リクエスト毎 nonce 化（`'unsafe-inline'` 排除）、`__Host-` Cookie、`Origin`/`Sec-Fetch-Site` 検証を実装済み |
| **V4** | API and Web Service | 適用 | **充足（改修済み）** | L3ギャップあり | `POST /v1/*` で `Content-Type: application/json` を強制（`415` 返却）、レスポンス `charset=utf-8` 明示済み。L3 は厳格 OpenAPI スキーマ検証 |
| **V5** | File Handling | 限定的 | **充足** | **充足** | ユーザファイルアップロードなし。ファイルパスに外部入力を一切使用しない（ULID 生成） |
| **V6** | Authentication | 適用 | **充足（改修済み・運用併用）** | **一部 L3 充足** | 認証失敗・ログイン試行に対する IP ベースレート制限（`IPRateLimiter`）実装済み。任意の ID Token `amr`/`acr` 検証（`oidc.required_amr` / `oidc.required_acr`）に対応済み |
| **V7** | Session Management | 適用（OIDC UI） | **充足（改修済み）** | L3ギャップあり | サーバ側セッションストア（256-bit `session_id`）、NIST SP 800-63B-4 AAL2 整合のタイムアウト文書化（V7.1.1）、アイドルタイムアウト（60 分）、絶対有効期限（24 時間）、ログアウト時サーバ側即時失効を実装済み。L3 は分散ストア・Back-Channel Logout・再認証 |
| **V8** | Authorization | 適用 | **充足（強化済み）** | L3ギャップあり | モデル allowlist（デフォルト拒否）・PAT 所有者照合に加え、フォールバックモデル（`fallback_models`）のユーザ認可強制、PAT 発行時の最小権限モデルスコープ絞り込み、`/v1/me/usage` の本人限定参照、`/metrics` の認証／ループバック強制を実装済み。L3 は Entra ID グループ／無効化同期による自動失効 |
| **V9** | Self-Contained Tokens | 適用（OIDC ID Token） | **充足** | **一部 L3 充足** | `go-oidc/v3` による署名・JWKS・`iss`/`aud`/`exp` 検証に加え、任意の `tid`（`allowed_tenant_ids`）・`amr`・`acr` クレーム検証に対応済み（`auth_time` 鮮度強制は将来課題） |
| **V10** | OAuth and OIDC | 適用 | **充足（改修済み）** | L3ギャップあり | **`V10.5.2`: 不変 `sub` クレームによるユーザ識別**、`state` のサーバ側ワンタイム消費、IdP `?error=` 安全処理を実装済み。L3 は PAR/JAR/DPoP/Back-Channel Logout |
| **V11** | Cryptography | 適用 | **充足（改修済み）** | L3ギャップあり | Go 標準ライブラリ `crypto/hkdf` による用途別鍵導出（ログイン state / セッション鍵分離）実装済み。L3 は FIPS 140-3・HSM/KMS 統合・無停止鍵ローテーション |
| **V12** | Secure Communication | 適用 | **充足（改修済み）** | L3ギャップあり | 非ループバック上流/OIDC URL での `https://` 強制を実装済み。L3 は全ホップ mTLS 強制・OCSP/CRL・短命証明書自動更新 |
| **V13** | Configuration | 適用 | **充足（改修済み）** | L3ギャップあり | systemd `LoadCredential` (`CREDENTIALS_DIRECTORY`) 読み込み対応済み。L3 は Vault/Key Vault 動的シークレット・署名済み不変イメージ |
| **V14** | Data Protection | 適用 | **充足（改修済み）** | 一部 L3 充足 | 全機微エンドポイントでの `Cache-Control: no-store` 統一・上流によるセキュリティヘッダ弱体化防止に加え、RE2 線形時間プリコール機微情報・PII ガードレール（`block`/`redact`/`audit_only`、層 2 スプールへのマスク保存対応）を実装済み。L3 残課題は層 2 スプール・`pats.json` の KMS エンベロープ暗号化 |
| **V15** | Secure Coding and Architecture | 適用 | **充足（運用併用）** | **一部 L3 充足** | ホワイトリスト最小依存（外部 3 モジュールのみ）・`-race` テスト・原子的ファイル書込に加え、CI での定期 `govulncheck`・`gosec`・セキュリティ重要パーサ向け Go ネイティブ Fuzz テスト（`go test -fuzz`）を組み込み済み（SLSA/SBOM 署名・専用 seccomp は将来課題） |
| **V16** | Security Logging and Error Handling | 適用 | **充足（改修済み）** | **一部 L3 充足** | OIDC 失敗・CSRF 拒否・セッション失効・PAT 失効拒否の Control Plane 監査ログ、Panic リカバリミドルウェアに加え、任意の層 1 ハッシュ／HMAC チェーン（`audit.enable_hash_chain`）および `audit-verify` 改ざん検証 CLI を実装済み（SIEM 直接 mTLS 転送は将来課題） |
| **V17** | WebRTC | 対象外 | **対象外 (N/A)** | **対象外 (N/A)** | WebRTC 未使用 |

---

## 3. 詳細ギャップ分析＆対応表（ASVS v5.0 Level 2 / Level 3）

### V1: Encoding and Sanitization
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V1.2（出力エスケープ） | L1/L2 | HTML・JSON・ログ出力でのコンテキスト別エスケープ | **充足** | Web UI は `html/template`、API は `encoding/json`、層 1 ログは `log/slog` JSON ハンドラを使用 |
| V1.3（インジェクション対策） | L1/L2 | SQL / OS Command / LDAP / XML インジェクション防止 | **対象外 (N/A)** | DB・外部コマンド実行・LDAP・XML パーサを使用しない |

### V2: Validation and Business Logic
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V2.1（入力検証・境界値） | L1/L2 | すべての入力に対する型・長さ・文字種・範囲検証 | **充足（改修済み）** | `config.go` の `DisallowUnknownFields()`＋単一 JSON 検証、`MaxBytesReader`、`proxy.go` の厳格単一 JSON オブジェクトデコード（`decodeStrictJSONObject`）、`oidcui.go` の PAT `label` 制御文字・文字数検証（`validatePATLabel`）および `drop_params`/`default_params` 保護キー検証を実装 |
| V2.2（ビジネスロジック・悪用防止） | L2 | 業務操作に対するレート・同時実行・上限の強制 | **充足（改修済み）** | `/v1/chat/completions`, `/v1/responses`, `/v1/embeddings` に加え、`GET /v1/models*`・`GET /v1/me/usage` にも RPM・同時実行数制限を適用。さらにユーザ別 **TPM（Tokens Per Minute）制限**・`max_tokens_cap` を実装し、ストリーミング `/v1/chat/completions` では `stream_options.include_usage=true` を強制して課金・TPM 回避を防止 |
| V2.2（高度な悪用検知・予算制御） | L3 | 異常利用パターンの自動遮断・トークンコスト上限（日次/月次クォータ） | **充足（改修済み）** | モデル別単価（入力・キャッシュ入力・出力 / 1M トークン）に基づくユーザ別月次／日次 USD 利用限度額（`internal/budget`・超過時 `429 insufficient_quota`）およびユーザ別 TPM 制限を実装済み |

### V3: Web Frontend Security
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V3.3.1 / V3.3.3（Cookie 属性・`__Host-` プレフィックス） | L1/L2 | `Secure`, `HttpOnly`, `SameSite`, HTTPS 時の `__Host-` プレフィックス付与 | **充足（改修済み）** | `oidcui.go` で HTTPS 時に `__Host-fp_session` / `__Host-fp_oidc_state`（`Path=/`, `Domain` なし, `HttpOnly`, `Secure`, `SameSite=Lax`）を自動選択 |
| V3.4.1（HSTS） | L1/L2 | `Strict-Transport-Security: max-age=31536000; includeSubDomains` を全 HTTPS レスポンスに付与 | **充足（改修済み）** | `proxy/middleware.go` の `SecurityMiddleware` および `oidcui.go` で付与 |
| V3.4.2（CORS） | L1/L2 | 許可オリジン明示、機微データへの `*` 禁止 | **充足** | CORS 許可ヘッダを送出しない（ブラウザ同一オリジン強制） |
| V3.4.3（CSP） | L2/L3 | `object-src 'none'`, `base-uri 'none'`, `'unsafe-inline'` 排除（nonce/hash 利用） | **充足（改修済み）** | `oidcui.go` でリクエスト毎 CSPRNG nonce を生成し `default-src 'none'; style-src 'nonce-…'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` を送出 |
| V3.4.4（MIME スニッフィング防止） | L1/L2 | 全レスポンスに `X-Content-Type-Options: nosniff` | **充足（改修済み）** | `SecurityMiddleware` で全レスポンスに付与 |
| V3.4.5（Referrer-Policy） | L2 | 機微 URL/パラメータ漏えい防止の `Referrer-Policy` 設定 | **充足（改修済み）** | `SecurityMiddleware` で `Referrer-Policy: no-referrer` を全レスポンスに付与 |
| V3.4.6（Framing 制御） | L1/L2 | `frame-ancestors 'none'` 等によるクリックジャッキング防止 | **充足（改修済み）** | `SecurityMiddleware` で `X-Frame-Options: DENY`、HTML 画面で CSP `frame-ancestors 'none'` を付与 |
| V3.5（CSRF・オリジン分離） | L1/L2 | 状態変更リクエストの CSRF トークン検証 + オリジン検証 | **充足（改修済み）** | `oidcui.go` の `verifyOriginAndCSRF` で定数時間 CSRF トークン照合に加え `Sec-Fetch-Site` および `Origin` ヘッダを検証 |

### V4: API and Web Service
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V4.1.1（レスポンス `Content-Type`） | L1/L2 | レスポンスボディに応じた正確な `Content-Type` + `charset` | **充足** | `application/json; charset=utf-8` / `text/html; charset=utf-8` を明示 |
| V4.1 / V4.2（リクエスト `Content-Type`・HTTP 構造検証） | L2 | JSON API で `Content-Type: application/json` を検証し不一致時は `415` 返却 | **充足（改修済み）** | `proxy.go` で `mime.ParseMediaType` による `application/json` 検証を追加し、不一致時は `415 Unsupported Media Type` 返却＋層 1 監査記録 |
| V4.2（スキーマ厳格検証） | L3 | OpenAPI スキーマに基づく全フィールドの厳格な型・構造バリデーション | **L3ギャップ（将来課題）** | 現在は透過リバースプロキシのため `model`/`stream` 等のみ検証。厳格スキーマ検証は上流仕様追従とのトレードオフ |

### V5: File Handling
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V5.1〜V5.4（ファイルパス安全性・アップロード対策） | L1/L2/L3 | パストラバーサル防止、ユーザ入力のファイル名利用禁止 | **充足** | アップロード機能なし。スプールファイル名はプロキシ生成 ULID (`req_*`) のみ使用し、パーミッション `0700`/`0600` を強制 |

### V6: Authentication
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V6.3.1（ブルートフォース・自動攻撃対策） | L1/L2 | 認証失敗・ログイン試行に対するレート制限 | **充足（改修済み）** | `ratelimit.IPRateLimiter`（メモリ上限付き）を実装し、API 認証失敗時（`401` 累積で `429`）および OIDC `/auth/login`・`/auth/callback` に適用（`server.auth_failure_rpm`, デフォルト 60） |
| V6.3.2（デフォルトアカウント排除） | L1 | デフォルト認証情報・ビルトインアカウントを持たない | **充足** | デフォルトユーザなし |
| V6.4（資格情報ライフサイクル） | L2 | 十分なエントロピー（256-bit CSPRNG）、ハッシュ保存、定数時間照合、有効期限、即時失効 | **充足** | `auth.go` / `patstore.go` で実装済み |
| V6.5 / V6.8（MFA・IdP 連携認証） | L2 | IdP（Entra ID）による MFA 強制 | **運用依存** | Entra ID 側の条件付きアクセスで MFA を強制する運用前提 |
| V6.5 / V6.7（フィッシング耐性 MFA・ハードウェア認証） | L3 | FIDO2/パスキー等のフィッシング耐性 MFA を ID Token クレーム（`amr`/`acr`）でアプリ側でも強制検証 | **充足（任意設定・IdP 構成前提）** | `oidc.required_amr`（例: `["mfa", "fido"]`）および `oidc.required_acr` による ID Token クレーム強制検証を `oidcui.go` に実装済み。なお Entra ID v2.0 エンドポイントではデフォルトで `amr`/`acr` が送出されないため、IdP 側で該当クレーム送出（Optional Claims / 認証コンテキスト構成等）を確認した上で有効化すること（未送出時は fail-closed で 403 拒否） |

### V7: Session Management
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V7.1.1（セッションタイムアウトの文書化と NIST 整合） | L2 | アイドルタイムアウトおよび絶対有効期限をリスク評価に基づき決定・文書化し、NIST SP 800-63B ガイドラインと整合させる | **充足（改修済み）** | 社内向け OIDC PAT 管理 UI（Entra ID MFA 前提）として、**NIST SP 800-63B-4 AAL2** 推奨上限に整合するデフォルト値（アイドル 60 分 / 絶対 24 時間 = 1440 分）を採用・文書化。`config.go` で `session_idle_timeout_min <= session_max_lifetime_min` の整合性も検証（厳格運用時は設定ファイルで 30 分 / 12 時間等へ短縮可能） |
| V7.2（セッション ID 生成・管理） | L1/L2 | 128-bit 以上の CSPRNG セッション ID 生成とサーバ側検証 | **充足（改修済み）** | `oidcui.go` で 256-bit CSPRNG `session_id` を生成し、サーバ側 `sessions` マップ＋AES-256-GCM 保護 Cookie で二重検証 |
| V7.3.1（アイドルタイムアウト） | L2 | 一定時間無操作時のサーバ側セッション失効 | **充足（改修済み）** | `oidc.session_idle_timeout_min`（デフォルト 60 分、NIST SP 800-63B-4 AAL2 上限整合）によるサーバ側アイドルタイムアウトを実装（`TestOIDC_ASVSL2_SessionLifecycleCSPAndReplayDefense`） |
| V7.3.2（絶対有効期限） | L2 | 操作継続時でも最大寿命で強制再認証 | **充足（改修済み）** | `oidc.session_max_lifetime_min`（デフォルト 1440 分 = 24 時間、NIST SP 800-63B-4 AAL2 上限整合）をサーバ側で強制 |
| V7.4.1（ログアウト時のサーバ側完全失効） | L1/L2 | ログアウト・期限切れ後のトークン再利用をサーバ側で拒否 | **充足（改修済み）** | `handleLogout` でサーバ側 `sessions` マップから即時削除。旧 Cookie のリプレイ拒否をテスト検証済み |
| V7.5 / V7.6（セッション悪用防御・高リスク操作の再認証・連係ログアウト） | L3 | 複数ノード間セッション共有、OIDC Back-Channel Logout、PAT 発行時のステップアップ再認証（`max_age`） | **L3ギャップ（将来課題）** | 単一インスタンス向けインメモリストアのため、HA 共有や Back-Channel Logout・再認証強制は未実装 |

### V8: Authorization
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V8.2 / V8.3（サーバ側認可・IDOR 防止） | L1/L2 | デフォルト拒否、モデル単位認可、PAT 失効時の所有者一致確認 | **充足（強化済み）** | `Principal.AllowsModel`（空リストは全拒否）・`patstore.Revoke` 所有者強制に加え、`router.BuildPlan` でフォールバックモデルに対しても `AllowsModel` を厳格検証（権限昇格防止）、OIDC UI で PAT 発行時の最小権限モデルスコープ縮小に対応、`GET /v1/me/usage` は認証済み本人のみ返却、`/metrics` はメインポート・非ループバック公開時に Bearer 認証を必須化 |
| V8.4（集中型動的認可・即時剥奪） | L3 | Entra ID グループ変更や退職（アカウント無効化）に伴う既存 PAT の自動失効連携 | **L3ギャップ（将来課題）** | 現在は Entra ID 無効化時に既存 PAT は手動失効または期限切れまで有効。SCIM / Graph API 連携は未実装 |

### V9: Self-Contained Tokens
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V9.1 / V9.2（署名・アルゴリズム・クレーム検証） | L1/L2 | 実績あるライブラリによる JWKS 署名検証、`iss`/`aud`/`exp` 検証、`none` 拒否 | **充足** | `github.com/coreos/go-oidc/v3` に全面委譲 |
| V9.2（厳格トークン鮮度・クレーム制約） | L3 | `auth_time` 鮮度・`acr`/`amr`・`tid` テナント限定クレーム検証 | **一部充足** | `oidc.allowed_tenant_ids`（`tid`）・`oidc.required_amr`・`oidc.required_acr` の検証を実装済み（`auth_time` 鮮度検証は将来課題） |

### V10: OAuth and OIDC
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V10.1 / V10.2（PKCE・`state`・Redirect URI） | L1/L2 | Authorization Code + PKCE (S256)、CSPRNG `state`、ワンタイム消費、IdP エラー処理 | **充足（改修済み）** | PKCE・`state` に加え、`pendingStates` によるサーバ側ワンタイム消費（リプレイ防止）および IdP `?error=` コールバック時の安全な `401` 応答（XSS 反射防止）・監査記録を実装 |
| V10.5.1（`nonce` 検証） | L1/L2 | CSPRNG `nonce` の発行と ID Token 内 `nonce` の定数時間検証 | **充足** | `oidcui.go` で実装済み |
| **V10.5.2（不変識別子 `sub` によるユーザ特定）** | **L2** | **`preferred_username`/`email` 等の可変属性ではなく、IdP 内で再割当不可な `sub`（`iss` スコープ）でユーザを一意識別する** | **充足（改修済み）** | `oidcui.go` で不変 `sub` を `UserID`（PAT 所有権・認証主体キー）とし、`preferred_username`/`email` は表示専用 `DisplayName` へ分離（nOAuth 対策） |
| V10.2 / V10.5（高度な OAuth/OIDC 防御） | L3 | PAR（Pushed Authorization Requests）、JAR、DPoP / mTLS-bound Token、OIDC Back-Channel Logout | **L3ギャップ（将来課題）** | 未実装 |

### V11: Cryptography
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V11.2（承認済み暗号・CSPRNG） | L1/L2 | 標準ライブラリ暗号（AES-256-GCM, SHA-256, `crypto/rand`, `crypto/subtle`）のみ使用 | **充足** | 独自暗号禁止。Go 標準ライブラリ `crypto/*` のみ使用 |
| V11.3 / V11.4（鍵導出・用途分離） | L2 | マスターシークレットから用途別に暗号鍵を安全に導出（HKDF 等） | **充足（改修済み）** | `oidcui.go` で Go 標準ライブラリ `crypto/hkdf` を使用し、ログイン state 用とセッション用の AES-256-GCM サブ鍵をドメイン分離導出 |
| V11.4 / V11.5（FIPS 140-3・HSM/KMS・鍵ローテーション） | L3 | FIPS 検証済み暗号モジュール（`GOFIPS140`）、HSM/KMS 保管、複数鍵バージョンによる無停止セッション鍵ローテーション | **L3ギャップ（将来課題）** | 単一セッション鍵前提。鍵バージョン管理・KMS/HSM 連携・FIPS ビルド構成は未実装 |

### V12: Secure Communication
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V12.1 / V12.2（TLS 1.2/1.3・強い暗号スイート・証明書検証） | L1/L2 | デフォルト TLS 1.3（TLS 1.2 時は AEAD のみ）、上流 HTTPS 検証、IMDS `Proxy: nil` | **充足（改修済み）** | `config.go` の `validateSecureEndpointURL` でループバック以外の `foundry.*endpoint`・`oidc.issuer_url`・`oidc.redirect_url` に `https://` を強制 |
| V12.1 / V12.3（全ホップ mTLS・失効検証・短命証明書） | L3 | クライアント〜プロキシ間の mTLS 必須化、OCSP Stapling / CRL 検証、SPIFFE/ACME による自動短命証明書更新 | **L3ギャップ（将来課題）** | mTLS は任意設定対応済み。CRL/OCSP 検証・自動短命証明書ローテーションは未実装 |

### V13: Configuration
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V13.2 / V13.3（シークレット管理・ハードニング） | L2 | 設定ファイルへの平文シークレット直書き禁止、最小権限実行、systemd `LoadCredential` 対応 | **充足（改修済み）** | `config.LoadSecret`（[secret.go](../internal/config/secret.go)）で systemd `CREDENTIALS_DIRECTORY` 優先・環境変数フォールバックに対応（`foundry` / `oidcui` 双方で利用） |
| V13.3 / V13.4（外部 Vault 動的シークレット・構成不変性） | L3 | Azure Key Vault / HashiCorp Vault からの動的取得・自動更新、署名済みコンテナ検証 | **L3ギャップ（将来課題）** | 未実装 |

### V14: Data Protection
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V14.2 / V14.3（機微データのキャッシュ防止・ヘッダ保護） | L2 | 認証済み・機微レスポンスへの `Cache-Control: no-store`、機微ヘッダのログ・応答からの除外 | **充足（改修済み）** | `SanitizeHeaders`・`0700`/`0600`、`SecurityMiddleware`・`writeJSON` の `Cache-Control: no-store` に加え、`copyResponseHeaders` で上流からの `Set-Cookie` 注入や `Cache-Control`/HSTS 等のセキュリティヘッダ上書きを遮断。`/metrics` ラベルから PII を完全排除 |
| V14.1 / V14.2（保存データ暗号化・PII 保護・メモリ消去） | L3 | 層 2 スプール（`.json.gz`）および `pats.json` のアプリ層エンベロープ暗号化（KMS 連携）、プロンプト内機微情報の DLP/分類 | **一部充足（L3残課題あり）** | プロンプト内機微情報・PII のプリコール DLP（`internal/guardrail`: Go RE2 線形時間正規表現＋Luhn 検証、`block`/`redact`/`audit_only`、層 2 スプールへのマスク保存対応、一致秘密値のログ非出力）を実装済み。層 2 スプール・`pats.json` のアプリ層 KMS エンベロープ暗号化は将来課題 |

### V15: Secure Coding and Architecture
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V15.1 / V15.2（依存管理・脆弱性検査・並行安全性） | L2 | 最小限の許可依存（`go.mod`）、`govulncheck`、`go test -race`、原子的ファイル書込 | **充足（運用併用）** | 外部依存はホワイトリスト 3 モジュールのみ。`go test -race ./...` 全件パス。CI での定期 `govulncheck` / SBOM 出力は運用側で組み込み |
| V15.2 / V15.3（サプライチェーン防衛・ファジング・サンドボックス） | L3 | SLSA レベル 3 ビルド・SBOM 署名、継続的ファズテスト（`go test -fuzz`）、専用 seccomp プロファイル | **一部充足** | `internal/{auth,config,guardrail,proxy,router,oidcui}` に Go ネイティブ Fuzz テスト群を追加し `.github/workflows/security.yml` へ定期実行を組み込み済み（SLSA/SBOM 署名・専用 seccomp は将来課題） |

### V16: Security Logging and Error Handling
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V16.2 / V16.4（構造化ログ・ログ改ざん検知・機微情報除外） | L2 | JSON 構造化ログ（CRLF インジェクション耐性）、トークン非出力、層 2 ファイル SHA-256 突合、Fail-Closed | **充足** | `audit.go` で実装済み |
| V16.3（セキュリティイベント網羅） | L2 | 認証成功/失敗、認可拒否、CSRF 拒否、OIDC ログイン失敗、セッション失効、設定変更の全記録 | **充足（改修済み）** | Data Plane 拒否・Control Plane 正常系に加え、`oidc_login_failed`, `csrf_rejected`, `session_expired`, `pat_revoke_denied`, `auth_rate_limited`, `unsupported_media_type`, `guardrail_blocked`, `deployment_cooldown`, `deployment_recovered` を記録（ガードレール発動時はルール名のみ記録し秘密値非出力） |
| V16.5（安全なエラーハンドリング・Panic 保護） | L1/L2 | 内部詳細やスタックトレースをクライアントに露出せず、汎用エラーを返却 | **充足（改修済み）** | `SecurityMiddleware` で panic を安全に捕捉し、`http_panic` Control Plane ログ記録＋汎用 `500` JSON を返却（`http.ErrAbortHandler` は透過） |
| V16.4（ログの暗号学的完全性チェーン・耐改ざん転送） | L3 | 層 1 ログエントリ間の HMAC/ハッシュチェーン、プロキシから WORM/SIEM への直接 mTLS 転送 | **一部充足** | 任意の層 1 SHA-256 / HMAC-SHA256 ハッシュチェーン（`audit.enable_hash_chain` / `chain_hmac_key_env`、起動・再起動前プリフライトは `foundry-proxy validate --config <config.json> --check-secrets` で 16 バイト以上の鍵存在を事前検査可能。`SIGHUP` ではキー失効等のリロード可能設定を阻害せず適用し、`audit` 変更がある場合は `config_reload` を `partial` 警告で記録してプロセス再起動を促す）および層 1/層 2 突合検証 CLI（`foundry-proxy audit-verify`）を実装済み。ハッシュチェーンはプロセス起動単位（`chain_session_id` 付き）で独立生成され、デフォルトでは単一プロセス分の連続チェーンを厳格検証する。再起動や HMAC 鍵ローテーションをまたぐ結合ログ・共有スプールに対する `--check-orphans` 検証では、対象スプールに対応する全ログ範囲を指定し `--allow-chain-restart` と複数の `--chain-hmac-key-env`（各セッション開始時に鍵を確定し同一セッション内では単一鍵に固定検証）を併用可能。なお、非チェーン→チェーン有効（または SHA-256→HMAC-SHA256）の移行区間を含む共有スプールでは、チェーン欠落改ざんを見逃さないため `--verify-chain` は全行チェーン必須を維持しており、全期間ログに対する `--spool-dir --check-orphans`（層 2 突合・孤立ファイル検証）とチェーン有効区間に対する `--verify-chain` の 2 段階検証（または移行境界でのスプール分離）を行う運用とする（セッション境界の末尾切り捨て検知には各プロセス最終ハッシュの外部保全が必要）。WORM/SIEM への直接 mTLS 転送は将来課題 |

### V17: WebRTC
| ASVS 項目 | Level | 要件概要 | ステータス | 実装・根拠 / ギャップ詳細 |
|---|---|---|---|---|
| V17.1〜V17.3 | L1/L2/L3 | WebRTC シグナリング・TURN/STUN セキュリティ | **対象外 (N/A)** | WebRTC 機能なし |

---

## 4. Level 2 運用側チェック項目（Ops / Infra 責任境界）

アプリ側の L2 要件はすべて実装・テスト検証済みですが、組織として ASVS v5.0 Level 2 準拠を完成させるには、周辺インフラ・運用側で以下を担保してください：
- **Entra ID（V6.5 / V6.8）**: 条件付きアクセスで MFA を強制し、退職・異動時の PAT 失効手順を整備する。
- **TLS / 鍵管理（V12 / V13）**: 社内 PKI 証明書を配置し、systemd `LoadCredential`（暗号化クレデンシャルストア）経由でシークレットを供給する。
- **SIEM / WORM 連携（V14 / V16）**: 層 1 JSON ログを SIEM へ転送し、層 2 `.json.gz` スプールを WORM ストレージへ転送・SHA-256 検証・ローテーションする。
- **脆弱性管理（V15.2）**: CI/CD で定期的に `govulncheck ./...`・`go test -race ./...`・SBOM 生成を実行する。

---

## 5. Level 3 を将来目指す場合の主な追加要件（ロードマップ参考）

- **アプリ改修領域**:
  - 層 2 スプール（`.json.gz`）および `pats.json` のアプリ層エンベロープ暗号化（Azure Key Vault / KMS 連携）
  - Entra ID `amr`/`acr`/`tid` クレーム検証（フィッシング耐性 MFA のアプリ側強制）および OIDC Back-Channel Logout / ステップアップ再認証
  - 複数鍵バージョンによるセッション鍵無停止ローテーション、`GOFIPS140` ビルド
  - 層 1 監査ログのハッシュチェーン／署名、トークン消費量ベースの日次・月次クォータ制御
- **インフラ・運用領域**:
  - 全ホップ mTLS 必須化および短命証明書自動ローテーション（ACME / SPIFFE）
  - Entra ID アカウント無効化時の PAT 自動失効（SCIM / Graph API 連携）
  - SLSA レベル 3 ビルド・署名済み SBOM・コンテナイメージ署名検証
