# `/agy` コマンド・`agy` ラベル監視・Antigravity 自律対応ウォッチャー運用ガイド

GitHub の Issue および Pull Request（マージリクエスト）上で許可ユーザ（デフォルト: `ttyukidaruma`）が **`/agy` スラッシュコマンド**を投稿、または **`agy` ラベル**を付与した際に、ローカル環境の認証済み Antigravity CLI（`agy`）をヘッドレス起動し、`AGENTS.md` の開発ワークフロー（専用 worktree・1 Issue = 1 PR・テスト・コミット・コメント報告）に沿って自律対応を開始する仕組みです。

> [!NOTE]
> **なぜ `@` メンションではなく `/agy` コマンドと `agy` ラベルを採用しているのか**
> GitHub 上で `@username` 形式のメンションを書くと、同名の実在 GitHub アカウント（無関係な第三者）へ通知が送信されてしまいます。本ウォッチャーは `@` メンションを一切使用せず、行頭スラッシュコマンド（`/agy`）およびラベル付与（`agy`）のみをトリガーとすることで、第三者への誤通知を構造的に防止しています（`--command` に `@` を含む値を指定した場合も起動時エラーとして拒否します）。

## 特徴と検知対象

- **追加 API キー・GitHub App 不要**: ローカルで認証済みの `gh` CLI と `agy` CLI をそのまま利用します（外部 Python パッケージ依存なし・Python 3 標準ライブラリのみ）。
- **2つのトリガー方式**:
  1. **スラッシュコマンド `/agy`（具体的な指示・PR レビュー指摘向け）**
     - Issue / PR 本文（新規作成・後から編集して追記した場合も含む）
     - Issue / PR 通常コメント
     - PR インラインレビューコメント（対象ファイル・行番号・`diff_hunk` もプロンプトへ自動連携）
     - PR レビュー総評コメント（Approve / Request changes / Comment の本文）
     - 行頭に `/agy` を記述して指示を添えます（例: `/agy ここのエラーハンドリングを改善して`、または単独行 `/agy`）。
  2. **GitHub ラベル `agy`（既存 Issue / PR へのワンクリック起動向け）**
     - オープンな Issue / PR に許可ユーザが `agy` ラベルを付与すると自動で着手します。
     - 実行終了時（成功・失敗問わず）に `agy` ラベルを自動除去するため、一覧画面がクリーンに保たれ、再度ラベルを付けるだけで再実行できます（`--keep-trigger-label` で残すことも可能、`--no-label-trigger` でラベル監視を無効化可能）。
- **進捗フィードバック**:
  - 検知・着手時に 👀（`eyes`）リアクション
  - 正常終了時に 🚀（`rocket`）リアクション（詳細な対応報告は `agy` 自身が Issue / PR へコメント）
  - エラー・タイムアウト時に 😕（`confused`）リアクション＋ローカルログパス付きのエラーコメント自動投稿

## 安全機構（誤爆・誤通知・無限ループ・プロンプトインジェクション対策）

1. **許可ユーザ厳格フィルタ**: `--allowed-users`（デフォルト: `ttyukidaruma`）以外のユーザによる `/agy` 投稿や `agy` ラベル付与はすべて無視します。
2. **`@` メンション禁止**: `--command` に `@` を含む指定を拒否し、第三者アカウントへの誤通知を防止します。
3. **誤検知除外**: 行頭のスラッシュコマンドのみを検知し、文中の `/agy`、URL（`https://.../agy`）、ファイルパス（`/agy/foo`, `scripts/agy`）、部分一致（`/agy-cli`, `/agy_watcher`）、コードブロック（` ``` ` / `~~~`）、インラインコード（`` `/agy` ``）、引用行（`> ...`）を除外します。
4. **無限ループ防止**: ローカルの `gh` 認証アカウントが `ttyukidaruma` と同一であっても、エージェントやウォッチャーが投稿するコメントに不可視マーカー `<!-- agy-watcher:bot-comment -->` を付与し、このマーカー（および旧 `<!-- gemini-watcher:...` マーカー）を含む投稿を無条件スキップします。
5. **初回ベースライン記録**: 状態ファイルが存在しない初回起動時は、過去の既存 Issue / PR に含まれる `/agy` コマンドや既存の `agy` ラベルをすべて既読（`baseline_skipped`）として記録し、**起動後の新規トリガーのみ**を対象にします（過去分も処理したい場合のみ `--process-existing` を明示）。
6. **排他制御と並列数制限**:
   - プロセスロック（`agy-watcher.lock`）でウォッチャーの多重起動を防止します。
   - 同一 Issue / PR 番号に対する同時起動を禁止し（先行セッション完了後に順番処理）、異なる Issue / PR 同士は `--max-concurrency`（デフォルト: 2）まで専用 worktree で並行対応します。
7. **状態・ログの保護**: 状態ファイルとセッションログはリポジトリ外の `~/.local/state/ms-llm-proxy/` 配下へ `0700` / `0600`・原子的書き込み（`*.tmp` → `fsync` → `rename`）で保存され、git 作業ツリーを汚しません。

## 前提条件

- `python3`（3.10 以上）
- `gh` CLI が認証済みであること（`gh auth status` で確認）
- `agy` CLI が認証済みであること（`agy usage` 等で確認）
- ラベルトリガーを利用する場合、リポジトリに `agy` ラベルを作成しておくと UI からワンクリックで起動できます（未作成でもエラーにならずスラッシュコマンドはそのまま動作します）:
  ```bash
  gh label create agy --color 1d76db --description "Trigger local Antigravity (agy) autonomous run"
  ```

## クイックスタート

### 1. ドライランで動作確認（変更・起動なし）
```bash
python3 scripts/agy_watcher.py --once --dry-run
```

既存の過去トリガーを含めて生成プロンプトを確認したい場合:
```bash
python3 scripts/agy_watcher.py --once --dry-run --process-existing
```

### 2. 初回ベースライン記録 & フォアグラウンド常駐起動
```bash
python3 scripts/agy_watcher.py
```

デフォルト設定:
- `--repo`: `git remote get-url origin` から自動推定（`ttyukidaruma/ms-llm-proxy`）
- `--allowed-users`: `ttyukidaruma`
- `--command`: `/agy`
- `--trigger-label`: `agy`（処理終了時に自動除去）
- `--interval`: `30` 秒
- `--max-concurrency`: `2`
- `--agy-permission-mode`: `skip-permissions`（無人自律実行のため `--dangerously-skip-permissions` を付与）
- `--agy-timeout`: `30m`

### 3. `systemd --user` での常駐化（Linux / systemd 有効な WSL2）
テンプレート `deploy/agy-watcher.service` をユーザユニットディレクトリへコピーし、必要に応じてパス・モデル等を調整して有効化します。

```bash
mkdir -p ~/.config/systemd/user
cp deploy/agy-watcher.service ~/.config/systemd/user/agy-watcher.service
systemctl --user daemon-reload
systemctl --user enable --now agy-watcher.service
```

稼働確認・ログ閲覧:
```bash
systemctl --user status agy-watcher.service
journalctl --user -u agy-watcher.service -f
```

停止・無効化:
```bash
systemctl --user disable --now agy-watcher.service
```

### 4. `systemd` を使わない常駐起動（tmux / nohup）
WSL2 等で `systemd --user` が無効な場合は `tmux` セッションまたは `nohup` で常駐起動できます。

```bash
mkdir -p ~/.local/state/ms-llm-proxy
nohup python3 scripts/agy_watcher.py \
  --repo ttyukidaruma/ms-llm-proxy \
  --allowed-users ttyukidaruma \
  --interval 30 \
  > ~/.local/state/ms-llm-proxy/watcher.stdout.log 2>&1 &
```

## よく使うオプション・運用コマンド

- **スラッシュコマンドのみを使い、ラベル監視を無効化する**:
  ```bash
  python3 scripts/agy_watcher.py --no-label-trigger
  ```
- **ラベルトリガー完了後もラベルを残す**:
  ```bash
  python3 scripts/agy_watcher.py --keep-trigger-label
  ```
- **特定モデル・推論レベルを指定する**（利用可能なモデル名は `agy models` で確認可能）:
  ```bash
  python3 scripts/agy_watcher.py --agy-model <model> --agy-effort high
  ```
- **サンドボックス付きの `--mode auto` で起動する**（※ ネットワークを伴う `git push` / `gh` 等で承認制限に掛かる場合があるため、通常はデフォルトの `skip-permissions` を推奨）:
  ```bash
  python3 scripts/agy_watcher.py --agy-permission-mode auto
  ```
- **失敗したイベントを再実行対象に戻す**:
  ```bash
  python3 scripts/agy_watcher.py --reset-event issue_comment:123456789
  ```
- **各セッションの詳細ログを確認する**:
  `~/.local/state/ms-llm-proxy/logs/` 配下にイベントごとのプロンプト・標準出力・標準エラーが保存されます。また、共有 Antigravity CLI サーバ利用時（デフォルト）は `agy agentview` からも会話履歴を確認できます。

## 単体テストの実行

```bash
python3 -m unittest discover -s scripts -p "test_*.py" -v
```
