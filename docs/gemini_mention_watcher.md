# `@gemini` メンション監視・Antigravity 自律対応ウォッチャー運用ガイド

GitHub の Issue および Pull Request（マージリクエスト）上で許可ユーザ（デフォルト: `ttyukidaruma`）が `@gemini` とメンションした際に、ローカル環境の認証済み Antigravity CLI（`agy`）をヘッドレス起動し、`AGENTS.md` の開発ワークフロー（専用 worktree・1 Issue = 1 PR・テスト・コミット・コメント報告）に沿って自律対応を開始する仕組みです。

## 特徴と検知対象

- **追加 API キー不要**: ローカルで認証済みの `gh` CLI と `agy` CLI をそのまま利用します（外部 Python パッケージ依存なし・Python 3 標準ライブラリのみ）。
- **検知対象イベント**:
  1. Issue / PR 本文（新規作成・後から編集して追記した場合も含む）
  2. Issue / PR 通常コメント
  3. PR インラインレビューコメント（対象ファイル・行番号・`diff_hunk` もプロンプトへ自動連携）
  4. PR レビュー総評コメント（Approve / Request changes / Comment の本文）
- **進捗フィードバック**:
  - 検知・着手時に 👀（`eyes`）リアクション
  - 正常終了時に 🚀（`rocket`）リアクション（詳細な対応報告は `agy` 自身が Issue / PR へコメント）
  - エラー・タイムアウト時に 😕（`confused`）リアクション＋ローカルログパス付きのエラーコメント自動投稿

## 安全機構（誤爆・無限ループ・プロンプトインジェクション対策）

1. **許可ユーザ厳格フィルタ**: `--allowed-users`（デフォルト: `ttyukidaruma`）以外のユーザによる `@gemini` メンションは無視します。
2. **誤検知除外**: コードブロック（` ``` ` / `~~~`）、インラインコード（`` `@gemini` ``）、引用行（`> ...`）、メールアドレスや `@gemini-cli` 等の部分一致を除外します。
3. **無限ループ防止**: ローカルの `gh` 認証アカウントが `ttyukidaruma` と同一であっても、エージェントやウォッチャーが投稿するコメントに不可視マーカー `<!-- gemini-watcher:bot-comment -->` を付与し、このマーカーを含む投稿を無条件スキップします。
4. **初回ベースライン記録**: 状態ファイルが存在しない初回起動時は、過去の既存 Issue / PR に含まれる `@gemini` をすべて既読（`baseline_skipped`）として記録し、**起動後の新規メンションのみ**を対象にします（過去分も処理したい場合のみ `--process-existing` を明示）。
5. **排他制御と並列数制限**:
   - プロセスロック（`watcher.lock`）でウォッチャーの多重起動を防止します。
   - 同一 Issue / PR 番号に対する同時起動を禁止し（先行セッション完了後に順番処理）、異なる Issue / PR 同士は `--max-concurrency`（デフォルト: 2）まで専用 worktree で並行対応します。
6. **状態・ログの保護**: 状態ファイルとセッションログはリポジトリ外の `~/.local/state/ms-llm-proxy/` 配下へ `0700` / `0600`・原子的書き込み（`*.tmp` → `fsync` → `rename`）で保存され、git 作業ツリーを汚しません。

## 前提条件

- `python3`（3.10 以上）
- `gh` CLI が認証済みであること（`gh auth status` で確認）
- `agy` CLI が認証済みであること（`agy usage` 等で確認）

## クイックスタート

### 1. ドライランで動作確認（変更・起動なし）
```bash
python3 scripts/gemini_watcher.py --once --dry-run
```

既存の過去メンションを含めて生成プロンプトを確認したい場合:
```bash
python3 scripts/gemini_watcher.py --once --dry-run --process-existing
```

### 2. 初回ベースライン記録 & フォアグラウンド常駐起動
```bash
python3 scripts/gemini_watcher.py
```

デフォルト設定:
- `--repo`: `git remote get-url origin` から自動推定（`ttyukidaruma/ms-llm-proxy`）
- `--allowed-users`: `ttyukidaruma`
- `--mention`: `gemini`
- `--interval`: `30` 秒
- `--max-concurrency`: `2`
- `--agy-permission-mode`: `skip-permissions`（無人自律実行のため `--dangerously-skip-permissions` を付与）
- `--agy-timeout`: `30m`

### 3. `systemd --user` での常駐化（Linux / systemd 有効な WSL2）
テンプレート `deploy/gemini-watcher.service` をユーザユニットディレクトリへコピーし、必要に応じてパス・モデル等を調整して有効化します。

```bash
mkdir -p ~/.config/systemd/user
cp deploy/gemini-watcher.service ~/.config/systemd/user/gemini-watcher.service
systemctl --user daemon-reload
systemctl --user enable --now gemini-watcher.service
```

稼働確認・ログ閲覧:
```bash
systemctl --user status gemini-watcher.service
journalctl --user -u gemini-watcher.service -f
```

停止・無効化:
```bash
systemctl --user disable --now gemini-watcher.service
```

### 4. `systemd` を使わない常駐起動（tmux / nohup）
WSL2 等で `systemd --user` が無効な場合は `tmux` セッションまたは `nohup` で常駐起動できます。

```bash
mkdir -p ~/.local/state/ms-llm-proxy
nohup python3 scripts/gemini_watcher.py \
  --repo ttyukidaruma/ms-llm-proxy \
  --allowed-users ttyukidaruma \
  --interval 30 \
  > ~/.local/state/ms-llm-proxy/watcher.stdout.log 2>&1 &
```

## よく使うオプション・運用コマンド

- **特定モデル・推論レベルを指定する**（利用可能なモデル名は `agy models` で確認可能）:
  ```bash
  python3 scripts/gemini_watcher.py --agy-model <model> --agy-effort high
  ```
- **サンドボックス付きの `--mode auto` で起動する**（※ ネットワークを伴う `git push` / `gh` 等で承認制限に掛かる場合があるため、通常はデフォルトの `skip-permissions` を推奨）:
  ```bash
  python3 scripts/gemini_watcher.py --agy-permission-mode auto
  ```
- **失敗したイベントを再実行対象に戻す**:
  ```bash
  python3 scripts/gemini_watcher.py --reset-event issue_comment:123456789
  ```
- **各セッションの詳細ログを確認する**:
  `~/.local/state/ms-llm-proxy/logs/` 配下にイベントごとのプロンプト・標準出力・標準エラーが保存されます。また、共有 Antigravity CLI サーバ利用時（デフォルト）は `agy agentview` からも会話履歴を確認できます。

## 単体テストの実行

```bash
python3 -m unittest discover -s scripts -p "test_*.py" -v
```
