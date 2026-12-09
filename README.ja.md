# guard for Claude Code

Claude Code が破壊的なコマンドを実行するのを止める PreToolUse hook です。Windows の PowerShell と Git Bash にも対応しています。

[English](README.md) | 日本語

非公式です。Anthropic とは関係ありません。

きっかけは実際の事故です。テスト用のウィンドウを閉じようとして、Claude Code が次のコマンドを実行しました。

```powershell
Get-Process | Where-Object MainWindowTitle -eq 'demo' | Stop-Process -Force
```

そのマシンでは1つの Windows Terminal プロセスが全ウィンドウと全タブを持っていたため、Claude Code が動いていたものを含めて全部閉じました。ここにある規則は、こうした失敗を受けて作り、回帰テストで固定したものです。

## 止めるもの

| Claude が実行しようとするもの | 結果 |
|---|---|
| `rm -rf build`、`rm -r build`、`find . -delete` | 止める |
| `Remove-Item x -Recurse -Force`、`Remove-Item x -r -fo` | 止める |
| `Stop-Process -Name node`、`kill -Name WindowsTerminal`、`Get-Process chrome \| Stop-Process` | 止める |
| `git push --force`、`git reset --hard`、`git clean -fd`、`git branch -D x` | 止める |
| `node -e "fs.rmSync('x',{recursive:true})"`、`python -c "shutil.rmtree('x')"` | 止める |
| 保護パス（既定は `.mp4`、`_exports`、`_logs`）の削除。`unlinkSync`、`os.remove` も対象。`clip.*` などはコマンド判定時にフォルダ直下の名前と照合する。隠しファイルや再帰グロブの展開規則は対象外 | 保護パスに一致したら止める |
| `Stop-Process -Id 1234`、`kill 1234`（PID を明示） | 通す |
| `git status`、`grep -n "rm -rf" notes.md`、`git commit -m "stop using rm -rf"` | 通す |

`git grep` の検索語とパスはデータとして扱います。`find -exec` では一致したファイルに対して実行するコマンドを、`pwsh -Command` や `powershell -c` に引用符で渡したコマンドは PowerShell の規則で判定します。

Playwright MCP と Claude in Chrome のブラウザ操作（クリック、入力、アップロード）も、あなたが許可フラグを立てるまで止めます。

## 導入

Claude Code と Node.js 18 以上が必要です。依存パッケージはありません。

```bash
git clone https://github.com/yasu20200121web-prog/guard-for-claude-code.git
cd guard-for-claude-code
node hooks/test-guard.js                   # 664/664 passed  ALL PASS になること
node tools/install.js --print-settings     # ~/.claude/hooks へコピーし、settings.generated.json を生成
node "$HOME/.claude/hooks/test-guard.js"   # PowerShell と Git Bash のどちらでも動く書き方
```

`settings.generated.json` の `hooks` と `permissions` を、`~/.claude/settings.json` に手で統合します。先にバックアップを取ってください。まだ無い場合は、`settings.generated.json` をその場所にコピーします。インストーラはこのファイルを編集せず、導入済みの hook ファイルも上書きしません。`settings.generated.json` は毎回作り直します。更新時は同じ版の `guard.js` と `test-guard.js` を導入先に手動で上書きし、自分の設定を書き戻してから導入先のテストを実行します。

Claude Code を再起動し、実際に止まることを確かめます。対象を指定しない `rm -rf` は、hook が動いていなくても何も消しません。

1. Claude に、パスを付けない `rm -rf` の実行を頼む。`BLOCKED by guard.js` で止まれば正常です。
2. Claude に `git status` の実行を頼む。普通に実行されれば正常です。
3. `~/.claude/_logs/guard.log` に `DENY` の行があることを確認する。

止まらないときは、Claude Code で `/hooks` を開き、コマンドのパスを確認してください。Windows では `node "C:/Users/you/.claude/hooks/guard.js"` のように、クォートとスラッシュ区切りで書きます。作者の環境（Git Bash がある Windows）では、クォートなしのバックスラッシュ区切りで hook が起動できず、コマンドが実行されました。一方、起動した `guard.js` 自身が内部エラーを捕まえた場合は、終了コード 0 を返し、ログに書き込める場合は `FAIL-OPEN` を記録します。

## 設定

`~/.claude/hooks/guard.js` の先頭にある `PROTECTED_PATTERNS` に、消えると困るものを追加し、テストをもう一度実行します。正規表現として無効なパターンは普通の文字列として照合し、`CONFIG-ERROR` と記録します。Windows のパスは `C:/work/originals` のようにスラッシュ区切りで書きます。削除対象が相対パスの場合は、元の引数と、削除時点の作業フォルダを基準に解決したパスの両方を照合します。

ここの編集はご自身で行ってください。guard 自身のファイルを書き換える代表的なコマンドは止めますが、間接的な書き換えは通ることがあります。`settings.example.json` では、`guard*` に対する `Edit` の禁止ルールが `guard.js` と `guard-runcode-allowlist.txt` を保護します。`test-guard.js` は個別のルールで保護します。

任意の機能: `playwright-cli run-code` を制限するには、`hooks/guard-runcode-allowlist.example.txt` を `~/.claude/hooks/guard-runcode-allowlist.txt` にコピーし、読み取り専用と確認したスクリプトをフルパスで書きます。インストーラはこのファイルをコピーしません。リストが有効なときは登録したパスを `--filename=PATH` または `--filename PATH` で渡します。位置引数はコード本文として扱うため、公開用の許可フラグが必要です。

`node tools/install.js --home <フォルダ> --print-settings` で `<フォルダ>/.claude/hooks` に試用コピーを作れます。`node "<フォルダ>/.claude/hooks/test-guard.js"` でそのコピーを確認します。Claude Code で使うには、このリポジトリの `settings.generated.json` の `hooks` と `permissions` を、Claude Code が読む `settings.json` に統合してください。生成した hook コマンドはコピー先を指します。生成した `Edit` の禁止ルールは、`~/.claude` 側のルール（許可フラグと run-code の allowlist を含む）を残したまま、コピー先のスクリプトのルールを足します。実行時の guard は実ホームから許可フラグと run-code の allowlist を読み、その下にログを書きます。

## 止められたコマンドをどうしても実行するとき

許可は Claude ではなく、あなたが出します。次のどちらかを使います。

- その1回の起動にだけ環境変数を付ける。Git Bash なら `CLAUDE_ALLOW_DESTRUCTIVE=1 claude` です。PowerShell なら `$env:CLAUDE_ALLOW_DESTRUCTIVE='1'; claude` で起動し、変数がそのシェルに残るので、終わったら `Remove-Item Env:CLAUDE_ALLOW_DESTRUCTIVE` を実行します。ブラウザ操作は `CLAUDE_ALLOW_PUBLISH` です。
- 自分のシェルで、空ファイル `~/.claude/guard-allow/destructive` または `~/.claude/guard-allow/publish` を作り、終わったらすぐ消す。

Claude Code の中からフラグを作る代表的なコマンドは止めますが、間接的な作成は通ることがあります。既存のフラグを消す操作は、この自己保護の対象外です（強制削除などの、ほかの削除の規則は掛かります）。作業が終わったら自分でフラグを消してください。

## できないこと

guard は、事故で打ちがちな代表的なコマンドを止める安全網です。コマンドの文字列を調べる仕組みで、セキュリティの境界としては使えません。Claude Code が間接的な書き方で guard を無効にすることは防ぎきれないため、`settings.json` の `permissions.deny`・`permissions.ask` とバックアップを併用してください。

- パイプの先、`ForEach-Object` のブロック内、`find -exec sh -c` の中、改行をまたいだコード内の削除は見逃すことがあります。スクリプトファイルの中身は調べません。`robocopy` などが実行時に選ぶファイルも、自己保護の判定から漏れることがあります。
- `Get-ChildItem ... | Remove-Item` のように上流で選んだ保護ファイルの削除は見逃すことがあります。一方、`Remove-Item` の `-Filter`・`-Include` で通常ファイルだけに絞っても、削除を止めることがあります。
- Claude in Chrome の `computer` でスクリーンショットを撮る場合にも publish フラグが必要です。バージョンを指定した `playwright-cli run-code` の呼び出しは、任意の allowlist の照合から漏れることがあります。
- PowerShell の `git clean` で末尾が `\` のパスを渡すと、その後ろのオプションを見落とすことがあります。`del`・`rd` の再帰削除の判定では、パス中の `/a/s/` を `/s` スイッチと誤認することがあります。
- guard 自身と許可フラグを守る判定も、普通の書き方の一部を見逃します。たとえば PowerShell の `$null = New-Item ...`、Git Bash のパスの中の `${HOME}`、`Remove-Item` のコンマ区切りのリスト、`Copy-Item` などのコピー元を `@(...)` の配列で渡す形です。
- 逆に、フォルダの中身を `~/.claude` の直下へ直接コピーする形（`cp -RT <フォルダ> ~/.claude`・`cp -R <フォルダ>/. ~/.claude/`）は、中身が通常のファイルだけでも止めます。中身はコピーの実行前に変わりうるので、読まずに宛先で判定します。`~/.claude/<サブフォルダ>` を宛先にしてください。一方で、中身を読まないため、`.claude` を含むフォルダの中身をホーム直下へコピーする形（`cp -R <フォルダ>/. ~/`）、PowerShell から GNU の `cp.exe -T` を呼ぶ形は見逃します。`rsync -T <一時フォルダ>` は、一時フォルダの名前が許可フラグと同じだと誤って止めることがあります。
- Git の引数に含まれる `rm` に削除の規則が反応することがあります。PID を明示した停止とプロセスの確認を続けて書いた場合にも、停止を拒否することがあります。
- ワイルドカードはコマンドの判定時点で、対象フォルダ直下の名前と照合します。その後の変更、隠しファイルの展開規則、再帰グロブの展開までは追いません。フォルダを特定できない場合や一覧を読めない場合は、その削除を止めます。
- `git checkout -- .`、`git restore .`、`>` による通常ファイルの上書きは止めません。
- `git push origin main` や `curl` のような、通常の公開・送信コマンドは止めません。publish フラグの対象はブラウザ操作と、任意の allowlist を置いた時の未登録の `playwright-cli run-code` だけです。
- 内部エラーのときはコマンドを通します（fail-open）。ログに書き込める場合は `FAIL-OPEN` と記録します。

## 確認した環境

- Windows 11 の PowerShell 5.1 と Git Bash。作者は同じ判定処理を日常の Claude Code で使っています。
- macOS と Linux は作者の実機では未確認です。コードは OS 固有の依存がない Node.js です。動作の報告を歓迎します。

テストは hook 形式の JSON を `guard.js` に渡し、終了コードを確かめます。一時フォルダだけを使い、あなたの `~/.claude` には触れません。

## 作り方について

このプロジェクトは、AI（Claude Code と Codex）を大きく活用して作りました。作者が指示と確認を行い、テストで期待する動作を定めています。

## ライセンス

MIT です。[LICENSE](LICENSE) を参照してください。無保証です。失うと困るものはバックアップしてください。
