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
| 保護パターンに一致するファイルの削除（既定は `.mp4`、`_exports`、`_logs`）。保護フォルダ内での削除や `unlinkSync`、`os.remove` も含む | 止める |
| `Stop-Process -Id 1234`、`kill 1234`（PID を明示） | 通す |
| `git status`、`grep -n "rm -rf" notes.md`、`git commit -m "stop using rm -rf"` | 通す |

通すものも同じくらい重要です。検索語やコミットメッセージの文字に反応するガードは、いずれ外されてしまいます。このガードはコマンドを文に分け、実際に実行される部分で判定します。

Playwright MCP と Claude in Chrome のブラウザ操作（クリック、入力、アップロード）も、あなたが許可フラグを立てるまで止めます。

## 導入

Claude Code と Node.js 18 以上が必要です。依存パッケージはありません。

```bash
git clone https://github.com/yasu20200121web-prog/guard-for-claude-code.git
cd guard-for-claude-code
node hooks/test-guard.js                   # 448/448 passed  ALL PASS になること
node tools/install.js --print-settings     # ~/.claude/hooks へコピーし、settings.generated.json を生成
node "$HOME/.claude/hooks/test-guard.js"   # PowerShell と Git Bash のどちらでも動く書き方
```

`settings.generated.json` の `hooks` と `permissions` を、`~/.claude/settings.json` に手で統合します。先にバックアップを取ってください。インストーラはこのファイルを編集せず、導入済みの hook ファイルも上書きしません。`settings.generated.json` は毎回作り直します。

Claude Code を再起動し、実際に止まることを確かめます。対象を指定しない `rm -rf` は、hook が動いていなくても何も消しません。

1. Claude に、パスを付けない `rm -rf` の実行を頼む。`BLOCKED by guard.js` で止まれば正常です。
2. Claude に `git status` の実行を頼む。普通に実行されれば正常です。
3. `~/.claude/_logs/guard.log` に `DENY` の行があることを確認する。

止まらないときは、Claude Code で `/hooks` を開き、コマンドのパスを確認してください。Windows では `node "C:/Users/you/.claude/hooks/guard.js"` のように、クォートとスラッシュ区切りで書きます。クォートなしのバックスラッシュ区切りは Git Bash 経由で壊れます。壊れた hook は止めないのでコマンドはそのまま実行され、hook のエラーも見落としがちです。

## 設定

`~/.claude/hooks/guard.js` の先頭にある `PROTECTED_PATTERNS` に、消えると困るものを追加し、テストをもう一度実行します。正規表現として無効なパターンは普通の文字列として照合し、`CONFIG-ERROR` と記録します。

`~/.claude/hooks` にある guard 自身のファイルを書き換える代表的なコマンドも止めます。`settings.example.json` はファイル編集ツールでの編集も禁止するので、ここの編集はご自身で行ってください。

任意の機能: `playwright-cli run-code` を制限するには、`hooks/guard-runcode-allowlist.example.txt` を `~/.claude/hooks/guard-runcode-allowlist.txt` にコピーし、読み取り専用と確認したスクリプトをフルパスで書きます。インストーラはこのファイルをコピーしません。

`install.js --home <フォルダ>` が変えるのはコピー先だけです。導入した hook は、許可フラグとログを実際のホームフォルダから読み書きします。

## 止められたコマンドをどうしても実行するとき

許可は Claude ではなく、あなたが出します。次のどちらかを使います。

- その1回の起動にだけ環境変数を付ける。Git Bash なら `CLAUDE_ALLOW_DESTRUCTIVE=1 claude` です。PowerShell なら `$env:CLAUDE_ALLOW_DESTRUCTIVE='1'; claude` で起動し、変数がそのシェルに残るので、終わったら `Remove-Item Env:CLAUDE_ALLOW_DESTRUCTIVE` を実行します。ブラウザ操作は `CLAUDE_ALLOW_PUBLISH` です。
- 自分のシェルで、空ファイル `~/.claude/guard-allow/destructive` または `~/.claude/guard-allow/publish` を作り、終わったらすぐ消す。

Claude Code の中からこのフラグを作る代表的なコマンドは、guard が止めます。ただしこれもパターン判定なので、フラグは自分で消す習慣を続けてください。

## できないこと

- シートベルトであって、サンドボックスではありません。コマンドの文字列で判定するので、スクリプトファイルの中身は見えず、珍しい書き方は通ることがあります。
- `git checkout -- .`、`git restore .`、`>` による上書きは止めません。
- `git push origin main` や `curl` のような、通常の公開・送信コマンドは止めません。publish フラグの対象はブラウザ操作だけです。
- 内部エラーのときは通します（fail-open）。ログには `FAIL-OPEN` と記録します。不具合で作業が止まり続けるのを避けるためです。
- settings の `permissions.deny` と `permissions.ask`、それにバックアップも併用してください。

## 確認した環境

- Windows 11 の PowerShell 5.1 と Git Bash。作者は同じ判定処理を日常の Claude Code で使っています。
- macOS と Linux は作者の実機では未確認です。コードは OS 固有の依存がない Node.js です。動作の報告を歓迎します。

テストは hook 形式の JSON を `guard.js` に渡し、終了コードを確かめます。一時フォルダだけを使い、あなたの `~/.claude` には触れません。

## 作り方について

このプロジェクトは、AI（Claude Code と Codex）を大きく活用して作りました。作者が指示と確認を行い、テストで期待する動作を定めています。

## ライセンス

MIT です。[LICENSE](LICENSE) を参照してください。無保証です。失うと困るものはバックアップしてください。
