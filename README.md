# guard for Claude Code

A PreToolUse hook that stops Claude Code from running destructive commands, with first-class support for PowerShell and Git Bash on Windows.

English | [日本語](README.ja.md)

Unofficial. Not affiliated with or endorsed by Anthropic.

It exists because of a real accident. Claude Code ran this to close a test window:

```powershell
Get-Process | Where-Object MainWindowTitle -eq 'demo' | Stop-Process -Force
```

On that machine one Windows Terminal process was hosting every window and tab, so the command closed all of them, including the one running Claude Code. Each rule here comes from a failure like that one, and each is pinned by a regression test.

## What it stops

| Claude tries | Result |
|---|---|
| `rm -rf build`, `rm -r build`, `find . -delete` | Blocked |
| `Remove-Item x -Recurse -Force`, `Remove-Item x -r -fo` | Blocked |
| `Stop-Process -Name node`, `kill -Name WindowsTerminal`, `Get-Process chrome \| Stop-Process` | Blocked |
| `git push --force`, `git reset --hard`, `git clean -fd`, `git branch -D x` | Blocked |
| `node -e "fs.rmSync('x',{recursive:true})"`, `python -c "shutil.rmtree('x')"` | Blocked |
| Deleting a file that matches your protected patterns (`.mp4`, `_exports`, and `_logs` by default), including from a protected working directory or with `unlinkSync` or `os.remove` | Blocked |
| `Stop-Process -Id 1234`, `kill 1234` (an explicit PID) | Allowed |
| `git status`, `grep -n "rm -rf" notes.md`, `git commit -m "stop using rm -rf"` | Allowed |

The second half matters as much as the first. A guard that fires on the words in a search or a commit message gets switched off. This one splits the command into statements and judges what actually runs, so text that only mentions a dangerous command goes through.

It also gates browser actions (click, type, upload) in Playwright MCP and Claude in Chrome behind a flag that you set yourself.

## Install

Requires Claude Code and Node.js 18 or later. There are no dependencies.

```bash
git clone https://github.com/yasu20200121web-prog/guard-for-claude-code.git
cd guard-for-claude-code
node hooks/test-guard.js                   # expect: 448/448 passed  ALL PASS
node tools/install.js --print-settings     # copies the hook to ~/.claude/hooks and writes settings.generated.json
node "$HOME/.claude/hooks/test-guard.js"   # works in both PowerShell and Git Bash
```

Merge the `hooks` and `permissions` sections of `settings.generated.json` into `~/.claude/settings.json` by hand. Back up that file first. The installer never edits it for you and never overwrites a hook file that is already installed. It does regenerate `settings.generated.json`.

Restart Claude Code, then check that the hook really fires. `rm -rf` with no target deletes nothing, even if the hook is not active:

1. Ask Claude to run `rm -rf` with no path. It should stop with `BLOCKED by guard.js`.
2. Ask Claude to run `git status`. It should run normally.
3. Look for a `DENY` line in `~/.claude/_logs/guard.log`.

If nothing is blocked, run `/hooks` in Claude Code and check the command path. On Windows it must be quoted with forward slashes: `node "C:/Users/you/.claude/hooks/guard.js"`. An unquoted path with backslashes breaks when the hook runs through Git Bash. A broken hook does not block, so the command still runs, and any hook error is easy to miss.

## Configure

Edit `PROTECTED_PATTERNS` at the top of `~/.claude/hooks/guard.js` to protect your own assets, then run the tests again. A pattern that is not a valid regex is matched as plain text and logged as `CONFIG-ERROR`.

The guard also blocks common commands that change its own files under `~/.claude/hooks`, and `settings.example.json` denies the file-editing tools there, so make these edits yourself.

Optional: to restrict `playwright-cli run-code`, copy `hooks/guard-runcode-allowlist.example.txt` to `~/.claude/hooks/guard-runcode-allowlist.txt` and list the full paths of scripts you have confirmed are read-only. The installer does not copy this file.

`install.js --home <folder>` only chooses where files are copied. An installed hook still reads its flags and log from your real home folder.

## When you need to run a blocked command

You set the permission, not Claude. Use one of these:

- Start one session with an environment variable: `CLAUDE_ALLOW_DESTRUCTIVE=1 claude` in Git Bash. In PowerShell, run `$env:CLAUDE_ALLOW_DESTRUCTIVE='1'; claude`, then `Remove-Item Env:CLAUDE_ALLOW_DESTRUCTIVE` when you finish, because the variable stays in that shell. Use `CLAUDE_ALLOW_PUBLISH` for browser actions.
- Create an empty file at `~/.claude/guard-allow/destructive` or `~/.claude/guard-allow/publish` from your own shell, and delete it as soon as you finish.

The guard blocks common commands that would create these flags from inside Claude Code. That check is pattern matching too, so keep the habit of removing the flag yourself.

## What it does not do

- It is a seat belt, not a sandbox. It matches command text, so it cannot see inside a script file, and a command rewritten in an unusual way can get through.
- It does not stop `git checkout -- .`, `git restore .`, or overwriting a file with `>`.
- It does not stop ordinary publishing or sending commands such as `git push origin main` or `curl`. The publish flag covers browser tools only.
- It fails open. On an internal error it allows the command and writes `FAIL-OPEN` to the log, so a bug cannot wedge your work.
- Keep `permissions.deny` and `permissions.ask` in your settings, and keep backups.

## Tested on

- Windows 11 with PowerShell 5.1 and Git Bash. The author uses the same rule engine daily in Claude Code.
- macOS and Linux have not been tested by the author. The code is plain Node.js with no OS-specific dependencies. Reports are welcome.

The test suite feeds hook-format JSON to `guard.js` and checks the exit code. Tests use a temporary folder and do not touch your `~/.claude`.

## How it was built

This project was written largely with AI assistance (Claude Code and Codex). The author directed the work and reviewed the results, and the test suite defines the expected behavior.

## License

MIT. See [LICENSE](LICENSE). No warranty: back up anything you cannot afford to lose.
