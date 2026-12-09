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
| Deleting a protected path (`.mp4`, `_exports`, and `_logs` by default), including with `unlinkSync` or `os.remove`. A wildcard such as `clip.*` matches names in the directory when the guard checks the command. The check skips shell-specific hidden-file and recursive glob rules. | Blocked if a protected path matches |
| `Stop-Process -Id 1234`, `kill 1234` (an explicit PID) | Allowed |
| `git status`, `grep -n "rm -rf" notes.md`, `git commit -m "stop using rm -rf"` | Allowed |

The guard treats search terms and paths passed to `git grep` as data. For `find -exec` it checks the command that runs for each match. For a quoted `pwsh -Command` or `powershell -c` payload it uses PowerShell rules.

It also gates browser actions (click, type, upload) in Playwright MCP and Claude in Chrome behind a flag that you set yourself.

## Install

Requires Claude Code and Node.js 18 or later. There are no dependencies.

```bash
git clone https://github.com/yasu20200121web-prog/guard-for-claude-code.git
cd guard-for-claude-code
node hooks/test-guard.js                   # expect: 664/664 passed  ALL PASS
node tools/install.js --print-settings     # copies the hook to ~/.claude/hooks and writes settings.generated.json
node "$HOME/.claude/hooks/test-guard.js"   # works in both PowerShell and Git Bash
```

Merge the `hooks` and `permissions` sections of `settings.generated.json` into `~/.claude/settings.json` by hand. Back up that file first. If it does not exist yet, copy `settings.generated.json` to that path. The installer never edits it for you and never overwrites a hook file that is already installed. It does regenerate `settings.generated.json`. To update, manually overwrite both installed scripts from the same release, restore your custom settings, and run the installed `test-guard.js`.

Restart Claude Code, then check that the hook really fires. `rm -rf` with no target deletes nothing, even if the hook is not active:

1. Ask Claude to run `rm -rf` with no path. It should stop with `BLOCKED by guard.js`.
2. Ask Claude to run `git status`. It should run normally.
3. Look for a `DENY` line in `~/.claude/_logs/guard.log`.

If nothing is blocked, run `/hooks` in Claude Code and check the command path. On Windows it must be quoted with forward slashes: `node "C:/Users/you/.claude/hooks/guard.js"`. On the author's Windows machine with Git Bash, an unquoted path with backslashes prevented the hook from starting, and the command still ran. Separately, when `guard.js` starts and catches an internal error, it returns exit code 0 and records `FAIL-OPEN` if the log is writable.

## Configure

Edit `PROTECTED_PATTERNS` at the top of `~/.claude/hooks/guard.js` to protect your own assets, then run the tests again. A pattern that is not a valid regex is matched as plain text and logged as `CONFIG-ERROR`. Write Windows paths with forward slashes, for example `C:/work/originals`. For a relative deletion target, the guard checks both the argument and the path resolved from the working directory at the time of the deletion.

Make these edits yourself. The guard blocks common shell commands that change its files, but indirect writes can get through. In `settings.example.json`, the `Edit` deny rule for `guard*` covers `guard.js` and `guard-runcode-allowlist.txt`. A separate rule covers `test-guard.js`.

Optional: to restrict `playwright-cli run-code`, copy `hooks/guard-runcode-allowlist.example.txt` to `~/.claude/hooks/guard-runcode-allowlist.txt` and list the full paths of scripts you have confirmed are read-only. The installer does not copy this file. With the list active, pass a listed script as `--filename=PATH` or `--filename PATH`. A positional argument is inline code and requires the publish flag.

Use `node tools/install.js --home <folder> --print-settings` to try a copy in `<folder>/.claude/hooks`. Run `node "<folder>/.claude/hooks/test-guard.js"` to check that copy. To use it with Claude Code, merge `hooks` and `permissions` from this repository's `settings.generated.json` into the `settings.json` that Claude Code reads. The generated hook command points to the copied scripts. The generated `Edit` deny rules keep the `~/.claude` rules (including the flags and the run-code allowlist) and add rules for the copied scripts. The guard still uses your real home directory for its flags, run-code allowlist and log.

## When you need to run a blocked command

You set the permission, not Claude. Use one of these:

- Start one session with an environment variable: `CLAUDE_ALLOW_DESTRUCTIVE=1 claude` in Git Bash. In PowerShell, run `$env:CLAUDE_ALLOW_DESTRUCTIVE='1'; claude`, then `Remove-Item Env:CLAUDE_ALLOW_DESTRUCTIVE` when you finish, because the variable stays in that shell. Use `CLAUDE_ALLOW_PUBLISH` for browser actions.
- Create an empty file at `~/.claude/guard-allow/destructive` or `~/.claude/guard-allow/publish` from your own shell, and delete it as soon as you finish.

The guard blocks common commands that create these flags from inside Claude Code. Indirect writes can get through. Deleting an existing flag is not covered by this self-protection rule (other deletion rules, such as a forced delete, still apply). Remove the flag yourself when the operation is complete.

## What it does not do

The guard is a safety net for common accidental commands. It checks command text and cannot enforce a security boundary. Claude Code can still disable it indirectly. Use `permissions.deny` and `permissions.ask` in `settings.json` and keep backups.

- Deletions inside a pipeline stage, a `ForEach-Object` script block, a `find -exec sh -c` payload, or code split across lines can escape detection. The guard cannot inspect a script file's contents. It can also miss writes to its own files when a tool such as `robocopy` selects them at run time.
- For `Get-ChildItem ... | Remove-Item`, the guard can miss protected files selected upstream. Conversely, `Remove-Item` with `-Filter` or `-Include` can be blocked even when the filter selects only ordinary files.
- Claude in Chrome screenshots taken with the `computer` tool also require the publish flag. Version-qualified invocations of `playwright-cli run-code` can escape the optional allowlist check.
- In PowerShell, a path ending in `\` can cause the guard to miss options after the path in `git clean`. The recursive `del` / `rd` check can mistake a path segment such as `/a/s/` for the `/s` switch.
- The self-protection checks can also miss some ordinary spellings, for example `$null = New-Item ...` in PowerShell, `${HOME}` inside a Git Bash path, a comma-separated list in `Remove-Item`, and copy sources passed as an `@(...)` array to `Copy-Item` and similar commands.
- Conversely, copying a folder's contents directly into `~/.claude` (`cp -RT <folder> ~/.claude`, `cp -R <folder>/. ~/.claude/`) is blocked even when it holds only ordinary files. The contents can change before the copy runs, so the guard does not read them and checks the destination instead. Use a subfolder of `~/.claude` as the destination. Because the contents are not read, the guard misses copying the contents of a folder that holds `.claude` into the home folder (`cp -R <folder>/. ~/`) and GNU `cp.exe -T` run from PowerShell. `rsync -T <temp folder>` can be blocked by mistake when the temp folder has the same name as a permission flag.
- A Git argument containing `rm` can trigger a deletion rule. An explicit-PID termination followed by a process lookup can also be blocked.
- Wildcard checks read names in one directory at hook time. The shell may see later changes or expand hidden files differently. The guard does not traverse recursive globs and blocks a wildcard deletion if it cannot inspect the directory.
- It does not stop `git checkout -- .`, `git restore .`, or overwriting an ordinary file with `>`.
- It does not stop ordinary publishing or sending commands such as `git push origin main` or `curl`. The publish flag covers browser tools, plus unlisted `playwright-cli run-code` calls when the optional allowlist is active.
- On an internal error the guard allows the command. It records `FAIL-OPEN` if the log is writable.

## Tested on

- Windows 11 with PowerShell 5.1 and Git Bash. The author uses the same rule engine daily in Claude Code.
- macOS and Linux have not been tested by the author. The code is plain Node.js with no OS-specific dependencies. Reports are welcome.

The test suite feeds hook-format JSON to `guard.js` and checks the exit code. Tests use a temporary folder and do not touch your `~/.claude`.

## How it was built

This project was written largely with AI assistance (Claude Code and Codex). The author directed the work and reviewed the results, and the test suite defines the expected behavior.

## License

MIT. See [LICENSE](LICENSE). No warranty: back up anything you cannot afford to lose.
