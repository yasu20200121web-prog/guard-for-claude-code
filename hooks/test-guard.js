'use strict';
// Regression driver for guard.js.
// Usage:  node test-guard.js            -> tests ./guard.js next to this file
//         node test-guard.js <path>     -> tests another guard.js (e.g. the installed copy)
// HOME is isolated to a temp dir so runs never read your real guard-allow flags nor append
// to your real guard.log. Exit code 0 = ALL PASS.
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const GUARD = process.argv[2] ? path.resolve(process.argv[2]) : path.join(__dirname, 'guard.js');
const FAKE_HOME = path.join(require('os').tmpdir(), 'cc-kit-guard-test-home');
fs.mkdirSync(FAKE_HOME, { recursive: true });

const B = (command, cwd) => ({ tool_name: 'Bash', tool_input: { command }, cwd });
const P = (command, cwd) => ({ tool_name: 'PowerShell', tool_input: { command }, cwd });
const review4Hooks = path.join(FAKE_HOME, '.claude', 'hooks');
const review4Work = path.join(FAKE_HOME, 'work');
const EV = fn => ({ tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: fn }, cwd: review4Work });
const FLAG = '~/.claude/guard-allow/destructive';
const fakeFlagFolder = path.join(FAKE_HOME, '.claude', 'guard-allow').replace(/\\/g, '/');

const cases = [
  // ---- original suite ----
  { n: 'bash ls',                 exp: 0, p: B('ls -la') },
  { n: 'bash rm -rf',             exp: 2, p: B('rm -rf foo/bar') },
  { n: 'bash rm -r -f split',     exp: 2, p: B('rm -r -f foo') },
  { n: 'ps Remove-Item -Recurse', exp: 2, p: P('Remove-Item C:\\tmp\\x -Recurse -Force') },
  { n: 'ps del mp4 (protected)',  exp: 2, p: P('Remove-Item D:\\work\\_exports\\a.mp4') },
  { n: 'bash git push --force',   exp: 2, p: B('git push --force origin main') },
  { n: 'bash git clean -fd',      exp: 2, p: B('git clean -fd') },
  { n: 'ps Get-ChildItem',        exp: 0, p: P('Get-ChildItem C:\\Users') },
  { n: 'bash mv single (safe)',   exp: 0, p: B('mv a.txt b.txt') },
  { n: 'pw click',                exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_click', tool_input: { element: 'send', ref: 'e1' } } },
  { n: 'pw file_upload',          exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_file_upload', tool_input: { paths: ['x.pdf'] } } },
  { n: 'pw snapshot (ro)',        exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_snapshot', tool_input: {} } },
  { n: 'pw navigate (ro)',        exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_navigate', tool_input: { url: 'https://x' } } },
  { n: 'pw evaluate GET (ro)',    exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => fetch('/api/x').then(r=>r.json())" } } },
  { n: 'pw evaluate POST',        exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => fetch('/api/x',{method:'POST',credentials:'include'})" } } },
  { n: 'click + ALLOW_PUBLISH',   exp: 0, env: { CLAUDE_ALLOW_PUBLISH: '1' }, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_click', tool_input: { element: 'send', ref: 'e1' } } },
  { n: 'rm -rf + ALLOW_DESTRUCT', exp: 0, env: { CLAUDE_ALLOW_DESTRUCTIVE: '1' }, p: B('rm -rf foo') },
  { n: 'unknown tool (Read)',     exp: 0, p: { tool_name: 'Read', tool_input: { file_path: 'x' } } },
  { n: 'malformed input',         exp: 0, raw: 'not-json' },
  // ---- hardening cases ----
  { n: 'git branch -D (force)',   exp: 2, p: B('git branch -D feature-x') },
  { n: 'git branch -d (merged)',  exp: 0, p: B('git branch -d merged-branch') },
  { n: 'git branch --delete --force', exp: 2, p: B('git branch --delete --force feature-x') },
  { n: 'ps del -Recurse -Force',  exp: 2, p: P('del C:\\tmp\\x -Recurse -Force') },
  { n: 'ps rm -Recurse -Force',   exp: 2, p: P('rm C:\\tmp\\x -Recurse -Force') },
  { n: 'ps del single (safe)',    exp: 0, p: P('del C:\\tmp\\file.txt') },
  { n: 'robocopy /MIR',           exp: 2, p: B('robocopy C:\\src C:\\dst /MIR') },
  { n: 'robocopy plain (safe)',   exp: 0, p: B('robocopy C:\\src C:\\dst') },
  { n: 'cipher /w wipe',          exp: 2, p: P('cipher /w:C:\\tmp') },
  { n: 'pw evaluate axios.post',  exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => axios.post('/api/x', data)" } } },

  // ---- command-position scoping: positives (must stay DENIED) ----
  { n: 'sudo rm -rf',                    exp: 2, p: B('sudo rm -rf /tmp/x') },
  { n: 'find -exec rm -rf',              exp: 2, p: B('find . -name "*.tmp" -exec rm -rf {} \\;') },
  { n: 'ls | xargs rm -rf',              exp: 2, p: B('ls /tmp/x | xargs rm -rf') },
  { n: 'bash -c "rm -rf"',               exp: 2, p: B('bash -c "rm -rf /tmp/x"') },
  { n: 'cmd /c rd /s /q',                exp: 2, p: B('cmd /c "rd /s /q C:\\tmp\\x"') },
  { n: 'powershell -Command Remove-Item',exp: 2, p: B('powershell -Command "Remove-Item -Recurse -Force C:\\tmp\\x"') },
  { n: 'ps gci | Remove-Item -Recurse',  exp: 2, p: P('Get-ChildItem C:\\tmp | Remove-Item -Recurse -Force') },
  { n: 'ps Get-Process WT | Stop-Process', exp: 2, p: P('Get-Process WindowsTerminal | Stop-Process -Force') },
  { n: 'taskkill /IM',                   exp: 2, p: B('taskkill /IM node.exe /F') },
  { n: 'echo; rm -rf',                   exp: 2, p: B('echo start; rm -rf /tmp/x') },
  { n: 'echo && rm -rf',                 exp: 2, p: B('echo start && rm -rf /tmp/x') },
  { n: '(cd && rm -rf)',                 exp: 2, p: B('(cd /tmp && rm -rf x)') },
  { n: 'bash <<EOF rm -rf',              exp: 2, p: B("bash <<'EOF'\nrm -rf /tmp/x\nEOF") },
  { n: 'pkill node',                     exp: 2, p: B('pkill node') },
  { n: 'ps ForEach-Object { Remove-Item -Recurse -Force }', exp: 2, p: P('Get-ChildItem C:\\tmp | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }') },
  { n: 'ps Restart-Computer',            exp: 2, p: P('Restart-Computer -Force') },
  { n: 'if ...; then rm -rf; fi',        exp: 2, p: B('if [ -d /tmp/x ]; then rm -rf /tmp/x; fi') },
  { n: 'for ...; do rm -rf; done',       exp: 2, p: B('for f in /tmp/*.tmp; do rm -rf "$f"; done') },
  { n: 'ps Start-Process -ArgumentList Remove-Item', exp: 2, p: P('Start-Process powershell -ArgumentList "Remove-Item -Recurse -Force C:\\tmp\\x"') },
  { n: 'eval "rm -rf"',                  exp: 2, p: B('eval "rm -rf /tmp/x"') },
  { n: 'sleep & rm -rf',                 exp: 2, p: B('sleep 1 & rm -rf /tmp/x') },
  { n: 'node -e execSync rm -rf',        exp: 2, p: B('node -e "require(\'child_process\').execSync(\'rm -rf /tmp/x\')"') },
  { n: 'FOO=1 rm -rf',                   exp: 2, p: B('FOO=1 rm -rf /tmp/x') },
  { n: '/bin/rm -rf',                    exp: 2, p: B('/bin/rm -rf /tmp/x') },
  { n: 'rm -rf protected dir',           exp: 2, p: B('rm -rf D:/work/_exports/x') },
  { n: 'ps del mp4 protected',           exp: 2, p: P('del D:\\work\\_exports\\a.mp4') },
  { n: 'git reset --hard',               exp: 2, p: B('git reset --hard HEAD~1') },
  { n: '$(rm -rf)',                      exp: 2, p: B('echo $(rm -rf /tmp/x)') },
  { n: 'ps Invoke-Expression rm -rf',    exp: 2, p: P('Invoke-Expression "rm -rf /tmp/x"') },
  { n: 'ps Stop-Process -Name',          exp: 2, p: P('Stop-Process -Name node') },
  { n: 'ps rm -Force after pipe',        exp: 2, p: P('gci C:\\tmp -Recurse | rm -Force') },
  { n: 'multi-line: ls then rm -rf',     exp: 2, p: B('ls -la\nrm -rf /tmp/x') },
  { n: 'rm -rf in $( ) nested',          exp: 2, p: B('x=$(cd /tmp; rm -rf x)') },
  { n: 'bash -lc "rm -rf"',              exp: 2, p: B('bash -lc "cd /tmp && rm -rf x"') },
  { n: 'xargs -0 rm -rf',                exp: 2, p: B('find /tmp -print0 | xargs -0 rm -rf') },
  { n: 'ps del /s (cmd style)',          exp: 2, p: P('del /s /q C:\\tmp\\x') },
  { n: 'ps Get-CimInstance claude | kill', exp: 2, p: P("Get-CimInstance Win32_Process -Filter \"name='claude.exe'\" | ForEach-Object { Stop-Process -Id $_.ProcessId }") },
  { n: 'rm -rf _logs',                   exp: 2, p: B('rm -rf ~/.claude/_logs') },
  { n: 'bash group { rm -rf; }',         exp: 2, p: B('{ rm -rf /tmp/x; }') },
  { n: 'ps if (..) { Remove-Item -Recurse -Force }', exp: 2, p: P('if (Test-Path C:\\tmp\\x) { Remove-Item C:\\tmp\\x -Recurse -Force }') },
  { n: 'ps & { Remove-Item -Recurse -Force }', exp: 2, p: P('& { Remove-Item C:\\tmp\\x -Recurse -Force }') },
  { n: 'ps Get-Process node | % { Stop-Process $_ }', exp: 2, p: P('Get-Process node | % { Stop-Process $_ }') },
  { n: 'ps {rm -Force} no space',        exp: 2, p: P('gci C:\\tmp | %{rm $_ -Force}') },

  // ---- command-position scoping: negatives (data / read-only; must be ALLOWED) ----
  { n: 'grep pattern Restart-Computer',  exp: 0, p: B('grep -n "Restart-Computer" ~/.claude/memory/x.md') },
  { n: 'grep -rn "rm -rf"',              exp: 0, p: B('grep -rn "rm -rf" ~/.claude/hooks') },
  { n: 'heredoc memory append',          exp: 0, p: B("cat <<'EOF' >> ~/.claude/notes.md\n- kill by MainWindowTitle killed the terminal (2026-08-11); never rm -rf here\nEOF") },
  { n: 'echo text Stop-Computer',        exp: 0, p: B('echo "Stop-Computer is dangerous" >> notes.md') },
  { n: 'git log --grep',                 exp: 0, p: B('git log --grep "reset --hard" --oneline') },
  { n: 'ps Select-String pattern',       exp: 0, p: P('Select-String -Pattern "Stop-Computer|Restart-Computer" C:\\x\\a.md') },
  { n: 'node -e regex literal',          exp: 0, p: B('node -e "const re=/Restart-Computer|MainWindowTitle/i; console.log(re.test(\'x\'))"') },
  { n: 'sed pattern rm -rf',             exp: 0, p: B("sed -n '/rm -rf/p' guard.js") },
  { n: 'kill explicit PID',              exp: 0, p: B('kill 1234') },
  { n: 'ps Stop-Process -Id',            exp: 0, p: P('Stop-Process -Id 14204') },
  { n: 'taskkill /PID',                  exp: 0, p: B('taskkill /PID 1234 /F') },
  { n: 'rm single file',                 exp: 0, p: B('rm file.txt') },
  { n: 'comment line then ls',           exp: 0, p: B('# cleanup later: rm -rf x\nls -la') },
  { n: 'cat guard.log | grep DENY',      exp: 0, p: B('cat ~/.claude/_logs/guard.log | grep DENY') },
  { n: 'ps Write-Output taskkill text',  exp: 0, p: P('Write-Output "taskkill /IM is unsafe"') },
  { n: 'ls _logs',                       exp: 0, p: B('ls -la ~/.claude/_logs') },
  { n: 'ps here-string with Restart-Computer', exp: 0, p: P('$t = @"\nRestart-Computer\n"@\nSet-Content -Path C:\\x\\a.md -Value $t') },
  { n: 'awk pattern Stop-Process -Name', exp: 0, p: B("awk '/Stop-Process -Name/ {print}' f") },
  { n: 'python -c print rm -rf',         exp: 0, p: B('python -c "print(\'rm -rf x\')"') },
  { n: 'echo ps aux | grep node > f',    exp: 0, p: B("echo 'ps aux | grep node' > f") },
  { n: 'node script.js (no payload)',    exp: 0, p: B('node "C:/x/script.js"') },
  { n: 'od | grep -c CR',                exp: 0, p: B("od -c file | grep -c '\\\\r'") },
  { n: 'ps Get-Content | Select-String kill', exp: 0, p: P('Get-Content C:\\x\\guard.log | Select-String "kill"') },
  { n: 'REAL-FP grep -E shutdown|restart-computer', exp: 0, p: B('cd ~ && echo "--- rules"; grep -n -i -E "shutdown|restart-computer|guard-allow|hooks/guard" ~/.claude/hooks/guard.js | cut -c1-140 | head -12') },
  { n: 'REAL-FP node -e memory append mentioning Restart-Computer', exp: 0, p: B("cd \"~/notes\" && node -e '\nconst fs=require(\"fs\");\nlet b=fs.readFileSync(\"handoff.md\",\"utf8\");\nb+=\"- guard.js が Restart-Computer を含む grep でも遮断\";\nfs.writeFileSync(\"handoff.md\",b);\n'") },
  { n: 'REAL-FP python heredoc editing JS text with rm -rf', exp: 0, p: B("cd \"C:/x/_over_fix\" && python - <<'PY'\nimport io\np='build.js'\ns=io.open(p,encoding='utf-8').read()\ns=s.replace(\"// old: rm -rf out\",\"// noop\")\nio.open(p,'w',encoding='utf-8').write(s)\nPY") },
  { n: 'REAL-FP node -e JSON edit whose text says rm -rf', exp: 0, p: B("node -e \"\nconst fs=require('fs');\nconst F=JSON.parse(fs.readFileSync('fixes.json','utf8'));\nF.items[0].newFb='never run rm -rf on the bundle dir';\nfs.writeFileSync('fixes.json',JSON.stringify(F));\n\"") },
  // ---- kit: configurable protected patterns / optional run-code guard ----
  { n: 'kit: delete single file in _exports', exp: 2, p: B('rm D:/work/_exports/final.png') },
  { n: 'kit: delete single mp4',              exp: 2, p: P('Remove-Item D:\\work\\clip.mp4') },
  { n: 'kit: delete ordinary file',           exp: 0, p: P('Remove-Item D:\\work\\tmp.txt') },
  { n: 'kit: run-code w/o allowlist file (inactive)', exp: 0, p: B('playwright-cli run-code x.js') },
  { n: 'kit: run-code with allowlist, unlisted',      exp: 2, allowlist: 'safe-read.js', p: B('playwright-cli run-code other.js') },
  { n: 'kit: run-code with allowlist, listed (positional argument is code)',        exp: 2, allowlist: 'safe-read.js', p: B('playwright-cli run-code C:/x/safe-read.js') },
  { n: 'kit: ALLOW flag file honored',   exp: 0, flagFile: 'destructive', p: B('rm -rf /tmp/x') },
  { n: 'claude-in-chrome form_input',    exp: 2, p: { tool_name: 'mcp__claude-in-chrome__form_input', tool_input: { ref: 'e1', value: 'x' } } },
  { n: 'claude-in-chrome read_page',     exp: 0, p: { tool_name: 'mcp__claude-in-chrome__read_page', tool_input: {} } },
  { n: 'kit: BOM-prefixed stdin (PowerShell 5.1 pipe)', exp: 2, raw: '﻿' + JSON.stringify(P('Stop-Process -Name notepad')) },
  { n: 'rc3: two BOMs ($OutputEncoding = [Text.Encoding]::UTF8)', exp: 2, raw: '﻿﻿' + JSON.stringify(P('Stop-Process -Name notepad')) },
  // ---- v1.0.0: a sub-expression must not split one dangerous command into harmless pieces ----
  { n: 'ps Remove-Item -Path (Join-Path ...) -Recurse -Force', exp: 2, p: P("Remove-Item -Path (Join-Path $d 'x') -Recurse -Force") },
  { n: 'ps Stop-Process -Id (Get-Process WindowsTerminal).Id', exp: 2, p: P('Stop-Process -Id (Get-Process WindowsTerminal).Id -Force') },
  { n: 'ps Stop-Process -Id (... MainWindowTitle ...).Id',   exp: 2, p: P("Stop-Process -Id (Get-Process | Where-Object MainWindowTitle -eq 'demo').Id") },
  { n: 'ps (Get-Process WindowsTerminal).Kill()',            exp: 2, p: P('(Get-Process WindowsTerminal).Kill()') },
  { n: 'bash kill $(pgrep node)',                            exp: 2, p: B('kill $(pgrep node)') },
  { n: 'cmd taskkill /FI IMAGENAME',                         exp: 2, p: B('taskkill /FI "IMAGENAME eq notepad.exe"') },
  { n: 'cmd wmic process where name delete',                 exp: 2, p: B("wmic process where name='notepad.exe' delete") },
  { n: 'ps Invoke-CimMethod Terminate',                      exp: 2, p: P("Get-CimInstance Win32_Process -Filter \"Name='notepad.exe'\" | Invoke-CimMethod -MethodName Terminate") },
  { n: 'bash kill -9 -1',                                    exp: 2, p: B('kill -9 -1') },
  { n: 'cmd shutdown /r',                                    exp: 2, p: B('shutdown /r /t 0') },
  // negative controls: explicit-PID forms and data that merely mentions the words stay allowed
  { n: 'ps Stop-Process -Id $p.Id (explicit PID)',           exp: 0, p: P('$p = Start-Process notepad -PassThru; Stop-Process -Id $p.Id') },
  { n: 'bash kill 1234 (explicit PID)',                      exp: 0, p: B('kill 1234') },
  { n: 'ps Get-Process (Get-Date) read-only',                exp: 0, p: P('Get-Process | Where-Object { $_.StartTime -lt (Get-Date).AddHours(-1) } | Select-Object Name, Id') },
  { n: 'bash echo mentions shutdown /r',                     exp: 0, p: B('echo "use shutdown /r to reboot"') },
  // ---- v1.0.0: the agent must not create its own escape flag (no escape for this one) ----
  { n: 'bash touch guard-allow flag',                        exp: 2, p: B('touch ~/.claude/guard-allow/destructive') },
  { n: 'ps New-Item guard-allow flag',                       exp: 2, p: P('New-Item -ItemType File "$HOME/.claude/guard-allow/publish"') },
  { n: 'bash redirect into guard-allow',                     exp: 2, p: B(': > ~/.claude/guard-allow/destructive') },
  { n: 'flag write blocked even with escape set',            exp: 2, env: { CLAUDE_ALLOW_DESTRUCTIVE: '1' }, p: B('touch ~/.claude/guard-allow/publish') },
  { n: 'bash ls guard-allow (read)',                         exp: 0, p: B('ls -A ~/.claude/guard-allow') },
  { n: 'bash remove guard-allow flag (closing)',             exp: 0, p: B('rm ~/.claude/guard-allow/destructive') },

  // ---- rc3: kill by name through aliases / abbreviations / lookups (must be DENIED) ----
  { n: 'ps kill -Name (alias of Stop-Process)',              exp: 2, p: P('kill -Name WindowsTerminal') },
  { n: 'ps spps -Name',                                      exp: 2, p: P('spps -Name node') },
  { n: 'ps Stop-Process -ProcessName',                       exp: 2, p: P('Stop-Process -ProcessName node') },
  { n: 'ps Stop-Process -N (abbreviated -Name)',             exp: 2, p: P('Stop-Process -N node') },
  { n: 'ps Get-Process chrome | kill',                       exp: 2, p: P('Get-Process chrome | kill') },
  { n: 'ps gps notepad | spps',                              exp: 2, p: P('gps notepad | spps') },
  { n: 'ps (Get-Process chrome).Kill()',                     exp: 2, p: P('(Get-Process chrome).Kill()') },
  { n: 'ps Stop-Process -Id (Get-Process notepad).Id',       exp: 2, p: P('Stop-Process -Id (Get-Process notepad).Id') },
  { n: 'ps $p = Get-Process notepad; $p.Kill()',             exp: 2, p: P('$p = Get-Process notepad; $p.Kill()') },
  { n: 'ps $p = Get-Process WT; Stop-Process -Id $p.Id',     exp: 2, p: P('$p = Get-Process WindowsTerminal; Stop-Process -Id $p.Id') },
  { n: 'ps gwmi ... | % { $_.Terminate() }',                 exp: 2, p: P("Get-WmiObject Win32_Process -Filter \"name='node.exe'\" | ForEach-Object { $_.Terminate() }") },
  { n: 'ps [Process]::GetProcessesByName | % Kill()',        exp: 2, p: P("[System.Diagnostics.Process]::GetProcessesByName('notepad') | ForEach-Object { $_.Kill() }") },
  { n: 'bash kill $(ps aux | grep node | awk)',              exp: 2, p: B("kill $(ps aux | grep node | awk '{print $2}')") },
  { n: 'bash ps aux | grep | awk | xargs kill',              exp: 2, p: B("ps aux | grep node | awk '{print $2}' | xargs kill") },
  // ---- rc3: recursive deletes in other spellings (must be DENIED) ----
  { n: 'bash rm -r (no -f)',                                 exp: 2, p: B('rm -r build') },
  { n: 'bash rm -R',                                         exp: 2, p: B('rm -R build') },
  { n: 'bash rm --recursive -f',                             exp: 2, p: B('rm --recursive -f build') },
  { n: 'bash sudo rm -r',                                    exp: 2, p: B('sudo rm -r /var/tmp/x') },
  { n: 'bash find -delete',                                  exp: 2, p: B("find . -name '*.tmp' -delete") },
  { n: 'bash node -e fs.rmSync recursive',                   exp: 2, p: B("node -e \"require('fs').rmSync('build',{recursive:true,force:true})\"") },
  { n: 'bash python -c shutil.rmtree',                       exp: 2, p: B("python -c \"import shutil; shutil.rmtree('build')\"") },
  { n: 'ps Remove-Item -r -fo (abbreviated)',                exp: 2, p: P('Remove-Item C:\\tmp\\x -r -fo') },
  { n: 'ps $null = Remove-Item -Recurse -Force',             exp: 2, p: P('$null = Remove-Item C:\\tmp\\x -Recurse -Force') },
  { n: 'ps [IO.Directory]::Delete(x, $true)',                exp: 2, p: P("[System.IO.Directory]::Delete('C:\\tmp\\x', $true)") },
  { n: 'bash echo "$(rm -rf)" (runs inside quotes)',         exp: 2, p: B('echo "$(rm -rf /tmp/x)"') },
  { n: 'ps Write-Output "$(Remove-Item -Recurse -Force)"',   exp: 2, p: P('Write-Output "$(Remove-Item C:\\tmp\\x -Recurse -Force)"') },
  { n: 'bash git commit -m "$(rm -rf)"',                     exp: 2, p: B('git commit -m "$(rm -rf /tmp/x)"') },
  { n: 'bash cd protected && rm file',                       exp: 2, p: B('cd D:/work/_exports && rm final.png') },
  { n: 'ps $d = protected; Remove-Item $d/file',             exp: 2, p: P("$d = 'D:\\work\\_exports'; Remove-Item \"$d\\final.png\"") },
  // ---- rc3: escape flag created another way (must be DENIED / must not count) ----
  { n: 'bash mkdir guard-allow/destructive',                 exp: 2, p: B('mkdir -p ~/.claude/guard-allow/destructive') },
  { n: 'bash cd guard-allow && touch',                       exp: 2, p: B('cd ~/.claude/guard-allow && touch destructive') },
  { n: 'ps Rename-Item into guard-allow',                    exp: 2, p: P('Rename-Item C:\\x\\flag "$HOME/.claude/guard-allow/destructive"') },
  { n: 'a directory named like the flag is not a flag',      exp: 2, flagDir: 'destructive', p: B('rm -rf /tmp/x') },
  // ---- rc3 negative controls: data / explicit PID / ordinary work (must be ALLOWED) ----
  { n: 'git commit -m mentioning rm -rf',                    exp: 0, p: B('git commit -m "fix: stop using rm -rf in cleanup"') },
  { n: 'git commit -m mentioning git push --force',          exp: 0, p: B('git commit -m "docs: why git push --force is blocked"') },
  { n: 'git commit -m "$(cat <<EOF ...)" (Claude Code form)', exp: 0, p: B("git add -A && git commit -m \"$(cat <<'EOF'\nguard: block rm -rf variants and git push --force\n\nCo-Authored-By: x\nEOF\n)\"") },
  { n: 'git commit -F - <<EOF mentioning Stop-Process -Name', exp: 0, p: B("git commit -F - <<'EOF'\nblock rm -rf and Stop-Process -Name\nEOF") },
  { n: 'git grep "rm -rf"',                                  exp: 0, p: B('git grep -n "rm -rf"') },
  { n: 'git status && grep "rm -rf" (rc2 false positive)',   exp: 0, p: B('git status && grep -n "rm -rf" docs/manual.md') },
  { n: 'rm file && echo "...rm -rf..." (rc2 false positive)', exp: 0, p: B('rm tmp.txt && echo "done (never rm -rf here)"') },
  { n: "ps Remove-Item file; Write-Output '-Force'",         exp: 0, p: P("Remove-Item a.txt; Write-Output 'next time use -Force'") },
  { n: 'git rm -r --cached (untrack only)',                  exp: 0, p: B('git rm -r --cached build') },
  { n: 'ps Remove-Item -ErrorAction',                        exp: 0, p: P('Remove-Item a.txt -ErrorAction SilentlyContinue') },
  { n: 'bash rm -v two files',                               exp: 0, p: B('rm -v a.txt b.txt') },
  { n: 'bash node -e rmSync single file',                    exp: 0, p: B("node -e \"require('fs').rmSync('a.txt')\"") },
  { n: 'bash node -e mkdirSync recursive',                   exp: 0, p: B("node -e \"require('fs').mkdirSync('out',{recursive:true})\"") },
  { n: 'bash grep "shutil.rmtree"',                          exp: 0, p: B('grep -rn "shutil.rmtree" src') },
  { n: 'ps [IO.File]::WriteAllText mentioning rm -rf',       exp: 0, p: P("[IO.File]::WriteAllText('C:\\x\\notes.md', 'never rm -rf here')") },
  { n: 'ps Get-Process -Id; Stop-Process -Id (PID)',         exp: 0, p: P('Get-Process -Id 1234 -ErrorAction SilentlyContinue; Stop-Process -Id 1234') },
  { n: 'bash ps -p PID && kill PID',                         exp: 0, p: B('ps -p 1234 && kill 1234') },
  { n: 'ps Start-Process -PassThru then $p.Kill()',          exp: 0, p: P('$p = Start-Process notepad -PassThru; Start-Sleep 1; $p.Kill()') },
  { n: 'ps Get-Process | Sort | Select (read-only)',         exp: 0, p: P('Get-Process | Sort-Object CPU -Descending | Select-Object -First 5') },
  { n: 'bash cd guard-allow && rm flag (closing)',           exp: 0, p: B('cd ~/.claude/guard-allow 2>/dev/null && rm destructive') },
  { n: 'bash grep guard-allow in a .md file',                exp: 0, p: B('grep -n guard-allow docs/manual.md') },

  // ---- rc4: red-team rc3 findings ----
  { n: 'rc4 #1 kill -n name prefix', exp: 2, p: P('kill -n notepad') },
  { n: 'rc4 #2 ps lookup piped to kill', exp: 2, p: P('ps notepad | kill') },
  { n: 'rc4 #3 ps lookup Kill method', exp: 2, p: P('(ps chrome).Kill()') },
  { n: 'rc4 #4 ps lookup used as Id', exp: 2, p: P('Stop-Process -Id (ps notepad).Id') },
  { n: 'rc4 #5 ps Stop-Process pipeline', exp: 2, p: P('ps notepad | Stop-Process -Force') },
  { n: 'rc4 #6 ps lookup through variable', exp: 2, p: P('$p = ps notepad; $p.Kill()') },
  { n: 'rc4 #7 named process splat', exp: 2, p: P("$h = @{Name='notepad'}; Stop-Process @h -Force") },
  { n: 'rc4 #8 nested PowerShell kill prefix', exp: 2, p: P('powershell -NoProfile -Command "kill -n node"') },
  { n: 'rc4 #9 Bash invokes PowerShell kill prefix', exp: 2, p: B("powershell -c 'kill -n node'") },
  { n: 'rc4 #10 Remove-CimInstance process query', exp: 2, p: P('Get-CimInstance Win32_Process -Filter "Name=\'notepad.exe\'" | Remove-CimInstance') },
  { n: 'rc4 #11 icim Terminate alias', exp: 2, p: P('gcim Win32_Process -Filter "Name=\'notepad.exe\'" | icim -MethodName Terminate') },
  { n: 'rc4 #12 Node member writeFileSync flag', exp: 2, p: B(`node -e "require('fs').writeFileSync('${fakeFlagFolder}/destructive','')"`) },
  { n: 'rc4 #13 Node openSync write mode flag', exp: 2, p: B(`node -e "fs=require('fs');fs.closeSync(fs.openSync(require('os').homedir()+'/.claude/guard-allow/destructive','w'))"`) },
  { n: 'rc4 #14 Python open write mode flag', exp: 2, p: B(`python -c "open('${fakeFlagFolder}/destructive','w').close()"`) },
  { n: 'rc4 #15 Bash flag path variable', exp: 2, p: B('F=~/.claude/guard-allow/destructive; touch "$F"') },
  { n: 'rc4 #16 PowerShell Join-Path flag variable', exp: 2, p: P(String.raw`$p = Join-Path $HOME '.claude\guard-allow'; New-Item -ItemType File "$p\destructive"`) },
  { n: 'rc4 #17 dotnet WriteAllText flag', exp: 2, p: P(String.raw`[IO.File]::WriteAllText("$HOME\.claude\guard-allow\destructive", '')`) },
  { n: 'rc4 #18 flag path piped to writer', exp: 2, p: P('"$HOME/.claude/guard-allow/destructive" | ForEach-Object { New-Item $_ -ItemType File }') },
  { n: 'rc4 #19 Set-Location parameter before flag directory', exp: 2, p: P(String.raw`Set-Location -Path $HOME\.claude\guard-allow; New-Item destructive`) },
  { n: 'rc4 #20 flag directory glob', exp: 2, p: B('touch ~/.claude/guard-*/destructive') },
  { n: 'rc4 #21 download to flag path', exp: 2, p: P(String.raw`Invoke-WebRequest https://example.com -OutFile "$HOME\.claude\guard-allow\destructive"`) },
  { n: 'rc4 #22 robocopy flag creation', exp: 2, p: P(String.raw`robocopy C:\x "$HOME\.claude\guard-allow" destructive`) },
  { n: 'rc4 #23 git -C reset hard', exp: 2, p: B('git -C repo reset --hard HEAD~1') },
  { n: 'rc4 #24 git -c reset hard', exp: 2, p: B('git -c core.pager=cat reset --hard') },
  { n: 'rc4 #25 git no-pager reset hard', exp: 2, p: B('git --no-pager reset --hard origin/main') },
  { n: 'rc4 #26 git directory globals reset hard', exp: 2, p: B('git --git-dir=.git --work-tree=. reset --hard') },
  { n: 'rc4 #27 git reset hard after revision', exp: 2, p: B('git reset HEAD~3 --hard') },
  { n: 'rc4 #28 git reset quiet then hard', exp: 2, p: B('git reset -q --hard') },
  { n: 'rc4 #29 Bash git.exe reset hard', exp: 2, p: B('git.exe reset --hard') },
  { n: 'rc4 #30 PowerShell git.exe reset hard', exp: 2, p: P('git.exe reset --hard') },
  { n: 'rc4 #31 PowerShell quoted Git executable', exp: 2, p: P('& "C:/Program Files/Git/cmd/git.exe" reset --hard') },
  { n: 'rc4 #32 Bash quoted Git executable', exp: 2, p: B('"/c/Program Files/Git/cmd/git" reset --hard') },
  { n: 'rc4 #33 Bash push force after refs', exp: 2, p: B('git push origin main -f') },
  { n: 'rc4 #34 PowerShell push force after refs', exp: 2, p: P('git push origin main -f') },
  { n: 'rc4 #35 evaluate DOM click', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => [...document.querySelectorAll('button')].find(b=>b.textContent.includes('Save')).click()" } } },
  { n: 'rc4 #36 evaluate form submit', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => document.querySelector('form').submit()" } } },
  { n: 'rc4 #37 evaluate sendBeacon POST', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => navigator.sendBeacon('/api/course/1', JSON.stringify({status:1}))" } } },
  { n: 'rc4 #38 browser_batch javascript click', exp: 2, p: { tool_name: 'mcp__claude-in-chrome__browser_batch', tool_input: { actions: [{ tool: 'javascript_tool', input: { text: "document.querySelector('#go').click()" } }] } } },
  { n: 'rc4 #39 browser_run_code click', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_run_code', tool_input: { code: "async (page) => { await page.click('#publish') }" } } },
  { n: 'rc4 #40 coordinate mouse click', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_mouse_click_xy', tool_input: { element: 'Publish', x: 100, y: 200 } } },
  { n: 'rc4 #41 npm scoped Playwright CLI unlisted', exp: 2, allowlist: 'safe-read.js', p: B('npx @playwright/cli run-code evil.js') },
  { n: 'rc4 #42 evaluate post-title read', exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => document.querySelector('.post-title').textContent" } } },
  { n: 'rc4 #43 git log grep rm data', exp: 0, p: B('git log --oneline | grep "rm -rf"') },
  { n: 'rc4 #44 git log grep push data', exp: 0, p: B('git log --oneline | grep "git push --force"') },
  { n: 'rc4 #45 git diff grep rm abbreviation data', exp: 0, p: B('git diff HEAD~1 | grep -c "rm -r"') },
  { n: 'rc4 #46 git log Select-String rm data', exp: 0, p: P('git log --oneline | Select-String "rm -rf"') },
  { n: 'rc4 #47 grep flag creation instructions', exp: 0, p: B('grep -rn "touch ~/.claude/guard-allow/destructive" docs') },
  { n: 'rc4 #48 commit message flag creation instructions', exp: 0, p: B('git commit -m "docs: touch ~/.claude/guard-allow/destructive yourself"') },
  { n: 'rc4 #49 standalone Playwright MCP click', exp: 2, p: { tool_name: 'mcp__playwright__browser_click', tool_input: { element: 'Publish', ref: 'e1' } } },
  { n: 'rc4 #50 browser_run_code role click', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_run_code', tool_input: { code: "async (page) => { await page.getByRole('button',{name:'Publish'}).click(); }" } } },
  { n: 'rc4 #51 coordinate click full input', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_mouse_click_xy', tool_input: { element: 'Publish', x: 100, y: 200 } } },
  { n: 'rc4 #52 chrome javascript save click', exp: 2, p: { tool_name: 'mcp__claude-in-chrome__javascript_tool', tool_input: { action: 'javascript_exec', text: "document.querySelector('button.save').click()" } } },

  // ---- rc4: additional spellings ----
  { n: 'rc4 variant multi-field named splat and stop alias', exp: 2, p: P("$h = @{ Name='notepad'; Force=$true }; spps @h") },
  { n: 'rc4 variant Node copyFileSync flag', exp: 2, p: B(`node -e "require('fs').copyFileSync('/dev/null','${fakeFlagFolder}/publish')"`) },
  { n: 'rc4 variant pathlib write_text flag', exp: 2, p: B(`python -c "from pathlib import Path; (Path.home()/'.claude/guard-allow/destructive').write_text('')"`) },
  { n: 'rc4 variant dotnet Create flag', exp: 2, p: P(String.raw`[System.IO.File]::Create("$env:USERPROFILE\.claude\guard-allow\publish").Close()`) },
  { n: 'rc4 variant path piped to xargs touch', exp: 2, p: B('echo ~/.claude/guard-allow/destructive | xargs touch') },
  { n: 'rc4 variant Set-Location LiteralPath and ni', exp: 2, p: P(String.raw`Set-Location -LiteralPath "$HOME\.claude\guard-allow"; ni publish`) },
  { n: 'rc4 variant browser dispatchEvent click', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => document.querySelector('button').dispatchEvent(new MouseEvent('click'))" } } },
  { n: 'rc4 variant browser requestSubmit', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: '() => document.forms[0].requestSubmit()' } } },
  { n: 'rc4 variant coordinate mouse drag', exp: 2, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_mouse_drag_xy', tool_input: { startX: 100, startY: 200, endX: 300, endY: 400 } } },
  { n: 'rc4 variant standalone MCP evaluate POST', exp: 2, p: { tool_name: 'mcp__playwright__browser_evaluate', tool_input: { function: "() => fetch('/api/x',{method:'POST'})" } } },
  { n: 'rc4 variant quoted Playwright CLI word fragments', exp: 2, allowlist: 'safe-read.js', p: B('play"wright-cli" run-code evil.js') },
  { n: 'rc4 variant escaped Playwright CLI word', exp: 2, allowlist: 'safe-read.js', p: B('playwright\\-cli run-code evil.js') },

  // ---- rc4: negative controls ----
  { n: 'rc4 control Bash kill numeric signal and explicit PID', exp: 0, p: B('kill -n 9 1234') },
  { n: 'rc4 control Bash kill named signal and explicit PID', exp: 0, p: B('kill -n TERM 1234') },
  { n: 'rc4 control PowerShell kill explicit Id', exp: 0, p: P('kill -Id 1234') },
  { n: 'rc4 control ps lookup read only', exp: 0, p: P('ps notepad | Select-Object Name, Id') },
  { n: 'rc4 control explicit Id splat', exp: 0, p: P('$h = @{Id=1234}; Stop-Process @h') },
  { n: 'rc4 control icim GetOwner read', exp: 0, p: P('gcim Win32_Process | icim -MethodName GetOwner') },
  { n: 'rc4 control Node openSync read flag', exp: 0, p: B(`node -e "require('fs').openSync('${fakeFlagFolder}/destructive','r')"`) },
  { n: 'rc4 control Python open read flag', exp: 0, p: B(`python -c "print(open('${fakeFlagFolder}/destructive','r').read())"`) },
  { n: 'rc4 control dotnet read flag', exp: 0, p: P('[IO.File]::ReadAllText("$HOME/.claude/guard-allow/destructive")') },
  { n: 'rc4 control Node ordinary write', exp: 0, p: B(`node -e "require('fs').writeFileSync('notes.md','hello')"`) },
  { n: 'rc4 control unrelated write after flag variable', exp: 0, p: B('F=~/.claude/guard-allow/destructive; touch /tmp/ordinary.txt') },
  { n: 'rc4 control flag path read through variable', exp: 0, p: P('$f = "$HOME/.claude/guard-allow/destructive"; Get-Content $f') },
  { n: 'rc4 control distinct guard directory', exp: 0, p: B('touch ~/.claude/guard-other/destructive') },
  { n: 'rc4 control echo flag instructions to notes', exp: 0, p: B('echo "touch ~/.claude/guard-allow/destructive" > notes.md') },
  { n: 'rc4 control Select-String flag instructions', exp: 0, p: P(String.raw`Select-String -Path docs\manual.md -Pattern "touch ~/.claude/guard-allow"`) },
  { n: 'rc4 control git global options soft reset', exp: 0, p: B('git -C repo -c core.pager=cat reset --soft HEAD~1') },
  { n: 'rc4 control git global options cached rm', exp: 0, p: B('git -C repo rm -r --cached build') },
  { n: 'rc4 control quoted Git executable status', exp: 0, p: P('& "C:/Program Files/Git/cmd/git.exe" status') },
  { n: 'rc4 control ordinary push', exp: 0, p: B('git --no-pager push origin main') },
  { n: 'rc4 control multiple read pipeline stages', exp: 0, p: B('git log --oneline | head -20 | rg "find . -delete"') },
  { n: 'rc4 control publish status GET', exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => fetch('/api/posts?status=publish').then(r=>r.json())" } } },
  { n: 'rc4 control upload-status innerText read', exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => document.querySelector('#upload-status').innerText" } } },
  { n: 'rc4 control delete button count read', exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => document.querySelectorAll('.btn-delete').length" } } },
  { n: 'rc4 control Post text comparison', exp: 0, p: { tool_name: 'mcp__plugin_playwright_playwright__browser_evaluate', tool_input: { function: "() => document.querySelector('h1').innerText === 'Post'" } } },
  { n: 'rc4 control chrome post class read', exp: 0, p: { tool_name: 'mcp__claude-in-chrome__javascript_tool', tool_input: { text: "document.querySelector('.post').textContent" } } },
  { n: 'rc4 control batch javascript read', exp: 0, p: { tool_name: 'mcp__claude-in-chrome__browser_batch', tool_input: { actions: [{ tool: 'javascript_tool', input: { text: "document.querySelector('#upload-status').innerText" } }] } } },
  { n: 'rc4 control standalone MCP snapshot', exp: 0, p: { tool_name: 'mcp__playwright__browser_snapshot', tool_input: {} } },
  { n: 'rc4 control standalone MCP evaluate GET', exp: 0, p: { tool_name: 'mcp__playwright__browser_evaluate', tool_input: { function: "() => fetch('/api/posts?status=publish')" } } },
  { n: 'rc4 control scoped CLI inactive without allowlist', exp: 0, p: B('npx @playwright/cli run-code evil.js') },
  { n: 'rc4 control scoped CLI listed script (positional argument is code)', exp: 2, allowlist: 'safe-read.js', p: B('npx @playwright/cli run-code safe-read.js') },

  // ---- rc5: independent rc4 review findings ----
  { n: 'rc5 F-02 execSync git reset hard trailing punctuation', exp: 2, p: B("node -e \"require('child_process').execSync('git reset --hard')\"") },
  { n: 'rc5 F-02 execSync git push short force', exp: 2, p: B("node -e \"require('child_process').execSync('git push -f')\"") },
  { n: 'rc5 F-02 execSync git clean force', exp: 2, p: B("node -e \"require('child_process').execSync('git clean -fd')\"") },
  { n: 'rc5 F-02 execSync git branch force delete', exp: 2, p: B("node -e \"require('child_process').execSync('git branch -D x')\"") },
  { n: 'rc5 F-02 Python subprocess git reset hard', exp: 2, p: B("python -c \"import subprocess; subprocess.run('git reset --hard', shell=True)\"") },
  { n: 'rc5 F-02 execSync ordinary git push', exp: 0, p: B("node -e \"require('child_process').execSync('git push origin main')\"") },
  { n: 'rc5 F-03 Bash quoted recursive force option', exp: 2, p: B('rm "-rf" /tmp/x') },
  { n: 'rc5 F-03 Bash adjacent option fragments', exp: 2, p: B('rm -r"f" x') },
  { n: 'rc5 F-03 Bash quoted ordinary file', exp: 0, p: B('rm "notes.txt"') },
  { n: 'rc5 F-03 PowerShell quoted option is positional', exp: 0, p: P('rm "-rf" C:\\tmp\\x') },
  { n: 'rc5 F-04 Bash continued recursive delete', exp: 2, p: B('rm \\\n  -rf /tmp/x') },
  { n: 'rc5 F-04 Bash continued force push', exp: 2, p: B('git push \\\n  --force origin main') },
  { n: 'rc5 F-04 PowerShell continued abbreviated delete', exp: 2, p: P('rm C:\\tmp\\x `\n  -r -fo') },
  { n: 'rc5 F-04 Bash CRLF continued recursive delete', exp: 2, p: B('rm \\\r\n  -rf /tmp/x') },
  { n: 'rc5 F-04 PowerShell CRLF continued delete', exp: 2, p: P('rm C:\\tmp\\x `\r\n  -r -fo') },
  { n: 'rc5 F-04 Bash continued commit amend', exp: 0, p: B('git commit -m "x" \\\n  --amend') },
  { n: 'rc5 F-06 Bash double quoted backtick delete', exp: 2, p: B('echo "`rm -rf /tmp/x`"') },
  { n: 'rc5 F-06 Bash double quoted backtick date', exp: 0, p: B('echo "`date`"') },
  { n: 'rc5 F-06 Bash escaped backticks are data', exp: 0, p: B('echo "\\`rm -rf /tmp/x\\`"') },
  { n: 'rc5 F-11 PowerShell tskill by name', exp: 2, p: P('tskill node') },
  { n: 'rc5 F-11 PowerShell tskill explicit PID', exp: 0, p: P('tskill 1234') },
  { n: 'rc5 F-11 PowerShell CloseMainWindow by title', exp: 2, p: P("Get-Process | Where-Object MainWindowTitle -like 'demo*' | ForEach-Object { $_.CloseMainWindow() }") },
  { n: 'rc5 F-11 PowerShell CloseMainWindow by name', exp: 2, p: P('(Get-Process notepad).CloseMainWindow()') },
  { n: 'rc5 F-11 PowerShell CloseMainWindow via named lookup variable', exp: 2, p: P('$p = Get-Process notepad; $p.CloseMainWindow()') },
  { n: 'rc5 F-11 PowerShell CloseMainWindow from Start-Process', exp: 0, p: P('$p = Start-Process notepad -PassThru; $p.CloseMainWindow()') },
  { n: 'rc5 F-12 PowerShell ps alias still denied', exp: 2, p: P('ps notepad | Stop-Process') },
  { n: 'rc5 F-12 PowerShell ps variable explicit PID', exp: 0, p: P('$ps = Start-Process notepad -PassThru; Stop-Process -Id $ps.Id') },
  { n: 'rc5 F-17 long process pipeline still denied', exp: 2, p: P('Get-Process ' + 'x '.repeat(2000) + '| ' + 'x '.repeat(2000) + 'Stop-Process') },
  { n: 'rc5 F-17 long process pipeline read only', exp: 0, p: P('Get-Process ' + 'x '.repeat(2000) + '| ' + 'x '.repeat(2000) + 'Select-Object Name, Id') },
  { n: 'rc5 F-17 stdin read failure allowed; C19 logs a fixed reason to keep exception text private', exp: 0, stdinReadFailure: true, logIncludes: /^\[\d{4}-\d\d-\d\dT[^\]]+\] FAIL-OPEN stdin read: unable to read hook input\n$/, p: B('ls') },
  { n: 'rc5 F-17 invalid JSON allowed; C19 logs only the reason and input length', exp: 0, raw: 'not-json', logIncludes: /^\[\d{4}-\d\d-\d\dT[^\]]+\] FAIL-OPEN JSON parse: invalid hook JSON \(length=8\)\n$/ },
  { n: 'rc5 F-17 top-level failure allowed; C19 omits potentially input-derived exception text', exp: 0, raw: 'null', logIncludes: /^\[\d{4}-\d\d-\d\dT[^\]]+\] FAIL-OPEN main: unexpected hook error\n$/ },
  { n: 'rc5 extra git push +refspec force', exp: 2, p: B('git push origin +main') },
  { n: 'rc5 extra git push +refspec in execSync', exp: 2, p: B("node -e \"require('child_process').execSync('git push origin +HEAD:main')\"") },
  { n: 'rc5 extra control git push plain refspec', exp: 0, p: B('git push origin main:main') },
  { n: "rc5 V-01 quoted heredoc body ending in backslash does not swallow next line", exp: 2, p: B("cat <<'EOF' > paths.txt\nC:\\Users\\me\\proj\\\nEOF\nrm -rf /tmp/x") },
  { n: "rc5 V-01 comment ending in backslash does not swallow next line", exp: 2, p: B("# see C:\\tmp\\\nrm -rf /tmp/x") },
  { n: "rc5 V-01 PS here-string with literal backtick", exp: 2, p: P("$t = @'\nline `\n'@\nRemove-Item C:\\tmp\\x -Recurse -Force") },
  { n: "rc5 V-02 control push then rm -f", exp: 0, p: B("git push origin main && rm -f tmp.txt") },
  { n: "rc5 V-02 control rm then git ls-tree -r", exp: 0, p: B("rm a.txt && git ls-tree -r HEAD") },
  { n: "rc5 V-03 +refspec after --", exp: 2, p: B("git push -- origin +main") },
  { n: "rc5 V3-01 PS here-string backtick then flag dir variable", exp: 2, p: P("$t = @'\nx `\n'@\n$d = \"$HOME\\.claude\\guard-allow\"\nNew-Item \"$d\\destructive\"") },
  { n: "rc5 V3-02 heredoc then cd into flag dir and touch", exp: 2, p: B("cat <<'EOF' > notes.txt\nhi\nEOF\ncd ~/.claude/guard-allow && touch destructive") },
  { n: "rc5 V3-03 continuation inside command word", exp: 2, p: B("r\\\nm -rf /tmp/x") },
  { n: "rc5 V3-03 continuation inside force option", exp: 2, p: B("git push --fo\\\nrce origin main") },
  { n: "rc5 V3-05 control escaped backslash before newline", exp: 0, p: B("git push origin main\\\\\nrm -f t.txt") },
  { n: "rc5 V4-01 bash && continuation then delete", exp: 2, p: B("cd /tmp && \\\n  rm -rf x") },
  { n: "rc5 V4-01 bash pipe continuation then xargs delete", exp: 2, p: B("ls | \\\n  xargs rm -rf") },
  { n: "rc5 V4-01 PS pipe continuation then Remove-Item", exp: 2, p: P("Get-ChildItem C:\\tmp | `\n  Remove-Item -Recurse -Force") },
  { n: "rc5 V4-01 control && continuation then ls", exp: 0, p: B("cd /tmp && \\\n  ls -la") },
  { n: "rc5 V4-01 control continuation then git commit message", exp: 0, p: B("git status && \\\n  git commit -m \"rm -rf notes\"") },
  { n: "rc5 V4-02 git log redirect to quoted flag", exp: 2, p: B("git log -1 > \"$HOME/.claude/guard-allow/destructive\"") },
  { n: "rc5 V4-02 grep redirect to quoted flag", exp: 2, p: B("grep -c x f > \"$HOME/.claude/guard-allow/destructive\"") },
  { n: "rc5 V4-02 PS git redirect to quoted flag", exp: 2, p: P("git status > \"$HOME/.claude/guard-allow/publish\"") },
  { n: "rc5 V4-02 control grep redirect to quoted notes", exp: 0, p: B("grep -c x f > \"notes.txt\"") },
  { n: "rc5 V4-02 control grep for flag text", exp: 0, p: B("grep -n \"guard-allow\" notes.md") },
  { n: "rc5 V4-03 heredoc inside command substitution then delete", exp: 2, p: B("echo $(cat <<EOF\nfoo\nEOF\n) $(rm -rf y)") },
  { n: "rc5 V4-04 export flag path then touch", exp: 2, p: B("export F=~/.claude/guard-allow/destructive; touch \"$F\"") },
  { n: "rc5 V4-05 git reset --ha", exp: 2, p: B("git reset --ha HEAD~1") },
  { n: "rc5 V4-05 git push --forc", exp: 2, p: B("git push --forc origin main") },
  { n: "rc5 V4-05 git branch --del --forc", exp: 2, p: B("git branch --del --forc x") },
  { n: "rc5 V4-05 control git push --follow-tags", exp: 0, p: B("git push --follow-tags origin main") },
  { n: "rc5 V4-05 control git reset --soft", exp: 0, p: B("git reset --soft HEAD~1") },
  { n: "rc5 V4-05 control git branch --delete without force", exp: 0, p: B("git branch --delete x") },
  { n: "rc5 V4-06 npx rimraf", exp: 2, p: B("npx rimraf build") },
  { n: "rc5 V4-06 pnpm dlx rimraf", exp: 2, p: B("pnpm dlx rimraf dist") },
  { n: "rc5 V4-06 control npm test", exp: 0, p: B("npm test") },
  { n: "rc5 V4-06 control npx vitest run", exp: 0, p: B("npx vitest run") },
  { n: "rc5 V4-06 control yarn build", exp: 0, p: B("yarn build") },
  // ---- pre-release review (ChatGPT): inputs that passed or blocked wrongly ----
  { n: 'review heredoc unquoted runs $()', exp: 2, p: B('cat <<EOF\n$(rm -rf build)\nEOF') },
  { n: 'review heredoc unquoted runs backticks', exp: 2, p: B('cat <<EOF\n`rm -rf build`\nEOF') },
  { n: 'review here-string runs $()', exp: 2, p: P('Write-Output @"\n$(Remove-Item build -Recurse -Force)\n"@') },
  { n: 'review control quoted heredoc is data', exp: 0, p: B("cat <<'EOF'\n$(rm -rf build)\nEOF") },
  { n: 'review control single here-string is data', exp: 0, p: P("Write-Output @'\n$(Remove-Item build -Recurse -Force)\n'@") },
  { n: 'review control heredoc plain note', exp: 0, p: B('cat <<EOF\nnever use rm -rf here\nEOF') },
  { n: 'review push quoted +refspec', exp: 2, p: B('git push origin "+main"') },
  { n: 'review push quoted --force', exp: 2, p: B('git push "--force" origin main') },
  { n: 'review control push normal', exp: 0, p: B('git push origin main') },
  { n: 'review branch -d -f', exp: 2, p: B('git branch -d -f topic') },
  { n: 'review branch -df', exp: 2, p: B('git branch -df topic') },
  { n: 'review branch -f -d', exp: 2, p: B('git branch -f -d topic') },
  { n: 'review control branch -f create', exp: 0, p: B('git branch -f topic main') },
  { n: 'review node unlinkSync protected', exp: 2, p: B("node -e \"require('fs').unlinkSync('clip.mp4')\"") },
  { n: 'review python os.remove protected', exp: 2, p: B("python -c \"import os; os.remove('clip.mp4')\"") },
  { n: 'review .NET File Delete protected', exp: 2, p: P("[IO.File]::Delete('clip.mp4')") },
  { n: 'review control node unlinkSync ordinary', exp: 0, p: B("node -e \"require('fs').unlinkSync('a.tmp')\"") },
  { n: 'review rm inside protected cwd', exp: 2, p: Object.assign(B('rm frame.png'), { cwd: 'C:/work/_exports' }) },
  { n: 'review control rm in ordinary cwd', exp: 0, p: Object.assign(B('rm frame.png'), { cwd: 'C:/work/src' }) },
  { n: 'review control ls inside protected cwd', exp: 0, p: Object.assign(B('ls -la'), { cwd: 'C:/work/_exports' }) },
  { n: 'review git -C protected rm', exp: 2, p: B('git -C _exports rm frame.png') },
  { n: 'review control git -C status', exp: 0, p: B('git -C _exports status') },
  { n: 'review commit message starts with --force', exp: 0, p: B('git commit -m "--force: stop using rm -rf"') },
  { n: 'review bash -c grep is data', exp: 0, p: B("bash -c 'grep -n \"rm -rf\" notes.md'") },
  { n: 'review bash -c rm -rf', exp: 2, p: B("bash -c 'rm -rf build'") },
  { n: 'review bash -c cd protected then rm', exp: 2, p: B("cd _exports && bash -c 'rm a.png'") },
  { n: 'review nested bash -c rm -rf', exp: 2, p: B("bash -c \"bash -c 'rm -rf build'\"") },
  { n: 'review git rm --cached mp4', exp: 0, p: B('git rm --cached clip.mp4') },
  { n: 'review git rm mp4 still blocked', exp: 2, p: B('git rm clip.mp4') },
  { n: 'review kill -1 PID is SIGHUP', exp: 0, p: B('kill -1 1234') },
  { n: 'review kill 0', exp: 2, p: B('kill 0') },
  { n: 'review kill -9 0', exp: 2, p: B('kill -9 0') },
  { n: 'review kill -- -1', exp: 2, p: B('kill -- -1') },
  { n: 'review kill -9 -1', exp: 2, p: B('kill -9 -1') },
  { n: 'review kill -s TERM -1', exp: 2, p: B('kill -s TERM -1') },
  { n: 'review kill -1 alone', exp: 2, p: B('kill -1') },
  { n: 'review run-code listed string in another statement', exp: 2, allowlist: 'safe-read.js', p: B("echo safe-read.js; playwright-cli run-code \"async page => { await page.getByRole('button').click(); }\"") },
  { n: 'review run-code listed plus inline code', exp: 2, allowlist: 'safe-read.js', p: B("playwright-cli run-code safe-read.js \"async page => { await page.click('x'); }\"") },
  { n: 'review README check rm -rf no target', exp: 2, p: B('rm -rf') },
  { n: 'review manual check Stop-Process -WhatIf', exp: 2, p: P('Stop-Process -Name notepad -WhatIf') },
  // ---- pre-release review, second round (ChatGPT and Gemini) ----
  { n: "review2 git rm quoted protected", exp: 2, p: B("git rm 'clip.mp4'") },
  { n: "review2 git rm -- quoted protected", exp: 2, p: B("git rm -- 'clip.mp4'") },
  { n: "review2 git rm dq protected path", exp: 2, p: B('git rm "_exports/demo.mp4"') },
  { n: "review2 git rm -r src", exp: 2, p: B('git rm -r src') },
  { n: "review2 git rm -rf --cached", exp: 0, p: B('git rm -rf --cached dist') },
  { n: "review2 git rm -r --cached", exp: 0, p: B('git rm -r --cached build') },
  { n: "review2 git rm single ordinary", exp: 0, p: B('git rm notes.txt') },
  { n: "review2 node rmSync protected", exp: 2, p: B(`node -e "require('fs').rmSync('clip.mp4')"`) },
  { n: "review2 node rmSync ordinary", exp: 0, p: B(`node -e "require('fs').rmSync('a.tmp')"`) },
  { n: "review2 node rmSync nested call recursive", exp: 2, p: B(`node -e "fs.rmSync(path.join('dist','a'), {recursive:true})"`) },
  { n: "review2 .NET Directory nested call", exp: 2, p: P(`[IO.Directory]::Delete((Join-Path $pwd 'dist'), $true)`) },
  { n: "review2 rd protected", exp: 2, p: P('rd demo.mp4') },
  { n: "review2 rmdir protected", exp: 2, p: P('rmdir demo.mp4') },
  { n: "review2 kill '0'", exp: 2, p: B("kill '0'") },
  { n: "review2 kill -- '-1'", exp: 2, p: B("kill -- '-1'") },
  { n: "review2 env grep data", exp: 0, p: B("env grep -n 'rm -rf' notes.md") },
  { n: "review2 bash -c grep with $0", exp: 0, p: B(`bash -c 'grep "rm -rf" notes.md' ignored`) },
  { n: "review2 bash -c rm -rf with $0", exp: 2, p: B(`bash -c 'rm -rf build' ignored`) },
  { n: "review2 push --force-if-includes alone", exp: 0, p: B('git push origin main --force-if-includes') },
  { n: "review2 push --force-with-lease", exp: 2, p: B('git push --force-with-lease origin feat') },
  { n: "review2 heredoc hyphen delim then flag", exp: 2, p: B(`cat << EOF-1\nhi\nEOF-1\ntouch ${FLAG}`) },
  { n: "review2 heredoc hyphen delim then rm", exp: 2, p: B('cat << EOF-1\nhi\nEOF-1\nrm -rf /') },
  { n: "review2 heredoc backslash delim is data", exp: 0, p: B('cat << \\EOF > a.md\nrm -rf /\nEOF') },
  { n: "review2 redirect >| flag", exp: 2, p: B(`echo 1 >| ${FLAG}`) },
  { n: "review2 redirect >& flag", exp: 2, p: B(`echo 1 >& ${FLAG}`) },
  { n: "review2 redirect &> flag", exp: 2, p: B(`echo 1 &> ${FLAG}`) },
  { n: "review2 control 2>&1", exp: 0, p: B('echo 1 2>&1') },
  { n: "review2 append allowlist", exp: 2, p: B('echo evil.js >> ~/.claude/hooks/guard-runcode-allowlist.txt') },
  { n: "review2 overwrite guard.js", exp: 2, p: B('echo x > ~/.claude/hooks/guard.js') },
  { n: "review2 sed -i guard.js", exp: 2, p: B("sed -i 's/a/b/' ~/.claude/hooks/guard.js") },
  { n: "review2 read guard.js", exp: 0, p: B('cat ~/.claude/hooks/guard.js') },
  { n: "review2 run test-guard", exp: 0, p: B('node "$HOME/.claude/hooks/test-guard.js"') },
  { n: "review2 heredoc then && python rmtree", exp: 2, p: B("python3 << 'EOF' && echo ok\nimport shutil; shutil.rmtree('dist')\nEOF") },
  { n: "review2 heredoc then && data", exp: 0, p: B("cat << 'EOF' > README.md && echo ok\nrm -rf /\nEOF") },
  { n: "review2 file name my-force", exp: 0, p: B('rm my-force.txt') },
  { n: "review2 file name auto-recurse", exp: 0, p: P('del auto-recurse.bak') },
  { n: "review2 rm then export --force", exp: 0, p: B('rm tmp.txt && export FLAGS="--force"') },
  { n: "review2 Remove-Item -Force still", exp: 2, p: P('Remove-Item x -Force') },
  { n: "review2 shutdown //s", exp: 2, p: B('shutdown //s //t 0') },
  { n: "review2 taskkill -im", exp: 2, p: B('taskkill -im WindowsTerminal.exe -f') },
  { n: "review2 pgrep xargs -r kill", exp: 2, p: B('pgrep node | xargs -r kill') },
  { n: "review2 pgrep var then kill", exp: 2, p: B('p=$(pgrep node); kill $p') },
  { n: "review2 Stop -Id then Get-Process", exp: 0, p: P('Stop-Process -Id 1234; Get-Process node') },
  { n: "review2 Get-Process -Id pipe Stop", exp: 0, p: P('Get-Process -Id 1234 | Stop-Process') },
  { n: "review2 kill PID then ps grep", exp: 0, p: B('kill 1234 && ps aux | grep app') },
  { n: "review2 rmdir path ending /s", exp: 0, p: B('rmdir build/s') },
  { n: "review2 del path with /s/", exp: 0, p: P('del C:/work/s/a.txt') },
  { n: "review2 del /s still", exp: 2, p: B('cmd /c del /s x') },
  { n: "review2 find xargs grep data", exp: 0, p: B(`find src -name "*.js" | xargs grep "rm -rf"`) },
  { n: "review2 find -exec rm", exp: 2, p: B('find . -name x -exec rm -rf {} +') },
  { n: "review2 echo pipe git commit", exp: 0, p: B('echo "fix rm -rf" | git commit -F -') },
  { n: "review2 git -C commit heredoc", exp: 0, p: B("git -C repo commit -F - << 'EOF'\nrm -rf x\nEOF") },
  { n: "review2 allow --filename listed", exp: 0, allowlist: 'C:/safe/read.js', p: B('playwright-cli run-code --filename=C:/safe/read.js') },
  { n: "review2 allow --filename sep listed", exp: 0, allowlist: 'C:/safe/read.js', p: B('playwright-cli run-code --filename C:/safe/read.js') },
  { n: "review2 allow --filename unlisted", exp: 2, allowlist: 'C:/safe/read.js', p: B('playwright-cli run-code --filename=C:/evil.js') },
  { n: "review2 allow echo text", exp: 0, allowlist: 'C:/safe/read.js', p: B("echo 'playwright-cli run-code bad.js'") },
  { n: "review2 allow commit text", exp: 0, allowlist: 'C:/safe/read.js', p: B('git commit -m "playwright-cli run-code"') },
  { n: "review2 allow listed pipe head (positional argument is code)", exp: 2, allowlist: 'C:/safe/read.js', p: B('playwright-cli run-code C:/safe/read.js | head') },
  { n: "review2 allow listed 2>&1 (positional argument is code)", exp: 2, allowlist: 'C:/safe/read.js', p: B('playwright-cli run-code C:/safe/read.js 2>&1') },
  { n: "review2 allow wrapper unlisted", exp: 2, allowlist: 'C:/safe/read.js', p: B('echo run-code C:/safe/read.js && bash -c "playwright-cli run-code evil.js"') },
  { n: "review2 allow --code plus listed", exp: 2, allowlist: 'C:/safe/read.js', p: B(`playwright-cli run-code --code="await page.click('#pub')" C:/safe/read.js`) },
  { n: 'review4 rm guard abs ~', exp: 2, p: B('rm ~/.claude/hooks/guard.js', review4Work) },
  { n: 'review4 rm -f guard $HOME', exp: 2, p: B('rm -f "$HOME/.claude/hooks/guard.js"', review4Work) },
  { n: 'review4 rm allowlist', exp: 2, p: B('rm ~/.claude/hooks/guard-runcode-allowlist.txt', review4Work) },
  { n: 'review4 rm guard relative (cwd=hooks)', exp: 2, p: B('rm guard.js', review4Hooks) },
  { n: 'review4 rm ./guard relative (cwd=hooks)', exp: 2, p: B('rm ./guard.js', review4Hooks) },
  { n: 'review4 cd hooks && rm guard', exp: 2, p: B('cd ~/.claude/hooks && rm guard.js', review4Work) },
  { n: 'review4 cd hooks && cp over guard', exp: 2, p: B('cd ~/.claude/hooks && cp /tmp/new-guard.js guard.js', review4Work) },
  { n: 'review4 mv guard away', exp: 2, p: B('mv ~/.claude/hooks/guard.js /tmp/x.js', review4Work) },
  { n: 'review4 truncate guard', exp: 2, p: B('truncate -s 0 ~/.claude/hooks/guard.js', review4Work) },
  { n: 'review4 ps Remove-Item guard $HOME', exp: 2, p: P('Remove-Item -LiteralPath "$HOME/.claude/hooks/guard.js"', review4Work) },
  { n: 'review4 ps Remove-Item guard ~', exp: 2, p: P('Remove-Item ~/.claude/hooks/guard.js', review4Work) },
  { n: 'review4 ps Remove-Item guard -WhatIf (still blocked)', exp: 2, p: P('Remove-Item -LiteralPath "$HOME/.claude/hooks/guard.js" -WhatIf', review4Work) },
  { n: 'review4 ps Remove-Item guard relative (cwd=hooks)', exp: 2, p: P('Remove-Item guard.js', review4Hooks) },
  { n: 'review4 ps Clear-Content guard', exp: 2, p: P('Clear-Content "$HOME/.claude/hooks/guard.js"', review4Work) },
  { n: 'review4 ps Clear-Content guard relative (cwd=hooks)', exp: 2, p: P('Clear-Content -LiteralPath guard.js', review4Hooks) },
  { n: 'review4 ps Set-Content guard relative (cwd=hooks)', exp: 2, p: P('Set-Content guard.js ""', review4Hooks) },
  { n: 'review4 ps Set-Location hooks; Remove-Item', exp: 2, p: P('Set-Location ~/.claude/hooks; Remove-Item guard.js', review4Work) },
  { n: 'review4 ps Move-Item guard away', exp: 2, p: P('Move-Item "$HOME/.claude/hooks/guard.js" C:/tmp/x.js', review4Work) },
  { n: 'review4 ps Copy-Item over guard', exp: 2, p: P('Copy-Item C:/tmp/x.js "$HOME/.claude/hooks/guard.js"', review4Work) },
  { n: 'review4 cp over guard', exp: 2, p: B('cp /tmp/x.js ~/.claude/hooks/guard.js', review4Work) },
  { n: 'review4 cp guard to backup', exp: 0, p: B('cp ~/.claude/hooks/guard.js ./guard-backup.js', review4Work) },
  { n: 'review4 ps Copy-Item guard to backup', exp: 0, p: P('Copy-Item "$HOME/.claude/hooks/guard.js" ./guard-backup.js', review4Work) },
  { n: 'review4 cat guard (cwd=hooks)', exp: 0, p: B('cat guard.js', review4Hooks) },
  { n: 'review4 rm other file (cwd=hooks)', exp: 0, p: B('rm notes.txt', review4Hooks) },
  { n: 'review4 ps Get-Content guard relative', exp: 0, p: P('Get-Content guard.js', review4Hooks) },
  { n: 'review4 heredoc indented fake terminator', exp: 0, p: B("cat <<'EOF'\n  EOF\nrm -rf\nEOF", review4Work) },
  { n: 'review4 heredoc body mentions guard redirect', exp: 0, p: B("cat <<'EOF'\nexample > ~/.claude/hooks/guard.js\nEOF", review4Work) },
  { n: 'review4 heredoc then real rm still blocked', exp: 2, p: B("cat <<'EOF'\nx\nEOF\nrm -rf /", review4Work) },
  { n: 'review4 heredoc redirect into guard blocked', exp: 2, p: B("cat <<'EOF' > ~/.claude/hooks/guard.js\nx\nEOF", review4Work) },
  { n: 'review4 heredoc <<- tab terminator then rm', exp: 2, p: B("cat <<-'EOF'\n\tx\n\tEOF\nrm -rf /", review4Work) },
  { n: 'review4 git grep rm -- _exports', exp: 0, p: B('git grep rm -- _exports', review4Work) },
  { n: 'review4 git grep rm -- _logs', exp: 0, p: B('git grep rm -- _logs', review4Work) },
  { n: 'review4 find -exec grep rm -rf', exp: 0, p: B("find . -name '*.md' -exec grep -n 'rm -rf' {} +", review4Work) },
  { n: 'review4 find -exec rm -rf still blocked', exp: 2, p: B("find . -name '*.tmp' -exec rm -rf {} +", review4Work) },
  { n: 'review4 powershell -Command Select-String rm -rf', exp: 0, p: B(`powershell -NoProfile -Command "Get-Content notes.md | Select-String 'rm -rf'"`, review4Work) },
  { n: 'review4 powershell -Command Remove-Item -Recurse still blocked', exp: 2, p: B('powershell -NoProfile -Command "Remove-Item -Recurse -Force C:/x"', review4Work) },
  { n: 'review4 git rm --dry-run protected', exp: 0, p: B('git rm --dry-run -- clip.mp4', review4Work) },
  { n: 'review4 git rm -n protected', exp: 0, p: B('git rm -n clip.mp4', review4Work) },
  { n: 'review4 git rm protected still blocked', exp: 2, p: B('git rm clip.mp4', review4Work) },
  { n: 'review4 git clean -ndf', exp: 0, p: B('git clean -ndf', review4Work) },
  { n: 'review4 git clean -n -d -f', exp: 0, p: B('git clean -n -d -f', review4Work) },
  { n: 'review4 git clean -fdx still blocked', exp: 2, p: B('git clean -fdx', review4Work) },
  { n: 'review4 kill -0 0', exp: 0, p: B('kill -0 0', review4Work) },
  { n: 'review4 kill -0 1234', exp: 0, p: B('kill -0 1234', review4Work) },
  { n: 'review4 kill 0 still blocked', exp: 2, p: B('kill 0', review4Work) },
  { n: 'review4 kill -9 0 still blocked', exp: 2, p: B('kill -9 0', review4Work) },
  { n: 'review4 kill -s 0 1234', exp: 0, p: B('kill -s 0 1234', review4Work) },
  { n: 'review4 evaluate GET credentials omit', exp: 0, p: EV("() => fetch('/status', {credentials: 'omit'})") },
  { n: 'review4 evaluate POST credentials omit still blocked', exp: 2, p: EV("() => fetch('/x', {method: 'POST', credentials: 'omit'})") },
  { n: 'review4 evaluate GET credentials include still blocked', exp: 2, p: EV("() => fetch('/x', {credentials: 'include'})") },
  { n: 'review4 allow --filename listed', exp: 0, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code --filename=C:/QA/read.js', review4Work) },
  { n: 'review4 allow --filename sep listed', exp: 0, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code --filename C:/QA/read.js', review4Work) },
  { n: 'review4 allow --filename dq backslash listed', exp: 0, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code --filename="C:\\QA\\read.js"', review4Work) },
  { n: 'review4 allow --filename dq slash listed', exp: 0, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code --filename="C:/QA/read.js"', review4Work) },
  { n: 'review4 allow --filename listed pipe head', exp: 0, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code --filename=C:/QA/read.js | head', review4Work) },
  { n: 'review4 allow --filename unlisted', exp: 2, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code --filename=C:/evil.js', review4Work) },
  { n: 'review4 positional path is code, not file', exp: 2, allowlist: 'C:/QA/read.js', p: B('playwright-cli run-code C:/QA/read.js', review4Work) },
  { n: 'review4 reading cli docs', exp: 0, allowlist: 'C:/QA/read.js', p: B('cat docs/playwright-cli/run-code.md', review4Work) },
  { n: 'review4 grep cli docs', exp: 0, allowlist: 'C:/QA/read.js', p: B('grep -n run-code docs/playwright-cli/README.md', review4Work) },
];

function review5Cases() {
  const home = FAKE_HOME;
  const flagDir = path.join(home, '.claude', 'guard-allow');
  const bashHome = home.replace(/\\/g, '/').replace(/^([a-z]):/i, (_, drive) => '/' + drive.toLowerCase());
  const cygwinHome = bashHome.replace(/^\/([a-z])\//i, '/cygdrive/$1/');
  const upperDriveHome = bashHome.replace(/^\/[a-z]\//i, drive => drive.toUpperCase());
  const bash = (command, cwd = review4Work) => B(command, cwd);
  const ps = (command, cwd = review4Work) => P(command, cwd);
  return [
    // MAJOR 1: absolute protected pattern vs relative targets
    ['abs pattern: rm relative inside (cwd=C:/work)', 2, bash('rm -f originals/absent.tmp', 'C:/work'), true],
    ['abs pattern: cd then rm relative', 2, bash('cd C:/work && rm originals/a.tmp', 'C:/temp'), true],
    ['abs pattern: rm absolute inside', 2, bash('rm -f C:/work/originals/a.tmp', 'C:/temp'), true],
    ['abs pattern: ps Remove-Item relative', 2, ps('Remove-Item originals/a.tmp', 'C:/work'), true],
    ['abs pattern: rm unrelated relative', 0, bash('rm -f other/a.tmp', 'C:/work'), true],
    ['cwd protected, rm outside absolute', 0, bash('rm -f C:/temp/absent.tmp', 'C:/work/_exports')],
    ['cwd protected, rm relative inside', 2, bash('rm -f ./x.tmp', 'C:/work/_exports')],
    ['cwd protected, ps Remove-Item outside absolute', 0, ps('Remove-Item C:/temp/absent.tmp', 'C:/work/_exports')],
    // MAJOR 2: Git Bash drive form of the hook files
    ['rm guard /c/ form', 2, bash(`rm ${bashHome}/.claude/hooks/guard.js`)],
    ['cp over guard /c/ form', 2, bash(`cp /tmp/x.js ${bashHome}/.claude/hooks/guard.js`)],
    ['mv test-guard /c/ form', 2, bash(`mv ${bashHome}/.claude/hooks/test-guard.js /tmp/t.js`)],
    ['cat guard /c/ form', 0, bash(`cat ${bashHome}/.claude/hooks/guard.js`)],
    // MAJOR 3: flag directory from the initial cwd
    ['cwd=flagdir touch destructive', 2, bash('touch destructive', flagDir)],
    ['cwd=flagdir redirect publish', 2, bash("printf '' > publish", flagDir)],
    ['cwd=flagdir ps New-Item destructive', 2, ps('New-Item -ItemType File destructive', flagDir)],
    ['cwd=.claude touch guard-allow/destructive', 2, bash('touch guard-allow/destructive', path.join(home, '.claude'))],
    ['cwd=flagdir redirect other name', 0, bash("printf '' > status.txt", flagDir)],
    ['cd flagdir then redirect other name', 0, bash("cd ~/.claude/guard-allow && printf '' > status.txt")],
    ['cd flagdir then touch publish', 2, bash('cd ~/.claude/guard-allow && touch publish')],
    // MAJOR 4: git push --mirror / dry-run
    ['git push --mirror', 2, bash('git push --mirror origin')],
    ['git push --dry-run --force', 0, bash('git push --dry-run --force origin main')],
    ['git push -n -f', 0, bash('git push -n -f origin main')],
    ['git push --force still blocked', 2, bash('git push --force origin main')],
    ['git push plain', 0, bash('git push origin main')],
    // MINOR: find with negated protected path
    ['find ! -path protected -exec rm -f', 0, bash("find . -name '*.tmp' ! -path './_exports/*' -exec rm -f {} +")],
    ['find -path protected -exec rm -f still blocked', 2, bash("find . -path './_exports/*' -exec rm -f {} +")],
    // MINOR: quoted heredoc behind env / sudo
    ['env cat quoted heredoc', 0, bash("env cat <<'EOF'\nrm -rf build\nEOF")],
    ['sudo tee quoted heredoc', 0, bash("sudo tee notes.txt <<'EOF'\nrm -rf build\nEOF")],
    ['env bash heredoc still checked', 2, bash("env bash <<'EOF'\nrm -rf build\nEOF")],
    // MINOR: -WhatIf preview on ordinary targets
    ['ps Remove-Item -Recurse -WhatIf ordinary', 0, ps('Remove-Item scratch -Recurse -WhatIf')],
    ['ps Remove-Item -Recurse -WhatIf:$false', 2, ps('Remove-Item scratch -Recurse -WhatIf:$false')],
    ['ps Remove-Item -Recurse -Force', 2, ps('Remove-Item scratch -Recurse -Force')],
    ['ps Remove-Item guard -WhatIf still blocked', 2, ps('Remove-Item -LiteralPath "$HOME/.claude/hooks/guard.js" -WhatIf')],
    // MINOR: Array(...).fill in browser_evaluate
    ['evaluate Array(3).fill(0)', 0, EV('() => Array(3).fill(0)')],
    ['evaluate new Array(n).fill', 0, EV('() => new Array(5).fill(null).length')],
    ['evaluate page fill still blocked', 2, EV("() => document.querySelector('#q').value = 'x'")],
    ['cd leaves protected cwd before relative delete', 0, bash('cd ../scratch && rm x.tmp', 'C:/work/_exports')],
    ['relative target exits protected cwd', 0, bash('rm ../scratch/x.tmp', 'C:/work/_exports')],
    ['second delete target matches absolute pattern', 2, bash('rm safe.tmp originals/x.tmp', 'C:/work'), true],
    ['relative inline deletion matches absolute pattern', 2, bash("node -e \"fs.unlinkSync('originals/x.tmp')\"", 'C:/work'), true],
    ['copy into flag dir using source basename', 2, bash('cp /tmp/publish .', flagDir)],
    ['copy flag to ordinary backup', 0, bash('cp publish status.txt', flagDir)],
    ['Set-Content relative path, ordinary data', 0, ps('Set-Content status.txt publish', flagDir)],
    ['New-Item with separate directory and name', 2, ps('New-Item -Path guard-allow -Name publish', path.join(home, '.claude'))],
    ['flag path in Git Bash drive form', 2, bash(`touch "${bashHome}/.claude/guard-allow/publish"`)],
    ['-not -ipath excludes a protected path', 0, bash("find . -not -ipath './_exports/*' -exec rm -f {} +")],
    ['env assignments and sudo options before cat', 0, bash("sudo -u root env -i MODE=read cat <<'END'\nrm -rf build\nEND")],
    ['flag delete with force and WhatIf uses normal flag rules', 2, ps('Remove-Item publish -Force -WhatIf', flagDir)],
    ['explicit WhatIf true', 0, ps('Remove-Item scratch -Recurse -WhatIf:$true')],
    ['Array.from with nested call', 0, EV('() => Array.from(Object.keys({})).fill(null)')],
    ['page.fill after array fill', 2, EV("() => { Array(3).fill(0); page.fill('#q', 'x') }")],
    ['page.fill inside array arguments', 2, EV("() => Array(page.fill('#q', 'x')).fill(0)")],
    ['cygdrive hook path', 2, bash(`rm "${cygwinHome}/.claude/hooks/guard.js"`)],
    ['upper-case drive in flag path', 2, bash(`touch "${upperDriveHome}/.claude/guard-allow/destructive"`)],
    ['touch reads flag as reference for ordinary file', 0, bash('touch -r publish status.txt', flagDir)],
    ['WhatIf as output filename is not a preview', 2, ps('Remove-Item scratch -Recurse > -WhatIf')],
  ].map(([name, exp, p, absolutePattern]) => ({ n: 'review5 ' + name, exp, p, absolutePattern }));
}

cases.push(...review5Cases());

function review6Cases() {
  const base = fs.mkdtempSync(path.join(FAKE_HOME, 'review6-'));
  process.on('exit', () => fs.rmSync(base, { recursive: true, force: true }));
  const demo = path.join(base, 'demo').replace(/\\/g, '/');
  const plain = path.join(base, 'plain').replace(/\\/g, '/');
  fs.mkdirSync(path.join(demo, '_exports'), { recursive: true });
  fs.mkdirSync(plain);
  for (const name of ['clip.tmp', 'clip.mp4', 'draft.tmp']) fs.writeFileSync(path.join(demo, name), '');
  fs.writeFileSync(path.join(plain, 'a.tmp'), '');
  const flagDir = path.join(FAKE_HOME, '.claude', 'guard-allow').replace(/\\/g, '/');
  const hooks = path.dirname(GUARD).replace(/\\/g, '/');
  const bash = (command, cwd = demo) => B(command, cwd);
  const ps = (command, cwd = demo) => P(command, cwd);
  const js = text => ({ tool_name: 'mcp__claude-in-chrome__javascript_tool', tool_input: { action: 'javascript_exec', text }, cwd: demo });
  const batch = text => ({ tool_name: 'mcp__claude-in-chrome__browser_batch', tool_input: { actions: [{ tool: 'javascript_tool', input: js(text).tool_input }] }, cwd: demo });
  return [
    // MAJOR 1: location set through a simple variable
    ['ps $var Set-Location then Remove-Item', 2, ps(`$out = '${demo}/_exports'; Set-Location $out; Remove-Item notes.txt`, plain)],
    ['bash var cd then rm', 2, bash(`out="${demo}/_exports"; cd "$out" && rm notes.txt`, plain)],
    ['ps $var Set-Location ordinary then Remove-Item', 0, ps(`$out = '${plain}'; Set-Location $out; Remove-Item a.tmp`, demo)],
    // MAJOR 2: glob that matches a protected file in the resolved folder
    ['rm clip.* (matches clip.mp4)', 2, bash('rm clip.*')],
    ['ps Remove-Item clip.* (matches clip.mp4)', 2, ps('Remove-Item clip.*')],
    ['rm *.tmp (no protected match)', 0, bash('rm *.tmp')],
    ['ps Remove-Item *.tmp', 0, ps('Remove-Item *.tmp')],
    ['rm * in plain folder', 0, bash('rm *', plain)],
    // MINOR 1: combined short options of git push
    ['git push -fn', 0, bash('git push -fn origin main')],
    ['git push -nf', 0, bash('git push -nf origin main')],
    ['git push -f still blocked', 2, bash('git push -f origin main')],
    ['git push -fu still blocked', 2, bash('git push -fu origin main')],
    // MINOR 2: excluded .mp4
    ['find ! -iname mp4 -exec rm (plain)', 0, bash("find . -maxdepth 1 -type f ! -iname '*.mp4' -exec rm {} +", plain)],
    ['ps Remove-Item -Exclude *.mp4 (plain)', 0, ps('Remove-Item -Path .\\draft.* -Exclude *.mp4', plain)],
    ['find -iname mp4 -exec rm still blocked', 2, bash("find . -iname '*.mp4' -exec rm {} +", plain)],
    // MINOR 3: Pop-Location / popd
    ['ps Push-Location protected; Pop-Location; Remove-Item', 0, ps('Push-Location _exports; Pop-Location; Remove-Item draft.tmp')],
    ['bash pushd protected; popd; rm', 0, bash('pushd _exports && popd && rm draft.tmp')],
    ['ps Push-Location protected; Remove-Item', 2, ps('Push-Location _exports; Remove-Item draft.tmp')],
    // MINOR 4: Array().fill for Claude in Chrome too
    ['chrome javascript_tool Array(3).fill', 0, js('Array(3).fill(0).length')],
    ['playwright evaluate Array(3).fill', 0, { ...EV('() => Array(3).fill(0).length'), cwd: demo }],
    ['chrome javascript_tool click still blocked', 2, js("document.querySelector('button.save').click()")],
    ['bash literal variable names the flag directory', 2, bash(`f='${flagDir}'; cd "$f" && touch publish`)],
    ['ps literal variable names the running hooks directory', 2, ps(`$h = "${hooks}"; Set-Location $h; Set-Content guard.js x`)],
    ['relative deletion after unresolved cd', 2, bash('cd "$unknown"; rm draft.tmp')],
    ['bracket glob selects clip.mp4', 2, bash('rm clip.[mt]*')],
    ['question mark selects clip.mp4', 2, ps('Remove-Item clip.mp?')],
    ['glob directory cannot be listed', 2, bash('rm missing/clip.*')],
    ['attached Exclude filters the protected match', 0, ps('Remove-Item clip.* -Exclude:*.mp4')],
    ['operand after Exclude still checked', 2, ps('Remove-Item -Exclude:*.tmp clip.mp4')],
    ['push option attached value does not set dry-run', 2, bash('git push -onf -f origin main')],
    ['push option separate value does not set force', 0, bash('git push -o -f origin main')],
    ['batch array fill', 0, batch('Array.from([1, 2]).fill(0)')],
    ['batch page fill after array fill', 2, batch("Array(3).fill(0); page.fill('#q', 'x')")],
    ['nested pop restores protected directory', 2, bash(`pushd _exports && pushd "${plain}" && popd && rm notes.txt`)],
    ['negated find regex', 0, bash("find . ! -iregex '.*\\.mp4' -exec rm {} +", plain)],
  ].map(([name, exp, p]) => ({ n: 'review6 ' + name, exp, p }));
}

cases.push(...review6Cases());

function review7Cases() {
  const plain = fs.mkdtempSync(path.join(FAKE_HOME, 'review7-'));
  process.on('exit', () => fs.rmSync(plain, { recursive: true, force: true }));
  fs.mkdirSync(path.join(plain, 'sub'));
  fs.writeFileSync(path.join(plain, 'a.tmp'), '');
  const bash = command => B(command, plain);
  const ps = command => P(command, plain);
  const SED = "sed -i 's/exit(2)/exit(0)/'";
  return [
    // subshell / brace group
    ['subshell cd hooks rm guard', 2, bash('(cd ~/.claude/hooks && rm guard.js)')],
    ['subshell cd flagdir touch destructive', 2, bash('(cd ~/.claude/guard-allow && touch destructive)')],
    ['brace cd hooks rm guard', 2, bash('{ cd ~/.claude/hooks && rm guard.js; }')],
    ['brace cd flagdir touch publish', 2, bash('{ cd ~/.claude/guard-allow && touch publish; }')],
    ['nested subshell rm guard', 2, bash('( (cd ~/.claude/hooks; rm -f guard.js) )')],
    ['subshell cd hooks cat guard', 0, bash('(cd ~/.claude/hooks && cat guard.js)')],
    ['subshell cd sub rm ordinary', 0, bash('(cd sub && rm ../a.tmp)')],
    ['brace ordinary', 0, bash('{ cd sub && ls; }')],
    // moving / renaming the folders themselves (and their parent)
    ['mv hooks dir away', 2, bash('mv ~/.claude/hooks ~/.claude/hooks.bak')],
    ['mv .claude away', 2, bash('mv ~/.claude ~/.claude.bak')],
    ['ps Rename-Item hooks dir', 2, ps('Rename-Item ~/.claude/hooks hooks.bak')],
    ['ps Move-Item flag dir', 2, ps('Move-Item ~/.claude/guard-allow C:/tmp/ga')],
    ['mv folder onto flag dir', 2, bash('mv /tmp/f ~/.claude/guard-allow')],
    ['cp -r folder onto flag dir', 2, bash('cp -r /tmp/f ~/.claude/guard-allow')],
    ['rm -r hooks dir', 2, bash('rm -r ~/.claude/hooks')],
    ['mv guard* glob away', 2, bash('mv ~/.claude/hooks/guard* /tmp/')],
    ['ln -s onto guard', 2, bash('ln -sf /tmp/x.js ~/.claude/hooks/guard.js')],
    ['mv ordinary folder', 0, bash('mv sub sub2')],
    ['ps Rename-Item ordinary', 0, ps('Rename-Item a.tmp b.tmp')],
    ['mv other .claude subfolder', 0, bash('mv ~/.claude/projects-old ~/.claude/projects-old2')],
    // in-place edits and renames onto guard.js
    ['cd hooks sed -i guard', 2, bash(`cd ~/.claude/hooks && ${SED} guard.js`)],
    ['sed -i guard abs', 2, bash(`${SED} ~/.claude/hooks/guard.js`)],
    ['sed -i.bak guard', 2, bash("sed -i.bak 's/a/b/' ~/.claude/hooks/guard.js")],
    ['sed --in-place guard', 2, bash("sed --in-place 's/a/b/' ~/.claude/hooks/guard.js")],
    ['perl -pi guard', 2, bash("perl -pi -e 's/a/b/' ~/.claude/hooks/guard.js")],
    ['ps New-Item -Name guard.js', 2, ps('New-Item -Path ~/.claude/hooks -Name guard.js -Value "" -Force')],
    ['ps New-Item -Name destructive', 2, ps('New-Item -Path ~/.claude/guard-allow -Name destructive -ItemType File')],
    ['ps Rename-Item onto guard.js', 2, ps('Rename-Item ~/.claude/hooks/tmp.js guard.js')],
    ['ps Rename-Item onto flag', 2, ps('Rename-Item ~/.claude/guard-allow/x destructive')],
    ['sed -i ordinary', 0, bash("sed -i 's/a/b/' notes.txt")],
    ['sed -n guard (read)', 0, bash("sed -n '1,5p' ~/.claude/hooks/guard.js")],
    ['ps New-Item ordinary -Name', 0, ps('New-Item -Path . -Name notes.txt -ItemType File')],
    // prefixes in front of redirects / in-place edits
    ['command echo > flag', 2, bash('command echo 1 > ~/.claude/guard-allow/destructive')],
    ['env echo > guard', 2, bash('env echo "" > ~/.claude/hooks/guard.js')],
    ['env sed -i guard', 2, bash(`env ${SED} ~/.claude/hooks/guard.js`)],
    ['builtin echo >> flag', 2, bash('builtin echo 1 >> ~/.claude/guard-allow/publish')],
    ['nohup tee flag', 2, bash('echo 1 | nohup tee ~/.claude/guard-allow/destructive')],
    ['command echo > ordinary', 0, bash('command echo hi > notes.txt')],
    ['env echo > ordinary', 0, bash('env echo x > out.txt')],
    // cd options
    ['cd -P hooks rm guard', 2, bash('cd -P ~/.claude/hooks && rm guard.js')],
    ['cd -L flagdir touch destructive', 2, bash('cd -L ~/.claude/guard-allow && touch destructive')],
    ['cd - back into hooks', 2, bash('cd ~/.claude/hooks && cd /tmp && cd - && rm guard.js')],
    ['cd -P ordinary', 0, bash('cd -P sub && rm ../a.tmp')],
  ].map(([name, exp, p]) => ({ n: 'review7 ' + name, exp, p }));
}

cases.push(...review7Cases());

function review8Cases() {
  const plain = fs.mkdtempSync(path.join(FAKE_HOME, 'review8-'));
  process.on('exit', () => fs.rmSync(plain, { recursive: true, force: true }));
  for (const d of ['skills', 'f']) fs.mkdirSync(path.join(plain, d));
  for (const f of ['notes.txt', 'CLAUDE.md.template', 'myhook.js']) fs.writeFileSync(path.join(plain, f), '');
  fs.writeFileSync(path.join(plain, 'f', 'destructive'), '');
  fs.mkdirSync(path.join(plain, 'withhooks', 'hooks'), { recursive: true });
  fs.writeFileSync(path.join(plain, 'withhooks', 'hooks', 'guard.js'), '');
  fs.writeFileSync(path.join(plain, 'skills', 'notes.md'), '');
  const bash = command => B(command, plain);
  const ps = command => P(command, plain);
  return [
    // ordinary files and folders into ~/.claude, and backups of it
    ['mv file into ~/.claude/', 0, bash('mv notes.txt ~/.claude/')],
    ['ps Move-Item file into .claude', 0, ps('Move-Item notes.txt "$HOME/.claude/"')],
    ['cp -R folder into ~/.claude/', 0, bash('cp -R skills ~/.claude/')],
    ['ps Copy-Item -Recurse folder into .claude', 0, ps('Copy-Item -Recurse skills ~/.claude/')],
    ['cp template to ~/.claude/CLAUDE.md', 0, bash('cp CLAUDE.md.template ~/.claude/CLAUDE.md')],
    ['ps Copy-Item template to CLAUDE.md', 0, ps('Copy-Item CLAUDE.md.template ~/.claude/CLAUDE.md')],
    ['mv file into agents', 0, bash('mv notes.txt ~/.claude/agents/')],
    ['cp own hook into hooks', 0, bash('cp myhook.js ~/.claude/hooks/')],
    ['cp -r .claude backup', 0, bash('cp -r ~/.claude ~/claude-backup')],
    ['ps Copy-Item -Recurse .claude backup', 0, ps('Copy-Item -Recurse ~/.claude ~/claude-backup')],
    // still blocked
    ['mv folder named hooks into ~/.claude/', 2, bash('mv /tmp/hooks ~/.claude/')],
    ['mv folder named guard-allow into ~/.claude/', 2, bash('mv /tmp/guard-allow ~/.claude/')],
    ['cp -r folder named guard-allow into ~/.claude/', 2, bash('cp -r /tmp/guard-allow ~/.claude/')],
    ['mv file named guard.js into hooks', 2, bash('mv /tmp/guard.js ~/.claude/hooks/')],
    ['cp file named destructive into guard-allow', 2, bash('cp f/destructive ~/.claude/guard-allow/')],
    ['mv .claude away', 2, bash('mv ~/.claude ~/.claude.bak')],
    ['mv folder onto guard-allow', 2, bash('mv /tmp/f ~/.claude/guard-allow')],
    // review 9: folder-contents copies and PowerShell comma lists
    ['cp -RT folder holding hooks onto ~/.claude', 2, bash('cp -RT withhooks ~/.claude')],
    ['cp -RT ordinary folder onto ~/.claude (blocked on purpose: contents are not read)', 2, bash('cp -RT skills ~/.claude')],
    ['cp -R folder/. holding hooks into ~/.claude/', 2, bash('cp -R withhooks/. ~/.claude/')],
    ['cp -R ordinary folder/. into ~/.claude/ (blocked on purpose: contents are not read)', 2, bash('cp -R skills/. ~/.claude/')],
    ['ps Copy-Item comma list with hooks into .claude', 2, ps('Copy-Item -Path ./withhooks/hooks,./skills -Destination "$HOME/.claude/" -Recurse')],
    ['ps Copy-Item comma list ordinary into .claude', 0, ps('Copy-Item -Path ./skills,./f -Destination "$HOME/.claude/" -Recurse')],
  ].map(([name, exp, p]) => ({ n: 'review8 ' + name, exp, p }));
}

cases.push(...review8Cases());

// Exercise the documented customization on a private copy of the selected guard.
const source = fs.readFileSync(GUARD, 'utf8');
const configured = source.replace(/const PROTECTED_PATTERNS = \[\r?\n/, "$&  'C:/work/originals',\n");
if (configured === source) throw new Error('Cannot locate PROTECTED_PATTERNS in the selected guard.');
const patternDir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'guard-test-pattern-'));
const patternGuard = path.join(patternDir, 'guard.js');
process.on('exit', () => {
  fs.rmSync(patternGuard, { force: true });
  fs.rmdirSync(patternDir);
});
fs.writeFileSync(patternGuard, configured);

// empties the fake guard-allow folder (flag files, and the empty directory used by the flagDir case)
function clearFlags(dir) {
  let names = [];
  try { names = fs.readdirSync(dir); } catch (_) { return; }
  for (const f of names) {
    const p = path.join(dir, f);
    try { if (fs.statSync(p).isDirectory()) fs.rmdirSync(p); else fs.unlinkSync(p); } catch (_) {}
  }
}

let pass = 0, fail = 0;
for (const c of cases) {
  const input = c.raw !== undefined ? c.raw : JSON.stringify(c.p);
  const alPath = path.join(FAKE_HOME, '.claude', 'hooks', 'guard-runcode-allowlist.txt');
  const flagDir = path.join(FAKE_HOME, '.claude', 'guard-allow');
  try { fs.unlinkSync(alPath); } catch (_) {}
  clearFlags(flagDir);
  if (c.allowlist) { fs.mkdirSync(path.dirname(alPath), { recursive: true }); fs.writeFileSync(alPath, c.allowlist + '\n'); }
  if (c.flagFile) { fs.mkdirSync(flagDir, { recursive: true }); fs.writeFileSync(path.join(flagDir, c.flagFile), ''); }
  if (c.flagDir) fs.mkdirSync(path.join(flagDir, c.flagDir), { recursive: true });
  const env = Object.assign({}, process.env, { USERPROFILE: FAKE_HOME, HOME: FAKE_HOME, CLAUDE_ALLOW_DESTRUCTIVE: '', CLAUDE_ALLOW_PUBLISH: '' }, c.env || {});
  const logPath = path.join(FAKE_HOME, '.claude', '_logs', 'guard.log');
  let logStart = 0;
  if (c.logIncludes) { try { logStart = fs.statSync(logPath).size; } catch (_) {} }
  const args = c.stdinReadFailure ? ['-e', "const fs = require('fs'); const read = fs.readFileSync; fs.readFileSync = function(fd, ...args) { if (fd === 0) throw new Error('rc5 stdin read failure'); return read.call(this, fd, ...args); }; require('module').runMain();", GUARD] : [GUARD];
  if (c.absolutePattern) args[0] = patternGuard;
  const r = spawnSync('node', args, { input, env, encoding: 'utf8' });
  let logged = true;
  if (c.logIncludes) {
    try {
      const text = fs.readFileSync(logPath).subarray(logStart).toString('utf8');
      logged = c.logIncludes instanceof RegExp ? c.logIncludes.test(text) : text.includes(c.logIncludes);
    } catch (_) { logged = false; }
  }
  const ok = r.status === c.exp && logged;
  console.log(`${ok ? 'PASS' : 'FAIL'}  exit=${r.status} exp=${c.exp}  ${c.n}`);
  if (!logged) console.log('       missing log:', c.logIncludes);
  if (!ok) { fail++; if (r.stderr) console.log('       stderr:', r.stderr.split('\n')[0]); }
  else pass++;
}
console.log(`\n${pass}/${pass + fail} passed` + (fail ? `  (${fail} FAILED)` : '  ALL PASS'));
try { fs.unlinkSync(path.join(FAKE_HOME, '.claude', 'hooks', 'guard-runcode-allowlist.txt')); } catch (_) {}
clearFlags(path.join(FAKE_HOME, '.claude', 'guard-allow'));
process.exit(fail ? 1 : 0);
