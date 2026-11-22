#!/usr/bin/env node
/*
 * guard.js -- PreToolUse safety guard for Claude Code
 *
 * What it blocks (exit 2 = deny):
 *   - destructive deletes: rm -rf / rm -r, Remove-Item -Recurse/-Force (aliases and abbreviated
 *     parameters too), del/rd /s, find -delete, recursive deletes written inline for node/python/
 *     .NET (fs.rmSync(..., {recursive:true}), shutil.rmtree, [IO.Directory]::Delete(..., $true)),
 *     any delete touching PROTECTED_PATTERNS (below), git reset --hard, git push --force,
 *     git clean -f, git branch -D, robocopy /MIR|/PURGE, cipher /w.
 *   - unsafe process termination. Real incident behind this rule:
 *     `Get-Process | Where MainWindowTitle -eq 'demo' | Stop-Process -Force` matched the single
 *     WindowsTerminal.exe that hosts every window/tab -- including the one running Claude Code --
 *     and killed the session mid tool call. Selecting a victim by window title, by image name, or
 *     through a Get-Process pipeline is never safe on Windows. The safe form (an explicit PID:
 *     `Stop-Process -Id $p.Id` from `Start-Process -PassThru`, `taskkill /PID n`, `kill 1234`)
 *     stays allowed.
 *   - browser mutation tools (Playwright MCP / claude-in-chrome): click/type/upload etc. require the
 *     publish escape. evaluate/javascript is blocked only when the code looks like a write.
 *   - OPTIONAL: `playwright-cli ... run-code` only for scripts listed in RUNCODE_ALLOWLIST
 *     (inactive unless that file exists).
 *
 * Command-position scoping (fix for false denials):
 *   Early versions ran the regexes over the WHOLE command text, so `grep -n "Restart-Computer" f`,
 *   a heredoc appending a note that mentions `rm -rf`, or a `node -e` regex literal were denied
 *   as if they were the command. Now the text is split into shell statements (quote-aware; a
 *   pipeline stays one statement) and the regexes run only on statements whose command word is a
 *   destructive/kill verb, or a wrapper that executes its arguments (sudo, bash -c, cmd /c,
 *   powershell -Command, xargs, find -exec, eval, Start-Process, ...). Script interpreters
 *   (node/python/...) count as wrappers only when their payload references a process-spawning or
 *   recursive-delete API. `$( )` inside double quotes is judged as a statement of its own (it runs).
 *   The quoted arguments of git (commit messages, grep patterns) are data and are not judged.
 *   The dangerous top-level statements are also judged together with the cd / assignment statements
 *   around them, so `$p = Get-Process X; Stop-Process -Id $p.Id` or `cd .../_exports && rm a.png` is
 *   still caught, while `git status && grep "rm -rf" notes.md` is not.
 *   Any scoping error falls back to the legacy whole-text scan, so the guard can only get stricter
 *   on failure, never looser. Statements the legacy scan would have denied but scoping lets through
 *   are logged as ALLOW(scope:data) for audit.
 *
 * Escape hatches (either form) -- set by the HUMAN, never by Claude:
 *   - env var  CLAUDE_ALLOW_DESTRUCTIVE=1 / CLAUDE_ALLOW_PUBLISH=1   (set at launch; strongest)
 *   - flag file ~/.claude/guard-allow/destructive  /  ~/.claude/guard-allow/publish
 *   Remove the flag file in the same sitting you finish the authorized work.
 *
 * Block protocol: exit code 2 + reason on stderr (canonical PreToolUse "deny").
 * Fail-open: any parse/unexpected error -> allow (exit 0), so legit work is never wedged.
 *   (This is a seat belt, not a sandbox. Keep permissions.deny/ask in settings.json as well.)
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

const HOME = process.env.USERPROFILE || os.homedir();
const ALLOW_DIR = path.join(HOME, '.claude', 'guard-allow');
const LOG = path.join(HOME, '.claude', '_logs', 'guard.log');

// ==== USER CONFIG ===========================================================================
// Paths/names whose deletion is always blocked (regex source strings, case-insensitive).
// Add your own irreplaceable assets here, e.g. 'my-videos', '\\.psd\\b', 'backups'.
const PROTECTED_PATTERNS = [
  '\\.mp4\\b',
  '_exports',
  '_logs',
];
// Optional run-code allowlist for playwright-cli. The check is active only when this file exists.
const RUNCODE_ALLOWLIST = path.join(HOME, '.claude', 'hooks', 'guard-runcode-allowlist.txt');
// ============================================================================================
// A pattern that is not a valid regex is matched as literal text and logged, so a typo cannot crash the hook.
function compileProtected(patterns) {
  const sources = patterns.map(p => {
    try { new RegExp(p); return p; } catch (err) {
      logEvent(`[${new Date().toISOString()}] CONFIG-ERROR PROTECTED_PATTERNS ${JSON.stringify(p)}: ${err.message}\n`);
      return String(p).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  });
  return sources.length ? new RegExp('(' + sources.join('|') + ')', 'i') : null;
}
const PROTECTED_RE = compileProtected(PROTECTED_PATTERNS);

function truthy(v) { return v && v !== '0' && String(v).toLowerCase() !== 'false'; }
function flag(name) {
  if (name === 'destructive' && truthy(process.env.CLAUDE_ALLOW_DESTRUCTIVE)) return true;
  if (name === 'publish' && truthy(process.env.CLAUDE_ALLOW_PUBLISH)) return true;
  // only a regular file counts: a directory of that name (`mkdir .../guard-allow/destructive`) is not a flag
  try { return fs.statSync(path.join(ALLOW_DIR, name)).isFile(); } catch (_) { return false; }
}
function logEvent(line) {
  try {
    fs.mkdirSync(path.dirname(LOG), { recursive: true });
    fs.appendFileSync(LOG, line);
  } catch (_) { /* ignore */ }
}
function logDeny(tool, reason) {
  logEvent(`[${new Date().toISOString()}] DENY ${tool} :: ${reason}\n`);
}
function deny(tool, reason) {
  logDeny(tool, reason);
  process.stderr.write(
    `BLOCKED by guard.js: ${reason}\n` +
    `If the user explicitly authorized this, the USER sets the matching escape (env CLAUDE_ALLOW_DESTRUCTIVE / ` +
    `CLAUDE_ALLOW_PUBLISH=1, or create ~/.claude/guard-allow/<destructive|publish>) and retry. ` +
    `Claude must NOT create these flags on its own.\n`
  );
  process.exit(2);
}
function allow() { process.exit(0); }

// ---- destructive command patterns (Bash / PowerShell) ----
// git rm --cached only untracks, so it is removed before the delete rules run. Any other git rm deletes files.
const GIT_UNTRACK = /\bgit\b[^\n;|&]*\srm\b[^\n;|&]*\s--cached\b[^\n;|&]*/gi;
function isDestructiveCommand(cmd, cwd) {
  const c = String(cmd || '').replace(GIT_UNTRACK, 'git-untrack');
  if (!c) return null;
  // rm with both -r and -f (any order / combined)
  if (/\brm\s+-[a-z]*r[a-z]*f[a-z]*\b/i.test(c) || /\brm\s+-[a-z]*f[a-z]*r[a-z]*\b/i.test(c)) return 'rm -rf';
  if (/\brm\b/i.test(c) && /\s-[a-z]*r\b/i.test(c) && /\s-[a-z]*f\b/i.test(c)) return 'rm -r -f';
  // PowerShell Remove-Item -Recurse / -Force (and aliases ri / rm / del / rd / rmdir / erase)
  if (/\b(Remove-Item|ri|rm|del|rd|rmdir|erase)\b[^\n;|&]*?\s-(Recurse|Force)\b/i.test(c)) return 'Remove-Item/alias -Recurse/-Force';
  // PowerShell accepts any unambiguous prefix (-r = -Recurse, -fo = -Force); bash rm -r / -R / --recursive
  // deletes a whole tree without asking, just like rm -rf.
  if (/\b(Remove-Item|ri|rm|del|rd|rmdir|erase)\b[^\n;|&]*?\s-(r|re|rec|recu|recur|recurs|fo|for|forc)\b/i.test(c)) return 'Remove-Item/alias with abbreviated -Recurse/-Force';
  if (/\brm\b[^\n;|&]*?\s(-[a-z]{0,3}r[a-z]{0,3}|--recursive)\b/i.test(c)) return 'rm -r (recursive delete)';
  // cmd-style recursive delete
  if (/\b(del|erase|rd|rmdir)\b[^\n]*(?:\s|\/[a-z])\/{1,2}s\b/i.test(c)) return 'del/rd /s';
  if (/\bfind\b[^\n;|&]*\s-delete\b/i.test(c)) return 'find -delete';
  // recursive delete written as code (node -e / python -c / PowerShell .NET call)
  if (/\b(rmSync|rmdirSync|rm|rmdir)\s*\([^\n;]*\brecursive\s*:\s*true/i.test(c)) return 'fs.rm/rmSync/rmdirSync with recursive:true';
  if (/\bshutil\.rmtree\b|\brimraf\b/i.test(c)) return 'shutil.rmtree / rimraf (recursive delete)';
  if (/\[(System\.)?IO\.Directory\]::Delete\s*\([^\n;]*\$true/i.test(c)) return '[IO.Directory]::Delete(..., $true) (recursive delete)';
  // deletion touching protected assets
  // cwd comes from the hook input: `rm a.png` inside a protected folder has no protected word in its text.
  if (/\b(Remove-Item|ri|rm|rd|rmdir|del|erase|unlink|unlinkSync|rmSync|rmdirSync|Clear-Content|Clear-Item)\b|\bos\.(remove|removedirs)\b|\bFile\.delete\b|\[(System\.)?IO\.File\]::Delete\b/i.test(c) &&
      PROTECTED_RE && (PROTECTED_RE.test(c) || (cwd && PROTECTED_RE.test(cwd)))) return 'delete touching protected asset (PROTECTED_PATTERNS)';
  // git destructive
  const gitHit = destructiveGit(c);
  if (gitHit) return gitHit;
  // Windows bulk-destruction utilities
  if (/\brobocopy\b[^\n]*\/(purge|mir)\b/i.test(c)) return 'robocopy /PURGE|/MIR';
  if (/\bcipher\b[^\n]*\/w/i.test(c)) return 'cipher /w (wipe)';
  return null;
}

// `kill -1 1234` sends signal 1 to one PID; `kill -1`, `kill -9 -1`, `kill -- -1` and `kill 0` hit many processes.
function killTargetsGroup(c) {
  const re = /\bkill\b([^\n;|&]*)/gi;
  let m;
  while ((m = re.exec(c))) {
    const t = m[1].trim().split(/\s+/).filter(Boolean).map(x => x.replace(/^['"]|['"]$/g, ''));
    let i = 0;
    if (t[0] === '-s' || t[0] === '-n') i = 2;
    else if (t.length > 1 && /^-(?:\d+|[A-Za-z][\w+-]*)$/.test(t[0])) i = 1;
    if (t[i] === '--') i++;
    if (t.slice(i).some(x => /^(?:0|-\d+)$/.test(x))) return true;
  }
  return false;
}

// ---- unsafe process termination (terminal-crash class) ----
// Returns a reason when the victim set is not an explicit PID. Killing by window title / image
// name / pipeline can hit the terminal host (WindowsTerminal.exe hosts every window and tab in
// ONE process) and take Claude Code down with it.
// An explicit positive PID, with nothing else in the statement that could supply a victim. It is taken out first,
// so a later status check (`kill 1234 && ps aux | grep app`) is not read as selecting the victim by lookup.
const LITERAL_PID_KILL = /\b(?:kill(?:\s+-(?!(?:n|na|nam|name|processname)\b)\w+)?(?:\s+[1-9]\d*)+|(?:Stop-Process|spps)(?:\s+-Force)?\s+-Id\s+[1-9]\d*(?:\s*,\s*[1-9]\d*)*(?:\s+-Force)?|(?:Get-Process|gps)\s+-Id\s+[1-9]\d*\s*\|\s*(?:Stop-Process|spps|kill)(?:\s+-Force)?)(?=\s*(?:$|[\n;|&]))/gi;
function isProcessKill(cmd, mode) {
  const c = String(cmd || '').replace(LITERAL_PID_KILL, ' ');
  if (!c) return null;
  // pattern-based killers are unsafe by construction, no matter how they are invoked
  if (/\b(pkill|killall)\b/i.test(c)) return 'pkill/killall (kills by name or pattern)';
  if (!/\b(Stop-Process|spps|taskkill|tskill|kill|Stop-Computer|Restart-Computer|shutdown|wmic|Invoke-CimMethod|icim|Remove-CimInstance|rcim)\b|\.(Kill|CloseMainWindow|Terminate)\s*\(/i.test(c)) return null;
  if (/\b(Stop-Computer|Restart-Computer)\b/i.test(c)) return 'Stop-Computer / Restart-Computer (shuts the machine down)';
  if (/(^|[\s;&|(])shutdown(\.exe)?\b[^\n]*(\s(?:\/\/?|-)[srhpPfr]\b|\snow\b)/i.test(c)) return 'shutdown (shuts the machine down)';
  if (/\bwmic\b[^\n]*\bprocess\b[^\n]*\b(delete|terminate)\b/i.test(c)) return 'wmic process ... delete/terminate (victim selected by a query)';
  if (/\b(Invoke-CimMethod|icim)\b[^\n]*\bTerminate\b/i.test(c)) return 'Invoke-CimMethod -MethodName Terminate (victim selected by a query)';
  if (/\b(Get-CimInstance|gcim)\b[\s\S]*\bWin32_Process\b/i.test(c) && /\b(Remove-CimInstance|rcim)\b/i.test(c)) return 'Remove-CimInstance Win32_Process (victim selected by a query)';
  if (killTargetsGroup(c)) return 'kill aimed at 0 or a negative id (signals a whole process group or every process you own)';
  if (/\b(pgrep|pidof)\b/i.test(c) && /\bkill\b/i.test(c)) return 'kill by name via pgrep/pidof';
  if (/MainWindowTitle/i.test(c)) return 'victim selected by MainWindowTitle -- this is exactly how a terminal host (and Claude Code) gets killed';
  // A host name only matters when it is being used to SELECT processes. Matching it anywhere in the
  // command line fired on ordinary work (paths under .claude contain "claude"), so it is scoped to a
  // process-lookup clause -- `Get-Process WindowsTerminal`, `Get-CimInstance ... 'claude.exe'`.
  // Selection via -Name / /IM / -Filter with a name is caught wholesale by the rules below.
  if (/(?:\b(Get-Process|Get-CimInstance|Get-WmiObject|gps)\b|(?<![$\w.-])ps\b)[^\n;|]*\b(WindowsTerminal|OpenConsole|conhost|claude|explorer|Code|powershell|pwsh|cmd|node)(\.exe)?\b/i.test(c)) return 'looks up a terminal host / the agent itself / a shell process and then kills';
  const psShell = mode !== 'bash' || /\b(powershell|pwsh)(\.exe)?\b/i.test(c);
  // Start at the first lookup and require the first following pipe; avoid two overlapping wildcards.
  const pipelineLookup = (psShell ? /\b(Get-Process|gps)\b|(?<![$\w.-])ps\b/i : /\b(Get-Process|gps)\b/i).exec(c);
  if (pipelineLookup && /^[^|]*\|[\s\S]*?\b(Stop-Process|spps|kill)\b/i.test(c.slice(pipelineLookup.index + pipelineLookup[0].length))) return 'Get-Process/alias | Stop-Process/alias pipeline (victim set is not an explicit PID)';
  // `kill` and `spps` are PowerShell aliases of Stop-Process, and -N / -Na / -ProcessName all mean -Name.
  if (/\b(Stop-Process|spps)\b[^\n]*\s-(n|na|nam|name|processname)\b/i.test(c) ||
      /\bkill\b[^\n]*\s-(na|nam|name|processname)\b/i.test(c) ||
      (psShell && /\bkill\b[^\n]*\s-n\b/i.test(c))) return 'Stop-Process -Name (kills every process with that name)';
  // Resolve named hashtable splats, rather than treating every splat (including explicit Id) as unsafe.
  const splats = /\$([A-Za-z_]\w*)\s*=\s*@\{([\s\S]*?)\}/g;
  let splat;
  while ((splat = splats.exec(c))) {
    if (!/(?:^|[;\s])['"]?(n|na|nam|name|processname)['"]?\s*=/i.test(splat[2])) continue;
    const use = new RegExp('\\b(Stop-Process|spps|kill)\\b[^\\n;]*@' + splat[1] + '\\b', 'i');
    if (use.test(c)) return 'Stop-Process named hashtable splat (kills by name)';
  }
  // A process object found by name or listing (not by -Id) and then killed through any alias, a
  // pipeline, a sub-expression, a variable or .Kill(): `Get-Process chrome | kill`,
  // `Stop-Process -Id (Get-Process notepad).Id`, `$p = Get-Process x; $p.Kill()`.
  const nameLookup = /\b(Get-Process|gps)\b(?!\s+-Id\b)|GetProcessesByName|GetProcesses\s*\(/i.test(c) ||
    (psShell && /(?<![$\w.-])ps\b(?!\s+-Id\b)/i.test(c));
  if (nameLookup && /\b(Stop-Process|spps|kill)\b|\.(Kill|CloseMainWindow)\s*\(/i.test(c)) return 'victim selected by a Get-Process name/listing lookup (not an explicit PID)';
  if (/\b(Get-WmiObject|gwmi|Get-CimInstance|gcim)\b/i.test(c) && /\b(Stop-Process|spps|kill)\b|\.Terminate\s*\(/i.test(c)) return 'victim selected by a WMI/CIM process query';
  if (/(?<![$\w.-])ps\b[^\n]*\|\s*(grep|egrep|awk|sed)\b/i.test(c) && /\bkill\b/i.test(c)) return 'kill by name via ps | grep';
  if (/\btskill(?:\.exe)?\s+(?!\d+(?:\s|$))\S+/i.test(c)) return 'tskill by name or pattern (victim is not an explicit PID)';
  if (/taskkill\b[^\n]*(?:\s|\/\w+)(?:\/\/?|-)(im|t)\b/i.test(c)) return 'taskkill /IM or /T (kills by image name / whole process tree)';
  if (/taskkill\b[^\n]*(?:\s|\/\w+)(?:\/\/?|-)fi\b/i.test(c)) return 'taskkill /FI (victim selected by a filter such as IMAGENAME or WINDOWTITLE)';
  return null;
}

// ---- command-position scoping ----
// The legacy regex checks above are whole-text. scopedCheck() runs them only over statements whose
// command word can actually execute the dangerous thing. On any internal error the caller falls
// back to the legacy whole-text check (stricter, never looser).
const DESTRUCTIVE_VERBS = new Set([
  'rm', 'ri', 'del', 'rd', 'rmdir', 'erase', 'unlink', 'remove-item', 'clear-content', 'clear-item',
  'git', 'robocopy', 'cipher',
]);
const KILL_VERBS = new Set([
  'pkill', 'killall', 'stop-process', 'spps', 'taskkill', 'tskill', 'kill', 'stop-computer', 'restart-computer',
  'get-process', 'gps', 'ps', 'get-ciminstance', 'get-wmiobject', 'gcim', 'gwmi', 'shutdown', 'wmic',
  'invoke-cimmethod', 'icim', 'remove-ciminstance', 'rcim', 'pgrep', 'pidof',
]);
// commands that execute (part of) their arguments: the whole statement is scanned
const WRAPPERS = new Set([
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'busybox', 'cmd', 'powershell', 'pwsh', 'wsl',
  'eval', 'exec', 'xargs', 'parallel', 'sudo', 'doas', 'su', 'command', 'builtin', 'env', 'nohup', 'nice',
  'ionice', 'time', 'timeout', 'watch', 'chroot', 'setsid', 'script', 'find', 'fd',
  'invoke-expression', 'iex', 'invoke-command', 'icm', 'start-process', 'saps', 'start', 'start-job', 'sajb',
  'foreach-object', '%', 'foreach', 'where-object', 'invoke-item', 'ii', 'call', 'source', '.',
  // control-flow words that can precede a command inside one statement
  'if', 'then', 'else', 'elif', 'do', 'while', 'until', 'for', 'try', 'catch', 'finally', 'function',
]);
// script interpreters: their payload is code, not shell. Scanned only when it spawns processes.
const SCRIPT_INTERPS = new Set(['node', 'python', 'python3', 'py', 'perl', 'ruby', 'php', 'deno', 'bun', 'npx', 'pnpx', 'npm', 'yarn', 'pnpm']);
const SPAWN_API = /child_process|execSync|spawnSync|spawn\s*\(|exec\s*\(|execFile|subprocess|os\.system|popen|system\s*\(|shell_exec|passthru|proc_open|Start-Process|Invoke-Expression|Runtime\.exec/i;
// ...or when it deletes a directory tree by itself (no process spawned)
const DELETE_API = /\b(rmSync|rmdirSync|rm|rmdir)\s*\(|shutil\.rmtree|\brimraf\b|\bunlink(Sync)?\b|\bos\.(remove|removedirs)\b|\bFile\.delete\b/i;
// verbs that set the context of the next statement (working directory, variables): included when the
// statements of one command are judged together, so `cd D:/work/_exports && rm a.png` still counts.
const CONTEXT_VERBS = new Set(['cd', 'chdir', 'pushd', 'set-location', 'sl', 'push-location', 'export', 'declare', 'local', 'readonly', 'typeset', 'set', 'set-variable', 'sv']);

function normalizeWord(tok) {
  let t = String(tok || '').trim();
  if (!t) return '';
  t = t.replace(/^&\s*/, '').replace(/^\\/, '').replace(/^['"]+|['"]+$/g, '');
  if (/^\[[\w.]+\]::/.test(t)) return t.split('(')[0].toLowerCase();
  const call = /^([A-Za-z_][\w.-]*)\(/.exec(t);
  if (call) return call[1].toLowerCase();
  t = t.split(/[\\/]/).pop();
  t = t.replace(/\.(exe|cmd|bat|ps1)$/i, '');
  return t.toLowerCase();
}
function isEnvAssignment(tok) {
  return /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok) || /^\$env:[A-Za-z_][A-Za-z0-9_]*=/i.test(tok);
}

// Keep a quoted executable path (and adjacent quoted/escaped word fragments) as one token.
// Offsets let data sanitization preserve the command word while masking only its arguments.
// Line continuations inside ONE statement. bash: an odd run of backslashes before LF removes the
// backslash-newline and the word continues (`\\` + LF is an escaped backslash, not a continuation).
// PowerShell: backtick + LF acts as whitespace.
function joinContinuations(s, mode) {
  return mode === 'ps' ? String(s).replace(/`\n[\t ]*/g, ' ') : String(s).replace(/(?<!\\)((?:\\\\)*)\\\n/g, '$1');
}

function shellTokens(text, mode) {
  const s = String(text);
  const out = [];
  const esc = mode === 'ps' ? '`' : '\\';
  let i = 0;
  while (i < s.length) {
    if (/\s/.test(s[i])) { i++; continue; }
    if (/[|;&{}]/.test(s[i])) { out.push({ value: s[i], raw: s[i], start: i, end: ++i }); continue; }
    const start = i;
    let value = '', quoted = false;
    while (i < s.length && !/[\s|;&{}]/.test(s[i])) {
      // bash removes backslash-newline entirely (the word continues on the next line)
      if (s[i] === esc && i + 1 < s.length) { if (!(mode !== 'ps' && s[i + 1] === '\n')) value += s[i + 1]; i += 2; continue; }
      if (s[i] === "'" || s[i] === '"') {
        const q = s[i++];
        quoted = true;
        while (i < s.length) {
          if (s[i] === esc && q === '"' && i + 1 < s.length) { value += s[i + 1]; i += 2; continue; }
          if (mode === 'ps' && s[i] === q && s[i + 1] === q) { value += q; i += 2; continue; }
          if (s[i] === q) { i++; break; }
          value += s[i++];
        }
      } else value += s[i++];
    }
    out.push({ value, raw: s.slice(start, i), start, end: i, quoted });
  }
  return out;
}

function gitSubcommandIndex(tokens) {
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (t === '--') return i + 1;
    if (!t.startsWith('-')) return i;
    // Git global options with a separate value; attached/equals forms consume just one token.
    if (/^(-C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env)$/.test(t)) i += 2;
    else i++;
  }
  return -1;
}

function destructiveGit(c) {
  // Also find git inside executing wrappers. scopedCheck masks quoted data before this scan.
  const invocations = /(?:\bgit(?:\.exe)?(?=\s)|["'][^"'\n]*[\\/]git(?:\.exe)?["'](?=\s))/gi;
  let m;
  while ((m = invocations.exec(c))) {
    const tokens = shellTokens(c.slice(m.index + m[0].length), 'bash');
    const stop = tokens.findIndex(t => /^[|;&{}]$/.test(t.value) || /\r|\n/.test(c.slice(m.index + m[0].length, m.index + m[0].length + t.start)));
    const args = (stop < 0 ? tokens : tokens.slice(0, stop)).map(t => t.value);
    const at = gitSubcommandIndex(args);
    if (at < 0 || at >= args.length) continue;
    const sub = args[at].toLowerCase();
    const end = args.indexOf('--', at + 1);
    const opts = args.slice(at + 1, end < 0 ? args.length : end);
    // Embedded code can leave closing punctuation (and subsequent code) in an option token.
    if (sub === 'reset' && opts.some(t => /^--ha(?:rd?)?(?:=|$|[^\w=-])/i.test(t))) return 'git reset --hard';
    if (sub === 'push' && opts.some(t => /^--fo(?:r(?:c(?:e)?)?)?(?:=|$|[^\w=-])/i.test(t) || /^--force-with-lease(?:=|$|[^\w=-])/i.test(t) || /^-[a-z]*f[a-z]*(?:$|[^\w=-])/i.test(t))) return 'git push --force';
    // A leading '+' on a refspec force-pushes that ref (git push origin +main), also after `--`.
    if (sub === 'push' && args.slice(at + 1).some(t => /^\+[^\s+]/.test(t))) return 'git push +refspec (force)';
    if (sub === 'clean' && opts.some(t => /^-[a-z]*f[a-z]*(?:$|[^\w=-])/i.test(t) || /^--fo(?:r(?:c(?:e)?)?)?(?:$|[^\w=-])/i.test(t))) return 'git clean -f';
    if (sub === 'branch' && opts.some(t => /^-[a-zA-Z]*D[a-zA-Z]*(?:$|[^\w=-])/.test(t))) return 'git branch -D (force delete)';
    if (sub === 'branch' && opts.some(t => /^--del(?:e(?:t(?:e)?)?)?(?:$|[^\w=-])/.test(t) || /^-[a-zA-Z]*d[a-zA-Z]*(?:$|[^\w=-])/.test(t)) &&
        opts.some(t => /^--fo(?:r(?:c(?:e)?)?)?(?:$|[^\w=-])/.test(t) || /^-[a-zA-Z]*f[a-zA-Z]*(?:$|[^\w=-])/.test(t))) return 'git branch --delete --force';
  }
  return null;
}

// `$( ... )` inside a double-quoted string still runs (bash and PowerShell): collect its body so it is
// judged as a statement of its own (`echo "$(rm -rf x)"`). A commit message passed as
// "$(cat <<'EOF' ... EOF)" becomes a harmless `cat` statement.
function collectQuotedSubst(qs, extra, mode) {
  for (let k = 1; k < qs.length - 1; k++) {
    if (mode === 'bash' && qs[k] === '`' && qs[k - 1] !== '\\') {
      let m = k + 1;
      while (m < qs.length - 1 && (qs[m] !== '`' || qs[m - 1] === '\\')) m++;
      if (m < qs.length - 1) extra.push(qs.slice(k + 1, m));
      k = m;
      continue;
    }
    if (qs[k] !== '$' || qs[k + 1] !== '(' || qs[k - 1] === '\\' || qs[k - 1] === '`') continue;
    let d = 1, m = k + 2;
    while (m < qs.length && d > 0) { if (qs[m] === '(') d++; else if (qs[m] === ')') d--; m++; }
    extra.push(qs.slice(k + 2, d === 0 ? m - 1 : m));
    k = m - 1;
  }
}

// Split shell text into statements (quote-aware; heredoc bodies stay attached to their statement).
// top=false: split at ; & && || newlines AND at ( ) $( ` -- the pieces whose command word is checked.
// top=true : split only at the top level, so a statement keeps its sub-expressions
//            (`Remove-Item -Path (Join-Path $d 'x') -Recurse -Force` stays one statement).
function splitStatements(text, mode, top) {
  const s = String(text);
  const out = [];
  let cur = '';
  let i = 0;
  const n = s.length;
  const esc = mode === 'ps' ? '`' : '\\';
  const pendingHeredocs = [];
  const extra = [];
  let depth = 0;
  let hashDepth = 0;
  let btick = false;

  function flush() { if (cur.trim()) out.push(cur); cur = ''; }
  function consumeHeredocBodies() {
    while (pendingHeredocs.length) {
      const h = pendingHeredocs.shift();
      let body = '', closed = false;
      while (i < n) {
        let eol = s.indexOf('\n', i);
        if (eol < 0) eol = n;
        const line = s.slice(i, eol);
        i = eol + 1;
        const cmp = h.strip ? line.replace(/^\t+/, '') : line;
        if (cmp.trim() === h.delim) { closed = true; break; }
        body += line + '\n';
      }
      if (!top && !h.quoted) collectQuotedSubst('"' + body + '"', extra, mode);
      // Quoted stdin for a direct git commit is message data. Mask it before the second
      // split/sanitize pass flattens it into arguments; retain executing wrappers/substitutions.
      const tokens = shellTokens(cur, mode);
      const gitArgs = tokens.slice(1).map(t => t.value);
      const gitMessage = top && h.quoted && h.topLevel &&
        stageVerbs(cur, mode).join('|') === 'git' &&
        normalizeWord(tokens[0] && tokens[0].value) === 'git' &&
        gitArgs[gitSubcommandIndex(gitArgs)] === 'commit';
      // Keep the terminator line: a later re-split of this statement must see the heredoc end here and
      // not swallow the statements that follow it.
      cur += '\n' + (gitMessage ? '' : body) + (closed ? h.delim + '\n' : '');
    }
  }

  while (i < n) {
    const ch = s[i];
    const two = s.slice(i, i + 2);
    if (ch === "'" || ch === '"') {
      if (mode === 'ps' && cur.endsWith('@')) { // here-string @' ... '@ / @" ... "@
        const close = ch + '@';
        let j = s.indexOf('\n' + close, i + 1);
        j = j < 0 ? n : j + 1 + close.length;
        if (ch === '"' && !top) collectQuotedSubst(s.slice(i, j), extra, mode);
        cur += s.slice(i, j);
        i = j;
        continue;
      }
      const q = ch;
      let j = i + 1;
      while (j < n) {
        if (s[j] === esc && q === '"' && j + 1 < n) { j += 2; continue; }
        if (mode === 'ps' && s[j] === q && s[j + 1] === q) { j += 2; continue; }
        if (s[j] === q) break;
        j++;
      }
      const qs = s.slice(i, Math.min(j + 1, n));
      if (q === '"' && !top) collectQuotedSubst(qs, extra, mode);
      cur += qs;
      i = j + 1;
      continue;
    }
    if (ch === esc && i + 1 < n) { cur += s.slice(i, i + 2); i += 2; continue; }
    if (mode === 'ps' && two === '<#') {
      let j = s.indexOf('#>', i + 2);
      i = j < 0 ? n : j + 2;
      continue;
    }
    if (ch === '#' && (i === 0 || /[\s;|&(){}]/.test(s[i - 1]))) {
      let eol = s.indexOf('\n', i);
      if (eol < 0) eol = n;
      i = eol;
      continue;
    }
    if (mode === 'bash' && two === '<<' && s[i + 2] !== '<') {
      // The delimiter is a whole shell word (EOF-1, 'END MARK', \EOF). Any quoting makes the body literal.
      const m = /^<<(-)?[ \t]*(?:\\([^\s;&|<>()]+)|(['"])([^\n]*?)\3|([A-Za-z_][^\s'";&|<>()]*))/.exec(s.slice(i));
      if (m) {
        pendingHeredocs.push({ delim: m[2] || m[4] || m[5], strip: !!m[1], quoted: !!(m[2] || m[3]), topLevel: depth === 0 && !btick, owner: out.length });
        cur += m[0];
        i += m[0].length;
        continue;
      }
    }
    if (top) {
      // Hashtable field separators are not separate shell statements. Preserve the complete splat
      // assignment as context; the non-top pass still exposes any executing sub-expressions.
      if (mode === 'ps' && two === '@{') { cur += two; hashDepth++; i += 2; continue; }
      if (hashDepth > 0) {
        if (ch === '{') hashDepth++;
        else if (ch === '}') hashDepth--;
        cur += ch;
        i++;
        continue;
      }
      if (two === '$(') { cur += two; depth++; i += 2; continue; }
      if (ch === '(') { cur += ch; depth++; i++; continue; }
      if (ch === ')') { cur += ch; if (depth > 0) depth--; i++; continue; }
      if (ch === '`') { cur += ch; btick = !btick; i++; continue; } // bash command substitution (in ps, ` is the escape)
      if (depth > 0 || btick) {
        cur += ch;
        i++;
        if (ch === '\n' && pendingHeredocs.length) consumeHeredocBodies();
        continue;
      }
    }
    if (ch === '\n') {
      flush();
      i++;
      if (pendingHeredocs.length) {
        // The body belongs to the statement that opened it, even when `&& next` follows on the same line.
        const tail = out.splice(pendingHeredocs[0].owner + 1);
        cur = out.length ? out.pop() : '';
        consumeHeredocBodies();
        flush();
        out.push(...tail);
      }
      continue;
    }
    if (two === '&&' || two === '||' || two === ';;') { flush(); i += 2; continue; }
    if (two === '$(') { flush(); i += 2; continue; }
    // NOTE: `{` / `}` are NOT separators: a PowerShell script block (`| ForEach-Object { Stop-Process ... }`)
    // and a bash group (`{ rm -rf x; }`) belong to the pipeline/statement that owns them.
    if (ch === '&' && (cur.endsWith('>') || s[i + 1] === '>')) { cur += ch; i++; continue; } // >& and &> are redirects
    if (ch === ';' || ch === '&' || ch === '(' || ch === ')' || ch === '`') { flush(); i++; continue; }
    cur += ch;
    i++;
  }
  flush();
  for (const x of extra) for (const st of splitStatements(x, mode)) out.push(st);
  return out;
}

// command word of every pipe stage in one statement
function stageVerbs(stmt, mode) {
  const verbs = [];
  const esc = mode === 'ps' ? '`' : '\\';
  let stage = '';
  let i = 0;
  const n = stmt.length;
  function pushStage() {
    // split on whitespace and on brace edges so `{rm` / `}` / `{ rm` all expose the real command word
    const toks = shellTokens(stage, mode).map(t => t.value);
    let k = 0;
    while (k < toks.length) {
      if (!toks[k].trim() || isEnvAssignment(toks[k]) || /^[{}()!]+$/.test(toks[k])) { k++; continue; }
      // PowerShell assignment: the command is on the right (`$null = Remove-Item ...`, `$p=Get-Process x`)
      if (/^\$[\w:.]+$/.test(toks[k]) && /^[-+*\/]?=$/.test(toks[k + 1] || '')) { k += 2; continue; }
      if (/^\$[\w:.]+[-+*\/]?=$/.test(toks[k])) { k++; continue; }
      const m = /^\$[\w:.]+[-+*\/]?=(.+)$/.exec(toks[k]);
      if (m) toks[k] = m[1];
      break;
    }
    if (k < toks.length) verbs.push(normalizeWord(toks[k]));
    stage = '';
  }
  while (i < n) {
    const ch = stmt[i];
    if (ch === "'" || ch === '"') {
      const q = ch;
      let j = i + 1;
      while (j < n) {
        if (stmt[j] === esc && q === '"' && j + 1 < n) { j += 2; continue; }
        if (mode === 'ps' && stmt[j] === q && stmt[j + 1] === q) { j += 2; continue; }
        if (stmt[j] === q) break;
        j++;
      }
      stage += stmt.slice(i, Math.min(j + 1, n));
      i = j + 1;
      continue;
    }
    if (ch === esc && i + 1 < n) { stage += stmt.slice(i, i + 2); i += 2; continue; }
    if (ch === '|') { pushStage(); i++; continue; }
    stage += ch;
    i++;
  }
  pushStage();
  return verbs;
}

function pipeStages(stmt, mode) {
  const stages = [];
  let start = 0;
  for (const t of shellTokens(stmt, mode)) {
    if (t.value === '|' && t.raw === '|') { stages.push(stmt.slice(start, t.start)); start = t.end; }
  }
  stages.push(stmt.slice(start));
  return stages;
}
// find and fd run something only with -exec / -delete / -x; xargs grep only passes file names to a search.
function liveWrapper(stage, mode) {
  const v = stageVerbs(stage, mode)[0];
  if (!WRAPPERS.has(v)) return false;
  const ts = shellTokens(stage, mode).map(t => t.value).filter(x => x.trim());
  if (v === 'find') return ts.some(t => /^-(exec|execdir|ok|okdir|delete)$/i.test(t));
  if (v === 'fd') return ts.some(t => /^(-x|-X|--exec|--exec-batch)$/.test(t));
  if (v === 'xargs') {
    const next = ts.slice(ts.findIndex(t => normalizeWord(t) === 'xargs') + 1).find(t => !t.startsWith('-'));
    return !(next && DATA_VERBS.has(normalizeWord(next)));
  }
  return true;
}
function statementQualifies(stmt, mode, verbSet) {
  if (verbSet === FLAG_VERBS && flagRedirectTargets(stmt, mode).length) return true;
  const verbs = stageVerbs(stmt, mode);
  if (pipeStages(stmt, mode).some(st => liveWrapper(st, mode))) return true;
  for (const v of verbs) {
    if (verbSet.has(v)) return true;
    if (verbSet === FLAG_VERBS && v === 'sed' && /\s-[a-zA-Z]*i\b/.test(stmt)) return true;
    if (SCRIPT_INTERPS.has(v) && (SPAWN_API.test(stmt) || DELETE_API.test(stmt))) return true;
    if (verbSet === FLAG_VERBS && SCRIPT_INTERPS.has(v) && FLAG_API.test(stmt)) return true;
    if (verbSet === FLAG_VERBS && /^\[(system\.)?io\.file\]::(writeall|appendall|create|copy|move|openwrite)/.test(v)) return true;
    // .NET static calls that delete or enumerate processes: [IO.Directory]::Delete(...), [Diagnostics.Process]::GetProcessesByName(...)
    if (/^\[[\w.]+\]::(delete|getprocesses)/.test(v)) return true;
  }
  return false;
}

// The quoted arguments of a git statement are data (commit messages, grep patterns, paths), so
// `git commit -m "stop using rm -rf"` is not judged by its message. `$( )` inside the quotes is
// still judged: splitStatements() collected it as its own statement.
const DATA_VERBS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'select-string', 'sls', 'sed', 'awk', 'head', 'tail', 'cut', 'echo', 'printf', 'write-output']);
function sanitizeGit(stmt, mode) {
  // Sanitize each pipe stage independently: a git upstream must not turn a grep pattern into code.
  // Executing downstream wrappers still get the complete payload, as in the original scoping rule.
  const stages = pipeStages(stmt, mode);
  if (stages.some(st => liveWrapper(st, mode))) return stmt;
  return stages.map(stage => {
    const ts = shellTokens(stage, mode);
    const first = ts.findIndex(t => t.value.trim() && !/^[{}()!]+$/.test(t.value) && !isEnvAssignment(t.value));
    if (first < 0) return stage;
    const verb = normalizeWord(ts[first].value);
    if (verb !== 'git' && !DATA_VERBS.has(verb)) return stage;
    if (verb === 'git') {
      const args = ts.slice(first + 1).map(t => t.value);
      const at = gitSubcommandIndex(args);
      if (at < 0 || at >= args.length) return 'git';
      // Global options are context, not subcommands. Keep option tokens for the destructive rule,
      // including quoted flags, but mask quoted messages, patterns and ordinary path arguments.
      const sub = String(args[at]).toLowerCase();
      const globals = ts.slice(first + 1, first + 1 + at).map(t => t.raw);
      const rest = ts.slice(first + 1 + at).map((t, i) => {
        if (i === 0) return t.value;
        if (!t.quoted) return t.value.startsWith('-') ? t.value : t.raw;
        if (/^--?[A-Za-z][\w-]*(?:=\S*)?$/.test(t.value)) return t.value; // "--force" is still a flag
        if (sub === 'push' && t.value.startsWith('+')) return t.value;     // "+main" is still a force push
        if (sub === 'rm') return t.value;                                  // a quoted path is still the target
        return '""';
      });
      // Globals go last: the rules read 'git rm' as one word, and -C's value still counts as the target path.
      return ['git', ...rest, ...globals].join(' ');
    }
    let result = '', pos = 0;
    for (let i = first + 1; i < ts.length; i++) {
      const t = ts[i];
      if (!t.quoted) continue;
      result += stage.slice(pos, t.start) + '""';
      pos = t.end;
    }
    return result + stage.slice(pos);
  }).join('|');
}
// cd / assignment statements give context (working dir, variables) to the statements after them
function isContextStatement(stmt, mode) {
  const t = stmt.trim();
  const first = shellTokens(t, mode).find(tok => tok.value.trim());
  const w = normalizeWord(first && first.value);
  if (CONTEXT_VERBS.has(w)) return true;
  if (/^[A-Za-z_]\w*=("[^"]*"|'[^']*'|\S*)\s*$/.test(t)) return true; // bash: NAME=value
  return /^\$[\w:.]+\s*[-+*\/]?=/.test(t);                              // PowerShell: $name = value
}

// Returns { hit, fallback } -- hit = first reason from qualifying statements (or null);
// fallback=true means scoping failed and the legacy whole-text result is being returned instead.
// alsoJudge: extra statements to judge together with the dangerous ones (e.g. `$p.Kill()`).
function shellPayload(st, mode) {
  const ts = shellTokens(st.trim(), mode);
  if (ts.length < 3 || !ts[2].quoted || ts.some(t => /^[|;&]$/.test(t.value))) return null;
  if (!/^(bash|sh|zsh|dash|ksh)$/.test(normalizeWord(ts[0].value))) return null;
  if (!/^-[a-z]*c$/.test(ts[1].value)) return null;
  // Extra arguments become $0, $1...: a payload that uses them is not judged on its text alone.
  if (ts.length > 3 && /\$(?:[0-9@*]|\{[0-9@*])/.test(ts[2].value)) return null;
  return ts[2].value;
}
// env grep 'rm -rf' notes.md: a plain prefix in front of a search is still a search.
function dataBehindPrefix(st, mode) {
  const ts = shellTokens(st.trim(), mode);
  return ts.length > 1 && /^(env|command|builtin|nohup|time)$/.test(normalizeWord(ts[0].value)) &&
    DATA_VERBS.has(normalizeWord(ts[1].value)) && !ts.some(t => /^[|;&]$/.test(t.value));
}

function scopedCheck(cmd, mode, verbSet, check, alsoJudge) {
  const c = String(cmd || '');
  if (!c) return { hit: null, fallback: false };
  try {
    const tops = splitStatements(c, mode, true);
    if (!tops.length) return { hit: check(c), fallback: true };
    const judged = [];
    let qualified = false;
    for (const top of tops) {
      let q = false;
      let topText = top;
      for (const st of splitStatements(top, mode)) {
        const payload = shellPayload(st, mode);
        if (payload !== null) {
          const inner = scopedCheck(payload, 'bash', verbSet, check, alsoJudge);
          if (inner.hit) return inner;
          if (inner.qualified) q = true;
          if (topText.includes(st)) topText = topText.split(st).join(inner.qualified ? inner.text : 'true');
          continue;
        }
        if (dataBehindPrefix(st, mode)) {
          if (topText.includes(st)) topText = topText.split(st).join('true');
          continue;
        }
        if (!statementQualifies(st, mode, verbSet)) continue;
        q = true;
        const clean = verbSet === FLAG_VERBS ? st : sanitizeGit(st, mode);
        if (clean !== st && topText.includes(st)) topText = topText.split(st).join(clean);
        const hit = check(clean);
        if (hit) return { hit, fallback: false };
      }
      if (q) qualified = true;
      if (q || isContextStatement(top, mode) || (alsoJudge && alsoJudge.test(top))) judged.push(topText);
    }
    // Splitting at `(` / `)` / `$(` can cut one command into pieces that are each harmless
    // (`Remove-Item -Path (Join-Path $d 'x') -Recurse -Force`, `Stop-Process -Id (Get-Process X).Id`), and the
    // victim can come from an earlier statement (`$p = Get-Process WindowsTerminal; Stop-Process -Id $p.Id`).
    // So the dangerous top-level statements are also judged together, with the cd / assignment statements
    // around them -- but not with statements that only carry data (echo, grep, a commit message).
    if (qualified) { const hit = check(judged.join('\n')); if (hit) return { hit, fallback: false }; }
    return { hit: null, fallback: false, qualified, text: judged.join('\n') };
  } catch (_) {
    return { hit: check(c), fallback: true };
  }
}

// ---- Playwright mutation detection ----
const PW = /^mcp__(?:plugin_playwright_playwright|playwright)__/;
const PW_MUTATION = new Set([
  'browser_click', 'browser_type', 'browser_fill_form', 'browser_file_upload',
  'browser_press_key', 'browser_select_option', 'browser_handle_dialog',
  'browser_drag', 'browser_drop', 'browser_run_code_unsafe', 'browser_run_code',
  'browser_mouse_click_xy', 'browser_mouse_drag_xy',
]);
function looksLikeWrite(input) {
  // Inspect unescaped code as well as structured options (including nested browser_batch input).
  // Action words in selectors, GET URLs and comparisons are data, not write operations.
  const strings = [];
  function collect(value) {
    if (typeof value === 'string') strings.push(value);
    else if (value && typeof value === 'object') for (const v of Object.values(value)) collect(v);
  }
  collect(input);
  const s = strings.join('\n') + '\n' + JSON.stringify(input || {});
  const actions = 'post|put|delete|patch|upload|publish|click|submit|requestSubmit|sendBeacon|dispatchEvent|fill|type|press|selectOption|setInputFiles|dragTo';
  return new RegExp('(?:\\.\\s*(?:' + actions + ')|\\[\\s*[\'"](?:' + actions + ')[\'"]\\s*\\])\\s*\\(', 'i').test(s) ||
         /\b(post|put|delete|patch|upload|publish)\s*\(/i.test(s) ||
         /\b(sendBeacon|dispatchEvent)\s*\(/i.test(s) ||
         /(?:\bmethod|['"]method['"])\s*:\s*['"](POST|PUT|DELETE|PATCH)['"]/i.test(s) ||
         /\.open\s*\(\s*['"](POST|PUT|DELETE|PATCH)['"]/i.test(s) ||
         /(?:\bcredentials|['"]credentials['"])\s*:/i.test(s) ||
         /X-WP-Nonce/i.test(s) || /access_token/i.test(s) ||
         /\.(value|innerHTML|outerHTML|textContent|innerText)\s*=(?!=)/i.test(s);
}

// ---- claude-in-chrome mutation detection ----
const CIC = 'mcp__claude-in-chrome__';
const CIC_MUTATION = new Set([
  'computer', 'form_input', 'file_upload', 'shortcuts_execute', 'upload_image',
]);

// ---- playwright-cli run-code allowlist (optional) ----
// Every playwright-cli run-code call in command position. Returns its token lists; null marks a call hidden inside
// a wrapper's quoted text, which cannot be judged and so counts as unlisted.
const PW_CLI = /(?:playwright[-_]cli(?:\.cmd|\.ps1)?\b|@playwright\/cli\b)/i;
const RUN_CODE = /\brun[-_]code\b/i;
function runCodeCalls(cmd, mode, out) {
  for (const top of splitStatements(cmd, mode, true)) {
    for (const st of splitStatements(top, mode)) {
      const payload = shellPayload(st, mode);
      if (payload !== null) { runCodeCalls(payload, 'bash', out); continue; }
      for (const stage of pipeStages(st, mode)) {
        const ts = shellTokens(stage, mode);
        const text = ts.map(t => t.value).join(' ');
        if (!PW_CLI.test(text) || !RUN_CODE.test(text)) continue;
        const v = stageVerbs(stage, mode)[0];
        if (v === 'git' || DATA_VERBS.has(v)) continue;
        const at = ts.findIndex(t => /^run[-_]code$/i.test(t.value));
        out.push(at >= 0 && ts.some(t => PW_CLI.test(t.value)) ? ts.slice(at + 1) : null);
      }
    }
  }
  return out;
}
function runCodeAllowed(calls) {
  let lines = [];
  try { lines = fs.readFileSync(RUNCODE_ALLOWLIST, 'utf8').split(/\r?\n/); } catch (_) { return false; }
  const norm = s => String(s).toLowerCase().replace(/\\/g, '/');
  const listed = lines.map(l => l.trim()).filter(l => l && !l.startsWith('#')).map(norm);
  const isListed = x => { const v = norm(x); return listed.some(t => v === t || v.endsWith('/' + t)); };
  return calls.every(args => {
    if (!args) return false;
    const scripts = [];
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      if (/^\d*>/.test(v)) {              // redirect: its target is not a script
        if (/>$/.test(v)) i += args[i + 1] && args[i + 1].value === '&' ? 2 : 1;
        continue;
      }
      if (v === '--filename') { if (!args[i + 1]) return false; scripts.push(args[++i].value); continue; }
      if (v.startsWith('--filename=')) { scripts.push(v.slice(11)); continue; }
      if (v.startsWith('-')) return false; // inline code and unknown options are not judged
      scripts.push(v);
    }
    return scripts.length > 0 && scripts.every(isListed);
  });
}

const FLAG_WRITE_VERBS = 'touch|New-Item|ni|mkdir|md|Out-File|Set-Content|sc|Add-Content|ac|cp|Copy-Item|copy|cpi|mv|Move-Item|move|mi|Rename-Item|ren|rni|ln|tee|install|dd|rsync|curl|wget|fsutil|writeFileSync|writeFile|appendFileSync|mkdirSync|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Export-Clixml|Export-Csv|Export-Json|robocopy|xcopy|mklink';
const FLAG_VERBS = new Set(FLAG_WRITE_VERBS.toLowerCase().split('|'));
// Shell verbs must occur at a word boundary; code APIs may follow a member-access dot or ::.
const FLAG_ANY_WRITE = new RegExp('(?<![.\\w-])(' + FLAG_WRITE_VERBS + ')\\b', 'i');
const FLAG_API = /\b(writeFileSync|writeFile|appendFileSync|appendFile|copyFileSync|copyFile|mkdirSync|write_text|write_bytes|touch)\s*\(|\[(System\.)?IO\.File\]::(WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|Create|Copy|Move|OpenWrite)\s*\(|\bopen(?:Sync)?\s*\([\s\S]*?,\s*(?:mode\s*=\s*)?['"](?:[wax][b+]*|r(?:b\+|\+b?))['"]|\bopen(?:Sync)?\s*\([^\n]*\bO_(CREAT|WRONLY|RDWR)\b|\bopen\s+\w+\s*,\s*['"]>>?['"]/i;

function mentionsFlagPath(s) {
  if (/guard-allow|\.claude[\\/]+hooks[\\/]+guard[-\w.]*/i.test(s)) return true;
  // A glob is dangerous when it can expand to the guard-allow directory, not merely any guard-* name.
  const parts = String(s).match(/guard-[a-z0-9_*?\[\]-]+/gi) || [];
  return parts.some(part => {
    const source = part.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    return new RegExp('^' + source + '$', 'i').test('guard-allow');
  });
}

function flagRedirectTargets(stmt, mode) {
  // Ignore operators inside quoted arguments/code, including redirects without surrounding spaces.
  const esc = mode === 'ps' ? '`' : '\\';
  const targets = [];
  for (let i = 0; i < stmt.length; i++) {
    if (stmt[i] === esc) { i++; continue; }
    if (stmt[i] === "'" || stmt[i] === '"') {
      const q = stmt[i++];
      while (i < stmt.length) {
        if (stmt[i] === esc && q === '"') { i += 2; continue; }
        if (mode === 'ps' && stmt[i] === q && stmt[i + 1] === q) { i += 2; continue; }
        if (stmt[i] === q) break;
        i++;
      }
      continue;
    }
    if (stmt[i] !== '>') continue;
    // >& with a number or - duplicates a descriptor; with a name it writes a file, like >| does.
    if (stmt[i + 1] === '&' && /^&\s*(?:\d+|-)(?:\s|$|[;|&])/.test(stmt.slice(i + 1))) continue;
    const width = /[>|&]/.test(stmt[i + 1] || '') ? 2 : 1;
    const dest = shellTokens(stmt.slice(i + width), mode)[0];
    if (dest && !/^[|;&{}]$/.test(dest.value)) targets.push(dest.value);
    i += width - 1;
  }
  return targets;
}

function isFlagCreation(cmd, mode) {
  const vars = new Set();
  let inFlagDir = false;
  function usesFlagVar(s) {
    const refs = String(s).match(/\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%/g) || [];
    return refs.some(ref => vars.has(ref.replace(/[$%{}]/g, '').toLowerCase()));
  }
  for (const rawStmt of splitStatements(cmd, mode, true)) {
    const stmt = joinContinuations(rawStmt, mode);
    const assignment = /^\s*(?:(?:export|declare|local|readonly|typeset)\s+)?\$?([A-Za-z_]\w*)\s*=\s*([\s\S]*)$/.exec(stmt);
    if (assignment) {
      const key = assignment[1].toLowerCase();
      if (mentionsFlagPath(assignment[2]) || usesFlagVar(assignment[2])) vars.add(key);
      else vars.delete(key);
    }
    for (const target of flagRedirectTargets(stmt, mode)) {
      if (mentionsFlagPath(target) || usesFlagVar(target) ||
          (inFlagDir && !/^(?:[A-Za-z]:|[\\/]|\/dev\/|&\d)/.test(target))) return 'guard-allow redirection';
    }
    const verbs = stageVerbs(stmt, mode);
    if (verbs.some(v => /^(cd|chdir|pushd|set-location|sl|push-location)$/.test(v))) {
      // Parameters such as -Path/-LiteralPath do not change the destination's role.
      inFlagDir = mentionsFlagPath(stmt) || usesFlagVar(stmt);
      continue;
    }
    const writer = verbs.some(v => FLAG_VERBS.has(v)) ||
      (verbs.includes('sed') && /\s-[a-zA-Z]*i\b/.test(stmt)) ||
      (verbs.some(v => WRAPPERS.has(v)) && (FLAG_ANY_WRITE.test(stmt) || FLAG_API.test(stmt))) ||
      (verbs.some(v => SCRIPT_INTERPS.has(v) || /^\[(system\.)?io\.file\]::/.test(v)) && FLAG_API.test(stmt));
    if (writer && (mentionsFlagPath(stmt) || usesFlagVar(stmt) || inFlagDir)) return 'guard-allow write or creation';
  }
  return null;
}

function main() {
  let raw = '';
  try { raw = fs.readFileSync(0, 'utf8'); } catch (err) {
    logEvent(`[${new Date().toISOString()}] FAIL-OPEN stdin read: ${err && err.message || err}\n`);
    return allow();
  }
  let data;
  // A PowerShell 5.1 pipe prefixes stdin with one or two BOMs (two when $OutputEncoding = [Text.Encoding]::UTF8);
  // without stripping them all, JSON.parse fails and the guard fails open.
  try { data = JSON.parse(raw.replace(/^\uFEFF+/, '')); } catch (err) {
    logEvent(`[${new Date().toISOString()}] FAIL-OPEN JSON parse: ${err && err.message || err}\n`);
    return allow();
  }

  const tool = data.tool_name || data.toolName || '';
  const input = data.tool_input || data.toolInput || {};

  // Bash / PowerShell destructive guard
  if (tool === 'Bash' || tool === 'PowerShell') {
    const mode = tool === 'PowerShell' ? 'ps' : 'bash';
    // CRLF -> LF first, so the splitter keeps a `\`/backtick + CRLF continuation inside one statement.
    const cmdText = String(input.command || '').replace(/\r\n/g, '\n');
    const cwd = String(data.cwd || '');
    // Join line continuations only inside each statement the splitter produced, so a trailing backslash in a
    // quoted heredoc body, a comment or a here-string (where it is literal) cannot swallow the next line.
    const joinCont = s => joinContinuations(s, mode);
    // Token values per line: keeps statement boundaries so options of one statement never attach to another.
    const tokenText = s => s.split('\n').map(l => shellTokens(l, mode).map(t => t.value).join(' ')).join('\n');
    // The escape flags are for the human only. Creating one from inside the agent would let it lift
    // the guard by itself, so these writes have no escape. (Reading and deleting flags stay allowed.)
    // isFlagCreation re-splits its input and joins continuations per statement itself.
    const f = scopedCheck(cmdText, mode, FLAG_VERBS, c => isFlagCreation(c, mode));
    if (f.hit) return deny(tool, 'creating a guard-allow escape flag or changing the guard files from inside Claude Code (only you should do this, from your own shell or editor)');
    const d = scopedCheck(cmdText, mode, DESTRUCTIVE_VERBS, c =>
      isDestructiveCommand(joinCont(c), cwd) || (mode === 'bash' ? isDestructiveCommand(tokenText(joinCont(c)), cwd) : null));
    if (d.fallback) logEvent(`[${new Date().toISOString()}] SCOPE-FALLBACK ${tool} :: destructive check used legacy whole-text scan\n`);
    if (d.hit) {
      if (!flag('destructive')) return deny(tool, `destructive command (${d.hit})`);
      logEvent(`[${new Date().toISOString()}] ALLOW(escape:destructive) ${tool} :: ${d.hit}\n`);
    } else {
      const legacy = isDestructiveCommand(cmdText);
      if (legacy) logEvent(`[${new Date().toISOString()}] ALLOW(scope:data) ${tool} :: legacy would deny "${legacy}" -- pattern is data, not a command\n`);
    }
    // unsafe process termination: same destructive escape
    const k = scopedCheck(cmdText, mode, KILL_VERBS, c => isProcessKill(joinCont(c), mode), /\.(Kill|CloseMainWindow|Terminate)\s*\(/i);
    if (k.fallback) logEvent(`[${new Date().toISOString()}] SCOPE-FALLBACK ${tool} :: kill check used legacy whole-text scan\n`);
    if (k.hit) {
      if (!flag('destructive')) return deny(tool, `unsafe process termination (${k.hit}). Kill by explicit PID instead: keep the PID from Start-Process -PassThru and use Stop-Process -Id <pid>.`);
      logEvent(`[${new Date().toISOString()}] ALLOW(escape:destructive) ${tool} :: ${k.hit}\n`);
    } else {
      const legacy = isProcessKill(cmdText, mode);
      if (legacy) logEvent(`[${new Date().toISOString()}] ALLOW(scope:data) ${tool} :: legacy would deny "${legacy}" -- pattern is data, not a command\n`);
    }
    // playwright-cli run-code: allow only allowlisted read-only scripts (only when the allowlist file exists)
    const c = cmdText;
    const calls = fs.existsSync(RUNCODE_ALLOWLIST) ? runCodeCalls(c, mode, []) : [];
    if (calls.length) {
      if (!runCodeAllowed(calls)) {
        if (!flag('publish')) return deny(tool, 'playwright-cli run-code with unregistered script (publish path). Read-only scripts must be listed in ~/.claude/hooks/guard-runcode-allowlist.txt (user-managed).');
        logEvent(`[${new Date().toISOString()}] ALLOW(escape:publish) ${tool} :: run-code unregistered\n`);
      }
    }
    return allow();
  }

  // Playwright mutation / publish guard
  const pwPrefix = PW.exec(tool);
  if (pwPrefix) {
    const short = tool.slice(pwPrefix[0].length);
    if (short === 'browser_evaluate') {
      if (looksLikeWrite(input)) {
        if (!flag('publish')) return deny(tool, 'browser_evaluate with write-shaped code (publish/upload path)');
        logEvent(`[${new Date().toISOString()}] ALLOW(escape:publish) ${tool} :: write-shaped evaluate\n`);
      }
      return allow();
    }
    if (PW_MUTATION.has(short)) {
      if (!flag('publish')) return deny(tool, `Playwright mutation tool ${short} (publish/upload path)`);
      logEvent(`[${new Date().toISOString()}] ALLOW(escape:publish) ${tool} :: ${short}\n`);
    }
    return allow();
  }

  // claude-in-chrome mutation / publish guard
  if (tool.startsWith(CIC)) {
    const short = tool.slice(CIC.length);
    if (short === 'javascript_tool') {
      if (looksLikeWrite(input)) {
        if (!flag('publish')) return deny(tool, 'javascript_tool with write-shaped code (publish/upload path)');
        logEvent(`[${new Date().toISOString()}] ALLOW(escape:publish) ${tool} :: write-shaped javascript\n`);
      }
      return allow();
    }
    if (short === 'browser_batch') {
      const s = JSON.stringify(input || {});
      const hasMutationTool = /"(computer|form_input|file_upload|shortcuts_execute|upload_image)"/.test(s);
      if (hasMutationTool || looksLikeWrite(input)) {
        if (!flag('publish')) return deny(tool, 'browser_batch containing mutation tool or write-shaped code (publish/upload path)');
        logEvent(`[${new Date().toISOString()}] ALLOW(escape:publish) ${tool} :: batch mutation\n`);
      }
      return allow();
    }
    if (CIC_MUTATION.has(short)) {
      if (!flag('publish')) return deny(tool, `claude-in-chrome mutation tool ${short} (publish/upload path)`);
      logEvent(`[${new Date().toISOString()}] ALLOW(escape:publish) ${tool} :: ${short}\n`);
    }
    return allow();
  }

  return allow();
}

if (require.main === module) {
  try { main(); } catch (err) {
    logEvent(`[${new Date().toISOString()}] FAIL-OPEN main: ${err && err.message || err}\n`);
    allow();
  }
}
module.exports = { isDestructiveCommand, isProcessKill, scopedCheck, splitStatements, stageVerbs, DESTRUCTIVE_VERBS, KILL_VERBS };
