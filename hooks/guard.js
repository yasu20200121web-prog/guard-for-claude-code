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
function isDestructiveCommand(cmd, cwd, mode = 'bash', selection = '', checkPaths = true) {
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
  if (checkPaths && touchesProtected(c, mode, cwd, selection)) return 'delete touching protected asset (PROTECTED_PATTERNS)';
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
const CONTEXT_VERBS = new Set(['cd', 'chdir', 'pushd', 'popd', 'set-location', 'sl', 'push-location', 'pop-location', 'export', 'declare', 'local', 'readonly', 'typeset', 'set', 'set-variable', 'sv']);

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

function shellTokens(text, mode, splitCommas = false) {
  const s = String(text);
  const out = [];
  const esc = mode === 'ps' ? '`' : '\\';
  let i = 0;
  while (i < s.length) {
    if (/\s/.test(s[i]) || (splitCommas && s[i] === ',')) { i++; continue; }
    if (/[|;&{}]/.test(s[i])) { out.push({ value: s[i], raw: s[i], start: i, end: ++i }); continue; }
    const start = i;
    let value = '', quoted = false;
    while (i < s.length && !/[\s|;&{}]/.test(s[i]) && !(splitCommas && s[i] === ',')) {
      // bash removes backslash-newline entirely (the word continues on the next line)
      if (s[i] === esc && i + 1 < s.length) { if (!(mode !== 'ps' && s[i + 1] === '\n')) value += s[i + 1]; i += 2; continue; }
      if (s[i] === "'" || s[i] === '"') {
        const q = s[i++];
        quoted = true;
        while (i < s.length) {
          if (s[i] === esc && q === '"' && i + 1 < s.length &&
              (mode === 'ps' || /[$\x60"\\\n]/.test(s[i + 1]))) {
            if (mode === 'ps' || s[i + 1] !== '\n') value += s[i + 1];
            i += 2;
            continue;
          }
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
    if (sub === 'push') {
      // Options with values can consume a word that looks like another switch.
      let dryRun = false, force = false, mirror = false;
      const refspecs = end < 0 ? [] : args.slice(end + 1);
      for (let i = 0; i < opts.length; i++) {
        const opt = opts[i];
        if (/^--(?:push-option|repo|receive-pack|exec)$/.test(opt)) { i++; continue; }
        if (opt === '--dry-run') dryRun = true;
        else if (opt === '--mirror') mirror = true;
        else if (/^--fo(?:r(?:c(?:e)?)?)?(?:=|$|[^\w=-])|^--force-with-lease(?:=|$|[^\w=-])/i.test(opt)) force = true;
        else if (/^-[a-zA-Z]/.test(opt)) {
          for (let j = 1; j < opt.length && /[a-zA-Z]/.test(opt[j]); j++) {
            if (opt[j] === 'o') {
              if (j + 1 === opt.length) i++;
              break;
            }
            if (opt[j] === 'n') dryRun = true;
            if (opt[j] === 'f') force = true;
          }
        } else if (!opt.startsWith('-')) refspecs.push(opt);
      }
      if (dryRun) continue;
      if (mirror) return 'git push --mirror';
      if (force) return 'git push --force';
      if (refspecs.some(t => /^\+[^\s+]/.test(t))) return 'git push +refspec (force)';
    }
    // Embedded code can leave closing punctuation (and subsequent code) in an option token.
    if (sub === 'reset' && opts.some(t => /^--ha(?:rd?)?(?:=|$|[^\w=-])/i.test(t))) return 'git reset --hard';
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
function splitStatements(text, mode, top, headersOnly = false, pathGroups = false) {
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
  let leadingSubshell = false, braceGroups = 0;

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
        if (cmp === h.delim) { closed = true; break; }
        body += line + '\n';
      }
      if (!top && !h.quoted) collectQuotedSubst('"' + body + '"', extra, mode);
      // Literal stdin is data unless it is supplied to a shell, interpreter or executing wrapper.
      if (headersOnly) continue;
      const readsCode = pipeStages(cur, mode).some(stage => {
        const verb = stageVerbs(stage, mode)[0];
        if (verb === 'env' || verb === 'sudo') {
          const tokens = shellTokens(stage, mode);
          const child = tokens[executableIndex(tokens)];
          // Unknown option forms may carry an executable payload. Only discard stdin
          // when the unwrapped command is a known data consumer.
          if (!child) return true;
          const name = normalizeWord(child.value);
          return name !== 'cat' && name !== 'tee' && !DATA_VERBS.has(name);
        }
        return WRAPPERS.has(verb) || SCRIPT_INTERPS.has(verb);
      });
      // Keep the terminator line: a later re-split of this statement must see the heredoc end here and
      // not swallow the statements that follow it.
      cur += '\n' + (h.quoted && !readsCode ? '' : body) + (closed ? h.delim + '\n' : '');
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
        pendingHeredocs.push({ delim: m[2] || m[4] || m[5], strip: !!m[1], quoted: !!(m[2] || m[3]), owner: out.length });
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
      if (ch === '(') {
        if (!depth) leadingSubshell = pathGroups && !btick && !cur.trim();
        cur += ch; depth++; i++; continue;
      }
      if (ch === ')') {
        if (depth > 0 && --depth === 0 && leadingSubshell) {
          leadingSubshell = false;
          if (/^[ \t]*(?:$|[\n;&|#]|\d*[<>])/.test(s.slice(i + 1))) {
            out.push({ subshell: cur.trimStart().slice(1) });
            cur = ''; i++; continue;
          }
        }
        cur += ch; i++; continue;
      }
      if (ch === '`') { cur += ch; btick = !btick; i++; continue; } // bash command substitution (in ps, ` is the escape)
      if (depth > 0 || btick) {
        cur += ch;
        i++;
        if (ch === '\n' && pendingHeredocs.length) consumeHeredocBodies();
        continue;
      }
      // A leading brace group shares this shell's location and assignments.
      // Braces in arguments, substitutions and pipeline script blocks stay attached.
      if (pathGroups && (ch === '{' || ch === '}') && !cur.trim() &&
          (!s[i + 1] || /[\s;&|<>]/.test(s[i + 1])) && (ch === '{' || braceGroups)) {
        braceGroups += ch === '{' ? 1 : -1;
        i++; continue;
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
    if (t.raw === '|' && stmt[t.start - 1] !== '>') { stages.push(stmt.slice(start, t.start)); start = t.end; }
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
    if (verbSet === FLAG_VERBS && HOOK_MUTATORS.has(v)) return true;
    if (verbSet === FLAG_VERBS && (v === 'sed' || v === 'perl')) return true;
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
      if (sub === 'rm') return stage; // Preserve path quoting and the location of global -C options.
      const globals = ts.slice(first + 1, first + 1 + at).map(t => t.raw);
      const rest = ts.slice(first + 1 + at).map((t, i) => {
        if (i === 0) return t.value;
        if (!t.quoted) return t.value.startsWith('-') ? t.value : t.raw;
        if (/^--?[A-Za-z][\w-]*(?:=\S*)?$/.test(t.value)) return t.value; // "--force" is still a flag
        if (sub === 'push' && t.value.startsWith('+')) return t.value;     // "+main" is still a force push
        return '""';
      });
      // Put the subcommand first for the command-position rules.
      return (sub === 'push' ? ['git', ...rest] : ['git', ...rest, ...globals]).join(' ');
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
  if (/^[A-Za-z_]\w*\+?=/.test(t) && (first.end === t.length || /^\S+$/.test(t))) return true; // bash: NAME=value
  return /^\$[\w:.]+\s*[-+*\/]?=/.test(t);                              // PowerShell: $name = value
}

// Returns { hit, fallback } -- hit = first reason from qualifying statements (or null);
// fallback=true means scoping failed and the legacy whole-text result is being returned instead.
// alsoJudge: extra statements to judge together with the dangerous ones (e.g. `$p.Kill()`).
function shellPayload(st, mode) {
  const ts = shellTokens(withoutOutputRedirects(st, mode).trim(), mode);
  if (ts.length < 3 || ts.some(t => /^[|;&]$/.test(t.raw))) return null;
  if (/^(powershell|pwsh)$/.test(normalizeWord(ts[0].value))) {
    const i = ts.findIndex(t => /^-(command|c)$/i.test(t.value));
    if (i > 0 && i === ts.length - 2 && ts[i + 1].quoted) return { text: ts[i + 1].value, mode: 'ps' };
    return null;
  }
  if (!ts[2].quoted) return null;
  if (!/^(bash|sh|zsh|dash|ksh)$/.test(normalizeWord(ts[0].value))) return null;
  if (!/^-[a-z]*c$/.test(ts[1].value)) return null;
  // Extra arguments become $0, $1...: a payload that uses them is not judged on its text alone.
  if (ts.length > 3 && /\$(?:[0-9@*]|\{[0-9@*])/.test(ts[2].value)) return null;
  return { text: ts[2].value, mode: 'bash' };
}

// find passes each -exec argument directly to the child. Preserve its original quoting
// for the next scoping pass and keep -delete as a separate action of find itself.
function findActions(stage, mode) {
  const ts = shellTokens(stage, mode);
  const first = executableIndex(ts);
  if (!ts[first] || normalizeWord(ts[first].value) !== 'find') return null;
  const commands = [], selection = [];
  let from = 0;
  for (let i = first + 1; i < ts.length; i++) {
    const arg = ts[i].value;
    if (/^(?:!|-not)$/.test(arg) && ts[i + 1] && /^-i?(?:path|name|wholename|regex)$/.test(ts[i + 1].value) && ts[i + 2]) {
      selection.push(stage.slice(from, ts[i].start));
      from = ts[i + 2].end;
      i += 2;
      continue;
    }
    if (/^-(?:i?(?:name|path|regex|wholename)|type|user|group|size)$/.test(arg)) { i++; continue; }
    if (!/^-(?:exec|execdir|ok|okdir)$/.test(arg) || !ts[i + 1]) continue;
    selection.push(stage.slice(from, ts[i].start));
    const start = ts[++i].start;
    while (i < ts.length && ts[i].value !== ';' && !(ts[i].value === '+' && ts[i - 1].value === '}')) i++;
    commands.push(stage.slice(start, ts[i] ? ts[i].start : stage.length));
    from = ts[i] ? ts[i].end : stage.length;
  }
  if (!commands.length && !from) return null;
  selection.push(stage.slice(from));
  return { commands, selection: selection.join(' ') };
}

function readOnlyStage(stage, mode, verbSet, cwd) {
  const ts = shellTokens(withoutOutputRedirects(stage, mode), mode);
  const first = executableIndex(ts);
  if (!ts[first]) return false;
  const verb = normalizeWord(ts[first].value);
  const args = ts.slice(first + 1).map(t => t.value);
  if (mode === 'ps' && verbSet === DESTRUCTIVE_VERBS && PS_DELETE.has(verb) &&
      !/\.(?:exe|cmd|bat|ps1)$/i.test(ts[first].value)) {
    const stop = ts.findIndex((t, i) => i > first && /^(?:--|--%)$/.test(t.raw));
    const switches = ts.slice(first + 1, stop < 0 ? ts.length : stop).filter(t => !t.quoted).map(t => t.value);
    const paths = shellTokens(withoutOutputRedirects(stage, mode), mode, true).slice(first + 1);
    return switches.some(a => /^-whatif(?::\$true)?$/i.test(a)) &&
      !switches.some(a => /^-whatif:\$false$/i.test(a)) &&
      !paths.some(t => isFlagFile(pathArgument(t).replace(/^-(?:literalpath|path):/i, ''), cwd));
  }
  if (verb === 'kill' && mode === 'bash' && verbSet === KILL_VERBS)
    return args[0] === '-0' || (args[0] === '-s' && args[1] === '0');
  if (verb !== 'git' || verbSet === FLAG_VERBS) return false;
  const at = gitSubcommandIndex(args);
  if (args[at] === 'grep') return true;
  if (args[at] !== 'rm' && args[at] !== 'clean') return false;
  for (let i = at + 1; i < args.length && args[i] !== '--'; i++) {
    const arg = args[i];
    if (/^(?:--exclude|--pathspec-from-file)$/.test(arg)) { i++; continue; }
    if (arg === '--dry-run') return true;
    if (args[at] === 'clean' && /^-[^-]*e/.test(arg)) {
      const e = arg.indexOf('e');
      if (arg.slice(1, e).includes('n')) return true;
      if (e === arg.length - 1) i++;
    } else if (/^-[a-zA-Z]*n[a-zA-Z]*$/.test(arg)) return true;
  }
  return false;
}
// env grep 'rm -rf' notes.md: a plain prefix in front of a search is still a search.
function dataBehindPrefix(st, mode) {
  const ts = shellTokens(st.trim(), mode);
  return ts.length > 1 && /^(env|command|builtin|nohup|time)$/.test(normalizeWord(ts[0].value)) &&
    DATA_VERBS.has(normalizeWord(ts[1].value)) && !ts.some(t => /^[|;&]$/.test(t.value));
}

function scopedCheck(cmd, mode, verbSet, check, alsoJudge, initialCwd, selection = '') {
  const c = String(cmd || '');
  if (!c) return { hit: null, fallback: false };
  try {
    const tracksPaths = verbSet === FLAG_VERBS || verbSet === DESTRUCTIVE_VERBS;
    const tops = splitStatements(c, mode, true, false, tracksPaths);
    if (!tops.length) return { hit: check(c, mode, initialCwd), fallback: true };
    const judged = [];
    const context = [];
    const locationAfter = trackLocations(mode);
    let cwd = initialCwd;
    let qualified = false;
    for (const top of tops) {
      if (typeof top !== 'string') {
        // Replay outer cd/assignment history so cd -, pushd and variables are inherited.
        // Changes in this group must never enter the parent's subsequent checks.
        const inner = scopedCheck([...context, top.subshell].join('\n'), mode, verbSet, check, alsoJudge, initialCwd, selection);
        if (inner.hit) return inner;
        continue;
      }
      let q = false;
      let topText = top;
      for (const original of splitStatements(top, mode)) {
        const stages = [];
        for (const stage of pipeStages(original, mode)) {
          const payload = shellPayload(stage, mode);
          const actions = findActions(stage, mode);
          if (payload || actions) {
            const fragments = actions ? [actions.selection] : [];
            // A find child operating on {} also touches files selected by the outer search.
            for (const code of payload ? [payload.text] : actions.commands) {
              const selected = actions && code.includes('{}') ? actions.selection : selection;
              const inner = scopedCheck(code, payload ? payload.mode : mode, verbSet, check, alsoJudge, cwd, selected);
              if (inner.hit) return inner;
              if (inner.qualified && (!payload || payload.mode === mode)) fragments.push(inner.text);
            }
            // A redirect on the wrapper is opened by the outer shell.
            if (verbSet === FLAG_VERBS) {
              for (const r of outputRedirects(stage, mode)) if (r.value) fragments.push(': ' + stage.slice(r.start, r.end));
            }
            stages.push(fragments.join('|') || 'true');
          } else stages.push(readOnlyStage(stage, mode, verbSet, cwd) ? 'true' : stage);
        }
        const st = stages.join('|');
        if (st !== original && topText.includes(original)) topText = topText.replace(original, () => st);
        if (verbSet !== FLAG_VERBS && dataBehindPrefix(st, mode)) {
          if (topText.includes(st)) topText = topText.split(st).join('true');
          continue;
        }
        if (!statementQualifies(st, mode, verbSet)) continue;
        q = true;
        const clean = verbSet === FLAG_VERBS ? st : sanitizeGit(st, mode);
        if (clean !== st && topText.includes(st)) topText = topText.split(st).join(clean);
        const hit = check(clean, mode, cwd, selection);
        if (hit) return { hit, fallback: false };
      }
      if (q) qualified = true;
      const setsContext = isContextStatement(top, mode);
      if (q || setsContext || (alsoJudge && alsoJudge.test(top))) judged.push(topText);
      if (tracksPaths) {
        if (setsContext) context.push(top);
        cwd = locationAfter(top, cwd);
      }
    }
    // Splitting at `(` / `)` / `$(` can cut one command into pieces that are each harmless
    // (`Remove-Item -Path (Join-Path $d 'x') -Recurse -Force`, `Stop-Process -Id (Get-Process X).Id`), and the
    // victim can come from an earlier statement (`$p = Get-Process WindowsTerminal; Stop-Process -Id $p.Id`).
    // So the dangerous top-level statements are also judged together, with the cd / assignment statements
    // around them -- but not with statements that only carry data (echo, grep, a commit message).
    if (qualified) { const hit = check(judged.join('\n'), mode, initialCwd, selection); if (hit) return { hit, fallback: false }; }
    return { hit: null, fallback: false, qualified, text: judged.join('\n') };
  } catch (_) {
    return { hit: check(c, mode, initialCwd, selection), fallback: true };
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
// Mark only fill calls whose receiver is the result of Array(...) or Array.from(...).
// Keep both argument lists intact so a page mutation inside either is still visible.
function maskArrayFill(code) {
  const tokens = code.matchAll(/"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`|\/\/[^\n]*|\/\*[\s\S]*?\*\/|[\w$]+|[^\s]/g);
  const stack = [], offsets = new Set();
  const history = ['', '', '', ''];
  let closedArray = false;
  for (const { 0: tok, index } of tokens) {
    if (tok.startsWith('//') || tok.startsWith('/*')) continue;
    if (tok === '.' && closedArray) offsets.add(index);
    closedArray = false;
    if (tok === '(') {
      const [before, a, dot, last] = history;
      stack.push((last === 'Array' && dot !== '.') ||
        (a === 'Array' && before !== '.' && dot === '.' && last === 'from'));
    } else if (tok === ')') closedArray = stack.pop();
    history.push(tok);
    history.shift();
  }
  return code.replace(/\.\s*fill\s*\(/gi, (match, at) => offsets.has(at) ? '(' : match);
}

function looksLikeWrite(input, allowOmit = false) {
  // Inspect unescaped code as well as structured options (including nested browser_batch input).
  // Action words in selectors, GET URLs and comparisons are data, not write operations.
  const strings = [];
  let guardedCredentials = false;
  function collect(value) {
    if (typeof value === 'string') strings.push(value);
    else if (value && typeof value === 'object') {
      for (const [key, v] of Object.entries(value)) {
        if (/^credentials$/i.test(key) && !(allowOmit && v === 'omit')) guardedCredentials = true;
        collect(v);
      }
    }
  }
  collect(input);
  const s = strings.join('\n') + '\n' + JSON.stringify(input || {});
  const actions = 'post|put|delete|patch|upload|publish|click|submit|requestSubmit|sendBeacon|dispatchEvent|fill|type|press|selectOption|setInputFiles|dragTo';
  const methodCall = new RegExp('(?:\\.\\s*(?:' + actions + ')|\\[\\s*[\'"](?:' + actions + ')[\'"]\\s*\\])\\s*\\(', 'i');
  return strings.some(code => methodCall.test(code.includes('Array') ? maskArrayFill(code) : code)) ||
         /\b(post|put|delete|patch|upload|publish)\s*\(/i.test(s) ||
         /\b(sendBeacon|dispatchEvent)\s*\(/i.test(s) ||
         /(?:\bmethod|['"]method['"])\s*:\s*['"](POST|PUT|DELETE|PATCH)['"]/i.test(s) ||
         /\.open\s*\(\s*['"](POST|PUT|DELETE|PATCH)['"]/i.test(s) ||
         guardedCredentials || strings.some(code => allowOmit
           ? /(?:\bcredentials|['"]credentials['"])\s*:(?!\s*(['"])omit\1\s*[,}])/i.test(code)
           : /(?:\bcredentials|['"]credentials['"])\s*:/i.test(code)) ||
         /X-WP-Nonce/i.test(s) || /access_token/i.test(s) ||
         /\.(value|innerHTML|outerHTML|textContent|innerText)\s*=(?!=)/i.test(s);
}

// ---- claude-in-chrome mutation detection ----
const CIC = 'mcp__claude-in-chrome__';
const CIC_MUTATION = new Set([
  'computer', 'form_input', 'file_upload', 'shortcuts_execute', 'upload_image',
]);

// ---- playwright-cli run-code allowlist (optional) ----
// Locate an executable after assignments and common command prefixes.
const PREFIX_VALUE_OPTIONS = {
  env: /^(?:-u|--unset|-a|--argv0)$/,
  exec: /^-a$/,
  nice: /^(?:-n|--adjustment)$/,
  sudo: /^(?:-[uUgChpTrt]|--user|--other-user|--group|--host|--prompt|--command-timeout|--role|--type|--close-from|--chroot)$/,
  time: /^(?:-[fo]|--format|--output)$/,
};
function executableIndex(ts, writerLocation) {
  let i = 0;
  while (i < ts.length) {
    if (isEnvAssignment(ts[i].value) || /^[{}()!]+$/.test(ts[i].raw)) { i++; continue; }
    const prefix = normalizeWord(ts[i].value);
    if (!/^(env|command|builtin|exec|nohup|sudo|time)$/.test(prefix) && !(writerLocation && prefix === 'nice')) break;
    i++;
    while (i < ts.length && ts[i].value.startsWith('-')) {
      const option = ts[i].value;
      if (writerLocation && option === '--') { i++; break; }
      if (writerLocation && prefix === 'command' && /^-[pVv]*[vV]/.test(option)) return ts.length;
      if (writerLocation && (prefix === 'env' || prefix === 'sudo')) {
        const short = prefix === 'env' ? '-C' : '-D';
        if (option.startsWith(short) || /^--chdir(?:=|$)/.test(option)) {
          const dest = option === short || option === '--chdir' ? ts[++i]?.value :
            option.slice(option.startsWith(short) ? 2 : 8);
          writerLocation.cwd = resolveShellPath(dest, writerLocation.cwd) || null;
          i++;
          continue;
        }
      }
      if (writerLocation ? PREFIX_VALUE_OPTIONS[prefix]?.test(option) :
          /^(-[uUgChpTrtD]|--user|--other-user|--group|--unset|--chdir|--host|--prompt|--command-timeout|--role|--type|--close-from|--chroot)$/.test(option)) i++;
      i++;
    }
  }
  return i;
}
function runCodeCalls(cmd, mode, out) {
  for (const top of splitStatements(cmd, mode, true)) {
    for (const st of splitStatements(top, mode)) {
      for (const stage of pipeStages(st, mode)) {
        const payload = shellPayload(stage, mode);
        if (payload) { runCodeCalls(payload.text, payload.mode, out); continue; }
        const actions = findActions(stage, mode);
        if (actions) {
          for (const action of actions.commands) runCodeCalls(action, mode, out);
          continue;
        }
        const ts = shellTokens(withoutOutputRedirects(stage, mode), mode);
        let i = executableIndex(ts);
        if (ts[i] && normalizeWord(ts[i].value) === 'npx') {
          i++;
          while (ts[i] && ts[i].value.startsWith('-')) {
            if (/^(?:-p|--package)$/.test(ts[i].value)) i++;
            i++;
          }
        }
        if (!ts[i] || (!/^playwright[-_]cli$/.test(normalizeWord(ts[i].value)) && ts[i].value !== '@playwright/cli')) continue;
        i++;
        while (ts[i] && ts[i].value.startsWith('-')) {
          if (/^(?:-s|--session|--config)$/.test(ts[i].value)) i++;
          i++;
        }
        if (ts[i] && /^run[-_]code$/i.test(ts[i].value)) out.push(ts.slice(i + 1));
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
    const scripts = [];
    for (let i = 0; i < args.length; i++) {
      const v = args[i].value;
      if (v === '--filename') { if (!args[i + 1]) return false; scripts.push(args[++i].value); continue; }
      if (v.startsWith('--filename=')) { scripts.push(v.slice(11)); continue; }
      return false; // Positional arguments are executable code, including path-shaped strings.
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
  if (/guard-allow/i.test(s)) return true;
  // A glob is dangerous when it can expand to the guard-allow directory, not merely any guard-* name.
  const parts = String(s).match(/guard-[a-z0-9_*?\[\]-]+/gi) || [];
  return parts.some(part => {
    const source = part.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    return new RegExp('^' + source + '$', 'i').test('guard-allow');
  });
}

const HOOK_MUTATORS = new Set('rm unlink truncate remove-item ri del rd rmdir erase clear-content clc clear-item cli'.split(' '));
const COPY_VERBS = new Set(['cp', 'copy-item', 'copy', 'cpi']);
const MOVE_VERBS = new Set(['mv', 'move-item', 'move', 'mi']);
const CONTENT_VERBS = new Set(['set-content', 'add-content', 'sc', 'ac', 'out-file']);
const HOOK_PATH_TEXT = /\.claude[\\/]+hooks[\\/]+(?:test-)?guard[-\w.]*/i;
const HOOK_NAMES = new Set(['guard.js', 'test-guard.js', 'guard-runcode-allowlist.txt']);

function slashPath(value) {
  return String(value || '').replace(/\\/g, '/').replace(/^\/(?:cygdrive\/)?([a-z])(?:\/|$)/i,
    (_, drive) => drive.toUpperCase() + ':/');
}

function pathArgument(token) {
  // Retain the separators of an unquoted drive path when interpreting it as a Windows path.
  return /^(?:[a-z]:\\|\.{1,2}\\)[^'"\s]*$/i.test(token.raw) ? token.raw : token.value;
}

function resolveShellPath(value, cwd) {
  if (!value) return '';
  const s = slashPath(value).replace(/^(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)(?=\/|$)/i,
    () => slashPath(HOME));
  if (/[$%\x60]/.test(s)) return '';
  const base = slashPath(cwd);
  const absolute = /^(?:[a-z]:\/|\/)/i.test(s) ? s : base && base + '/' + s;
  if (!absolute) return '';
  if (/^(?:[a-z]:\/|\/\/)/i.test(absolute)) return path.win32.normalize(absolute).replace(/\\/g, '/');
  return path.posix.normalize(absolute);
}

function trackLocations(mode) {
  const paths = new Map(), stack = [];
  let previous = null;
  const key = name => mode === 'ps' ? name.toLowerCase() : name;
  return (stage, cwd) => {
    const text = joinContinuations(stage, mode).trim();
    const assignment = (mode === 'ps' ? /^\$(\w+)\s*([-+*/%]?=)\s*(.*)$/s : /^([A-Za-z_]\w*)(\+?=)(.*)$/s).exec(text);
    if (assignment) {
      const [, name, operator, rhs] = assignment;
      paths.delete(key(name));
      if (operator !== '=') return cwd;
      const words = shellTokens(rhs, mode);
      if (words.length === 1 && !/[$\x60]/.test(rhs) &&
          (/^(["'])[\s\S]*\1$/.test(rhs) || (mode === 'bash' && !/[;&|()<>{}]/.test(rhs)))) {
        paths.set(key(name), pathArgument(words[0]));
      }
      return cwd;
    }
    const ts = shellTokens(text, mode);
    if (!ts.length) return cwd;
    const verb = normalizeWord(ts[0].value);
    if (/^(?:popd|pop-location)$/.test(verb)) {
      previous = cwd || null;
      return stack.length ? stack.pop() : null;
    }
    if (!/^(?:cd|chdir|pushd|set-location|sl|push-location)$/.test(verb)) return cwd;
    if (verb === 'pushd' || verb === 'push-location') stack.push(cwd);
    const dest = ts.slice(1).find(t => t.value !== '--' && !/^-(?:literalpath|path|passthru)$/i.test(t.value) &&
      !((verb === 'cd' || verb === 'pushd') && /^-[LPe@]+$/.test(t.value)));
    const last = previous;
    previous = cwd || null;
    if (!dest) return resolveShellPath('~', cwd);
    if (verb === 'cd' && dest.value === '-') return last;
    let value = pathArgument(dest).replace(/^-(?:literalpath|path):/i, '');
    const ref = /^\$(?:\{(\w+)\}|(\w+))$/.exec(value) || /^\$\{(\w+)\}(?=\s|$)/.exec(text.slice(dest.start));
    if (ref && !dest.raw.startsWith("'") && paths.has(key(ref[1] || ref[2]))) value = paths.get(key(ref[1] || ref[2]));
    const resolved = resolveShellPath(value, cwd);
    // null means an unresolved move. An omitted hook cwd can still carry a known relative suffix.
    return resolved || (cwd !== null && value && !/[$%\x60]/.test(value) ? value : null);
  };
}

const pathKey = s => process.platform === 'win32' ? s.toLowerCase() : s;
const HOOK_DIR = pathKey(resolveShellPath('~/.claude/hooks'));
const RUNNING_HOOK_DIR = pathKey(slashPath(path.dirname(__filename)));
const FLAG_DIR = pathKey(resolveShellPath('~/.claude/guard-allow'));
const FLAG_NAMES = ['destructive', 'publish'];
// The folders themselves. Their parent .claude folders are guarded as a source (moving them away),
// but files and folders may still be moved or copied into them (checked by the name they land on).
const GUARDED_PARENTS = [...new Set([HOOK_DIR, RUNNING_HOOK_DIR].filter(d => path.posix.basename(d) === 'hooks' && path.posix.basename(path.posix.dirname(d)) === '.claude').map(d => path.posix.dirname(d)))];
const GUARDED_LEAF_DIRS = [HOOK_DIR, FLAG_DIR, RUNNING_HOOK_DIR];
const GUARDED_DIRS = [...GUARDED_PARENTS, ...GUARDED_LEAF_DIRS];
const GUARDED_FILES = [HOOK_DIR, RUNNING_HOOK_DIR].flatMap(dir => [...HOOK_NAMES].map(name => dir + '/' + name));
const FLAG_FILES = FLAG_NAMES.map(name => FLAG_DIR + '/' + name);

// Match known targets even when a flag or an installed hook does not yet exist.
function matchesKnownPath(value, cwd, mode, targets) {
  const resolved = pathKey(resolveShellPath(value, cwd)).replace(/\/$/, '');
  if (targets.includes(resolved)) return true;
  if (!/[*?\[]/.test(resolved)) return false;
  const parts = resolved.split('/').map(part => /[*?\[]/.test(part) ? filenameGlob(part, mode) : part);
  return targets.some(target => {
    const names = target.split('/');
    return parts.length === names.length && parts.every((part, i) =>
      typeof part === 'string' ? part === names[i] : !part || part.test(names[i]));
  });
}

function isHookFile(value, cwd, globMode, exclusions = []) {
  const file = pathKey(resolveShellPath(value, cwd));
  if (!file) return HOOK_PATH_TEXT.test(value);
  const dir = path.posix.dirname(file);
  if (dir !== HOOK_DIR && dir !== RUNNING_HOOK_DIR) return false;
  const name = path.posix.basename(file);
  if (HOOK_NAMES.has(name)) return true;
  return globMode && /[*?\[]/.test(name) &&
    globMatchesEntry(file, exclusions, globMode, entry => HOOK_NAMES.has(pathKey(entry)));
}

function isFlagFile(value, cwd) {
  const file = pathKey(resolveShellPath(value, cwd));
  if (file && FLAG_NAMES.some(name => file === FLAG_DIR + '/' + name)) return true;
  if (file && /[*?]/.test(file)) {
    const glob = file.split(/(\*|\?)/).map(part => part === '*' ? '[^/]*' : part === '?' ? '[^/]' :
      part.replace(/[.*+?^$(){}|[\]\\]/g, '\\$&')).join('');
    const pattern = new RegExp('^' + glob + '$');
    if (FLAG_NAMES.some(name => pattern.test(FLAG_DIR + '/' + name))) return true;
  }
  return (!file || /\[/.test(file)) && mentionsFlagPath(value) &&
    /[\\/](?:destructive|publish|[^\\/]*[*?\[][^\\/]*)$/i.test(value);
}

const PS_DELETE = new Set(['remove-item', 'ri', 'rm', 'rd', 'rmdir', 'del', 'erase', 'clear-content', 'clear-item', 'clc', 'cli']);
const DELETE_WORD = /\b(?:Remove-Item|ri|rm|rd|rmdir|del|erase|unlink|unlinkSync|rmSync|rmdirSync|Clear-Content|Clear-Item|os\.(?:remove|removedirs)|File\.delete)\b|\[(?:System\.)?IO\.File\]::Delete\b/i;
const LITERAL_DELETE_CALL = new RegExp('(?:' + DELETE_WORD.source + String.raw`)\s*\(\s*(['"])([^'"\n]*)\1\s*(?=[,)])`, 'gi');
function matchesProtected(value) {
  return !!value && [value, value.replace(/\\/g, '/'), value.replace(/\//g, '\\')].some(s => PROTECTED_RE.test(s));
}

// Match one directory entry. An unsupported character class leaves the target uncertain.
function filenameGlob(pattern, mode) {
  let source = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i - 1] !== '*') source += '.*';
    } else if (ch === '?') source += '.';
    else if (ch === '[') {
      const end = pattern.indexOf(']', i + 1);
      if (end < 0) return null;
      const chars = pattern.slice(i + 1, end);
      if (!chars || /[[\\]/.test(chars)) return null;
      source += '[' + (mode === 'ps' ? chars.replace(/^\^/, '\\^') : chars.replace(/^!/, '^')) + ']';
      i = end;
    } else source += ch.replace(/[.*+?^$(){}|[\]\\]/g, '\\$&');
  }
  try { return new RegExp('^(?:' + source + ')$', mode === 'ps' || process.platform === 'win32' ? 'isu' : 'su'); }
  catch (_) { return null; }
}

function globMatchesEntry(resolved, exclusions, mode, check) {
  if (!resolved || !path.isAbsolute(resolved) || resolved.startsWith('//')) return true;
  const dir = path.posix.dirname(resolved);
  if (/[*?\[]/.test(dir)) return true;
  const basename = path.posix.basename(resolved);
  const pattern = filenameGlob(basename, mode);
  if (!pattern) return true;
  try {
    // Brackets can also be literal in a quoted operand or a PowerShell -LiteralPath.
    return fs.readdirSync(dir).some(name =>
      (pattern.test(name) || pathKey(name) === pathKey(basename)) &&
      !exclusions.some(ex => ex.test(name)) && check(name, path.posix.join(dir, name)));
  } catch (_) { return true; }
}

// Remove only the parameter and its comma-separated values. Keep later operands and pipeline context.
function psDeleteStage(stage) {
  const exclusions = [];
  if (!/-exclude\b/i.test(stage)) return { text: stage, exclusions };
  const ts = shellTokens(stage, 'ps', true);
  const first = executableIndex(ts);
  if (!ts[first] || !PS_DELETE.has(normalizeWord(ts[first].value)) || /\.(?:exe|cmd|bat|ps1)$/i.test(ts[first].value))
    return { text: stage, exclusions };
  let text = '', start = 0;
  for (let i = first + 1; i < ts.length; i++) {
    const opt = ts[i];
    if (/^(?:--|--%)$/.test(opt.raw)) break;
    if (!/^-exclude(?::|$)/i.test(opt.raw)) continue;
    text += stage.slice(start, opt.start);
    const inline = opt.value.replace(/^-exclude:?/i, '');
    if (inline) exclusions.push(filenameGlob(inline, 'ps'));
    else if (/^-exclude:?$/i.test(opt.raw) && ts[i + 1] && !ts[i + 1].raw.startsWith('-'))
      exclusions.push(filenameGlob(ts[++i].value, 'ps'));
    while (ts[i + 1] && /^\s*,\s*$/.test(stage.slice(ts[i].end, ts[i + 1].start)))
      exclusions.push(filenameGlob(ts[++i].value, 'ps'));
    start = ts[i].end;
  }
  return { text: text + stage.slice(start), exclusions: exclusions.filter(Boolean) };
}

function touchesProtected(command, mode, cwd, selection) {
  if (!PROTECTED_RE || !DELETE_WORD.test(command)) return false;
  const locationAfter = trackLocations(mode);
  let context = '';
  for (const st of splitStatements(command, mode, true)) {
    const stages = pipeStages(st, mode).map(text => mode === 'ps' ? psDeleteStage(text) : { text, exclusions: [] });
    for (const { text: stage, exclusions } of stages) {
      if (!DELETE_WORD.test(stage)) continue;
      const ts = shellTokens(withoutOutputRedirects(stage, mode), mode, mode === 'ps');
      let first = executableIndex(ts);
      if (!ts[first]) continue;
      // Also handle deletion behind xargs, cmd /c and a PowerShell assignment.
      if (/^(?:xargs|cmd)$/.test(normalizeWord(ts[first].value)) || /^\$\w+\s*=/.test(stage.trim())) {
        const nested = ts.findIndex((t, i) => i > first && (PS_DELETE.has(normalizeWord(t.value)) || t.value === 'unlink'));
        if (nested >= 0) first = nested;
      }
      const verb = normalizeWord(ts[first].value);
      if (CONTEXT_VERBS.has(verb)) continue;
      let args = ts.slice(first + 1).map(pathArgument);
      let directory = cwd;
      if (verb === 'git') {
        const at = gitSubcommandIndex(args);
        if (args[at] !== 'rm') continue;
        for (let i = 0; i < at; i++) {
          if (args[i] === '-C') { const dest = args[++i]; directory = resolveShellPath(dest, directory) || dest; }
        }
        args = args.slice(at + 1);
      } else if (!(PS_DELETE.has(verb) || verb === 'unlink')) {
        // Inline deletion APIs can take a literal path or an expression assembled at runtime.
        // The splitter also visits the method name alone before it checks the complete call.
        if (/^\s*\[(?:System\.)?IO\.File\]::Delete\s*$/i.test(stage)) continue;
        const calls = [...stage.matchAll(LITERAL_DELETE_CALL)];
        if (calls.some(m => matchesProtected(m[2]) || matchesProtected(resolveShellPath(m[2], directory)) ||
          (directory === null && !resolveShellPath(m[2])))) return true;
        if (calls.length && calls.length === (stage.match(new RegExp(DELETE_WORD.source, 'gi')) || []).length) continue;
        if ([stage, directory, context].some(matchesProtected)) return true;
        continue;
      }
      let unknown = false, hasTarget = false, options = true;
      for (let i = 0; i < args.length; i++) {
        let arg = args[i];
        if (options && arg === '--') { options = false; continue; }
        if (options) {
          if (mode === 'ps' && /^-(?:erroraction|ea|errorvariable|ev|outvariable|ov|warningaction|wa|filter|include|exclude)$/i.test(arg)) { i++; continue; }
          arg = arg.replace(/^-(?:literalpath|path):/i, '');
          if (/^-/.test(arg) || (/^(del|rd|erase|rmdir)$/.test(verb) && /^\/[sqfp]$/i.test(arg))) continue;
        }
        hasTarget = true;
        const resolved = resolveShellPath(arg, directory);
        if (/[*?\[]/.test(arg)) {
          if (globMatchesEntry(resolved, exclusions, mode, (name, file) => matchesProtected(name) || matchesProtected(file))) return true;
          continue;
        }
        if (directory === null && !resolved) return true;
        if (exclusions.some(ex => ex.test(path.posix.basename(slashPath(arg))))) continue;
        if (matchesProtected(arg) || matchesProtected(resolved)) return true;
        if (/[{}]/.test(arg) || (!resolved && /[$%\x60]/.test(arg))) unknown = true;
      }
      if ((!hasTarget || unknown) && [directory, context, selection, ...stages.map(s => s.text)].some(matchesProtected)) return true;
      if (unknown && selection && shellTokens(selection, mode).some(t =>
        matchesProtected(resolveShellPath(t.value, directory)))) return true;
    }
    if (isContextStatement(st, mode)) {
      cwd = locationAfter(st, cwd);
      if (/^\s*(?:\$?\w+|export\s+\w+)\s*=/.test(st)) context += '\n' + st;
    }
  }
  return false;
}

// opts.mode is 'bash' or 'ps'; opts.noTargetFlag enables cp/mv -T (--no-target-directory) handling.
function copyWritesTarget(args, isTarget, movedSource, isDestination = isTarget, opts = {}) {
  let destination, targetDirectory, noTargetDirectory = false;
  const sources = [], positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (/^-destination:/i.test(a)) destination = a.slice(a.indexOf(':') + 1);
    else if (/^-destination$/i.test(a)) destination = args[++i];
    else if (/^-(?:literalpath|path)$/i.test(a)) sources.push(args[++i]);
    else if (/^-(?:literalpath|path):/i.test(a)) sources.push(a.slice(a.indexOf(':') + 1));
    else if (/^-(?:erroraction|errorvariable|outvariable|warningaction|filter|include|exclude)$/i.test(a)) i++;
    else if (opts.noTargetFlag && (a === '-T' || a === '--no-target-directory' || (opts.mode === 'bash' && /^-[a-zA-Z]*T[a-zA-Z]*$/.test(a) && !/^-t/.test(a)))) noTargetDirectory = true;
    else if (a === '-t' || a === '--target-directory') targetDirectory = args[++i];
    else if (a.startsWith('--target-directory=')) targetDirectory = a.slice(19);
    else if (/^-t.+/.test(a)) targetDirectory = a.slice(2);
    else if (!a.startsWith('-')) positional.push(a);
  }
  if (targetDirectory) destination = targetDirectory;
  else if (destination === undefined && (positional.length > 1 || sources.length)) destination = positional.pop();
  if (!destination) destination = '.';
  if (isDestination(destination)) return true;
  let list = sources.concat(positional);
  // PowerShell comma lists: check each part as well as the whole token (a quoted path may itself contain a comma).
  if (opts.mode === 'ps') list = list.flatMap(src => [src, ...String(src).split(',').map(x => x.trim()).filter(Boolean)]);
  return list.some(src => {
    if (!src) return false;
    if (movedSource && movedSource(src)) return true;
    const base = path.posix.basename(src.replace(/\\/g, '/'));
    // Copying a folder's contents (cp -T, or src/.) lands its entries directly in the destination,
    // so the destination itself is checked. The source folder is not read (it may change before the copy runs).
    if (noTargetDirectory || base === '.' || /[\\/]\.$/.test(src)) return isTarget(destination);
    return isTarget(destination + '/' + base);
  });
}

function contentPathIndex(args) {
  let positional = -1;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (/^-(?:literalpath|path|filepath)$/i.test(a)) return i + 1;
    if (/^-(?:literalpath|path|filepath):/i.test(a)) return i;
    if (/^-(?:value|inputobject|encoding|width|erroraction|filter|include|exclude)$/i.test(a)) i++;
    else if (!a.startsWith('-') && positional < 0) positional = i;
  }
  return positional;
}

function contentPaths(tokens, mode) {
  let i = contentPathIndex(tokens.map(t => t.value));
  if (!tokens[i]) return [];
  let raw = tokens[i].raw.replace(/^-(?:literalpath|path|filepath):/i, '');
  while (mode === 'ps' && raw.endsWith(',') && tokens[i + 1]) raw += tokens[++i].raw;
  return shellTokens(raw, mode, mode === 'ps').map(pathArgument);
}

function outputRedirects(stmt, mode) {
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
    let start = i;
    if (stmt[start - 1] === '&') start--;
    else {
      const descriptor = /(?:^|\s)(\d+)$/.exec(stmt.slice(0, i));
      if (descriptor) start -= descriptor[1].length;
    }
    const duplicate = /^>&\s*(?:\d+|-)(?=\s|$|[;|&])/.exec(stmt.slice(i));
    if (duplicate) {
      targets.push({ start, end: i + duplicate[0].length });
      i += duplicate[0].length - 1;
      continue;
    }
    const width = /[>|&]/.test(stmt[i + 1] || '') ? 2 : 1;
    const dest = shellTokens(stmt.slice(i + width), mode)[0];
    if (dest && !/^[|;&{}]$/.test(dest.raw)) {
      const end = i + width + dest.end;
      targets.push({ start, end, value: pathArgument(dest) });
      i = end - 1;
    } else i += width - 1;
  }
  return targets;
}

function flagRedirectTargets(stmt, mode) {
  const headers = mode === 'bash' && stmt.includes('<<') && stmt.includes('\n')
    ? splitStatements(stmt, mode, true, true) : [stmt];
  return headers.flatMap(header => outputRedirects(header, mode).map(r => r.value).filter(Boolean));
}

function withoutOutputRedirects(stage, mode) {
  if (!stage.includes('>')) return stage;
  let result = '', start = 0;
  for (const r of outputRedirects(stage, mode)) {
    result += stage.slice(start, r.start) + ' ';
    start = r.end;
  }
  return result + stage.slice(start);
}

// sed and perl take a program before their input files unless -e (or sed -f) supplies it.
function inPlaceWrites(verb, args, isTarget) {
  const operands = [];
  const editOption = verb === 'sed' ? /^(?:--in-place(?:=|$)|-[nErsuzb]*i)/ : /^-[anplwWTU0-9]*i/;
  const programOption = verb === 'sed' ? /^(?:-[nErsuzb]*[ef]|--(?:expression|file)(?:=|$))/ : /^-[anplw]*[eE]/;
  let inPlace = false, hasProgram = false, options = true;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (options && arg === '--') { options = false; continue; }
    if (!options || !arg.startsWith('-')) { operands.push(arg); continue; }
    if (editOption.test(arg)) {
      inPlace = true;
      continue;
    }
    const match = programOption.exec(arg);
    if (match) {
      hasProgram = true;
      if (match[0] === arg && !arg.endsWith('=')) i++;
    }
  }
  return inPlace && operands.slice(hasProgram ? 0 : 1).some(isTarget);
}

function renameTouchesTarget(args, sourceTarget, destinationTarget) {
  const positional = [];
  let source, name;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (/^-(?:literalpath|path)(?::|$)/i.test(arg))
      source = arg.includes(':') ? arg.slice(arg.indexOf(':') + 1) : args[++i];
    else if (/^-newname(?::|$)/i.test(arg))
      name = arg.includes(':') ? arg.slice(arg.indexOf(':') + 1) : args[++i];
    else if (/^-(?:erroraction|errorvariable|warningaction|outvariable)$/i.test(arg)) i++;
    else if (!arg.startsWith('-')) positional.push(arg);
  }
  if (!source) source = positional.shift();
  if (!name) name = positional.shift();
  if (source && sourceTarget(source)) return true;
  if (!name) return false;
  if (source && !/[\\/]/.test(name)) name = path.posix.join(path.posix.dirname(slashPath(source)), name);
  return destinationTarget(name);
}

function writesFlag(verb, args, flagTarget) {
  if (verb === 'touch') {
    let options = true;
    for (let i = 0; i < args.length; i++) {
      if (options && args[i] === '--') { options = false; continue; }
      if (options && /^(?:-r|-t|-d|--reference|--date)$/.test(args[i])) { i++; continue; }
      if ((!options || !args[i].startsWith('-')) && flagTarget(args[i])) return true;
    }
    return false;
  }
  if (/^(?:ln|install|rsync|xcopy)$/.test(verb))
    return copyWritesTarget(args, flagTarget);
  if (verb === 'mklink') return flagTarget(args.find(a => !/^\/[dhj]$/i.test(a)));
  if (verb === 'robocopy') {
    const [source, dest, ...files] = args;
    return !!source && !!dest && (files.length ? files : FLAG_NAMES).some(f => flagTarget(dest + '/' + f));
  }
  if (/^(?:new-item|ni)$/.test(verb)) {
    let name;
    const paths = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^-name$/i.test(a)) name = args[++i];
      else if (/^-name:/i.test(a)) name = a.slice(6);
      else if (/^-(?:path|literalpath)$/i.test(a)) paths.push(args[++i]);
      else if (/^-(?:path|literalpath):/i.test(a)) paths.push(a.slice(a.indexOf(':') + 1));
      else if (/^-(?:itemtype|type|value|target|erroraction)$/i.test(a)) i++;
      else if (!a.startsWith('-')) paths.push(a);
    }
    if (!name) return paths.some(flagTarget);
    return (paths.length ? paths : ['.']).some(p => flagTarget(p + '/' + name));
  }
  if (verb === 'dd') return args.some(a => a.startsWith('of=') && flagTarget(a.slice(3)));
  if (/^(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm)$/.test(verb)) {
    return args.some((a, i) => {
      if (/^(?:-OutFile(?::|$))/i.test(a)) return flagTarget(a.split(':').slice(1).join(':') || args[i + 1]);
      const option = verb === 'wget' ? /^(?:-O|--output-document=?)(.*)$/ : /^(?:-o|--output=?)(.*)$/;
      const m = option.exec(a);
      return m && flagTarget(m[1] || args[i + 1]);
    });
  }
  return args.some(a => flagTarget(a.replace(/^-(?:path|literalpath|filepath|outfile):/i, '')));
}

// Inspect literal interpreter destinations without treating the bytes being written as a path.
// Computed paths and names supplied by a pipeline retain the conservative text check.
function scriptWritesFlag(code, flagTarget, uncertain) {
  if (!FLAG_API.test(code)) return false;
  let hit = false;
  const copies = /\b(?:copyFile(?:Sync)?|Copy|Move)\s*\(\s*(['"])[^'"\n]*\1\s*,\s*(['"])([^'"\n]+)\2(?=\s*[,)\n])/gi;
  const writes = /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|mkdirSync|WriteAll\w+|AppendAll\w+|Create|OpenWrite|open(?:Sync)?|Path)\s*\(\s*(['"])([^'"\n]+)\1(?=\s*[,)\n])/gi;
  const record = dest => {
    if (flagTarget(dest)) hit = true;
    return '';
  };
  const rest = code.replace(copies, (_, q1, q2, dest) => record(dest))
    .replace(writes, (_, quote, dest) => record(dest));
  return hit || (FLAG_API.test(rest) && uncertain(rest));
}

function isFlagCreation(cmd, mode, cwd) {
  const locationAfter = trackLocations(mode);
  const vars = new Set();
  const hookVars = new Set();
  const paths = new Map();
  function usesVar(s, names) {
    const refs = String(s).match(/\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%/g) || [];
    return refs.some(ref => names.has(ref.replace(/[$%{}]/g, '').toLowerCase()));
  }
  const expand = arg => arg.replace(/\$\{?([A-Za-z_]\w*)\}?|%([A-Za-z_]\w*)%/g,
    (ref, a, b) => paths.get((a || b).toLowerCase()) || ref);
  let targetCwd = cwd;
  const hookTarget = arg => arg && (isHookFile(expand(arg), targetCwd) || usesVar(arg, hookVars) ||
    matchesKnownPath(expand(arg), targetCwd, mode, GUARDED_FILES) ||
    (targetCwd === null && HOOK_NAMES.has(pathKey(path.posix.basename(slashPath(arg)))) && !resolveShellPath(arg)));
  const dirTarget = arg => arg && matchesKnownPath(expand(arg), targetCwd, mode, GUARDED_DIRS);
  const leafDirTarget = arg => arg && matchesKnownPath(expand(arg), targetCwd, mode, GUARDED_LEAF_DIRS);
  const flagTarget = arg => {
    if (!arg) return false;
    const value = expand(arg);
    return isFlagFile(value, targetCwd) || matchesKnownPath(value, targetCwd, mode, FLAG_FILES) ||
      (targetCwd === null && isFlagFile(value, FLAG_DIR)) || (usesVar(value, vars) &&
      (/^(?:\$\{?\w+\}?|%\w+%)$/.test(value) || /[\\/](?:destructive|publish)$/i.test(value)));
  };
  const writeTarget = arg => flagTarget(arg) || hookTarget(arg);
  const uncertainFlag = text => usesVar(text, vars) ||
    (mentionsFlagPath(text) && /\b(?:destructive|publish)\b/i.test(text)) ||
    (pathKey(resolveShellPath('.', cwd)).replace(/\/$/, '') === FLAG_DIR && /\b(?:destructive|publish)\b/i.test(text));
  for (const rawStmt of splitStatements(cmd, mode, true)) {
    const stmt = joinContinuations(rawStmt, mode);
    targetCwd = cwd;
    const assignment = /^\s*(?:(?:export|declare|local|readonly|typeset)\s+)?\$?([A-Za-z_]\w*)\s*=\s*([\s\S]*)$/.exec(stmt);
    if (assignment) {
      const key = assignment[1].toLowerCase();
      const rhs = shellTokens(assignment[2], mode);
      if (rhs.length === 1) paths.set(key, expand(rhs[0].value));
      else paths.delete(key);
      if (mentionsFlagPath(assignment[2]) || usesVar(assignment[2], vars)) vars.add(key);
      else vars.delete(key);
      if (HOOK_PATH_TEXT.test(assignment[2]) || shellTokens(assignment[2], mode).some(t => hookTarget(t.value))) hookVars.add(key);
      else hookVars.delete(key);
    }
    for (const target of flagRedirectTargets(stmt, mode)) {
      if (writeTarget(target)) return 'guard-allow redirection';
    }
    const verbs = stageVerbs(stmt, mode);
    let legacyHookWriter = false;
    let wrapperWriter = false;
    for (const stage of pipeStages(stmt, mode)) {
      const { text: operands, exclusions } = mode === 'ps' ? psDeleteStage(stage) : { text: stage, exclusions: [] };
      const ts = shellTokens(withoutOutputRedirects(operands, mode), mode);
      const location = { cwd };
      const i = executableIndex(ts, location);
      if (!ts[i]) continue;
      targetCwd = location.cwd;
      const verb = normalizeWord(ts[i].value);
      const args = ts.slice(i + 1).map(pathArgument);
      if (CONTENT_VERBS.has(verb)) {
        if (contentPaths(ts.slice(i + 1), mode).some(writeTarget)) return 'write to a guard file or escape flag';
        continue;
      }
      // In bash, cp -a / --archive copies recursively too.
      const recurseOption = verb === 'cp' && mode === 'bash' ? /^(?:--recursive|--archive|-[a-zA-Z]*[rRa][a-zA-Z]*)$/ :
        verb === 'cp' || (verb === 'rm' && mode === 'bash') ? /^(?:--recursive|-[a-zA-Z]*[rR][a-zA-Z]*)$/ : /^-(?:r|re|rec|recu|recur|recurs|recurse)(?::\$true)?$/i;
      const recursive = args.some(a => recurseOption.test(a));
      if (COPY_VERBS.has(verb) || MOVE_VERBS.has(verb)) {
        const move = MOVE_VERBS.has(verb);
        if (copyWritesTarget(args, a => writeTarget(a) || ((move || recursive) && dirTarget(a)),
          move && (a => hookTarget(a) || dirTarget(a)),
          a => writeTarget(a) || ((move || recursive) && leafDirTarget(a)),
          { mode, noTargetFlag: mode === 'bash' })) return 'move or overwrite a guard path';
        continue;
      }
      if (/^(?:rename-item|ren|rni)$/.test(verb)) {
        if (renameTouchesTarget(args, a => hookTarget(a) || dirTarget(a), writeTarget)) return 'rename a guard path';
        continue;
      }
      if (/^(?:ln|new-item|ni)$/.test(verb)) {
        if (writesFlag(verb, args, writeTarget)) return 'create a guard file or escape flag';
        continue;
      }
      if (verb === 'sed' || verb === 'perl') {
        if (inPlaceWrites(verb, args, writeTarget)) return 'in-place edit of a guard file or escape flag';
        if (verb === 'sed') continue;
      }
      if (recursive && PS_DELETE.has(verb) && args.some(a => dirTarget(a.replace(/^-(?:literalpath|path):/i, ''))))
        return 'recursive removal of a guard directory';
      if (HOOK_MUTATORS.has(verb) && args.some(a => isHookFile(a.replace(/^-(?:literalpath|path):/i, ''), targetCwd, mode, exclusions)))
        return 'change to a guard file';
      if ((SCRIPT_INTERPS.has(verb) || verb.startsWith('[')) && [...stage.matchAll(LITERAL_DELETE_CALL)].some(m => hookTarget(m[2])))
        return 'delete a guard file';
      if ((SCRIPT_INTERPS.has(verb) || verb.startsWith('[')) && scriptWritesFlag(stage, writeTarget, uncertainFlag))
        return 'guard-allow write or creation';
      if (FLAG_VERBS.has(verb) && writesFlag(verb, args, flagTarget)) return 'guard-allow write or creation';
      if ((HOOK_MUTATORS.has(verb) || FLAG_VERBS.has(verb)) && args.some(a => {
        const operand = a.replace(/^-(?:literalpath|path):/i, '');
        if (exclusions.length && /[*?\[]/.test(operand)) return false; // already checked against directory entries above
        return hookTarget(operand) && !exclusions.some(ex => ex.test(path.posix.basename(slashPath(operand))));
      })) return 'change to a guard file';
      if (FLAG_VERBS.has(verb) || WRAPPERS.has(verb) || SCRIPT_INTERPS.has(verb) || verb.startsWith('[')) legacyHookWriter = true;
      if (WRAPPERS.has(verb)) wrapperWriter = true;
    }
    cwd = locationAfter(stmt, cwd);
    const writer = verbs.some(v => FLAG_VERBS.has(v)) ||
      (verbs.some(v => WRAPPERS.has(v)) && (FLAG_ANY_WRITE.test(stmt) || FLAG_API.test(stmt))) ||
      (verbs.some(v => SCRIPT_INTERPS.has(v) || /^\[(system\.)?io\.file\]::/.test(v)) && FLAG_API.test(stmt));
    if (writer && wrapperWriter && uncertainFlag(stmt)) return 'guard-allow write or creation';
    if (writer && legacyHookWriter && (HOOK_PATH_TEXT.test(stmt) || usesVar(stmt, hookVars))) return 'guard file write';
  }
  return null;
}

function main() {
  let raw = '';
  try { raw = fs.readFileSync(0, 'utf8'); } catch (_) {
    logEvent(`[${new Date().toISOString()}] FAIL-OPEN stdin read: unable to read hook input\n`);
    return allow();
  }
  let data;
  // A PowerShell 5.1 pipe prefixes stdin with one or two BOMs (two when $OutputEncoding = [Text.Encoding]::UTF8);
  // without stripping them all, JSON.parse fails and the guard fails open.
  try { data = JSON.parse(raw.replace(/^\uFEFF+/, '')); } catch (_) {
    logEvent(`[${new Date().toISOString()}] FAIL-OPEN JSON parse: invalid hook JSON (length=${raw.length})\n`);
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
    // Token values per line: keeps statement boundaries so options of one statement never attach to another.
    const tokenText = s => s.split('\n').map(l => shellTokens(l, 'bash').map(t => t.value).join(' ')).join('\n');
    // The escape flags are for the human only. Creating one from inside the agent would let it lift
    // the guard by itself, so these writes have no escape. (Reading and deleting flags stay allowed.)
    // isFlagCreation re-splits its input and joins continuations per statement itself.
    const f = scopedCheck(cmdText, mode, FLAG_VERBS, isFlagCreation, null, cwd);
    if (f.hit) return deny(tool, 'creating a guard-allow escape flag or changing the guard files from inside Claude Code (only you should do this, from your own shell or editor)');
    const d = scopedCheck(cmdText, mode, DESTRUCTIVE_VERBS, (c, shell, directory, selection) => {
      const joined = joinContinuations(c, shell);
      return isDestructiveCommand(joined, directory, shell, selection) ||
        (shell === 'bash' ? isDestructiveCommand(tokenText(joined), directory, shell, selection, false) : null);
    }, null, cwd);
    if (d.fallback) logEvent(`[${new Date().toISOString()}] SCOPE-FALLBACK ${tool} :: destructive check used legacy whole-text scan\n`);
    if (d.hit) {
      if (!flag('destructive')) return deny(tool, `destructive command (${d.hit})`);
      logEvent(`[${new Date().toISOString()}] ALLOW(escape:destructive) ${tool} :: ${d.hit}\n`);
    } else {
      const legacy = isDestructiveCommand(cmdText, cwd, mode);
      if (legacy) logEvent(`[${new Date().toISOString()}] ALLOW(scope:data) ${tool} :: legacy would deny "${legacy}" -- pattern is data, not a command\n`);
    }
    // unsafe process termination: same destructive escape
    const k = scopedCheck(cmdText, mode, KILL_VERBS, (c, shell) => isProcessKill(joinContinuations(c, shell), shell), /\.(Kill|CloseMainWindow|Terminate)\s*\(/i);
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
      if (looksLikeWrite(input, true)) {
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
  try { main(); } catch (_) {
    logEvent(`[${new Date().toISOString()}] FAIL-OPEN main: unexpected hook error\n`);
    allow();
  }
}
module.exports = { isDestructiveCommand, isProcessKill, scopedCheck, splitStatements, stageVerbs, DESTRUCTIVE_VERBS, KILL_VERBS };
