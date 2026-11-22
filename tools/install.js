#!/usr/bin/env node
// Guard installer (copies files only; never edits settings.json for you).
//   node tools/install.js                  -> copy hooks/guard.js + test-guard.js to ~/.claude/hooks/
//   node tools/install.js --print-settings -> also write settings.generated.json with your real path
//   node tools/install.js --home <dir>     -> install under <dir>/.claude instead (for trying it out)
// Installed hook files are NOT overwritten; they are reported so you can diff and merge by hand.
// settings.generated.json is regenerated on every --print-settings run.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

const args = process.argv.slice(2);
const hi = args.indexOf('--home');
if (hi >= 0 && (!args[hi + 1] || args[hi + 1].startsWith('--'))) {
  console.error('usage: node tools/install.js [--print-settings] [--home <folder>]  (--home needs a folder)');
  process.exit(1);
}
const HOME = hi >= 0 ? path.resolve(args[hi + 1]) : (process.env.USERPROFILE || os.homedir());
const KIT = path.resolve(__dirname, '..');
const dest = path.join(HOME, '.claude', 'hooks');
fs.mkdirSync(dest, { recursive: true });

let skipped = 0;
for (const f of ['guard.js', 'test-guard.js']) {
  const to = path.join(dest, f);
  if (fs.existsSync(to)) { console.log(`SKIP (exists): ${to}`); skipped++; continue; }
  fs.copyFileSync(path.join(KIT, 'hooks', f), to);
  console.log(`copied: ${to}`);
}

if (args.includes('--print-settings')) {
  const home = HOME.replace(/\\/g, '/');
  if (/[$`"]/.test(home)) {
    console.error('STOP: this path contains $, ` or ", which break the hook command under Git Bash. Install under another folder or write the command by hand.');
    process.exit(1);
  }
  const tpl = fs.readFileSync(path.join(KIT, 'settings.example.json'), 'utf8').split('<HOME>').join(home);
  const obj = JSON.parse(tpl);
  delete obj._comment;
  const out = path.join(KIT, 'settings.generated.json');
  fs.writeFileSync(out, JSON.stringify(obj, null, 2) + '\n');
  console.log(`wrote: ${out}  (merge its hooks/permissions into ${path.join(HOME, '.claude', 'settings.json')})`);
}
console.log(skipped ? `\n${skipped} file(s) skipped. Compare them with the repository versions before replacing.` : '\nDone. Next: node "' + path.join(dest, 'test-guard.js').replace(/\\/g, '/') + '"');
