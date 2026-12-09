#!/usr/bin/env node
// Guard installer (copies files only; never edits settings.json for you).
//   node tools/install.js                  -> copy hooks/guard.js + test-guard.js to ~/.claude/hooks/
//   node tools/install.js --print-settings -> write settings.generated.json in the kit for the selected hooks folder
//   node tools/install.js --home <dir>     -> install under <dir>/.claude instead (for trying it out)
// Installed hook files are NOT overwritten; they are reported so you can diff and merge by hand.
// settings.generated.json is regenerated on every --print-settings run.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

const args = process.argv.slice(2);
const KIT = path.resolve(__dirname, '..');
const files = ['guard.js', 'test-guard.js'];
const out = path.join(KIT, 'settings.generated.json');

function checkParent(folder, write) {
  let dir = folder;
  while (!fs.lstatSync(dir, { throwIfNoEntry: false })) {
    if (dir === path.dirname(dir)) throw new Error('Output root does not exist.');
    dir = path.dirname(dir);
    write = true;
  }
  if (!fs.statSync(dir).isDirectory()) throw new Error('Output parent must be a folder.');
  fs.accessSync(dir, fs.constants.X_OK | (write ? fs.constants.W_OK : 0));
}

function prepare() {
  let folder, printSettings = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--print-settings') { printSettings = true; continue; }
    if (arg !== '--home' && !arg.startsWith('--home=')) throw new Error('Unknown argument.');
    if (folder !== undefined) throw new Error('Specify --home once.');
    folder = arg === '--home' ? args[++i] : arg.slice(7);
    if (!folder || !folder.trim() || folder.startsWith('-')) throw new Error('--home needs a folder.');
  }
  const home = path.resolve(folder || process.env.USERPROFILE || os.homedir());
  if (/[\x00-\x1f]/.test(home)) throw new Error('Invalid home path.');
  if (process.platform === 'win32') {
    const parts = home.slice(path.parse(home).root.length).split(path.sep);
    if (parts.some(p => /[<>:"|?*]|[. ]$/.test(p) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p))) throw new Error('Invalid Windows home path.');
  }
  const dest = path.join(home, '.claude', 'hooks');
  checkParent(dest, false);
  for (const f of files) {
    const source = path.join(KIT, 'hooks', f);
    if (!fs.statSync(source).isFile()) throw new Error('Hook source must be a file.');
    fs.accessSync(source, fs.constants.R_OK);
    const to = path.join(dest, f);
    if (fs.lstatSync(to, { throwIfNoEntry: false })) {
      if (!fs.statSync(to).isFile()) throw new Error('Hook destination must be a file.');
    } else checkParent(dest, true);
  }
  let settings;
  if (printSettings) {
    if (/[$`"]/.test(home)) throw new Error('Home path cannot be quoted safely in the Git Bash hook command.');
    const tpl = fs.readFileSync(path.join(KIT, 'settings.example.json'), 'utf8').split('<HOME>').join(home.replace(/\\/g, '/'));
    const obj = JSON.parse(tpl);
    delete obj._comment;
    if (folder !== undefined) {
      // Absolute Edit rules use // from the filesystem root, including //c/ on Windows.
      const hookPath = dest.split(path.sep).join('/').replace(/^([a-z]):\//i, (_, drive) => '/' + drive.toLowerCase() + '/');
      const pattern = '/' + hookPath.replace(/[[\]*?\\]/g, '\\$&');
      obj.permissions.deny.push('Edit(' + pattern + '/guard*)', 'Edit(' + pattern + '/test-guard.js)');
    }
    settings = JSON.stringify(obj, null, 2) + '\n';
    const existing = fs.lstatSync(out, { throwIfNoEntry: false });
    if (existing) {
      if (!existing.isFile()) throw new Error('Settings output must be a regular file.');
      fs.accessSync(out, fs.constants.W_OK);
    } else checkParent(KIT, true);
  }
  return { dest, settings };
}

let plan;
try { plan = prepare(); }
catch (err) {
  console.error(err.message);
  console.error('usage: node tools/install.js [--print-settings] [--home <folder> | --home=<folder>]');
  process.exit(1);
}
const { dest, settings } = plan;
fs.mkdirSync(dest, { recursive: true });
let skipped = 0;
for (const f of files) {
  const to = path.join(dest, f);
  try { fs.copyFileSync(path.join(KIT, 'hooks', f), to, fs.constants.COPYFILE_EXCL); }
  catch (err) {
    if (err.code !== 'EEXIST') throw err;
    console.log(`SKIP (exists): ${to}`); skipped++; continue;
  }
  console.log(`copied: ${to}`);
}
if (settings) {
  fs.writeFileSync(out, settings);
  console.log(`wrote: ${out}  (merge its hooks/permissions into the settings.json that Claude Code reads)`);
}
if (skipped) console.log(`\n${skipped} file(s) skipped. Compare them with the repository versions before replacing.`);
console.log('Test the installed copy: node "' + path.join(dest, 'test-guard.js').replace(/\\/g, '/') + '"');
