#!/usr/bin/env node
'use strict';
/**
 * Copies the manager and the contract from the main repository into vendor/, so the customer CLI always carries the tested code.
 *   node sync-from-repo.js [<repository>]          copy
 *   node sync-from-repo.js [<repository>] --check  only say whether vendor/ is up to date (exit 1 when not)
 */
const fs = require('node:fs');
const path = require('node:path');

const args = process.argv.slice(2);
const check = args.includes('--check');
const repo = path.resolve(args.find((a) => !a.startsWith('--')) || process.env.ORKEST_REPO || path.join(__dirname, '..', '..', 'Downloads', 'Orkest_AI-Modularized', 'Orkest_AI-Test'));
const manager = path.join(repo, 'Others', 'distribution', 'manager');
const contract = path.join(repo, 'licensing', 'contract');
const files = new Map();
const add = (from, to) => {
  // The repository keeps the manager one folder deeper than this package does.
  const text = fs.readFileSync(from, 'utf8').replace(/\r\n/g, '\n').replaceAll("'../../../../licensing/", "'../../../licensing/");
  files.set(path.join(__dirname, 'vendor', to), text);
};
const walk = (dir, to) => {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) walk(path.join(dir, e.name), `${to}/${e.name}`);
    else add(path.join(dir, e.name), `${to}/${e.name}`);
  }
};
walk(path.join(manager, 'lib'), 'distribution/manager/lib');
add(path.join(manager, 'orkest-manager.js'), 'distribution/manager/orkest-manager.js');
walk(path.join(manager, 'bundle'), 'distribution/manager/bundle');
for (const f of fs.readdirSync(contract)) if (/\.(js|json)$/.test(f) && !f.endsWith('.test.js')) add(path.join(contract, f), `licensing/contract/${f}`);

const stale = [...files].filter(([file, text]) => !fs.existsSync(file) || fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') !== text);
if (check) {
  for (const [file] of stale) console.error(`out of date: ${path.relative(__dirname, file)}`);
  process.exit(stale.length ? 1 : 0);
}
for (const [file, text] of stale) { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); }
console.log(`${files.size} files, ${stale.length} updated`);
