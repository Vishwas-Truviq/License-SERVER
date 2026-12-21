#!/usr/bin/env node
'use strict';
/**
 * orkest-manager: installs and runs an Orkest AI edition from Docker images.
 *
 *   orkest-manager check
 *   orkest-manager install   --server <url> --server-key <public key file> [--code <code>] [--dir <folder>] [--yes] [--first-user <name>] [--set KEY=VALUE ...]
 *   orkest-manager status    [--dir <folder>]
 *   orkest-manager configure [--dir <folder>] [--set KEY=VALUE ...]
 *   orkest-manager update    --server <url> --server-key <file> [--code <code>] [--yes]
 *   orkest-manager rollback  [--to <release>] [--yes]
 *   orkest-manager backup    [--to <folder>] [--include-secrets] [--yes]
 *   orkest-manager restore   --from <backup folder> [--yes]
 *   orkest-manager restore   --recover          finishes or undoes a restore that was interrupted (no backup needed)
 *   orkest-manager unseal    [--dir <folder>]      opens the secret store (OpenBao) with your unseal keys; needed after every restart of the computer or of Docker
 *
 * The access code can also come from ORKEST_ACCESS_CODE or a hidden prompt (a code given on the command line stays in your shell history).
 * Plain Node 22 or newer, no packages.
 */
const fs = require('fs');
const net = require('net');
const path = require('path');
const readline = require('readline');
const { spawn } = require('child_process');
const { Manager } = require('./lib/manager.js');

const VERSION = '0.1.0';

function parseArgs(argv) {
  const out = { _: [], set: {} };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--yes' || a === '-y') out.yes = true;
    else if (a === '--include-secrets') out.includeSecrets = true;
    else if (a === '--recover') out.recover = true;
    else if (a === '--set') { const [k, ...v] = String(argv[i += 1] || '').split('='); out.set[k] = v.join('='); }
    else if (a.startsWith('--')) out[a.slice(2)] = argv[i += 1];
    else out._.push(a);
  }
  return out;
}

/** Runs docker without a shell (so nothing in an argument is interpreted); input goes in through stdin. */
function realDocker(args, { input, env } = {}) {
  return new Promise((resolve) => {
    const child = spawn('docker', args, { env: { ...process.env, ...(env || {}) }, shell: false, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', (e) => resolve({ code: 127, stdout, stderr: e.message }));
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.on('error', () => {});
    child.stdin.end(input || '');
  });
}

const realNet = {
  async postJson(url, body) { const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json().catch(() => null) }; },
  async getStatus(url) { const r = await fetch(url, { signal: AbortSignal.timeout(5000) }); return r.status; },
  portFree: (port, host) => new Promise((resolve) => { const s = net.createServer(); s.once('error', () => resolve(false)); s.listen(port, host, () => s.close(() => resolve(true))); }),
};

function terminalUi() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const question = (q) => new Promise((r) => rl.question(q, r));
  return {
    say: (t) => console.log(t),
    ask: async (q, { default: d = '', choices } = {}) => { for (;;) { const a = (await question(`${q}${d ? ` [${d}]` : ''}: `)).trim() || d; if (!choices || choices.includes(a)) return a; console.log(`Please answer one of: ${choices.join(', ')}`); } },
    confirm: async (q, d = false) => { const a = (await question(`${q} [${d ? 'Y/n' : 'y/N'}]: `)).trim().toLowerCase(); return a ? a.startsWith('y') : d; },
    secret: (q) => new Promise((resolve) => { const out = rl.output; const orig = rl._writeToOutput; process.stdout.write(q); rl._writeToOutput = () => {}; rl.question('', (a) => { rl._writeToOutput = orig; out.write('\n'); resolve(a); }); }),
    close: () => rl.close(),
  };
}

async function main(argv) {
  const a = parseArgs(argv);
  const command = a._[0];
  if (!command || a.help || !['check', 'install', 'status', 'configure', 'update', 'rollback', 'backup', 'restore', 'unseal'].includes(command)) {
    console.log(fs.readFileSync(__filename, 'utf-8').split('\n').filter((l) => l.startsWith(' *')).map((l) => l.slice(3)).join('\n'));
    return command ? 0 : 2;
  }
  const keyFile = a['server-key'] || process.env.ORKEST_SERVER_KEY_FILE;
  const ui = terminalUi();
  try {
    if ((command === 'install' || command === 'update') && !keyFile) throw new Error('--server-key <file> is needed: the Truviq public key you were given with your access code. It proves the answer really came from Truviq.');
    const m = new Manager({ dir: path.resolve(a.dir || path.join(process.cwd(), 'orkest')), docker: realDocker, net: realNet, ui, serverUrl: (a.server || process.env.ORKEST_SERVER_URL || '').replace(/\/$/, ''), serverKeyPem: keyFile ? fs.readFileSync(keyFile, 'utf-8') : null, managerVersion: VERSION });
    if ((command === 'install' || command === 'update') && !m.serverUrl) throw new Error('--server <url> is needed (the address Truviq gave you).');
    const given = a.set;
    switch (command) {
      case 'check': { const r = await m.check(); m.printChecks(r); return r.ok ? 0 : 1; }
      case 'install': await m.install({ code: a.code, assumeYes: a.yes, givenSettings: given, firstUser: a['first-user'] }); break;
      case 'status': await m.status(); break;
      case 'configure': await m.configure({ givenSettings: given }); break;
      case 'update': await m.update({ code: a.code, assumeYes: a.yes }); break;
      case 'rollback': await m.rollback({ to: a.to, assumeYes: a.yes }); break;
      case 'backup': await m.backup({ to: a.to, includeSecrets: a.includeSecrets, assumeYes: a.yes }); break;
      case 'unseal': await m.unseal(); break;
      case 'restore': if (a.recover) { const r = await m.recoverRestore(); console.log(r.recovered ? `Recovered: the interrupted restore is now '${r.phase}'.` : 'No interrupted restore was found.'); break; } if (!a.from) throw new Error('--from <backup folder> is needed.'); await m.restore({ from: a.from, assumeYes: a.yes }); break;
      default: break;
    }
    return 0;
  } catch (e) {
    console.error(`\nError: ${e.message}`);
    return 1;
  } finally { ui.close(); }
}

if (require.main === module) main(process.argv.slice(2)).then((c) => { process.exitCode = c; });
module.exports = { parseArgs, main };
