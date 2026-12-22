#!/usr/bin/env node
'use strict';
/**
 * orkest-manager: installs and runs an Orkest AI edition from Docker images.
 *
 *   orkest-manager check
 *   orkest-manager install   --server <url> --server-key <public key file> [--code <code>] [--dir <folder>] [--yes] [--first-user <name>] [--port studio=4101 ...] [--set KEY=VALUE ...]
 *   orkest-manager start | stop [--dir <folder>]
 *   orkest-manager agents    [--dir <folder>]                 lists the coding agents and who is signed in
 *   orkest-manager connect | disconnect <agent> [--dir <folder>]   signs in to (or out of) a coding agent, in that agent's own program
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
  const out = { _: [], set: {}, ports: {} };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--yes' || a === '-y') out.yes = true;
    else if (a === '--include-secrets') out.includeSecrets = true;
    else if (a === '--recover') out.recover = true;
    else if (a === '--set') { const [k, ...v] = String(argv[i += 1] || '').split('='); out.set[k] = v.join('='); }
    else if (a === '--port') { const m = /^([a-z0-9-]+)=(\d+)$/.exec(argv[i += 1] || ''); if (!m) throw new Error('--port must look like studio=4101'); out.ports[m[1]] = Number(m[2]); }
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

/** Runs docker on the person's own terminal: used only for a coding agent's sign-in, which Orkest does not read. */
function interactiveDocker(args) {
  return new Promise((resolve) => {
    const child = spawn('docker', args, { shell: false, stdio: 'inherit' });
    child.on('error', () => resolve({ code: 127 }));
    child.on('close', (code) => resolve({ code }));
  });
}

const realNet = {
  async postJson(url, body) { const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(60000) }); return { status: r.status, body: await r.json().catch(() => null) }; },
  async getStatus(url) { const r = await fetch(url, { signal: AbortSignal.timeout(url.startsWith('http://127.0.0.1') ? 5000 : 20000) }); return r.status; },
  portFree: (port, host) => new Promise((resolve) => { const s = net.createServer(); s.once('error', () => resolve(false)); s.listen(port, host, () => s.close(() => resolve(true))); }),
};

function terminalUi() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  // Without a keyboard (a script, or input that ended) every question takes its default instead of failing.
  let ended = false;
  let pending = null;
  rl.on('SIGINT', () => process.exit(130));
  rl.on('close', () => { ended = true; if (pending) pending(''); });
  const question = (q) => new Promise((r) => { if (ended) return r(''); pending = r; rl.question(q, (a) => { pending = null; r(a); }); });
  return {
    say: (t) => console.log(t),
    ask: async (q, { default: d = '', choices } = {}) => { for (;;) { const a = (await question(`${q}${d ? ` [${d}]` : ''}: `)).trim() || d; if (!choices || choices.includes(a)) return a; console.log(`Please answer one of: ${choices.join(', ')}`); } },
    confirm: async (q, d = false) => { const a = (await question(`${q} [${d ? 'Y/n' : 'y/N'}]: `)).trim().toLowerCase(); return a ? a.startsWith('y') : d; },
    secret: (q) => new Promise((resolve) => { const out = rl.output; const orig = rl._writeToOutput; process.stdout.write(q); rl._writeToOutput = () => {}; question('').then((a) => { rl._writeToOutput = orig; out.write('\n'); resolve(a); }); }),
    pause: () => rl.pause(),
    resume: () => rl.resume(),
    close: () => rl.close(),
  };
}

async function main(argv) {
  let a;
  try { a = parseArgs(argv); } catch (e) { console.error(`Error: ${e.message}`); return 2; }
  const command = a._[0];
  if (!command || a.help || !['check', 'install', 'status', 'configure', 'update', 'rollback', 'backup', 'restore', 'unseal', 'start', 'stop', 'agents', 'connect', 'disconnect'].includes(command)) {
    console.log(fs.readFileSync(__filename, 'utf-8').split('\n').filter((l) => l.startsWith(' *')).map((l) => l.slice(3)).join('\n'));
    return command ? 0 : 2;
  }
  const keyFile = a['server-key'] || process.env.ORKEST_SERVER_KEY_FILE;
  const ui = terminalUi();
  try {
    if ((command === 'install' || command === 'update') && !keyFile) throw new Error('--server-key <file> is needed: the Truviq public key you were given with your access code. It proves the answer really came from Truviq.');
    const m = new Manager({ dir: path.resolve(a.dir || path.join(process.cwd(), 'orkest')), docker: realDocker, interactive: (args) => { ui.pause(); return interactiveDocker(args).finally(() => ui.resume()); }, net: realNet, ui, serverUrl: (a.server || process.env.ORKEST_SERVER_URL || '').replace(/\/$/, ''), serverKeyPem: keyFile ? fs.readFileSync(keyFile, 'utf-8') : null, managerVersion: VERSION });
    if ((command === 'install' || command === 'update') && !m.serverUrl) throw new Error('--server <url> is needed (the address Truviq gave you).');
    const given = a.set;
    switch (command) {
      case 'check': { const r = await m.check(); m.printChecks(r); return r.ok ? 0 : 1; }
      case 'install': await m.install({ code: a.code, assumeYes: a.yes, givenSettings: given, firstUser: a['first-user'], ports: a.ports }); break;
      case 'start': if ((await m.start()).sealed) await m.unseal(); console.log('Started.'); break;
      case 'stop': await m.stop(); break;
      case 'agents': await m.agents(); break;
      case 'connect': case 'disconnect':
        if (!a._[1]) throw new Error(`Name the coding agent: orkest-manager ${command} <agent>`);
        if (command === 'disconnect') await m.disconnect(a._[1]);
        else if (!(await m.connect(a._[1], { assumeYes: a.yes })).connected) return 1;
        break;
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
