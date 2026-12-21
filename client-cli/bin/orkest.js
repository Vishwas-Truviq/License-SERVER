#!/usr/bin/env node
'use strict';
/**
 * Standalone Orkest-AI CLI (`@truviq/orkest`).
 *
 * Wraps `Manager` with baked-in default License Server URL and public verification key so
 * business clients never clone the source repo or manage `.pem` files:
 *
 *   orkest install   — preflight check, redeem access code, pull signed images, start Studio, open browser
 *   orkest open      — fetch a fresh one-time PersonProof link from running Studio and open the browser
 *   orkest start     — unseal OpenBao (if needed) and open Studio
 *   orkest status    — show installation and container health
 *   orkest unseal    — unseal OpenBao with your saved keys
 *   orkest update    — pull and apply a newer release
 *   orkest backup    — create a backup archive
 *   orkest restore   — restore from a backup archive
 */
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { Manager, DEFAULT_SERVER_URL, DEFAULT_PUBLIC_KEY_FILE } = require('../index.js');

function parseFlags(argv) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) flags[a.slice(2, eq)] = a.slice(eq + 1);
      else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) flags[a.slice(2)] = argv[++i];
      else flags[a.slice(2)] = true;
    } else {
      rest.push(a);
    }
  }
  return { cmd: rest[0] || 'help', args: rest.slice(1), flags };
}

function makeUi() {
  const ask = (prompt, secret = false) =>
    new Promise((resolve) => {
      if (!process.stdin.isTTY) {
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        rl.question(prompt, (ans) => { rl.close(); resolve(ans); });
        return;
      }
      if (!secret) {
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        rl.question(prompt, (ans) => { rl.close(); resolve(ans); });
        return;
      }
      process.stdout.write(prompt);
      let buf = '';
      process.stdin.setRawMode(true);
      process.stdin.resume();
      process.stdin.setEncoding('utf8');
      const onData = (ch) => {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.removeListener('data', onData);
          process.stdout.write('\n');
          resolve(buf);
        } else if (ch === '\u0003') {
          process.stdout.write('\n');
          process.exit(130);
        } else if (ch === '\u007f' || ch === '\b') {
          if (buf.length > 0) buf = buf.slice(0, -1);
        } else {
          buf += ch;
        }
      };
      process.stdin.on('data', onData);
    });

  return {
    say: (text) => console.log(text),
    ask: (prompt, def = '') => ask(def ? `${prompt} [${def}]: ` : `${prompt}: `).then((v) => v.trim() || def),
    secret: (prompt) => ask(prompt, true),
    confirm: async (prompt, def = true) => {
      const ans = (await ask(`${prompt} (${def ? 'Y/n' : 'y/N'}): `)).trim().toLowerCase();
      if (!ans) return def;
      return ans === 'y' || ans === 'yes';
    },
  };
}

function openBrowser(url) {
  try {
    if (process.platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    } else if (process.platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
    } else {
      spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    }
    return true;
  } catch {
    return false;
  }
}

function fetchProofLink(installDir) {
  const composeFile = path.join(installDir, 'compose.yaml');
  if (!fs.existsSync(composeFile)) return null;
  const r = spawnSync(
    'docker',
    [
      'compose',
      '-f',
      composeFile,
      'exec',
      '-T',
      'studio',
      'npx',
      'tsx',
      '--disable-sigusr1',
      'server/src/proof-link.ts',
    ],
    { cwd: installDir, encoding: 'utf8', timeout: 15000 },
  );
  if (r.status !== 0) return null;
  const link = String(r.stdout || '').trim();
  return link.includes('#open=') ? link : null;
}

function showOpenLink(installDir, ui) {
  const link = fetchProofLink(installDir);
  if (link) {
    ui.say(`\nOpening Orkest-AI Studio:\n  ${link}\n`);
    openBrowser(link);
    return link;
  }
  ui.say('\nStudio is running at http://127.0.0.1:4100');
  ui.say('Run `orkest open` anytime to generate a fresh one-time sign-in link.');
  return null;
}

function printHelp() {
  console.log([
    'Orkest-AI CLI (@truviq/orkest)',
    '',
    'Usage:',
    '  orkest install [--dir <folder>] [--server <url>] [--server-key <pem>]',
    '  orkest open    [--dir <folder>]',
    '  orkest start   [--dir <folder>]',
    '  orkest status  [--dir <folder>]',
    '  orkest unseal  [--dir <folder>]',
    '  orkest update  [--dir <folder>]',
    '  orkest backup  [--dir <folder>] [--out <file>]',
    '  orkest restore [--dir <folder>] [--in <file>]',
    '  orkest check',
  ].join('\n'));
}

async function main() {
  const { cmd, flags } = parseFlags(process.argv.slice(2));
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  const installDir = path.resolve(flags.dir || process.env.ORKEST_DIR || path.join(os.homedir(), 'Orkest-AI'));
  const serverUrl = flags.server || process.env.ORKEST_SERVER_URL || DEFAULT_SERVER_URL;
  const serverKeyFile = flags['server-key'] || process.env.ORKEST_SERVER_KEY || DEFAULT_PUBLIC_KEY_FILE;
  const ui = makeUi();

  const manager = new Manager({ dir: installDir, ui });

  if (cmd === 'check') {
    const checks = manager.check();
    let ok = true;
    for (const c of checks) {
      console.log(`  ${c.ok ? 'OK  ' : 'FAIL'}   ${c.name}: ${c.detail}`);
      if (!c.ok) ok = false;
    }
    if (!ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'open') {
    const link = showOpenLink(installDir, ui);
    if (!link) process.exitCode = 1;
    return;
  }

  if (cmd === 'start') {
    await manager.unseal();
    showOpenLink(installDir, ui);
    return;
  }

  if (cmd === 'install') {
    ui.say('\nOrkest-AI Studio Installer');
    ui.say(`Install folder: ${installDir}\n`);

    const checks = manager.check();
    const failed = checks.filter((c) => !c.ok);
    if (failed.length) {
      for (const c of failed) ui.say(`  FAIL   ${c.name}: ${c.detail}`);
      throw new Error('Preflight check failed. Please start Docker Desktop and try again.');
    }
    ui.say('  OK     Docker and system requirements ready.');

    if (!fs.existsSync(serverKeyFile)) {
      throw new Error(`Verification public key not found: ${serverKeyFile}`);
    }
    const serverKey = fs.readFileSync(serverKeyFile, 'utf8');
    const code = typeof flags.code === 'string'
      ? flags.code.trim()
      : (await ui.secret('Enter your Orkest-AI access code: ')).trim();
    if (!code) throw new Error('Access code is required.');

    await manager.install({
      server: serverUrl,
      serverKey,
      code,
      confirm: async (summary) => {
        ui.say(`\nVerified release: ${summary}`);
        return true;
      },
    });
    showOpenLink(installDir, ui);
    return;
  }

  if (cmd === 'status') {
    const res = await manager.status();
    console.log(typeof res === 'string' ? res : JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'unseal') {
    await manager.unseal();
    return;
  }

  if (cmd === 'update') {
    await manager.update({ server: serverUrl, serverKey: fs.readFileSync(serverKeyFile, 'utf8') });
    return;
  }

  if (cmd === 'backup') {
    await manager.backup({ out: flags.out });
    return;
  }

  if (cmd === 'restore') {
    await manager.restore({ file: flags.in });
    return;
  }

  printHelp();
  process.exitCode = 1;
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`\nError: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}

module.exports = { parseFlags, fetchProofLink };
