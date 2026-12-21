#!/usr/bin/env node
'use strict';
/**
 * Standalone Orkest-AI CLI (`@truviq/orkest`).
 *
 * Wraps `Manager` with baked-in default License Server URL and public verification key so
 * business clients never clone the source repo or manage `.pem` files.
 */
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { Manager, DEFAULT_SERVER_URL, DEFAULT_PUBLIC_KEY_FILE } = require('../index.js');

const VERSION = '0.1.0';

function parseFlags(argv) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) flags[a.slice(2, eq)] = a.slice(eq + 1);
      else if (a === '--yes' || a === '-y') flags.yes = true;
      else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) flags[a.slice(2)] = argv[++i];
      else flags[a.slice(2)] = true;
    } else {
      rest.push(a);
    }
  }
  return { cmd: rest[0] || 'help', args: rest.slice(1), flags };
}

function realDocker(args, { input, env } = {}) {
  const isComposePullOrUp = args[0] === 'compose' && (args.includes('pull') || args.includes('up'));
  return new Promise((resolve) => {
    const child = spawn('docker', args, {
      env: { ...process.env, ...(env || {}) },
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => {
      stdout += c;
      if (isComposePullOrUp) process.stdout.write(c);
    });
    child.stderr.on('data', (c) => {
      stderr += c;
      if (isComposePullOrUp) process.stderr.write(c);
    });
    child.on('error', (e) => resolve({ code: 127, stdout, stderr: e.message }));
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.on('error', () => {});
    child.stdin.end(input || '');
  });
}

const realNet = {
  async postJson(url, body) {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { status: r.status, body: await r.json().catch(() => null) };
  },
  async getStatus(url) {
    const r = await fetch(url, { signal: AbortSignal.timeout(5000) });
    return r.status;
  },
  portFree: (port, host) =>
    new Promise((resolve) => {
      const s = net.createServer();
      s.once('error', () => resolve(false));
      s.listen(port, host, () => s.close(() => resolve(true)));
    }),
};

function terminalUi() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const question = (q) => new Promise((r) => rl.question(q, r));
  return {
    say: (t) => console.log(t),
    ask: async (q, { default: d = '', choices } = {}) => {
      for (;;) {
        const a = (await question(`${q}${d ? ` [${d}]` : ''}: `)).trim() || d;
        if (!choices || choices.includes(a)) return a;
        console.log(`Please answer one of: ${choices.join(', ')}`);
      }
    },
    confirm: async (q, d = false) => {
      const a = (await question(`${q} [${d ? 'Y/n' : 'y/N'}]: `)).trim().toLowerCase();
      return a ? a.startsWith('y') : d;
    },
    secret: (q) =>
      new Promise((resolve) => {
        const label = String(q || 'Secret value:').trim().replace(/:$/, '');
        // Print on its own flushed line so Windows PowerShell 5.1 ConPTY never hides the prompt before masking input.
        console.log(`\n${label} (input hidden while typing/pasting — press Enter when done):`);
        const orig = rl._writeToOutput;
        rl._writeToOutput = () => {};
        rl.question('', (a) => {
          rl._writeToOutput = orig;
          console.log('[received]');
          resolve(a);
        });
      }),
    close: () => rl.close(),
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
    '  orkest install [--dir <folder>] [--server <url>] [--server-key <pem>] [--yes]',
    '  orkest open    [--dir <folder>]',
    '  orkest start   [--dir <folder>]',
    '  orkest status  [--dir <folder>]',
    '  orkest unseal  [--dir <folder>]',
    '  orkest update  [--dir <folder>]',
    '  orkest backup  [--dir <folder>] [--to <folder>]',
    '  orkest restore [--dir <folder>] [--from <folder>]',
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
  const serverUrl = (flags.server || process.env.ORKEST_SERVER_URL || DEFAULT_SERVER_URL).replace(/\/$/, '');
  const serverKeyFile = flags['server-key'] || process.env.ORKEST_SERVER_KEY_FILE || DEFAULT_PUBLIC_KEY_FILE;
  const serverKeyPem = fs.existsSync(serverKeyFile) ? fs.readFileSync(serverKeyFile, 'utf8') : null;
  const ui = terminalUi();

  try {
    const manager = new Manager({
      dir: installDir,
      docker: realDocker,
      net: realNet,
      ui,
      serverUrl,
      serverKeyPem,
      managerVersion: VERSION,
    });

    if (cmd === 'check') {
      const r = await manager.check();
      manager.printChecks(r);
      if (!r.ok) process.exitCode = 1;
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
      if (!serverKeyPem) {
        throw new Error(`Verification public key not found: ${serverKeyFile}`);
      }
      await manager.install({
        code: typeof flags.code === 'string' ? flags.code.trim() : undefined,
        assumeYes: !!flags.yes,
        firstUser: typeof flags['first-user'] === 'string' ? flags['first-user'] : undefined,
      });
      showOpenLink(installDir, ui);
      return;
    }

    if (cmd === 'status') {
      await manager.status();
      return;
    }

    if (cmd === 'unseal') {
      await manager.unseal();
      return;
    }

    if (cmd === 'update') {
      await manager.update({
        code: typeof flags.code === 'string' ? flags.code.trim() : undefined,
        assumeYes: !!flags.yes,
      });
      return;
    }

    if (cmd === 'backup') {
      await manager.backup({
        to: flags.to,
        includeSecrets: !!flags['include-secrets'],
        assumeYes: !!flags.yes,
      });
      return;
    }

    if (cmd === 'restore') {
      if (!flags.from) throw new Error('--from <backup folder> is needed.');
      await manager.restore({ from: flags.from, assumeYes: !!flags.yes });
      return;
    }

    printHelp();
    process.exitCode = 1;
  } finally {
    ui.close();
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`\nError: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}

module.exports = { parseFlags, fetchProofLink };
