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

const VERSION = require('../package.json').version;
/** Options that take no value, so the word after one is never swallowed. */
const SWITCHES = new Set(['yes', 'include-secrets', 'recover', 'help']);

function parseFlags(argv) {
  const flags = { set: {}, port: {} };
  const rest = [];
  const put = (name, value) => {
    if (name === 'set' || name === 'port') {
      const m = /^([A-Za-z0-9_-]+)=([\s\S]*)$/.exec(value === true ? '' : value);
      if (!m || (name === 'port' && !/^\d+$/.test(m[2]))) throw new Error(name === 'set' ? '--set must look like KEY=value' : '--port must look like studio=4101');
      flags[name][m[1]] = name === 'port' ? Number(m[2]) : m[2];
    } else flags[name] = value;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-y') flags.yes = true;
    else if (a === '-h') flags.help = true;
    else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) put(a.slice(2, eq), a.slice(eq + 1));
      else if (SWITCHES.has(a.slice(2))) flags[a.slice(2)] = true;
      else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) put(a.slice(2), argv[++i]);
      else put(a.slice(2), true);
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

/** Docker on the person's own terminal: only for a coding agent's sign-in, which this program does not read. */
function interactiveDocker(args) {
  return new Promise((resolve) => {
    const child = spawn('docker', args, { shell: false, stdio: 'inherit' });
    child.on('error', () => resolve({ code: 127 }));
    child.on('close', (code) => resolve({ code }));
  });
}

const realNet = {
  async postJson(url, body) {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(60000),
    });
    return { status: r.status, body: await r.json().catch(() => null) };
  },
  async getStatus(url) {
    const r = await fetch(url, { signal: AbortSignal.timeout(url.startsWith('http://127.0.0.1') ? 5000 : 20000) });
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
  // Without a keyboard (a script, or input that ended) every question takes its default instead of failing.
  let ended = false;
  let pending = null;
  rl.on('SIGINT', () => process.exit(130));
  rl.on('close', () => { ended = true; if (pending) pending(''); });
  const question = (q) => new Promise((r) => { if (ended) return r(''); pending = r; rl.question(q, (a) => { pending = null; r(a); }); });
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
        question('').then((a) => {
          rl._writeToOutput = orig;
          console.log('[received]');
          resolve(a);
        });
      }),
    pause: () => rl.pause(),
    resume: () => rl.resume(),
    close: () => rl.close(),
  };
}

function openBrowser(url) {
  // A missing program is reported by an event, not an exception: without the listener a server with no desktop would crash here.
  const start = (file, args) => spawn(file, args, { detached: true, stdio: 'ignore' }).on('error', () => {}).unref();
  try {
    if (process.platform === 'win32') start('rundll32', ['url.dll,FileProtocolHandler', url]);
    else if (process.platform === 'darwin') start('open', [url]);
    else start('xdg-open', [url]);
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

function showOpenLink(installDir, ui, port = 4100) {
  const link = fetchProofLink(installDir);
  if (link) {
    ui.say(`\nOpening Orkest-AI Studio:\n  ${link}\n`);
    openBrowser(link);
    return link;
  }
  ui.say('\nStudio is running at http://127.0.0.1:' + port);
  ui.say('Run `orkest open` anytime to generate a fresh one-time sign-in link.');
  return null;
}

function printHelp() {
  console.log([
    'Orkest-AI CLI (@truviq/orkest)',
    '',
    'Usage:',
    '  orkest check                        is this computer ready?',
    '  orkest install                      asks for your access code, downloads and starts Orkest-AI',
    '  orkest agents                       which coding agents are on, and who is signed in',
    '  orkest connect <agent>              sign in to a coding agent (claude, codex, opencode, cursor, kiro, devin, antigravity)',
    '  orkest disconnect <agent>           sign out of it',
    '  orkest open                         opens Studio in your browser',
    '  orkest start | stop                 start again after a restart (asks for two unseal keys), or stop',
    '  orkest status',
    '  orkest unseal                       opens the secret store with your unseal keys',
    '  orkest configure [--set KEY=value]  change your settings',
    '  orkest update                       install a newer version, or renew the license, with a new access code',
    '  orkest rollback [--to <release>]    go back to an earlier version',
    '  orkest backup  [--to <folder>] [--include-secrets]',
    '  orkest restore --from <folder> | --recover',
    '',
    'Options: --dir <folder> (default: Orkest-AI in your home folder), --yes, --port studio=4101 (install only)',
  ].join('\n'));
}

async function main() {
  const { cmd, args, flags } = parseFlags(process.argv.slice(2));
  if (cmd === 'help' || flags.help) {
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
      commandName: 'orkest',
      interactive: (dockerArgs) => {
        ui.pause();
        return interactiveDocker(dockerArgs).finally(() => ui.resume());
      },
    });
    const studioPort = () => (manager.readState()?.ports || {}).studio || 4100;

    if (cmd === 'check') {
      const r = await manager.check();
      manager.printChecks(r);
      if (!r.ok) process.exitCode = 1;
      return;
    }

    if (cmd === 'open') {
      if (!manager.readState()) throw new Error(`No installation found in ${installDir}. Run: orkest install`);
      const link = showOpenLink(installDir, ui, studioPort());
      if (!link) process.exitCode = 1;
      return;
    }

    if (cmd === 'start') {
      if ((await manager.start()).sealed) await manager.unseal();
      showOpenLink(installDir, ui, studioPort());
      return;
    }

    if (cmd === 'stop') return void (await manager.stop());
    if (cmd === 'agents') return void (await manager.agents());
    if (cmd === 'connect' || cmd === 'disconnect') {
      if (!args[0]) throw new Error(`Name the coding agent, for example: orkest ${cmd} claude`);
      if (cmd === 'disconnect') await manager.disconnect(args[0]);
      else if (!(await manager.connect(args[0], { assumeYes: !!flags.yes })).connected) process.exitCode = 1;
      return;
    }
    if (cmd === 'configure') return void (await manager.configure({ givenSettings: flags.set }));
    if (cmd === 'rollback') return void (await manager.rollback({ to: flags.to, assumeYes: !!flags.yes }));

    if (cmd === 'install') {
      ui.say('\nOrkest-AI Studio Installer');
      ui.say(`Install folder: ${installDir}\n`);
      if (!serverKeyPem) {
        throw new Error(`Verification public key not found: ${serverKeyFile}`);
      }
      const result = await manager.install({
        code: typeof flags.code === 'string' ? flags.code.trim() : undefined,
        assumeYes: !!flags.yes,
        givenSettings: flags.set,
        ports: flags.port,
        firstUser: typeof flags['first-user'] === 'string' ? flags['first-user'] : undefined,
      });
      if (!result.installed) return;
      await manager.agents();
      showOpenLink(installDir, ui, studioPort());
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
      if (flags.recover) {
        const r = await manager.recoverRestore();
        ui.say(r.recovered ? `Recovered: the interrupted restore is now '${r.phase}'.` : 'No interrupted restore was found.');
        return;
      }
      if (typeof flags.from !== 'string') throw new Error('--from <backup folder> is needed.');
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
