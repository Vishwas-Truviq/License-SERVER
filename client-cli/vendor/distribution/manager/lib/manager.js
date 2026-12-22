'use strict';
/**
 * The distribution manager's commands: check, install, status, configure, update, rollback, backup, restore, unseal.
 * Everything that touches the world is passed in (docker, network, the person at the keyboard, the clock), so the same code runs for real and in tests.
 *
 * Promises this code keeps (each has a test):
 *  - the only things sent to the access server are the access code, the manager version, a random machine id and the license renewal token; settings and secrets stay here;
 *  - the manifest is used only after its signature checks against the Truviq public key the client was given;
 *  - nothing is deployed until the person has seen the plan and said yes;
 *  - secrets are written only to `.env` (mode 600) and never printed; the registry password reaches docker through stdin, never the command line;
 *  - the registry login lives in a folder of this install and is removed after the images are pulled;
 *  - an edition with a bundle (sign-in and secret store inside the install) is set up by lib/bundle.js: its unseal keys are shown once and never saved.
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { profileOf } = require('../../../licensing/contract/release-profile.js');
const { verifyEnvelope } = require('../../../licensing/contract/manifest.js');
const { buildCompose, composeProject, envKeys, envText, parseEnv, imageRef } = require('./compose.js');
const { Bundle } = require('./bundle.js');

const STATE_DIR = '.orkest';
/** Journal phases after which nothing is left to recover. */
const RESTORE_DONE = new Set(['complete', 'rolled-back']);
/** A restore that failed before the cutover is settled once its own failure handler has finished (it records `cleaned`). */
const restoreSettled = (j) => RESTORE_DONE.has(j.phase) || ((j.phase === 'stop-failed' || j.phase === 'staging-failed') && j.cleaned === true);
/** How long an unreadable or half-written lock file is respected before it counts as a crashed writer's. */
const LOCK_GRACE_MS = 30000;
const VOLUME_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

function protectWindowsPath(target, directory) {
  // Use SIDs so localized Windows account names do not change the ACL.
  const script = [
    "$ErrorActionPreference = 'Stop'",
    '$target = $env:ORKEST_ACL_TARGET',
    '$item = Get-Item -LiteralPath $target',
    '$acl = $item.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)',
    '$acl.SetAccessRuleProtection($true, $false)',
    'foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRuleSpecific($rule) }',
    "$sids = @([System.Security.Principal.WindowsIdentity]::GetCurrent().User, [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'), [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))",
    directory ? "$inherit = 'ContainerInherit,ObjectInherit'" : "$inherit = 'None'",
    "foreach ($sid in $sids) { $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inherit, 'None', 'Allow')) }",
    '$item.SetAccessControl($acl)',
  ].join('; ');
  execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: { ...process.env, ORKEST_ACL_TARGET: target }, windowsHide: true, stdio: 'pipe',
  });
}

/** sha256 of a file read in pieces: a backup can be many gigabytes. */
function hashFile(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('error', reject).on('data', (d) => h.update(d)).on('end', () => resolve(h.digest('hex')));
  });
}

const PORT_NAMES = ['studio', 'keycloak'];
/** The manifest with the person's own port numbers (chosen at install). Studio and the sign-in are addressed by port inside the install too, so every place that names one changes together. */
function withPorts(manifest, ports) {
  if (!ports || !Object.keys(ports).length) return manifest;
  const m = JSON.parse(JSON.stringify(manifest));
  const b = m.bundle;
  for (const [id, port] of Object.entries(ports)) {
    if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 4110) throw new Error(`Port ${port} for ${id} cannot be used. Choose a number from 1024 to 65535 (not 4110).`);
    if (b && PORT_NAMES.includes(id)) {
      const old = id === 'studio' ? b.studioPort : b.keycloakPort;
      b[id === 'studio' ? 'studioPort' : 'keycloakPort'] = port;
      for (const s of m.services) {
        for (const p of s.ports || []) if (p.host === old) { p.host = port; p.container = port; }
        if (s.healthcheck && s.healthcheck.port === old) s.healthcheck.port = port;
        if (s.healthcheck && s.healthcheck.hostPort === old) s.healthcheck.hostPort = port;
        for (const [k, v] of Object.entries(s.env || {})) s.env[k] = v === String(old) ? String(port) : v.replaceAll(`http://127.0.0.1:${old}`, `http://127.0.0.1:${port}`);
      }
    } else {
      const s = m.services.find((x) => x.id === id);
      if (!s || !(s.ports || []).length) throw new Error(`There is no port to change for '${id}'.`);
      s.ports[0].host = port;
    }
  }
  return m;
}

function protectRunnerToken(stateDir) {
  const state = fs.lstatSync(stateDir);
  if (!state.isDirectory() || state.isSymbolicLink()) throw new Error('Invalid installation state directory');
  if (process.platform === 'win32') protectWindowsPath(stateDir, true);
  else fs.chmodSync(stateDir, 0o700);
  for (const name of ['runner-token', 'checks-token']) protectToken(path.join(stateDir, name));
}
function protectToken(tokenPath) {
  if (!fs.existsSync(tokenPath)) {
    fs.writeFileSync(tokenPath, crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o400, flag: 'wx' });
  }
  const tokenStat = fs.lstatSync(tokenPath);
  if (!tokenStat.isFile() || tokenStat.isSymbolicLink()) throw new Error('Invalid runner token file');
  if (process.platform === 'win32') protectWindowsPath(tokenPath, false);
  else fs.chmodSync(tokenPath, 0o444);
}


class Manager {
  /** deps: { dir, docker(args, {input, env}) -> {code, stdout, stderr}, net: { postJson(url, body), getStatus(url), portFree(port, host) }, ui: { say, ask, secret, confirm },
   *          serverUrl, serverKeyPem, now, sleep, managerVersion, minFreeGb } */
  constructor(deps) {
    Object.assign(this, { now: () => Date.now(), sleep: (ms) => new Promise((r) => setTimeout(r, ms)), managerVersion: '0.1.0', minFreeGb: 15, commandName: 'orkest-manager' }, deps);
    this.stateDir = path.join(this.dir, STATE_DIR);
    this.bundle = new Bundle(this);
  }

  // ---------------------------------------------------------------------------------------------------------------- files
  /** A command the person can copy, for this install and this program. */
  cmd(what) { return `${this.commandName} ${what} --dir "${this.dir}"`; }
  /** The manifest of a release as it runs here (with this install's own ports). */
  readManifest(st, n = st.release) { return withPorts(JSON.parse(fs.readFileSync(path.join(this.releaseDir(n), 'manifest.json'), 'utf-8')).manifest, st.ports); }
  file(...p) { return path.join(this.dir, ...p); }
  readState() { try { return JSON.parse(fs.readFileSync(path.join(this.stateDir, 'state.json'), 'utf-8')); } catch { return null; } }
  writeState(s) { fs.mkdirSync(this.stateDir, { recursive: true }); this.atomicWrite(path.join(this.stateDir, 'state.json'), `${JSON.stringify(s, null, 2)}\n`); }
  readEnv() { try { return parseEnv(fs.readFileSync(this.file('.env'), 'utf-8')); } catch { return {}; } }
  writeEnv(values) { fs.writeFileSync(this.file('.env'), envText(values), { mode: 0o600 }); try { fs.chmodSync(this.file('.env'), 0o600); } catch { /* not supported on this system */ } }
  releaseDir(n) { return path.join(this.stateDir, 'releases', String(n)); }
  installationMachineId() {
    fs.mkdirSync(this.stateDir, { recursive: true });
    const file = path.join(this.stateDir, 'machine-id');
    const candidate = crypto.randomBytes(16).toString('hex');
    try {
      fs.writeFileSync(file, candidate + '\n', { flag: 'wx', mode: 0o600 });
      return candidate;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (!/^[0-9a-f]{32}$/.test(existing)) throw new Error('The installation identity is invalid. Contact support before retrying.');
    return existing;
  }
  reserveRelease() {
    const parent = path.join(this.stateDir, 'releases');
    fs.mkdirSync(parent, { recursive: true });
    for (;;) {
      const highest = Math.max(0, ...fs.readdirSync(parent).filter((name) => /^[1-9]\d*$/.test(name)).map(Number));
      const next = highest + 1;
      if (!Number.isSafeInteger(next)) throw new Error('Release number is out of range.');
      try {
        fs.mkdirSync(this.releaseDir(next));
        return next;
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
      }
    }
  }
  dockerEnv() { return { DOCKER_CONFIG: path.join(this.stateDir, 'docker') }; }
  /**
   * The registry login lives in a private DOCKER_CONFIG folder. That folder hides the Compose plugin on Docker Desktop ("unknown command: docker compose"),
   * so it is pointed at the plugin folders Docker itself reports (asked once, with Docker's normal configuration).
   */
  async ensureDockerConfig() {
    if (this.dockerConfigReady) return;
    this.dockerConfigReady = true;
    try {
      const info = await this.docker(['info', '--format', '{{json .ClientInfo.Plugins}}']);
      const plugins = info.code === 0 ? JSON.parse(info.stdout) : [];
      const dirs = [...new Set((Array.isArray(plugins) ? plugins : []).filter((pl) => pl && pl.Name === 'compose' && typeof pl.Path === 'string').map((pl) => path.dirname(pl.Path)))];
      if (!dirs.length) return;
      const cfgDir = path.join(this.stateDir, 'docker');
      fs.mkdirSync(cfgDir, { recursive: true });
      const file = path.join(cfgDir, 'config.json');
      let cfg = {};
      try { cfg = JSON.parse(fs.readFileSync(file, 'utf-8')); } catch { /* none yet */ }
      cfg.cliPluginsExtraDirs = [...new Set([...(cfg.cliPluginsExtraDirs || []), ...dirs])];
      fs.writeFileSync(file, `${JSON.stringify(cfg, null, 2)}\n`, { mode: 0o600 });
    } catch { /* Docker's answer was not usable: leave the config as it is */ }
  }
  async compose(args, opts = {}) { await this.ensureDockerConfig(); return this.docker(['compose', '--project-directory', this.dir, '-f', this.file('compose.yaml'), '--env-file', this.file('.env'), ...args], { env: this.dockerEnv(), ...opts }); }

  // ---------------------------------------------------------------------------------------------------------------- check
  /** Looks at this computer. Returns { ok, checks: [{ name, ok, detail, fix }] }; a failed check says what to do. */
  async check({ manifest } = {}) {
    const checks = [];
    const add = (name, ok, detail, fix = '') => checks.push({ name, ok, detail, fix });
    const arch = this.arch || process.arch;
    add('Operating system', arch === 'x64', `${process.platform} ${arch}`, 'Orkest-AI runs on computers with an Intel or AMD processor (64-bit). Use such a computer.');
    const cli = await this.docker(['--version']).catch(() => ({ code: 1, stdout: '' })); // works even when the engine is stopped
    add('Docker command', cli.code === 0, cli.code === 0 ? cli.stdout.trim().replace(/^Docker version /, 'version ') : 'not found', 'Install Docker Engine or Docker Desktop, then run this again.');
    const daemon = cli.code === 0 ? await this.docker(['info', '--format', '{{.ServerVersion}}']).catch(() => ({ code: 1, stdout: '' })) : { code: 1, stdout: '' };
    add('Docker is running', daemon.code === 0, daemon.code === 0 ? `engine ${daemon.stdout.trim()}` : 'the engine does not answer', 'Start Docker (Docker Desktop on Windows and Mac), wait until it says it is running, then run this again.');
    const comp = cli.code === 0 ? await this.docker(['compose', 'version', '--short']).catch(() => ({ code: 1, stdout: '' })) : { code: 1, stdout: '' };
    add('Docker Compose v2', comp.code === 0, comp.code === 0 ? `version ${comp.stdout.trim()}` : 'not found', 'Install the Docker Compose plugin (it comes with Docker Desktop).');
    let freeGb = null;
    try { fs.mkdirSync(this.dir, { recursive: true }); const st = fs.statfsSync(this.dir); freeGb = Math.floor((st.bavail * st.bsize) / 1073741824); } catch { /* unknown */ }
    add('Free disk space', freeGb === null || freeGb >= this.minFreeGb, freeGb === null ? 'could not be measured' : `${freeGb} GB free (need ${this.minFreeGb})`, 'Free some disk space or choose another folder with --dir.');
    if (this.serverUrl) { const st = await this.net.getStatus(`${this.serverUrl}/healthz`).catch(() => 0); add('Truviq access server', st === 200, st === 200 ? 'reachable' : 'not reachable', 'Check your network, proxy and the --server address.'); }
    if (manifest) {
      for (const s of manifest.services) for (const p of s.ports || []) {
        const free = await this.net.portFree(p.host, p.bind);
        add(`Port ${p.host} (${s.id})`, free, free ? 'free' : 'already in use', `Stop whatever uses port ${p.host}, or choose another one: install --port ${this.portName(manifest, s, p)}=<other port>`);
      }
    }
    return { ok: checks.every((c) => c.ok), checks };
  }
  portName(manifest, s, p) { return manifest.bundle && p.host === manifest.bundle.keycloakPort ? 'keycloak' : s.id; }
  printChecks(result) { for (const c of result.checks) this.ui.say(`  ${c.ok ? 'OK    ' : 'FAILED'} ${c.name}: ${c.detail}${c.ok ? '' : `\n         -> ${c.fix}`}`); }

  // ---------------------------------------------------------------------------------------------------------------- redeem
  /** Exchanges the access code for a verified manifest and pull access. Sends nothing but the code, the manager version and a machine id. */
  async redeem(code, machineId) {
    const res = await this.net.postJson(`${this.serverUrl}/v1/redeem`, { code, managerVersion: this.managerVersion, machine: machineId, renewal: true });
    if (res.status === 429) throw new Error('The access server asked you to slow down. Wait a minute and try again.');
    if (res.status === 403) throw new Error('This access code is not valid (wrong, expired, revoked or used up). Ask Truviq for a new one.');
    if (res.status === 410 && res.body && res.body.error) throw new Error(res.body.error);
    if (res.status !== 200) throw new Error(`The access server answered ${res.status}: ${(res.body && res.body.error) || 'no reason given'}`);
    const manifest = verifyEnvelope(res.body.envelope, this.serverKeyPem, this.now());
    return { manifest, envelope: res.body.envelope, registry: res.body.registry, renewal: res.body.renewal && typeof res.body.renewal.token === 'string' ? res.body.renewal : null };
  }
  async getCode(given) {
    const code = given || process.env.ORKEST_ACCESS_CODE || (await this.ui.secret('Access code: '));
    if (!code) throw new Error('An access code is needed.');
    return code.trim();
  }

  // ---------------------------------------------------------------------------------------------------------------- plan
  describePlan(manifest, choices, settingsToAsk) {
    const L = [`Edition:  ${manifest.edition}  (version ${manifest.version})`, `Folder:   ${this.dir}`, 'Services that will run:'];
    for (const s of manifest.services) {
      const mode = s.kind === 'dependency' ? (choices[s.id] === 'existing' ? 'connect to YOUR existing one (nothing installed)' : 'install a new one') : 'install';
      L.push(`  - ${s.id}: ${imageRef(manifest, s).replace(/@sha256:(.{12}).*/, '@sha256:$1…')}  [${mode}]`);
      for (const p of s.ports || []) if (!(s.kind === 'dependency' && choices[s.id] === 'existing')) L.push(`      port ${p.bind}:${p.host} -> ${p.container}`);
    }
    if (this.bundle.hasVault(manifest)) L.push('Sign-in (Keycloak) and the secret store (OpenBao) are installed for you. They run only inside this install; nothing is shared with Truviq or anyone else.');
    else if (manifest.bundle) L.push('Sign-in (Keycloak) is installed for you and runs only inside this install. Secrets are kept in your own cloud account; nothing is shared with Truviq or anyone else.');
    L.push('Settings you will be asked for (they stay on this computer, in .env):'); for (const k of settingsToAsk) L.push(`  - ${k.label || k.key}${k.secret ? '  (secret)' : ''}`);
    if (manifest.bundle) L.push('  - the name of the first administrator (a password for it is made for you and shown once)');
    L.push('Images are downloaded from the Truviq registry with short-lived access, then the login is removed.');
    return L.join('\n');
  }

  async askChoices(manifest, preset = {}) {
    const choices = {};
    for (const s of manifest.services.filter((x) => x.kind === 'dependency')) {
      if (preset[s.id]) { choices[s.id] = preset[s.id]; continue; }
      if (!s.connectExisting) { choices[s.id] = 'new'; continue; }
      const a = await this.ui.ask(`${s.id}: install a new one here, or connect to one you already run? [new/existing]`, { default: 'new', choices: ['new', 'existing'] });
      choices[s.id] = a;
    }
    return choices;
  }

  /** Asks for every setting the product needs (and only those). Secrets are read without echo; an existing value is kept when the answer is empty. */
  async askSettings(manifest, choices, current = {}, given = {}, { onlyNew = false } = {}) {
    const values = { ...current };
    for (const s of manifest.services) if (s.connect) values[s.connect.env] = choices[s.id] === 'existing' ? (given[s.connect.env] || current[s.connect.env] || '') : s.connect.internalValue;
    for (const s of manifest.services) {
      if (s.connect && choices[s.id] === 'existing' && !given[s.connect.env]) {
        const v = await this.ui.ask(`${s.connect.label}${s.connect.example ? ` (for example ${s.connect.example})` : ''}`, { default: current[s.connect.env] || '' });
        if (!v) throw new Error(`${s.connect.env} is needed to connect to your existing ${s.id}.`);
        values[s.connect.env] = v;
      }
    }
    for (const st of manifest.settings) {
      if (st.derived === 'agent-hosts') { values[st.key] = this.agentHosts(manifest, values.ORKEST_AGENTS); continue; }
      if (given[st.key] !== undefined) { values[st.key] = st.key === 'ORKEST_AGENTS' ? this.agentIds(manifest, given[st.key]).join(',') : st.file ? this.fileSetting(st, given[st.key]) : given[st.key]; continue; }
      const have = current[st.key];
      if (onlyNew && have !== undefined) continue;
      if (st.forAgent && !this.agentIds(manifest, values.ORKEST_AGENTS).includes(st.forAgent)) { values[st.key] = have || ''; continue; }
      const answer = st.file ? this.fileSetting(st, await this.ui.ask(`${st.label}${have ? ' (leave empty to keep the current one)' : ''}`, { default: '' })) : st.secret ? await this.ui.secret(`${st.label}${have ? ' (leave empty to keep the current one)' : ''}: `) : await this.ui.ask(st.label + (st.help ? `\n  ${st.help}` : ''), { default: have || st.default || '' });
      const v = answer || have || '';
      if (!v && st.required) throw new Error(`${st.label} is required.`);
      values[st.key] = st.key === 'ORKEST_AGENTS' ? this.agentIds(manifest, v).join(',') : v;
    }
    return values;
  }
  /** A secret that comes as a file (a cloud key): the person types where the file is, and its content is kept as one line. */
  fileSetting(st, given) {
    const file = String(given || '').trim().replace(/^"(.*)"$/, '$1');
    if (!file) return '';
    let data;
    try { data = fs.readFileSync(path.resolve(file)); } catch { throw new Error(`${st.label}: the file '${file}' could not be read.`); }
    if (data.length > 16384) throw new Error(`${st.label}: the file '${file}' is too large to be a key file.`);
    return data.toString('base64');
  }
  settingsToAsk(manifest, choices) {
    const out = manifest.services.filter((s) => s.connect && choices[s.id] === 'existing').map((s) => ({ key: s.connect.env, label: s.connect.label, secret: false }));
    return [...out, ...manifest.settings.filter((s) => !s.derived)];
  }
  /** The chosen agents, each one known to this release. */
  agentIds(manifest, text) {
    const ids = [...new Set(String(text || '').toLowerCase().split(/[\s,]+/).filter(Boolean))];
    const known = manifest.agents || {};
    const wrong = ids.filter((id) => !Object.hasOwn(known, id));
    if (wrong.length) throw new Error(`Unknown coding agent: ${wrong.join(', ')}. Choose from: ${Object.keys(known).join(', ')}.`);
    return ids;
  }
  agentHosts(manifest, text) { return [...new Set(this.agentIds(manifest, text).flatMap((id) => manifest.agents[id].hosts))].join(','); }

  // ---------------------------------------------------------------------------------------------------------------- docker steps
  async login(registry) {
    await this.ensureDockerConfig();
    fs.mkdirSync(path.join(this.stateDir, 'docker'), { recursive: true });
    const r = await this.docker(['login', registry.host, '--username', registry.username, '--password-stdin'], { env: this.dockerEnv(), input: registry.password });
    if (r.code !== 0) throw new Error(`Could not sign in to the registry: ${r.stderr.trim().split('\n').pop() || 'no reason given'}`);
  }
  async logout(registry) { await this.docker(['logout', registry.host], { env: this.dockerEnv() }).catch(() => {}); }

  /** Volume names (physical, as Docker knows them). The installation state's map wins; a volume never remapped keeps its original `<project>_<name>`. */
  activeVolumeMap(st, manifest, choices) {
    const map = st && st.activeVolumeMap;
    if (map === undefined || map === null) return {};
    if (typeof map !== 'object' || Array.isArray(map)) throw new Error('The installation state has an invalid volume mapping. Nothing was changed; keep the .orkest folder and contact support.');
    const known = new Set(this.volumesOf(manifest, choices).keys());
    const out = {};
    for (const [vol, name] of Object.entries(map)) {
      if (typeof name !== 'string' || !VOLUME_NAME.test(name)) throw new Error(`The installation state has an invalid volume mapping for '${vol}'. Nothing was changed; keep the .orkest folder and contact support.`);
      if (known.has(vol)) out[vol] = name; // a volume this release no longer defines is ignored, not mounted
    }
    return out;
  }
  physicalVolume(project, vol, map) { return map && map[vol] ? map[vol] : `${project}_${vol}`; }
  /** Refuses to continue when a volume that is about to be read or mounted does not exist: Docker would silently make an empty one. */
  async assertVolumesExist(project, vols, map) {
    const names = vols.map((vol) => this.physicalVolume(project, vol, map));
    const found = await Promise.all(names.map((name) => this.docker(['volume', 'inspect', name])));
    for (const [i, vol] of vols.entries()) {
      const name = names[i];
      if (found[i].code !== 0) throw new Error(`The data volume '${name}' (for ${vol}) does not exist. Refusing to continue so no data is read from or written to the wrong volume. Nothing was changed.`);
    }
  }
  /** Compares what each running container really mounts with what the installation state says it should. */
  async verifyMounts(manifest, choices, map) {
    const project = composeProject(manifest);
    const problems = [];
    for (const s of manifest.services) {
      if ((s.kind === 'dependency' && choices[s.id] === 'existing') || !(s.volumes || []).length) continue;
      const ps = await this.compose(['ps', '-q', s.id]).catch(() => ({ code: 1, stdout: '' }));
      const id = (ps.stdout || '').trim().split(/\s+/)[0];
      if (ps.code !== 0 || !id) continue; // not running: nothing is mounted to compare (the health check covers a service that should run)
      const inspected = await this.docker(['inspect', '--format', '{{json .Mounts}}', id]).catch(() => ({ code: 1, stdout: '' }));
      let mounts = [];
      try { mounts = JSON.parse(inspected.stdout || '[]') || []; } catch { problems.push(`${s.id}: its mounts could not be read`); continue; }
      for (const v of s.volumes) {
        const expected = this.physicalVolume(project, v.name, map);
        const got = mounts.find((m) => m.Destination === v.target);
        if (!got || got.Name !== expected) problems.push(`${s.id}: ${v.name} is mounted from '${got ? got.Name : 'nothing'}' but should be '${expected}'`);
      }
    }
    return { ok: problems.length === 0, detail: problems.join('; ') };
  }

  /** A container that stops or keeps restarting has no address to ask, so it is looked at twice: it must be running both times without having started again. */
  async unsteadyServices(manifest, choices, { tries = 1, delayMs = 0 } = {}) {
    const look = async (s) => {
      const ps = await this.compose(['ps', '-a', '-q', s.id]).catch(() => ({ code: 1, stdout: '' }));
      const id = (ps.stdout || '').trim().split(/\s+/)[0];
      if (ps.code !== 0 || !id) return null; // no container: the checks above cover a service that must answer
      const r = await this.docker(['inspect', '--format', '{{.State.Status}} {{.State.StartedAt}}', id]).catch(() => ({ code: 1, stdout: '' }));
      const m = /^(created|running|paused|restarting|removing|exited|dead) (\S+)$/.exec((r.stdout || '').trim());
      return r.code === 0 && m ? { state: m[1], started: m[2] } : null;
    };
    let watch = manifest.services.filter((s) => !(s.profiles || []).includes('init') && !(s.kind === 'dependency' && choices[s.id] === 'existing'));
    let bad = [];
    for (let i = 0; i < Math.min(tries, 10); i += 1) {
      const first = await Promise.all(watch.map(look));
      if (delayMs && first.some(Boolean)) await this.sleep(delayMs);
      const second = await Promise.all(watch.map(look));
      bad = watch.map((s, n) => ({ s, a: first[n], b: second[n] })).filter(({ a, b }) => a && b && (a.state !== 'running' || b.state !== 'running' || a.started !== b.started));
      if (!bad.length) return [];
      watch = bad.map(({ s }) => s);
    }
    return bad.map(({ s, b }) => ({ id: s.id, why: b.state === 'running' ? 'keeps restarting' : b.state }));
  }
  async waitHealthy(manifest, choices, { tries = 60, delayMs = 2000, volumeMap } = {}) {
    const results = [];
    for (const s of manifest.services) {
      if (!s.healthcheck || (s.kind === 'dependency' && choices[s.id] === 'existing')) continue;
      const port = s.healthcheck.hostPort !== undefined ? { host: s.healthcheck.hostPort } : (s.ports || []).find((p) => p.container === s.healthcheck.port) || (s.ports || [])[0];
      if (!port) continue;
      const url = `http://127.0.0.1:${port.host}${s.healthcheck.path}`;
      let ok = false;
      for (let i = 0; i < tries && !ok; i += 1) { ok = (await this.net.getStatus(url).catch(() => 0)) === 200; if (!ok) await this.sleep(delayMs); }
      results.push({ service: s.id, url, ok });
    }
    const studio = manifest.services.find((s) => s.id === 'studio');
    if (studio?.env?.ORKEST_AGENT_RUNNER_ADDRESS) {
      let ok = false;
      for (let i = 0; i < tries && !ok; i++) {
        const probe = await this.compose(['exec', '-T', 'studio', 'node', '/app/agent-runner/readiness.js']).catch(() => ({ code: 1 }));
        ok = probe.code === 0;
        if (!ok) await this.sleep(delayMs);
      }
      results.push({ service: 'agent', url: 'private runner', ok });
    }
    const unsteady = await this.unsteadyServices(manifest, choices, { tries, delayMs });
    if (unsteady.length) results.push(...unsteady.map((u) => ({ service: u.id, url: 'container', ok: false, detail: u.why })));
    if (volumeMap !== undefined) {
      const mounted = await this.verifyMounts(manifest, choices, volumeMap);
      results.push({ service: 'volumes', url: 'mounted data volumes', ok: mounted.ok, detail: mounted.detail });
    }
    return results;
  }

  /** `opts.first`: the first install of a bundled edition (sets the secret store up). `opts.firstUser`: the first administrator's name (bundled editions). */
  async deploy(manifest, envelope, choices, values, registry, release, opts = {}) {
    const volumeMap = opts.volumeMap || {};
    const composeText = buildCompose(manifest, choices, release, volumeMap);
    // The release directory was reserved exclusively before deployment.
    if (manifest.services.some((s) => (s.binds || []).some((b) => b.path === 'runner-token'))) {
      protectRunnerToken(this.stateDir);
    }
    if (manifest.runtimeLicense) {
      // Studio runs as a non-root container user. The signed entitlement contains no secret key.
      this.writeLicense(release, manifest.runtimeLicense, opts.renewal || null);
    }
    fs.writeFileSync(path.join(this.releaseDir(release), 'manifest.json'), `${JSON.stringify(envelope, null, 2)}\n`);
    fs.writeFileSync(path.join(this.releaseDir(release), 'compose.yaml'), composeText);
    fs.writeFileSync(path.join(this.releaseDir(release), 'choices.json'), `${JSON.stringify(choices)}\n`);
    let all = values;
    if (manifest.bundle) { all = this.bundle.ensureSecrets(manifest, values); this.bundle.render(manifest, opts.firstUser); }
    this.writeEnv(all);
    fs.writeFileSync(this.file('compose.yaml'), composeText);
    await this.login(registry);
    let pull;
    // `--profile init` so the images of the one-shot jobs are downloaded too (they are not started by `up`).
    try { pull = await this.compose(['--profile', 'init', 'pull']); } finally { await this.logout(registry); }
    if (pull.code !== 0) throw new Error(`Downloading the images failed: ${pull.stderr.trim().split('\n').pop()}`);
    if (this.bundle.hasVault(manifest)) {
      await this.bundle.ensureTls();
      if (opts.first) await this.bundle.setUpVault(manifest);
    }
    const up = await this.compose(['up', '-d', '--remove-orphans']);
    if (up.code !== 0) throw new Error(`Starting the services failed: ${up.stderr.trim().split('\n').pop()}`);
    return this.waitHealthy(manifest, choices, { volumeMap });
  }

  /** After a start or an update: says when the secret store is sealed (it is after every restart), because Studio cannot use its secrets until it is opened. */
  async reportVault(manifest) {
    if (!this.bundle.hasVault(manifest)) return null;
    const s = await this.bundle.vaultState().catch(() => null);
    if (s && s.sealed) this.ui.say(`The secret store (OpenBao) is sealed, so Studio cannot read its secrets yet. Open it with: ${this.cmd('unseal')}`);
    return s;
  }

  // ---------------------------------------------------------------------------------------------------------------- install
  async install({ code, assumeYes = false, presetChoices = {}, givenSettings = {}, firstUser, ports = {} } = {}) {
    if (this.readState()) throw new Error(`There is already an installation in ${this.dir}. Use "update" or "configure", or pick another folder with --dir.`);
    const pre = await this.check();
    this.printChecks(pre);
    if (!pre.ok) throw new Error('This computer is not ready yet (see the failed checks above). Nothing was changed.');
    const machineId = this.installationMachineId();
    const redeemed = await this.redeem(await this.getCode(code), machineId);
    const { envelope, registry, renewal } = redeemed;
    const usedPorts = await this.choosePorts(redeemed.manifest, ports);
    const manifest = withPorts(redeemed.manifest, usedPorts);
    await this.assertProjectFree(composeProject(manifest));
    const choices = await this.askChoices(manifest, presetChoices);
    const portCheck = await this.check({ manifest });
    if (!portCheck.ok) { this.printChecks({ checks: portCheck.checks.filter((c) => !c.ok) }); throw new Error('A port the product needs is already in use. Nothing was changed.'); }
    this.ui.say(`\n${this.describePlan(manifest, choices, this.settingsToAsk(manifest, choices))}\n`);
    if (!assumeYes && !(await this.ui.confirm('Install this now?', false))) { this.ui.say('Nothing was installed.'); return { installed: false }; }
    // An .env left by an earlier, unfinished attempt is kept: the database password in it must not change.
    const values = await this.askSettings(manifest, choices, this.readEnv(), givenSettings);
    let admin = null;
    if (manifest.bundle) admin = this.bundle.checkUserName(firstUser || (await this.ui.ask('Name for the first administrator (you will sign in to Studio with it)', { default: 'admin' })));
    const release = this.reserveRelease();
    const health = await this.deploy(manifest, envelope, choices, values, registry, release, { first: true, firstUser: admin, renewal });
    this.writeState({ schema: 1, ...(renewal ? { renewal } : {}), edition: manifest.edition, profile: manifest.profile || 'default', providers: manifest.providers, clientId: manifest.runtimeLicense?.license.client, version: manifest.version, release, machineId, serverUrl: this.serverUrl, choices, ...(Object.keys(usedPorts).length ? { ports: usedPorts } : {}), installedAt: new Date(this.now()).toISOString(), manifestExpiresAt: manifest.expiresAt, services: Object.fromEntries(manifest.services.map((s) => [s.id, s.digest])), ...(admin ? { bundle: { firstUser: admin } } : {}) });
    const bad = health.filter((h) => !h.ok);
    this.ui.say(bad.length ? `Installed, but not healthy yet: ${bad.map((b) => b.service).join(', ')}. Run "status" in a minute.` : `Installed and healthy.${health.map((h) => `\n  ${h.service}: ${h.url}`).join('')}`);
    if (admin) {
      this.ui.say(`\nSign in to Studio at http://127.0.0.1:${manifest.bundle.studioPort}\n  user name: ${admin}\n  temporary password: ${this.readEnv().ORKEST_FIRST_USER_PASSWORD}   (Keycloak asks you to choose your own at the first sign-in; it is also kept in .env)${this.bundle.hasVault(manifest) ? `\nAfter every restart of this computer or of Docker, open the secret store with: ${this.cmd('unseal')}` : ''}`);
    }
    return { installed: true, health };
  }

  /** Two folders with the same edition would share one set of containers and data volumes, and the second install would take over the first one's data. */
  async assertProjectFree(project) {
    const r = await this.docker(['ps', '-a', '--filter', `label=com.docker.compose.project=${project}`, '--format', '{{.Label "com.docker.compose.project.working_dir"}}']);
    const same = (a, b) => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
    const other = r.code === 0 ? r.stdout.split(/\r?\n/).map((l) => l.trim()).find((l) => path.isAbsolute(l) && !same(path.resolve(l), path.resolve(this.dir))) : null;
    if (other) throw new Error(`This edition is already installed on this computer, in ${other}. Use that installation (--dir "${other}"). Nothing was changed.`);
  }
  /** The person's ports, plus the next free one for each default port that something else already uses. */
  async choosePorts(manifest, given) {
    const out = { ...given };
    withPorts(manifest, out); // refuses a wrong name or number before anything else
    const taken = new Set(Object.values(out));
    for (const s of manifest.services) for (const p of s.ports || []) {
      const name = this.portName(manifest, s, p);
      if (out[name] !== undefined || (await this.net.portFree(p.host, p.bind))) continue;
      for (let n = p.host + 1; n <= p.host + 50; n += 1) {
        if (n === 4110 || taken.has(n) || !(await this.net.portFree(n, p.bind))) continue;
        out[name] = n; taken.add(n);
        this.ui.say(`Port ${p.host} is already in use, so ${name} will use ${n}.`);
        break;
      }
    }
    return out;
  }

  // ---------------------------------------------------------------------------------------------------------------- start / stop
  /** Starts what is installed (after a restart or a stop) and says whether the secret store needs its keys. */
  async start() {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    this.assertNoPendingRestore();
    const manifest = this.readManifest(st);
    await this.refreshLicense(st);
    if (manifest.runtimeLicense) this.writeLicense(st.release, this.bestLicense(manifest, st), st.renewal);
    await this.assertVolumesExist(composeProject(manifest), [...this.volumesOf(manifest, st.choices).keys()], this.activeVolumeMap(st, manifest, st.choices));
    const up = await this.compose(['up', '-d', '--pull', 'never']);
    if (up.code !== 0) throw new Error(`Starting the services failed: ${up.stderr.trim().split('\n').pop()}`);
    if (!this.bundle.hasVault(manifest)) return { sealed: false };
    const s = await this.bundle.waitFor('The secret store (OpenBao)', () => this.bundle.vaultState());
    return { sealed: s.sealed };
  }
  async stop() {
    if (!this.readState()) throw new Error(`No installation found in ${this.dir}.`);
    const r = await this.compose(['stop']);
    if (r.code !== 0) throw new Error(`Stopping failed: ${r.stderr.trim().split('\n').pop()}`);
    this.ui.say('Stopped. Your data is kept.');
  }

  // ---------------------------------------------------------------------------------------------------------------- coding agents
  agentSetup(id) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    const manifest = this.readManifest(st);
    if (!manifest.agents) throw new Error('This installation has no coding agents.');
    if (id !== undefined && this.agentIds(manifest, id).length !== 1) throw new Error(`Name one coding agent: ${Object.keys(manifest.agents).join(', ')}.`);
    return { st, manifest, enabled: this.agentIds(manifest, this.readEnv().ORKEST_AGENTS), agent: id === undefined ? null : manifest.agents[id.toLowerCase()] };
  }
  /** An agent's own command in the agent container. API keys are taken out of its environment so the account sign-in is what it uses and reports. */
  agentExec(argv, { tty = false } = {}) {
    return ['exec', ...(tty ? [] : ['-T']), 'agent', 'env', '-u', 'ANTHROPIC_API_KEY', '-u', 'MODEL_API_KEY', ...argv];
  }
  async agents() {
    const { manifest, enabled } = this.agentSetup();
    const rows = [];
    for (const [id, x] of Object.entries(manifest.agents)) {
      if (!enabled.includes(id)) { rows.push({ id, label: x.label, state: 'not enabled' }); continue; }
      const there = await this.compose(this.agentExec(['test', '-x', x.bin]));
      const r = there.code === 0 ? await this.compose(this.agentExec(x.status)) : null;
      const key = id === 'claude' && !!this.readEnv().MODEL_API_KEY;
      rows.push({ id, label: x.label, state: key ? 'uses your API key' : !r ? 'not installed yet' : r.code === 0 && !/not (logged|signed) in|0 credentials|"loggedIn":\s*false/i.test(r.stdout + r.stderr) ? 'signed in' : 'not signed in' });
    }
    this.ui.say(rows.map((r) => `  ${r.id.padEnd(12)} ${r.label.padEnd(18)} ${r.state}`).join('\n') + `\nTo sign in: ${this.commandName} connect <agent>`);
    return rows;
  }
  /** Turns the agent on when needed, installs it when its maker ships it that way, and runs the agent's OWN sign-in: the person talks to that program, nothing is read or kept here. */
  async connect(id, { assumeYes = false } = {}) {
    const { st, manifest, enabled, agent } = this.agentSetup(id);
    this.assertNoPendingRestore();
    const name = id.toLowerCase();
    if (!enabled.includes(name)) {
      const env = this.readEnv();
      const next = [...enabled, name].join(',');
      this.writeEnv({ ...env, ORKEST_AGENTS: next, ORKEST_AGENT_HOSTS: this.agentHosts(manifest, next) });
      this.ui.say(`Turning on ${agent.label}...`);
      const up = await this.compose(['up', '-d', '--pull', 'never']);
      if (up.code !== 0) { this.writeEnv(env); throw new Error(`Turning on ${agent.label} failed: ${up.stderr.trim().split('\n').pop()}`); }
      const bad = (await this.waitHealthy(manifest, st.choices)).filter((h) => !h.ok);
      if (bad.length) throw new Error(`The product is not healthy after turning on ${agent.label} (${bad.map((b) => b.service).join(', ')}). Run: ${this.cmd('status')}`);
    }
    if ((await this.compose(this.agentExec(['test', '-x', agent.bin]))).code !== 0) {
      if (!agent.installer) throw new Error(`${agent.label} is missing from the agent container. Contact Truviq.`);
      if (!assumeYes && !(await this.ui.confirm(`${agent.label} is installed from its maker (${agent.installer}) into the private agent container. Continue?`, true))) return { connected: false };
      const r = await this.compose(this.agentExec(['bash', '-c', 'set -o pipefail; mkdir -p "$HOME/.cache/tmp"; export TMPDIR="$HOME/.cache/tmp"; curl -fsSL "$1" | bash', 'install', agent.installer]));
      if (r.code !== 0 || (await this.compose(this.agentExec(['test', '-x', agent.bin]))).code !== 0) throw new Error(`Installing ${agent.label} failed: ${(r.stderr || r.stdout).trim().split('\n').slice(-2).join(' ') || 'its program was not found afterwards'}`);
    }
    if (name === 'claude' && this.readEnv().MODEL_API_KEY) this.ui.say(`An Anthropic API key is set, and Claude Code uses it before an account. To use the account instead, clear the key: ${this.cmd('configure --set MODEL_API_KEY=')}`);
    this.ui.say(`\n${agent.label} now asks you to sign in. Open the link it shows in a new browser tab, sign in, and paste the code back here if it asks for one.\n`);
    const r = await this.interactive(['compose', '--project-directory', this.dir, '-f', this.file('compose.yaml'), '--env-file', this.file('.env'), ...this.agentExec(agent.login, { tty: true })]);
    const ok = r.code === 0 && (await this.compose(this.agentExec(agent.status))).code === 0;
    this.ui.say(ok ? `${agent.label} is connected.` : `${agent.label} is not signed in. Try again with: ${this.cmd(`connect ${name}`)}`);
    return { connected: ok };
  }
  async disconnect(id) {
    const { agent } = this.agentSetup(id);
    if (!agent.logout) throw new Error(`${agent.label} has no sign-out command. Sign out inside the program: ${this.cmd(`connect ${id}`)}`);
    const r = await this.compose(this.agentExec(agent.logout));
    if (r.code !== 0) throw new Error(`Signing out of ${agent.label} failed: ${(r.stderr || r.stdout).trim().split('\n').pop()}`);
    this.ui.say(`${agent.label} is signed out on this computer.`);
  }

  // ---------------------------------------------------------------------------------------------------------------- status
  async status() {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    const manifest = this.readManifest(st);
    const ps = await this.compose(['ps', '--all', '--format', 'json']);
    const rows = ps.stdout.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
    let volumeMap; let mapProblem = null;
    try { volumeMap = this.activeVolumeMap(st, manifest, st.choices); } catch (e) { mapProblem = e.message; }
    const health = await this.waitHealthy(manifest, st.choices, { tries: 1, delayMs: 0, volumeMap });
    if (mapProblem) health.push({ service: 'volumes', url: 'installation state', ok: false, detail: mapProblem });
    const expired = Date.parse(manifest.expiresAt) < this.now();
    const lines = [`Edition ${st.edition} ${st.version} (release ${st.release}), installed ${st.installedAt}`];
    for (const r of rows) lines.push(`  ${r.Service || r.Name}: ${r.State || r.Status}${r.Health ? ` (${r.Health})` : ''}`);
    for (const h of health) lines.push(`  ${h.service} answers at ${h.url}: ${h.ok ? 'yes' : 'NO'}`);
    const vault = this.bundle.hasVault(manifest) ? await this.bundle.vaultState().catch(() => null) : undefined;
    if (this.bundle.hasVault(manifest)) lines.push(`  secret store (OpenBao): ${!vault ? 'not answering' : !vault.initialized ? 'not set up' : vault.sealed ? 'SEALED: run ' + this.cmd('unseal') : 'open'}`);
    await this.refreshLicense(st);
    const runtimeExpiry = this.bestLicense(manifest, st)?.license.expiresAt;
    if (runtimeExpiry && Date.parse(runtimeExpiry) <= this.now()) lines.push('The runtime license has expired. Redeem a new access code to renew it.');
    else if (expired) lines.push('The update window has ended. Updates need a new access code from Truviq.');
    this.ui.say(lines.join('\n'));
    return { state: st, rows, health, expired, vault };
  }

  // ---------------------------------------------------------------------------------------------------------------- configure
  async configure({ givenSettings = {} } = {}) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    this.assertNoPendingRestore();
    const manifest = this.readManifest(st);
    const volumeMap = this.activeVolumeMap(st, manifest, st.choices);
    const values = await this.askSettings(manifest, st.choices, this.readEnv(), givenSettings);
    this.writeEnv(manifest.bundle ? this.bundle.ensureSecrets(manifest, values) : values);
    const up = await this.compose(['up', '-d', '--remove-orphans']);
    if (up.code !== 0) throw new Error(`Restarting with the new settings failed: ${up.stderr.trim().split('\n').pop()}`);
    const mounted = await this.verifyMounts(manifest, st.choices, volumeMap);
    if (!mounted.ok) throw new Error(`The services restarted on the wrong data volumes (${mounted.detail}). Do not use them; run "status" and contact support.`);
    this.ui.say('Settings saved on this computer and the services restarted.');
    await this.reportVault(manifest);
    return { ok: true };
  }

  // ---------------------------------------------------------------------------------------------------------------- update
  async update({ code, assumeYes = false } = {}) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    this.assertNoPendingRestore();
    const redeemed = await this.redeem(await this.getCode(code), st.machineId);
    const { envelope, registry, renewal } = redeemed;
    const manifest = withPorts(redeemed.manifest, st.ports);
    if (manifest.edition !== st.edition) throw new Error(`This access code is for edition '${manifest.edition}', but this install is '${st.edition}'.`);
    const currentEnvelope = JSON.parse(fs.readFileSync(path.join(this.releaseDir(st.release), 'manifest.json'), 'utf8'));
    const currentManifest = verifyEnvelope(currentEnvelope, this.serverKeyPem, Date.parse(currentEnvelope.manifest?.issuedAt));
    const currentClient = st.clientId || currentManifest.runtimeLicense?.license.client;
    if (currentClient && currentClient !== manifest.runtimeLicense?.license.client) throw new Error('This access code belongs to a different customer.');
    if ((manifest.profile || 'default') !== (st.profile || 'default') ||
        (st.providers && profileOf(st.providers) !== profileOf(manifest.providers))) {
      throw new Error('This access code belongs to a different provider profile.');
    }
    const changed = manifest.services.filter((s) => st.services[s.id] !== s.digest);
    if (!changed.length && !manifest.runtimeLicense) { this.ui.say(`Already up to date (version ${st.version}).`); return { updated: false }; }
    this.ui.say(`Update ${st.version} -> ${manifest.version}\nChanged images: ${changed.map((s) => s.id).join(', ')}\nYour settings, projects and data volumes are kept.`);
    if (!assumeYes && !(await this.ui.confirm('Apply this update now?', false))) { this.ui.say('Nothing was changed.'); return { updated: false }; }
    const volumeMap = this.activeVolumeMap(st, manifest, st.choices);
    // Only volumes the running release already has: one that is new in this version is made by Docker.
    const had = this.volumesOf(this.readManifest(st), st.choices);
    await this.assertVolumesExist(composeProject(manifest), [...this.volumesOf(manifest, st.choices).keys()].filter((v) => had.has(v)), volumeMap);
    const previousValues = this.readEnv();
    const values = await this.askSettings(manifest, st.choices, previousValues, {}, { onlyNew: true });
    const newRelease = this.reserveRelease();
    let health;
    try { health = await this.deploy(manifest, envelope, st.choices, values, registry, newRelease, { firstUser: st.bundle && st.bundle.firstUser, volumeMap, renewal }); } catch (e) { health = [{ service: 'deploy', ok: false, error: e.message }]; }
    if (health.some((h) => !h.ok)) {
      this.ui.say(`The new version did not become healthy (${health.filter((h) => !h.ok).map((h) => h.service).join(', ')}). Going back to release ${st.release}.`);
      this.writeEnv(previousValues);
      await this.applyRelease(st.release, st, { verifyHealth: true });
      return { updated: false, rolledBack: true };
    }
    this.writeState({ ...st, renewal: renewal || undefined, clientId: manifest.runtimeLicense?.license.client, profile: manifest.profile || 'default', providers: manifest.providers, version: manifest.version, release: newRelease, manifestExpiresAt: manifest.expiresAt, services: Object.fromEntries(manifest.services.map((s) => [s.id, s.digest])), updatedAt: new Date(this.now()).toISOString() });
    this.ui.say(`Updated to ${manifest.version}.`);
    await this.reportVault(manifest);
    return { updated: true };
  }

  verifiedRelease(n, st) {
    const dir = this.releaseDir(n);
    const envelope = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf-8'));
    // The manifest's own date only limits downloading. A release that is already here stays usable while the license is valid (checked below).
    const manifest = withPorts(verifyEnvelope(envelope, this.serverKeyPem, Date.parse(envelope.manifest?.issuedAt)), st.ports);
    if (st.clientId && st.clientId !== manifest.runtimeLicense?.license.client) throw new Error('The cached release belongs to a different customer.');
    if (manifest.edition !== st.edition) throw new Error('The cached release belongs to a different edition.');
    if ((manifest.profile || 'default') !== (st.profile || 'default') ||
        (st.providers && profileOf(st.providers) !== profileOf(manifest.providers))) {
      throw new Error('The cached release belongs to a different provider profile.');
    }
    const choices = JSON.parse(fs.readFileSync(path.join(dir, 'choices.json'), 'utf-8'));
    const compose = buildCompose(manifest, choices, n, this.activeVolumeMap(st, manifest, choices));
    if (manifest.runtimeLicense) {
      manifest.runtimeLicense = this.bestLicense(manifest, st);
      const expiration = Date.parse(manifest.runtimeLicense.license.expiresAt);
      if (!Number.isFinite(expiration) || expiration <= this.now()) {
        throw new Error('The cached runtime license has expired.');
      }
    }
    return { manifest, choices, compose };
  }

  /** What Studio reads: the license, and what it needs to renew it by itself. The renewal token opens nothing but a new license for this installation. */
  writeLicense(release, license, renewal) {
    fs.writeFileSync(path.join(this.releaseDir(release), 'runtime-license.json'), JSON.stringify(license) + '\n', { mode: 0o644 });
    fs.writeFileSync(path.join(this.releaseDir(release), 'license-renewal.json'), JSON.stringify(renewal ? { url: this.renewalUrl(), token: renewal.token } : {}) + '\n', { mode: 0o644 });
  }
  renewalUrl() { return (this.serverUrl || (this.readState() || {}).serverUrl || '').replace(/\/$/, ''); }
  get licenseFile() { return path.join(this.stateDir, 'license.json'); }
  /** Gets this installation's current license, so a rollback or restore is not refused only because the saved copy is older than Studio's own. Says nothing when the server is away. */
  async refreshLicense(st) {
    if (!st.renewal || !this.net) return;
    const res = await this.net.postJson(`${(st.serverUrl || this.serverUrl).replace(/\/$/, '')}/v1/license`, { token: st.renewal.token }).catch(() => null);
    const license = res && res.status === 200 && res.body && res.body.runtimeLicense;
    if (license && license.license && license.license.client === st.clientId && Number.isFinite(Date.parse(license.license.expiresAt))) this.atomicWrite(this.licenseFile, `${JSON.stringify(license)}\n`);
  }
  /** The license of this customer that covers the release and runs longest: renewing with a newer code also covers an older release that is still here. */
  bestLicense(manifest, st) {
    let best = manifest.runtimeLicense;
    if (!best) return null;
    const want = best.license;
    const covers = (other) => other && other.license.client === want.client && want.modules.every((x) => other.license.modules.includes(x)) && Date.parse(other.license.expiresAt) > Date.parse(best.license.expiresAt);
    try { const renewed = JSON.parse(fs.readFileSync(this.licenseFile, 'utf-8')); if (covers(renewed)) best = renewed; } catch { /* not renewed yet */ }
    for (const name of fs.readdirSync(path.join(this.stateDir, 'releases'))) {
      try {
        const envelope = JSON.parse(fs.readFileSync(path.join(this.releaseDir(name), 'manifest.json'), 'utf-8'));
        const other = verifyEnvelope(envelope, this.serverKeyPem, Date.parse(envelope.manifest?.issuedAt)).runtimeLicense;
        if (covers(other)) best = other;
      } catch { /* not a complete release */ }
    }
    return best;
  }

  async applyRelease(n, st, { verifyHealth = false } = {}) {
    const { manifest: earlier, choices, compose } = this.verifiedRelease(n, st);
    if (earlier.runtimeLicense) {
      this.writeLicense(n, earlier.runtimeLicense, st.renewal);
    }
    if (earlier.bundle) this.bundle.render(earlier, st.bundle && st.bundle.firstUser);
    fs.writeFileSync(this.file('compose.yaml'), compose);
    const up = await this.compose(['up', '-d', '--remove-orphans', '--pull', 'never']);
    if (up.code !== 0) throw new Error(`Could not start release ${n}: ${up.stderr.trim().split('\n').pop()}. Its images may need to be downloaded again with an access code (run "update").`);
    if (verifyHealth) {
      const health = await this.waitHealthy(earlier, choices, { volumeMap: this.activeVolumeMap(st, earlier, choices) });
      const bad = health.filter((h) => !h.ok);
      if (bad.length) throw new Error(`Release ${n} did not become healthy (${bad.map((h) => h.service).join(', ')}).`);
    }
    this.writeState({ ...st, choices, version: earlier.version, release: n, services: Object.fromEntries(earlier.services.map((s) => [s.id, s.digest])), manifestExpiresAt: earlier.expiresAt });
  }

  // ---------------------------------------------------------------------------------------------------------------- rollback
  async rollback({ to, assumeYes = false } = {}) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    this.assertNoPendingRestore();
    const releases = fs.readdirSync(path.join(this.stateDir, 'releases')).filter((name) => /^[1-9]\d*$/.test(name)).map(Number).filter((n) => n !== st.release && fs.existsSync(path.join(this.releaseDir(n), 'manifest.json')) && fs.existsSync(path.join(this.releaseDir(n), 'compose.yaml'))).sort((a, b) => b - a);
    const target = to ? Number(to) : releases.find((n) => n < st.release);
    if (!target || !releases.includes(target)) throw new Error(`There is no earlier release to go back to (have: ${releases.join(', ') || 'none'}).`);
    await this.refreshLicense(st);
    const targetDir = this.releaseDir(target);
    const { manifest: targetManifest } = this.verifiedRelease(target, st);
    const runtimeLicPath = path.join(targetDir, 'runtime-license.json');
    const runtimeLic = targetManifest.runtimeLicense || (fs.existsSync(runtimeLicPath) ? JSON.parse(fs.readFileSync(runtimeLicPath, 'utf-8')) : null);
    if (runtimeLic) {
      const exp = Date.parse(runtimeLic.license && runtimeLic.license.expiresAt);
      if (!Number.isFinite(exp) || exp <= this.now()) {
        throw new Error(`Cannot roll back to release ${target}: its runtime license has expired (${(runtimeLic.license && runtimeLic.license.expiresAt) || 'invalid date'}). Redeem a new access code to renew it.`);
      }
    }
    this.ui.say(`Go back from release ${st.release} to release ${target}. Your data volumes are not touched.`);
    if (!assumeYes && !(await this.ui.confirm('Roll back now?', false))) { this.ui.say('Nothing was changed.'); return { rolledBack: false }; }
    try {
      await this.applyRelease(target, st, { verifyHealth: true });
    } catch (error) {
      try {
        await this.applyRelease(st.release, st, { verifyHealth: true });
      } catch (recovery) {
        throw new Error('Rollback failed: ' + error.message + '; recovery of release ' + st.release + ' failed: ' + recovery.message);
      }
      throw error;
    }
    this.ui.say(`Running release ${target} again.`);
    await this.reportVault(targetManifest);
    return { rolledBack: true, release: target };
  }

  // ---------------------------------------------------------------------------------------------------------------- backup / restore
  volumesOf(manifest, choices) {
    const out = new Map();
    // A volume the manifest marks `secret` (the private key of the secret store) is left out of a backup unless secrets are asked for: it can be made again.
    for (const s of manifest.services) { if (s.kind === 'dependency' && choices[s.id] === 'existing') continue; for (const v of s.volumes || []) if (!out.has(v.name)) out.set(v.name, { svc: s, secret: v.secret === true }); }
    return out;
  }
  async backup({ to, includeSecrets = false, assumeYes = false } = {}) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    this.assertNoPendingRestore();
    const manifest = this.readManifest(st);
    // Before anything is stopped or written: the volumes to copy must be the ones the installation really uses (after a restore, the restored ones) and must exist.
    const volumeMap = this.activeVolumeMap(st, manifest, st.choices);
    const wanted = [...this.volumesOf(manifest, st.choices)].filter(([, { secret }]) => includeSecrets || !secret).map(([vol]) => vol);
    await this.assertVolumesExist(composeProject(manifest), wanted, volumeMap);
    // A copy of a running database or secret store can be inconsistent, so a bundled install is stopped for the copy and started again after it.
    if (manifest.bundle) {
      this.ui.say('To copy the data safely the whole product is stopped for a moment and started again.' + (this.bundle.hasVault(manifest) ? ' Afterwards the secret store (OpenBao) is sealed and needs two of your unseal keys.' : ''));
      if (!assumeYes && !(await this.ui.confirm('Stop the product for the backup now?', false))) { this.ui.say('Nothing was changed.'); return { dir: null, files: [] }; }
      const stop = await this.compose(['stop']);
      if (stop.code !== 0) throw new Error(`Stopping the product failed: ${stop.stderr.trim().split('\n').pop()}`);
    }
    try { return await this.copyVolumes(st, manifest, { to, includeSecrets, volumeMap }); } finally {
      if (manifest.bundle) {
        const start = await this.compose(['start']);
        this.ui.say(start.code === 0 ? `The product is running again.${this.bundle.hasVault(manifest) ? ` Open the secret store with: ${this.cmd('unseal')}` : ''}` : `The product could NOT be started again (${start.stderr.trim().split('\n').pop()}). Run: docker compose start (in ${this.dir}).`);
      }
    }
  }
  async copyVolumes(st, manifest, { to, includeSecrets, volumeMap = this.activeVolumeMap(st, manifest, st.choices) }) {
    const out = path.resolve(to || path.join(this.dir, 'backups', new Date(this.now()).toISOString().replace(/[:.]/g, '-')));
    fs.mkdirSync(out, { recursive: true, mode: 0o700 });
    const project = composeProject(manifest);
    const files = [];
    const sources = {};
    for (const [vol, { svc, secret }] of this.volumesOf(manifest, st.choices)) {
      if (secret && !includeSecrets) continue;
      const r = await this.docker(['run', '--rm', '--network', 'none', '--user', '0:0', '--entrypoint', 'tar', '-v', `${this.physicalVolume(project, vol, volumeMap)}:/orkest-volume:ro`, '-v', `${out}:/backup`, imageRef(manifest, svc), 'czf', `/backup/${vol}.tar.gz`, '-C', '/orkest-volume', '.']);
      if (r.code !== 0) throw new Error(`Backing up volume ${vol} failed: ${r.stderr.trim().split('\n').pop()}`);
      files.push(`${vol}.tar.gz`);
      sources[vol] = this.physicalVolume(project, vol, volumeMap);
    }
    fs.copyFileSync(this.file('compose.yaml'), path.join(out, 'compose.yaml'));
    fs.copyFileSync(path.join(this.stateDir, 'state.json'), path.join(out, 'state.json'));
    fs.copyFileSync(path.join(this.releaseDir(st.release), 'manifest.json'), path.join(out, 'manifest.json'));
    if (includeSecrets) { fs.copyFileSync(this.file('.env'), path.join(out, '.env'), fs.constants.COPYFILE_EXCL); try { fs.chmodSync(path.join(out, '.env'), 0o600); } catch { /* ok */ } }
    const sums = {};
    for (const f of files) sums[f] = await hashFile(path.join(out, f));
    fs.writeFileSync(path.join(out, 'backup.json'), `${JSON.stringify({ schema: 1, edition: st.edition, version: st.version, release: st.release, createdAt: new Date(this.now()).toISOString(), volumes: sums, sourceVolumes: sources, includesSecrets: includeSecrets }, null, 2)}\n`);
    this.ui.say(`Backup written to ${out}${includeSecrets ? ' (it contains your secrets: keep it safe)' : ' (secrets are NOT included: keep your .env separately)'}.`);
    return { dir: out, files };
  }
  // ---------------------------------------------------------------------------------------------------------------- restore: files, lock, journal
  /** Writes a file so a crash leaves either the old or the new content, never half of one. */
  atomicWrite(file, text, mode = 0o600) {
    const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    const fd = fs.openSync(tmp, 'wx', mode);
    try { fs.writeSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    try { fs.renameSync(tmp, file); } catch (e) { try { fs.unlinkSync(tmp); } catch { /* ok */ } throw e; }
  }
  get journalPath() { return path.join(this.stateDir, 'restore-journal.json'); }
  readJournal() {
    if (!fs.existsSync(this.journalPath)) return null;
    try { return JSON.parse(fs.readFileSync(this.journalPath, 'utf-8')); } catch { return { phase: 'unreadable' }; }
  }
  /** The phase, time and identity are written LAST so details copied from an older journal can never overwrite them. */
  writeJournal(phase, extra = {}, identity = {}) {
    fs.mkdirSync(this.stateDir, { recursive: true });
    this.atomicWrite(this.journalPath, `${JSON.stringify({ ...identity, ...extra, phase, updatedAt: new Date(this.now()).toISOString() }, null, 2)}\n`);
  }
  /** Throws when a restore is unfinished (still running in another process, or killed part-way): changing the installation now could mix two data sets. */
  assertNoPendingRestore() {
    const j = this.readJournal();
    if (j && !restoreSettled(j)) {
      throw new Error(`There is an interrupted restore (phase '${j.phase}'). Wait if a restore is still running; otherwise finish or undo it first with: ${this.cmd('restore --recover')}. Nothing was changed.`);
    }
  }
  /** 'live' (leave it), 'stale' (its owner is confirmed dead) for the lock file's current content. */
  lockVerdict(lockPath) {
    let text; let age;
    try { text = fs.readFileSync(lockPath, 'utf-8'); age = this.now() - fs.statSync(lockPath).mtimeMs; } catch { return { verdict: 'gone' }; }
    let owner = null;
    try { owner = JSON.parse(text); } catch { /* half-written */ }
    if (!owner || typeof owner !== 'object') return age > LOCK_GRACE_MS ? { verdict: 'stale', nonce: null } : { verdict: 'live' }; // a writer that died before finishing
    if (owner.host !== os.hostname() || !Number.isInteger(owner.pid) || owner.pid < 1) return { verdict: 'live' }; // cannot be checked from here: never assume it is dead
    try { process.kill(owner.pid, 0); return { verdict: 'live' }; } catch (e) {
      return e && e.code === 'ESRCH' ? { verdict: 'stale', nonce: owner.nonce || null } : { verdict: 'live' };
    }
  }
  /** Exclusive, ownership-aware lock. A lock whose owner process is confirmed dead is taken over; a live or unverifiable owner is never overridden. */
  acquireRestoreLock() {
    fs.mkdirSync(this.stateDir, { recursive: true });
    const lockPath = path.join(this.stateDir, 'restore.lock');
    const owner = { pid: process.pid, host: os.hostname(), nonce: crypto.randomBytes(8).toString('hex'), startedAt: new Date(this.now()).toISOString() };
    for (let attempt = 0; attempt < 5; attempt += 1) {
      try {
        const fd = fs.openSync(lockPath, 'wx', 0o600);
        try { fs.writeSync(fd, `${JSON.stringify(owner)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        return { release: () => { try { if (JSON.parse(fs.readFileSync(lockPath, 'utf-8')).nonce === owner.nonce) fs.unlinkSync(lockPath); } catch { /* already gone */ } } };
      } catch (err) { if (!err || err.code !== 'EEXIST') throw err; }
      const seen = this.lockVerdict(lockPath);
      if (seen.verdict === 'live') throw new Error('Another restore is already running for this installation (.orkest/restore.lock is held by a running or unverifiable process). If you are sure none is running, delete that file and run "restore --recover".');
      if (seen.verdict === 'stale') {
        // Taking a stale lock over is serialised by a short-lived guard, so two recoverers cannot delete each other's fresh lock.
        const guard = `${lockPath}.recover`;
        let gfd;
        try { gfd = fs.openSync(guard, 'wx', 0o600); } catch (e) {
          if (e && e.code === 'EEXIST') { try { if (this.now() - fs.statSync(guard).mtimeMs > LOCK_GRACE_MS) fs.unlinkSync(guard); } catch { /* raced */ } continue; }
          throw e;
        }
        try {
          const again = this.lockVerdict(lockPath);
          let current = null; try { current = JSON.parse(fs.readFileSync(lockPath, 'utf-8')).nonce || null; } catch { /* unreadable */ }
          if (again.verdict === 'stale' && (current === seen.nonce)) { try { fs.unlinkSync(lockPath); } catch { /* gone */ } }
        } finally { try { fs.closeSync(gfd); } catch { /* ok */ } try { fs.unlinkSync(guard); } catch { /* ok */ } }
      }
    }
    throw new Error('Another restore is already running for this installation (could not take the lock).');
  }

  // ---------------------------------------------------------------------------------------------------------------- restore: recovery
  get restorePrevFiles() { return { compose: path.join(this.stateDir, 'restore-prev-compose.yaml'), env: path.join(this.stateDir, 'restore-prev.env') }; }
  removeRestorePrevFiles() { for (const f of Object.values(this.restorePrevFiles)) { try { if (fs.existsSync(f)) fs.unlinkSync(f); } catch { /* ok */ } } }
  async removeStagedVolumes(journal) {
    const live = new Set(Object.values((this.readState() || {}).activeVolumeMap || {}));
    for (const txVol of Object.values((journal && journal.volumeMap) || {})) {
      if (!live.has(txVol)) await this.docker(['volume', 'rm', '-f', txVol]).catch(() => {});
    }
  }
  /** Puts the previous configuration back (when it was saved), starts the services, and only then - once they are healthy on the expected volumes - discards recovery data. */
  async rollbackRestore(j, reason, { revertState = false } = {}) {
    const { compose: prevCompose, env: prevEnv } = this.restorePrevFiles;
    if (j.previousComposeSaved && fs.existsSync(prevCompose)) fs.copyFileSync(prevCompose, this.file('compose.yaml'));
    if (j.previousEnvSaved && fs.existsSync(prevEnv)) { fs.copyFileSync(prevEnv, this.file('.env')); try { fs.chmodSync(this.file('.env'), 0o600); } catch { /* ok */ } }
    if (revertState) {
      const next = { ...this.readState() };
      if (j.previousVolumeMap && Object.keys(j.previousVolumeMap).length) next.activeVolumeMap = j.previousVolumeMap; else delete next.activeVolumeMap;
      this.writeState(next);
    }
    const st = this.readState();
    const { manifest } = this.verifiedRelease(st.release, st);
    const up = await this.compose(['up', '-d', '--pull', 'never']);
    let problem = up.code !== 0 ? `the services could not be started (${(up.stderr || '').trim().split('\n').pop()})` : null;
    if (!problem) {
      const bad = (await this.waitHealthy(manifest, st.choices, { volumeMap: this.activeVolumeMap(st, manifest, st.choices) })).filter((h) => !h.ok);
      if (bad.length) problem = `the services are not healthy (${bad.map((b) => b.service).join(', ')})`;
    }
    if (problem) {
      this.writeJournal('rollback-failed', { ...j, reason, rollbackError: problem });
      throw new Error(`${reason} Going back also failed: ${problem}. Recovery files and staged volumes are preserved under .orkest/. After fixing the cause run: ${this.cmd('restore --recover')}`);
    }
    await this.removeStagedVolumes(j);
    this.removeRestorePrevFiles();
    this.writeJournal('rolled-back', { ...j, reason });
  }
  /** The state was already published when the process died: finish the restore if the restored data is healthy, otherwise undo it completely. */
  async rollForwardRestore(j) {
    const st = this.readState();
    const { manifest } = this.verifiedRelease(st.release, st);
    const map = this.activeVolumeMap(st, manifest, st.choices);
    const up = await this.compose(['up', '-d', '--pull', 'never']);
    const bad = up.code !== 0 ? [{ service: 'start' }] : (await this.waitHealthy(manifest, st.choices, { volumeMap: map })).filter((h) => !h.ok);
    if (bad.length) return this.rollbackRestore(j, `The interrupted restore had been published but did not become healthy (${bad.map((b) => b.service).join(', ')}).`, { revertState: true });
    this.writeJournal('complete', { ...j, recovered: 'rolled-forward' });
    this.removeRestorePrevFiles();
  }
  /** Settles whatever a killed or failed restore left behind. Caller must hold the restore lock. */
  async reconcileRestore() {
    const j = this.readJournal();
    if (!j || restoreSettled(j)) return { recovered: false };
    if (j.phase === 'unreadable') throw new Error('The restore journal (.orkest/restore-journal.json) cannot be read. Nothing was changed. Keep the .orkest folder and contact support before continuing.');
    const st = this.readState();
    const published = Boolean(j.volumeMap && Object.keys(j.volumeMap).length && st && st.activeVolumeMap && Object.entries(j.volumeMap).every(([vol, name]) => st.activeVolumeMap[vol] === name));
    if (published) await this.rollForwardRestore(j);
    else await this.rollbackRestore(j, `Reconciled interrupted restore from phase '${j.phase}'.`);
    return { recovered: true, phase: this.readJournal().phase };
  }
  /** `orkest-manager restore --recover`: finish or undo an interrupted restore without needing the backup. */
  async recoverRestore() {
    if (!this.readState()) throw new Error(`No installation found in ${this.dir}.`);
    const lock = this.acquireRestoreLock();
    try { await this.refreshLicense(this.readState()); return await this.reconcileRestore(); } finally { lock.release(); }
  }

  // ---------------------------------------------------------------------------------------------------------------- restore
  async restore({ from, assumeYes = false } = {}) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}. Install first, then restore into it.`);
    const src = path.resolve(from);
    const meta = JSON.parse(fs.readFileSync(path.join(src, 'backup.json'), 'utf-8'));
    if (meta.schema !== undefined && meta.schema !== 1) throw new Error(`Unsupported backup schema '${meta.schema}'.`);
    if (meta.edition !== st.edition) throw new Error(`This backup is from edition '${meta.edition}', but this install is '${st.edition}'.`);
    await this.refreshLicense(st);
    const { manifest } = this.verifiedRelease(st.release, st);
    const envelope = JSON.parse(fs.readFileSync(path.join(src, 'manifest.json'), 'utf-8'));
    // A historical backup may outlive its original manifest. Its signature must still verify;
    // the running installation must have a current, valid entitlement.
    const backupManifest = verifyEnvelope(envelope, this.serverKeyPem, Date.parse(envelope.manifest?.issuedAt));
    if (backupManifest.edition !== manifest.edition || (backupManifest.profile || 'default') !== (manifest.profile || 'default') ||
        profileOf(backupManifest.providers) !== profileOf(manifest.providers) ||
        backupManifest.runtimeLicense?.license.client !== manifest.runtimeLicense?.license.client) {
      throw new Error('The backup belongs to a different customer, edition or provider profile.');
    }
    const allowed = new Map([...this.volumesOf(manifest, st.choices)].map(([volume, info]) => [volume + '.tar.gz', info]));
    if (!meta.volumes || typeof meta.volumes !== 'object' || Array.isArray(meta.volumes) || !Object.keys(meta.volumes).length) {
      throw new Error('The backup volume inventory is invalid.');
    }
    for (const [f, info] of allowed.entries()) {
      if (!info.secret && !Object.prototype.hasOwnProperty.call(meta.volumes, f)) {
        throw new Error(`The backup is missing required volume archive: ${f}. Restore refused before stopping services.`);
      }
    }
    for (const [f, sum] of Object.entries(meta.volumes)) {
      if (!allowed.has(f) || !/^[0-9a-f]{64}$/.test(sum) || !fs.lstatSync(path.join(src, f)).isFile()) {
        throw new Error('The backup contains an invalid volume file.');
      }
      if ((await hashFile(path.join(src, f))) !== sum) throw new Error(`The backup file ${f} does not match its checksum; it is damaged or was changed.`);
      const { svc } = allowed.get(f);
      const check = await this.docker(['run', '--rm', '--network', 'none', '--read-only', '--entrypoint', 'tar',
        '-v', `${src}:/backup:ro`, imageRef(manifest, svc), 'tzf', '/backup/' + f]);
      if (check.code !== 0) throw new Error('The backup archive is unreadable: ' + f);
      if (check.stdout.split(/\r?\n/).some((entry) => entry.startsWith('/') || entry.split('/').includes('..'))) {
        throw new Error('The backup archive contains an unsafe path: ' + f);
      }
    }
    if (meta.includesSecrets && !fs.existsSync(path.join(src, '.env'))) {
      throw new Error('The backup claims to include secrets, but .env is missing. Restore refused before stopping services.');
    }
    this.ui.say(`Restore ${Object.keys(meta.volumes).length} volume(s) from ${src}. This REPLACES the current data in them.`);
    if (!assumeYes && !(await this.ui.confirm('Replace the current data with this backup?', false))) { this.ui.say('Nothing was changed.'); return { restored: false }; }
    const identity = { backup: path.basename(src), edition: st.edition, release: st.release };
    const { compose: prevComposePath, env: prevEnvPath } = this.restorePrevFiles;

    const lock = this.acquireRestoreLock();
    try {
      // Settle any unfinished earlier restore BEFORE starting a new one (this can change the installation state).
      await this.reconcileRestore();
      const cur = this.readState();
      const startMap = this.activeVolumeMap(cur, manifest, cur.choices);
      const project = composeProject(manifest);
      const txId = crypto.randomBytes(6).toString('hex');
      const targetVolumes = [...this.volumesOf(manifest, cur.choices)].filter(([vol]) => Boolean(meta.volumes[`${vol}.tar.gz`]));
      const volumeMap = Object.fromEntries(targetVolumes.map(([vol]) => [vol, `${project}_${vol}__tx_${txId}`]));
      // Volumes this backup leaves out (for example the secret store's key material) stay on whatever they are mounted on now.
      const mergedVolumeMap = { ...startMap, ...volumeMap };
      await this.assertVolumesExist(project, [...this.volumesOf(manifest, cur.choices).keys()], startMap);
      this.writeJournal('validated', { txId, volumes: targetVolumes.map(([vol]) => vol), volumeMap }, identity);

      const down = await this.compose(['down']);
      if (down.code !== 0) {
        const error = (down.stderr || '').trim().split('\n').pop() || 'compose down failed';
        this.writeJournal('stop-failed', { txId, error }, identity);
        await this.compose(['up', '-d', '--pull', 'never']).catch(() => {});
        this.writeJournal('stop-failed', { txId, error, cleaned: true }, identity);
        throw new Error(`Stopping services before restore failed: ${(down.stderr || '').trim().split('\n').pop() || 'exit ' + down.code}. No volume data was modified.`);
      }
      this.writeJournal('stopped', { txId, volumeMap }, identity);

      // Stage every archive into brand-new transaction-specific volumes.
      // The existing live volume set is NEVER cleared or overwritten.
      const staged = [];
      for (const [vol, { svc }] of targetVolumes) {
        const txVol = volumeMap[vol];
        const r = await this.docker(['run', '--rm', '--network', 'none', '--user', '0:0', '--entrypoint', 'sh', '-v', `${txVol}:/stage`, '-v', `${src}:/backup:ro`, imageRef(manifest, svc), '-c', `find /stage -mindepth 1 -delete && tar xzpf /backup/${vol}.tar.gz -C /stage`]);
        if (r.code !== 0) {
          this.writeJournal('staging-failed', { txId, failedVolume: vol, staged, volumeMap }, identity);
          for (const sVol of staged) await this.docker(['volume', 'rm', '-f', volumeMap[sVol]]).catch(() => {});
          await this.compose(['up', '-d', '--pull', 'never']).catch(() => {});
          this.writeJournal('staging-failed', { txId, failedVolume: vol, staged, volumeMap, cleaned: true }, identity);
          throw new Error(`Staging volume ${vol} failed: ${(r.stderr || '').trim().split('\n').pop()}. Live volumes were not modified.`);
        }
        staged.push(vol);
        this.writeJournal('staging', { txId, staged, volumeMap }, identity);
      }

      // Preserve exact previous compose.yaml and .env before the configuration cutover.
      const hadPrevCompose = fs.existsSync(this.file('compose.yaml'));
      const hadPrevEnv = fs.existsSync(this.file('.env'));
      if (hadPrevCompose) fs.copyFileSync(this.file('compose.yaml'), prevComposePath);
      if (meta.includesSecrets && hadPrevEnv) {
        fs.copyFileSync(this.file('.env'), prevEnvPath);
        try { fs.chmodSync(prevEnvPath, 0o600); } catch { /* ok */ }
      }
      const cutoverMeta = { txId, staged, volumeMap, mergedVolumeMap, previousVolumeMap: startMap, previousComposeSaved: hadPrevCompose, previousEnvSaved: meta.includesSecrets && hadPrevEnv };
      this.writeJournal('cutover', cutoverMeta, identity);

      try {
        this.atomicWrite(this.file('compose.yaml'), buildCompose(manifest, cur.choices, cur.release, mergedVolumeMap), 0o644);
        if (meta.includesSecrets && fs.existsSync(path.join(src, '.env'))) {
          fs.copyFileSync(path.join(src, '.env'), this.file('.env'));
          try { fs.chmodSync(this.file('.env'), 0o600); } catch { /* ok */ }
          this.ui.say('The settings and secrets (.env) from the backup were restored too.');
        }
      } catch (err) {
        await this.rollbackRestore({ ...identity, ...cutoverMeta }, `Applying restored configuration failed: ${err.message}`);
        throw new Error(`Applying restored configuration failed (${err.message}). Previous configuration and volumes were restored.`);
      }

      const up = await this.compose(['up', '-d', '--pull', 'never']);
      if (up.code !== 0) {
        const msg = `Starting after the restore failed: ${(up.stderr || '').trim().split('\n').pop()}`;
        await this.rollbackRestore({ ...identity, ...cutoverMeta }, msg);
        throw new Error(`${msg}. Previous configuration and volumes were restored.`);
      }

      this.writeJournal('verifying', { ...cutoverMeta, completed: staged }, identity);
      const bad = (await this.waitHealthy(manifest, cur.choices, { volumeMap: mergedVolumeMap })).filter((h) => !h.ok);
      if (bad.length) {
        const msg = `Restored services did not become healthy (${bad.map((h) => h.service).join(', ')})`;
        await this.rollbackRestore({ ...identity, ...cutoverMeta }, msg);
        throw new Error(`${msg}. Previous configuration and volumes were restored.`);
      }

      // Commit: the previous configuration stays on disk until the new state and journal are durable.
      this.writeJournal('committing', cutoverMeta, identity);
      this.writeState({ ...cur, activeVolumeMap: mergedVolumeMap, updatedAt: new Date(this.now()).toISOString() });
      this.writeJournal('complete', { txId, completed: staged, volumeMap, mergedVolumeMap }, identity);
      this.removeRestorePrevFiles();
      this.ui.say('Restored and started.');
      await this.reportVault(manifest);
      return { restored: true, txId, volumeMap };
    } finally {
      lock.release();
    }
  }

  // ---------------------------------------------------------------------------------------------------------------- unseal
  /** Opens the secret store (OpenBao) with the person's unseal keys. Needed after every restart of the computer or of Docker. `keys` is for tests only: the command asks without echo. */
  async unseal({ keys } = {}) {
    const st = this.readState();
    if (!st) throw new Error(`No installation found in ${this.dir}.`);
    const manifest = this.readManifest(st);
    if (!this.bundle.hasVault(manifest)) throw new Error('This installation has no bundled secret store, so there is nothing to open.');
    return this.bundle.unseal(manifest, { keys });
  }
}

module.exports = { Manager, protectRunnerToken, withPorts };
