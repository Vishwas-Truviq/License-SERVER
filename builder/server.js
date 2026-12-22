#!/usr/bin/env node
'use strict';
/**
 * The image builder (internal service, never published). Only the license server calls it, with the shared token:
 *   POST /builds           { clientId, capabilities, providers: { auth, memory, secrets }, deploymentModel }  -> 202 job
 *   GET  /builds/:id                                                                                          -> 200 job
 *   POST /garbage-collect  frees the registry's disk space after images were deleted                           -> 202
 *   GET  /healthz                                                                                             -> 200 { ok, active }
 *
 * Rules:
 *  - One build at a time, and never while the registry is being cleaned (both use the same queue).
 *  - Every build is for ONE client and gets its own version, so a published image is never replaced by another.
 *  - The result is <releases>/clients/<clientId>/<release file>, swapped in one step. build-images.js writes into a folder of the builder's own, so a
 *    half-finished build is never visible to customers. The release it replaces moves to `replaced/`, where the license server finds what to delete.
 *  - Jobs are kept on disk. A build that was running when the builder stopped is reported as failed; nothing continues silently.
 *  - It removes only its own image tags from the Docker engine, never another image or a shared cache.
 *  - No signing key, access code or customer secret is ever here: only the public key.
 */
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const MAX_LOG_LINES = 60;
const MAX_JOBS = 200;
const CLIENT_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const JOB_ID = /^b[0-9a-f]{16}$/;
const DEPLOYMENT_MODELS = new Set(['local-docker']);
const DEFAULT_PINS = 'postgres=17-alpine,keycloak=26.3,openbao=2.7.3,temporal=1.11.0';
const bad = (message, status = 400) => Object.assign(new Error(message), { status });

const json = (res, status, body) => {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text) });
  res.end(text);
};

async function readJson(req, maxBytes = 16 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw bad('body too large', 413);
    chunks.push(chunk);
  }
  try {
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an object');
    return body;
  } catch {
    throw bad('invalid JSON body');
  }
}

function sameSecret(a, b) {
  const digest = (s) => crypto.createHash('sha256').update(String(s || '')).digest();
  return crypto.timingSafeEqual(digest(a), digest(b));
}

function writeAtomic(file, text, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
  const fd = fs.openSync(tmp, 'wx', mode);
  try { fs.writeSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try { fs.renameSync(tmp, file); } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
}

/**
 * Runs a program without a shell and gives each printed line to `onLine`. It is stopped, with everything it started, when it prints nothing for
 * `stepMs` (build-images.js prints one line per step, so this is the time one step may take) or runs longer than `totalMs`.
 */
function runProgram(file, args, { cwd, env, onLine = () => {}, stepMs, totalMs }) {
  return new Promise((resolve, reject) => {
    const own = process.platform !== 'win32';
    const child = spawn(file, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], detached: own });
    let stopped = null;
    const stop = (why) => {
      stopped ||= why;
      try { if (own) process.kill(-child.pid, 'SIGKILL'); else child.kill('SIGKILL'); } catch { /* already gone */ }
    };
    let step;
    const restart = () => { clearTimeout(step); step = setTimeout(() => stop(`One step took longer than ${Math.round(stepMs / 60e3)} minutes and was stopped.`), stepMs); };
    const total = setTimeout(() => stop(`The build took longer than ${Math.round(totalMs / 60e3)} minutes and was stopped.`), totalMs);
    restart();
    for (const stream of [child.stdout, child.stderr]) {
      let rest = '';
      stream.setEncoding('utf8');
      stream.on('data', (text) => {
        restart();
        const lines = (rest + text).split(/\r?\n/);
        rest = lines.pop();
        for (const line of lines) onLine(line);
      });
      stream.on('end', () => { if (rest) onLine(rest); });
    }
    const done = () => { clearTimeout(step); clearTimeout(total); };
    child.on('error', (e) => { done(); reject(e); });
    child.on('close', (code) => {
      done();
      if (stopped) reject(new Error(stopped));
      else if (code === 0) resolve();
      else reject(new Error(`it ended with code ${code}`));
    });
  });
}

/** The Claude Code package the source itself pins; ORKEST_AGENT_PACKAGE can name another exact version. */
function pinnedAgentPackage(repoDir) {
  const { agents } = JSON.parse(fs.readFileSync(path.join(repoDir, 'licensing', 'contract', 'agents.json'), 'utf8'));
  return agents.claude.package;
}

function createBuilder(config) {
  const {
    repoDir, releasesDir, stateDir, publicKeyFile, baseImage, authToken, buildRunner, commandRunner,
    pushRegistry = '127.0.0.1:5001',
    uvImage = '',
    versionBase = '0.1.0',
    publicPins = DEFAULT_PINS.split(','),
    registryContainer = '',
    stepTimeoutMs = 30 * 60e3,
    totalTimeoutMs = 2 * 3600e3,
    minFreeGb = 5,
    now = () => Date.now(),
  } = config;
  if (typeof authToken !== 'string' || authToken.length < 32) throw new Error('ORKEST_BUILDER_TOKEN must be at least 32 characters. The builder does not start without it.');
  if (!/^\d+\.\d+\.\d+$/.test(versionBase)) throw new Error('ORKEST_RELEASE_VERSION must look like 1.2.3');
  if (!stateDir) throw new Error('ORKEST_BUILDER_STATE_DIR is not set');

  const contract = (name) => require(path.join(repoDir, 'licensing', 'contract', name));
  const { editionForCapabilities } = contract('capabilities.js');
  const { providersOf, profileOf, releaseFile } = contract('release-profile.js');
  const editions = contract('custom-editions.js').loadCatalog(path.join(repoDir, 'licensing', 'editions'));
  const agentPackage = config.agentPackage || pinnedAgentPackage(repoDir);

  // build-images.js writes its release file here. Were it the live folder, customers would see a release before it was checked.
  const buildOutput = path.join(repoDir, 'licensing', 'releases');
  fs.mkdirSync(releasesDir, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  if (fs.existsSync(buildOutput)) {
    const a = fs.statSync(buildOutput, { bigint: true });
    const b = fs.statSync(releasesDir, { bigint: true });
    if (a.dev === b.dev && a.ino === b.ino) throw new Error('The live releases folder is also mounted as the source\'s licensing/releases. Give that mount a folder of its own (see instabox/compose.yaml).');
  }

  // ---- jobs, kept on disk
  const jobsFile = path.join(stateDir, 'jobs.json');
  const jobs = new Map((fs.existsSync(jobsFile) ? JSON.parse(fs.readFileSync(jobsFile, 'utf8')) : []).map((j) => [j.id, j]));
  const inFlight = (j) => j.state === 'queued' || j.state === 'running';
  const save = () => {
    for (const j of [...jobs.values()].slice(0, Math.max(0, jobs.size - MAX_JOBS))) if (!inFlight(j)) jobs.delete(j.id);
    writeAtomic(jobsFile, `${JSON.stringify([...jobs.values()], null, 1)}\n`, 0o600);
  };
  const at = () => new Date(now()).toISOString();
  const interrupted = [...jobs.values()].filter(inFlight);
  for (const j of interrupted) Object.assign(j, { state: 'failed', phase: 'failed', finishedAt: at(), error: 'The builder was restarted during this build. Start the build again.' });
  if (interrupted.length) save();

  let queue = Promise.resolve();
  let active = null;
  const enqueue = (work) => { queue = queue.then(work, work); return queue; };
  const run = commandRunner || ((file, args, opts) => runProgram(file, args, { stepMs: stepTimeoutMs, totalMs: totalTimeoutMs, env: process.env, ...opts }));

  function pushLog(job, line) {
    const clean = String(line || '').trim();
    if (!clean) return;
    job.logTail.push(clean.slice(0, 500));
    if (job.logTail.length > MAX_LOG_LINES) job.logTail.shift();
    const step = /^(building|pulling) (\S+)/.exec(clean);
    if (step) { job.phase = `${step[1]} ${step[2].split('/').pop().split(':')[0].replace(/@.*/, '')}`; save(); }
  }

  /** Only options that exist for a customer: the provider's own module.json decides. */
  function customerProviders(value) {
    const providers = providersOf(value);
    for (const [kind, name] of Object.entries(providers)) {
      const file = path.join(repoDir, 'modules', 'providers', kind, name, 'module.json');
      const meta = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null;
      if (meta?.profile?.customerSelectable !== true) throw bad(`'${name}' is not available for customers yet (${kind}).`);
    }
    return providers;
  }

  async function buildImages(job, outDir, onLine) {
    const args = [
      path.join(repoDir, 'Others', 'distribution', 'build', 'build-images.js'),
      '--edition', job.edition, '--version', job.version, '--registry', pushRegistry,
      '--base-image', baseImage, '--agent-package', agentPackage, '--public-key', publicKeyFile,
      '--auth', job.providers.auth, '--memory', job.providers.memory, '--secrets', job.providers.secrets,
      '--out', outDir, '--push', 'yes',
      ...publicPins.flatMap((pin) => ['--public', pin]),
      ...(uvImage ? ['--uv-image', uvImage] : []),
    ];
    const env = { ...process.env, NODE_ENV: 'production' };
    delete env.ORKEST_BUILDER_TOKEN; // nothing the build starts needs it
    await run(process.execPath, args, { cwd: repoDir, env, onLine });
  }

  /** The tags of this one build, and nothing else. The registry has the images; the engine's own copies are only in the way. */
  async function removeOwnTags(version) {
    const tags = [];
    await run('docker', ['image', 'ls', '--filter', `reference=${pushRegistry}/orkest/*:${version}`, '--format', '{{.Repository}}:{{.Tag}}'], { onLine: (l) => tags.push(l.trim()) });
    const own = tags.filter((t) => t.startsWith(`${pushRegistry}/orkest/`) && t.endsWith(`:${version}`));
    if (own.length) await run('docker', ['image', 'rm', ...own], {});
  }

  function publish(job, file) {
    const release = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (release.edition !== job.edition || release.version !== job.version || (release.profile || 'default') !== job.profile ||
        !release.services || !Object.values(release.services).length || Object.values(release.services).some((s) => !/^sha256:[0-9a-f]{64}$/.test(s?.digest || ''))) {
      throw new Error('The build wrote a release file that does not match what was asked for.');
    }
    const dir = path.join(releasesDir, 'clients', job.clientId);
    const live = path.join(dir, path.basename(file));
    // The old release is written to `replaced` first: a crash between the two steps leaves it listed twice, never lost.
    if (fs.existsSync(live)) {
      const old = JSON.parse(fs.readFileSync(live, 'utf8'));
      writeAtomic(path.join(dir, 'replaced', `${path.basename(file, '.json')}--${old.version}.json`), `${JSON.stringify({ ...old, replacedAt: at() }, null, 2)}\n`);
    }
    writeAtomic(live, `${JSON.stringify({ ...release, clientId: job.clientId, deploymentModel: job.deploymentModel, buildId: job.id }, null, 2)}\n`);
  }

  async function runJob(job) {
    active = job.id;
    Object.assign(job, { state: 'running', phase: 'preparing', startedAt: at() });
    save();
    let outDir = null;
    try {
      const disk = fs.statfsSync(os.tmpdir());
      const free = Math.floor((disk.bavail * disk.bsize) / 1024 ** 3);
      if (free < minFreeGb) throw new Error(`Only ${free} GB of disk space is free on the build server; ${minFreeGb} GB is needed.`);
      outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'orkest-build-'));
      const result = path.join(buildOutput, releaseFile(job.edition, job.profile));
      fs.rmSync(result, { force: true }); // left by an earlier build: it must not be taken for this one's
      await (buildRunner || buildImages)(job, outDir, (line) => pushLog(job, line));
      if (!fs.existsSync(result)) throw new Error('The build ended without a release file.');
      job.phase = 'publishing';
      publish(job, result);
      Object.assign(job, { state: 'ready', phase: 'ready', error: null });
    } catch (e) {
      const last = job.logTail.at(-1);
      Object.assign(job, { state: 'failed', phase: 'failed', error: `The build failed: ${e.message}${last ? ` Last message: ${last}` : ''}` });
    } finally {
      job.finishedAt = at();
      active = null;
      if (outDir) fs.rmSync(outDir, { recursive: true, force: true });
      if (!buildRunner) await removeOwnTags(job.version).catch((e) => console.error(`builder: own tags of ${job.version} were not removed: ${e.message}`));
      save();
    }
  }

  function start(body) {
    const edition = Array.isArray(body.capabilities) ? editionForCapabilities(body.capabilities, editions) : null;
    if (!edition) throw bad('No exact edition matches the selected capabilities.');
    if (!CLIENT_ID.test(body.clientId || '')) throw bad('clientId is needed: every build is for one client.');
    const deploymentModel = body.deploymentModel || 'local-docker';
    if (!DEPLOYMENT_MODELS.has(deploymentModel)) throw bad('This deployment model is not available yet.');
    let providers;
    try { providers = customerProviders(body.providers); } catch (e) { throw bad(e.message); }
    const profile = profileOf(providers);
    const same = [...jobs.values()].find((j) => inFlight(j) && j.clientId === body.clientId && j.edition === edition && j.profile === profile && j.deploymentModel === deploymentModel);
    if (same) return same;
    const stamp = at().replace(/\D/g, '').slice(0, 14);
    const job = {
      id: `b${crypto.randomBytes(8).toString('hex')}`,
      // Unique, and it says nothing about the client: a customer who can pull a repository may be able to list its tags.
      version: `${versionBase}-b${stamp}.${crypto.randomBytes(3).toString('hex')}`,
      clientId: body.clientId, edition, profile, providers, deploymentModel, capabilities: [...body.capabilities].sort(),
      state: 'queued', phase: 'waiting for its turn', createdAt: at(), startedAt: null, finishedAt: null, logTail: [], error: null,
    };
    jobs.set(job.id, job);
    save();
    enqueue(() => runJob(job));
    return job;
  }

  let collecting = false;
  function collectGarbage() {
    if (!registryContainer) throw bad('ORKEST_REGISTRY_CONTAINER is not set, so the registry\'s disk space is not freed.', 503);
    if (collecting) return;
    collecting = true;
    // In the same queue as the builds: the registry must not receive an image while it is being cleaned.
    enqueue(async () => {
      collecting = false; // images deleted from now on need another run
      await run('docker', ['exec', registryContainer, 'orkest-registry-gc'], {});
    }).catch((e) => console.error(`builder: the registry's disk space was not freed: ${e.message}`));
  }

  const server = http.createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && pathname === '/healthz') return json(res, 200, { ok: true, active });
      const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
      if (!m || !sameSecret(m[1], authToken)) return json(res, 401, { error: 'builder authentication required' });
      if (req.method === 'POST' && pathname === '/builds') return json(res, 202, start(await readJson(req)));
      if (req.method === 'POST' && pathname === '/garbage-collect') { collectGarbage(); return json(res, 202, { ok: true }); }
      const id = pathname.startsWith('/builds/') ? pathname.slice(8) : '';
      if (req.method === 'GET' && JOB_ID.test(id)) return jobs.has(id) ? json(res, 200, jobs.get(id)) : json(res, 404, { error: 'This build is not known. Start it again.' });
      return json(res, 404, { error: 'not found' });
    } catch (e) {
      if (!e.status) console.error(`builder: ${e.stack || e}`);
      return json(res, e.status || 500, { error: e.status ? e.message : 'builder error' });
    }
  });
  server.idle = () => queue;
  return server;
}

if (require.main === module) {
  try {
    const env = process.env;
    const need = (k) => { if (!env[k]) throw new Error(`${k} is not set`); return env[k]; };
    const server = createBuilder({
      repoDir: need('ORKEST_REPO_DIR'),
      releasesDir: need('ORKEST_RELEASES_DIR'),
      stateDir: need('ORKEST_BUILDER_STATE_DIR'),
      publicKeyFile: need('ORKEST_PUBLIC_KEY_FILE'),
      baseImage: need('ORKEST_BASE_IMAGE'),
      authToken: need('ORKEST_BUILDER_TOKEN'),
      agentPackage: env.ORKEST_AGENT_PACKAGE || '',
      pushRegistry: env.ORKEST_PUSH_REGISTRY || '127.0.0.1:5001',
      registryContainer: env.ORKEST_REGISTRY_CONTAINER || '',
      uvImage: env.ORKEST_UV_IMAGE || '',
      versionBase: env.ORKEST_RELEASE_VERSION || '0.1.0',
      publicPins: (env.ORKEST_PUBLIC_PINS || DEFAULT_PINS).split(',').map((s) => s.trim()).filter(Boolean),
      stepTimeoutMs: Number(env.ORKEST_BUILD_STEP_MINUTES || 30) * 60e3,
      totalTimeoutMs: Number(env.ORKEST_BUILD_TOTAL_MINUTES || 120) * 60e3,
    });
    const port = Number(env.ORKEST_BUILDER_PORT || 8444);
    const bind = env.ORKEST_BUILDER_BIND || '0.0.0.0';
    server.listen(port, bind, () => console.log(`orkest-builder listening on ${bind}:${port}`));
  } catch (e) {
    console.error(`builder: ${e.message}`);
    process.exitCode = 1;
  }
}

module.exports = { createBuilder, runProgram, pinnedAgentPackage };
