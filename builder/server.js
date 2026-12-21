#!/usr/bin/env node
'use strict';
/**
 * On-demand release builder (internal InstaBox service, never published publicly).
 *
 * Called ONLY by `orkest-license-server` over the internal Docker network:
 *   POST /builds            { capabilities: string[] }  -> 202 { edition, state, ... }
 *   GET  /builds/:edition                               -> 200 { edition, state, phase, logTail, error, ... }
 *   GET  /healthz                                       -> 200 { ok: true, activeEdition }
 *
 * Security & disk rules:
 *  - Never holds `signing-key.pem` — only `signing-public.pem`.
 *  - Never receives client secrets or access codes.
 *  - Deduplicates concurrent builds for the same edition.
 *  - Pushes to the loopback-only registry (127.0.0.1:5001) sharing /data/orkest-registry.
 *  - Atomically writes `<releasesDir>/<edition>.json` (temp file + rename).
 *  - Prunes temp `--out` context folders and temporary push tags after every run to protect the 20 GiB disk.
 */
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const MAX_LOG_LINES = 60;
const EDITION_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

const json = (res, status, body) => {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(text),
  });
  res.end(text);
};

async function readJson(req, maxBytes = 16 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
  } catch {
    throw Object.assign(new Error('invalid JSON body'), { status: 400 });
  }
}

function sameSecret(a, b) {
  const x = crypto.createHash('sha256').update(String(a || '')).digest();
  const y = crypto.createHash('sha256').update(String(b || '')).digest();
  return crypto.timingSafeEqual(x, y);
}

function createBuilder(config) {
  const {
    repoDir,
    releasesDir,
    publicKeyFile,
    pushRegistry = '127.0.0.1:5001',
    baseImage,
    agentPackage,
    uvImage = '',
    version = '0.1.0',
    publicPins = ['postgres=17-alpine', 'keycloak=26.3', 'openbao=2.7.3', 'temporal=1.29.0'],
    authToken = '',
    buildRunner,
  } = config;

  const { loadCatalog } = require(path.join(repoDir, 'licensing', 'contract', 'custom-editions.js'));
  const { editionForCapabilities } = require(path.join(repoDir, 'licensing', 'contract', 'capabilities.js'));
  const editions = loadCatalog(path.join(repoDir, 'licensing', 'editions'));

  /** @type {Map<string, object>} */
  const jobs = new Map();
  let queueChain = Promise.resolve();
  let activeEdition = null;

  function resolveEdition(capabilities) {
    return editionForCapabilities(capabilities, editions);
  }

  function releaseExists(edition) {
    return fs.existsSync(path.join(releasesDir, `${edition}.json`));
  }

  function pushLog(job, line) {
    const clean = String(line || '').trim();
    if (!clean) return;
    job.logTail.push(clean);
    if (job.logTail.length > MAX_LOG_LINES) job.logTail.shift();
    if (/saving |pushing |\[push\]/i.test(clean)) job.phase = 'pushing';
    else if (/building |build/i.test(clean)) job.phase = 'building';
  }

  function writeReleaseAtomic(edition, sourceFile) {
    fs.mkdirSync(releasesDir, { recursive: true });
    const target = path.join(releasesDir, `${edition}.json`);
    const tmp = path.join(releasesDir, `.${edition}.${process.pid}.${Date.now()}.tmp`);
    const content = fs.readFileSync(sourceFile);
    // Validate JSON before swapping into the live releases directory.
    JSON.parse(content.toString('utf8'));
    fs.writeFileSync(tmp, content, { mode: 0o644 });
    fs.renameSync(tmp, target);
  }

  function defaultBuildRunner(edition, outDir, onLine) {
    return new Promise((resolve, reject) => {
      const script = path.join(repoDir, 'Others', 'distribution', 'build', 'build-images.js');
      const args = [
        script,
        '--edition', edition,
        '--version', version,
        '--registry', pushRegistry,
        '--base-image', baseImage,
        '--agent-package', agentPackage,
        '--public-key', publicKeyFile,
        '--out', outDir,
        '--push', 'yes',
      ];
      for (const pin of publicPins) args.push('--public', pin);
      if (uvImage) args.push('--uv-image', uvImage);

      const child = spawn(process.execPath, args, {
        cwd: repoDir,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, NODE_ENV: 'production' },
      });
      const onChunk = (chunk) => {
        for (const line of String(chunk).split(/\r?\n/)) onLine(line);
      };
      child.stdout.on('data', onChunk);
      child.stderr.on('data', onChunk);
      child.on('error', reject);
      child.on('close', (code) => {
        if (code === 0) resolve();
        else reject(new Error(`build-images exited with code ${code}`));
      });
    });
  }

  function pruneTempTags(edition) {
    const prefixes = [
      `${pushRegistry}/orkest/studio-${edition}:${version}`,
      `${pushRegistry}/orkest/agent-${edition}:${version}`,
      `${pushRegistry}/orkest/pega-parser-${edition}:${version}`,
      `${pushRegistry}/orkest/egress-proxy:${version}`,
    ];
    return new Promise((resolve) => {
      const child = spawn('docker', ['image', 'rm', ...prefixes], { stdio: 'ignore' });
      child.on('error', () => resolve());
      child.on('close', () => resolve());
    });
  }

  async function runJob(job) {
    activeEdition = job.edition;
    job.state = 'running';
    job.phase = 'building';
    job.startedAt = new Date().toISOString();
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), `orkest-build-${job.edition}-`));
    try {
      const runner = buildRunner || defaultBuildRunner;
      await runner(job.edition, outDir, (line) => pushLog(job, line));
      const candidate = path.join(outDir, `${job.edition}.json`);
      const fallback = path.join(outDir, 'release.json');
      const liveTarget = path.join(releasesDir, `${job.edition}.json`);
      const releaseSrc = fs.existsSync(candidate) ? candidate : fs.existsSync(fallback) ? fallback : null;
      if (releaseSrc) {
        job.phase = 'finalizing';
        writeReleaseAtomic(job.edition, releaseSrc);
      } else if (!fs.existsSync(liveTarget)) {
        throw new Error(`Build finished without writing release JSON for ${job.edition}.`);
      }
      job.state = 'ready';
      job.phase = 'ready';
      job.finishedAt = new Date().toISOString();
      job.error = null;
    } catch (err) {
      job.state = 'failed';
      job.phase = 'failed';
      job.finishedAt = new Date().toISOString();
      job.error = err instanceof Error ? err.message : String(err);
      pushLog(job, `ERROR: ${job.error}`);
    } finally {
      activeEdition = null;
      fs.rmSync(outDir, { recursive: true, force: true });
      if (!buildRunner) await pruneTempTags(job.edition);
    }
  }

  function startOrGet(capabilities) {
    const edition = resolveEdition(capabilities);
    if (!edition) {
      throw Object.assign(new Error('No exact edition matches the selected capabilities.'), { status: 400 });
    }
    if (releaseExists(edition)) {
      const existing = jobs.get(edition);
      return existing && existing.state === 'ready'
        ? existing
        : {
            edition,
            state: 'ready',
            phase: 'ready',
            startedAt: existing?.startedAt || new Date().toISOString(),
            finishedAt: existing?.finishedAt || new Date().toISOString(),
            logTail: existing?.logTail || [],
            error: null,
          };
    }
    const current = jobs.get(edition);
    if (current && (current.state === 'queued' || current.state === 'running')) {
      return current;
    }
    const job = {
      edition,
      capabilities: [...capabilities].sort(),
      state: 'queued',
      phase: 'queued',
      startedAt: new Date().toISOString(),
      finishedAt: null,
      logTail: [],
      error: null,
    };
    jobs.set(edition, job);
    queueChain = queueChain.then(() => runJob(job), () => runJob(job));
    return job;
  }

  function getStatus(edition) {
    if (!EDITION_RE.test(edition)) return null;
    const job = jobs.get(edition);
    if (job) return job;
    if (releaseExists(edition)) {
      return {
        edition,
        state: 'ready',
        phase: 'ready',
        startedAt: null,
        finishedAt: null,
        logTail: [],
        error: null,
      };
    }
    return null;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/healthz') {
        return json(res, 200, { ok: true, activeEdition });
      }
      if (authToken) {
        const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
        if (!m || !sameSecret(m[1], authToken)) {
          return json(res, 401, { error: 'builder authentication required' });
        }
      }
      if (req.method === 'POST' && url.pathname === '/builds') {
        const body = await readJson(req);
        const job = startOrGet(body.capabilities);
        return json(res, job.state === 'ready' ? 200 : 202, job);
      }
      const match = /^\/builds\/([a-z0-9][a-z0-9-]{0,63})$/.exec(url.pathname);
      if (req.method === 'GET' && match) {
        const job = getStatus(match[1]);
        if (!job) return json(res, 404, { error: 'build not found' });
        return json(res, 200, job);
      }
      return json(res, 404, { error: 'not found' });
    } catch (err) {
      return json(res, err.status || 500, { error: err.status ? err.message : 'builder error' });
    }
  });

  server.startOrGet = startOrGet;
  server.getStatus = getStatus;
  server.resolveEdition = resolveEdition;
  return server;
}

if (require.main === module) {
  const need = (k) => {
    if (!process.env[k]) throw new Error(`${k} is not set`);
    return process.env[k];
  };
  const publicPins = (process.env.ORKEST_PUBLIC_PINS || 'postgres=17-alpine,keycloak=26.3,openbao=2.7.3,temporal=1.29.0')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const server = createBuilder({
    repoDir: need('ORKEST_REPO_DIR'),
    releasesDir: need('ORKEST_RELEASES_DIR'),
    publicKeyFile: need('ORKEST_PUBLIC_KEY_FILE'),
    pushRegistry: process.env.ORKEST_PUSH_REGISTRY || '127.0.0.1:5001',
    baseImage: need('ORKEST_BASE_IMAGE'),
    agentPackage: need('ORKEST_AGENT_PACKAGE'),
    uvImage: process.env.ORKEST_UV_IMAGE || '',
    version: process.env.ORKEST_RELEASE_VERSION || '0.1.0',
    publicPins,
    authToken: process.env.ORKEST_BUILDER_TOKEN || '',
  });
  const port = Number(process.env.ORKEST_BUILDER_PORT || 8444);
  const bind = process.env.ORKEST_BUILDER_BIND || '0.0.0.0';
  server.listen(port, bind, () => {
    console.log(`orkest-builder listening on ${bind}:${port}`);
  });
}

module.exports = { createBuilder };
