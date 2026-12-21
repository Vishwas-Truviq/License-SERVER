#!/usr/bin/env node
'use strict';
/**
 * The access server (vendor side). Public: POST /v1/redeem (an access code in, a signed product manifest and short-lived pull access out),
 * GET /token (Docker registry token authentication), GET /.well-known/jwks.json. Admin (bearer token, loopback only by default):
 * clients, codes, revoke, audit, and the dashboard at /admin/. It never compiles anything and never receives a client's secrets.
 *
 *   ORKEST_ACCESS_DATA_DIR  where state and the audit log live             ORKEST_ACCESS_PEPPER  >= 32 characters, keys the code hashes
 *   ORKEST_ADMIN_TOKEN      >= 32 characters, for /admin                    ORKEST_REGISTRY_HOST  e.g. registry.example.com
 *   ORKEST_SIGNING_KEY_FILE Ed25519 private key (PEM) that signs manifests  ORKEST_TOKEN_KEY_FILE EC P-256 private key (PEM) for registry tokens
 *   ORKEST_RELEASES_DIR     releases/<edition>.json (tags and digests)      ORKEST_EDITIONS_DIR   editions/<edition>.json (the fixed editions)
 *   ORKEST_PORT (8443) / ORKEST_BIND (127.0.0.1) / ORKEST_ADMIN_LOCAL_ONLY (true)
 * No secret is ever printed or logged; the audit log holds ids only.
 */
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { signLicense } = require('../sign-license.js');
const { signManifest } = require('../contract/manifest.js');
const { applyBundle } = require('../contract/bundle.js');
const { Store } = require('./store.js');
const { TokenIssuer } = require('./registry-token.js');
const { RateLimiter } = require('./rate-limit.js');
const { editionForCapabilities } = require('../contract/capabilities.js');

const json = (res, status, body, headers = {}) => {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(text),
    ...headers,
  });
  res.end(text);
};
const sameSecret = (a, b) => {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};

async function readBody(req, max = 16 * 1024) {
  const chunks = [];
  let n = 0;
  for await (const c of req) {
    n += c.length;
    if (n > max) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(c);
  }
  try {
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf-8')) : {};
  } catch {
    throw Object.assign(new Error('the body is not JSON'), { status: 400 });
  }
}

/** The fixed editions of a folder and the optional shared `_bundle.json` fragment. */
const { providersOf, profileOf, releaseFile, profileServices } = require('../contract/release-profile.js');

function loadEditions(dir) {
  const out = require('../contract/custom-editions.js').loadCatalog(dir);
  const fragmentFile = path.join(dir, '_bundle.json');
  const fragment = fs.existsSync(fragmentFile) ? JSON.parse(fs.readFileSync(fragmentFile, 'utf-8')) : null;
  return { editions: out, fragment };
}

/** Everything the server needs, injected (tests pass their own folders, keys and clock). Returns an http.Server that is not listening yet. */
function createServer(config) {
  const now = config.now || (() => Date.now());
  const store = new Store({ dir: config.dataDir, pepper: config.pepper, now });
  const { editions, fragment } = loadEditions(config.editionsDir);
  // A release is the edition's own file plus the shared _bundle.json (the images every edition's sign-in and secret store use); the edition's file wins.
  const releaseOf = (id, profile = 'default') => {
    const f = path.join(config.releasesDir, releaseFile(id, profile));
    if (!fs.existsSync(f)) return null;
    const r = JSON.parse(fs.readFileSync(f, 'utf-8'));
    const shared = path.join(config.releasesDir, '_bundle.json');
    return fs.existsSync(shared)
      ? { ...r, services: { ...JSON.parse(fs.readFileSync(shared, 'utf-8')).services, ...r.services } }
      : r;
  };
  const issuer = new TokenIssuer({
    privateKeyPem: config.tokenKeyPem,
    issuer: config.tokenIssuer || 'orkest-access',
    service: config.registryService || config.registryHost,
    ttlSeconds: config.registryTokenSeconds || 300,
    now,
  });
  const redeemLimiter = new RateLimiter({
    limit: config.redeemPerMinute || 10,
    windowMs: 60e3,
    failLimit: config.failLimit || 5,
    lockMs: config.lockMinutes ? config.lockMinutes * 60e3 : 15 * 60e3,
    now,
  });
  const tokenLimiter = new RateLimiter({ limit: 120, windowMs: 60e3, failLimit: 10, lockMs: 5 * 60e3, now });
  const pullSecretSeconds = config.pullSecretSeconds || 3600;
  const adminLocalOnly = config.adminLocalOnly !== false;
  const dashboard = fs.readFileSync(path.join(__dirname, 'dashboard.html'), 'utf-8');

  /** The signed manifest of one edition for one client: the fixed edition plus the release's tags and digests. */
  function buildManifest(record) {
    const rawEdition = editions.get(record.edition);
    const release = rawEdition && releaseOf(rawEdition.id, record.profile);
    if (!rawEdition || !release) throw Object.assign(new Error('this edition has no release yet'), { status: 503 });
    if (release.licenseKeyFingerprint && (
      !Array.isArray(release.engines) || !Array.isArray(release.purchasedModules) ||
      JSON.stringify([...release.engines].sort()) !== JSON.stringify([...rawEdition.expectedEngines].sort()) ||
      JSON.stringify([...release.purchasedModules].sort()) !== JSON.stringify([...rawEdition.selectModules].sort())
    )) {
      throw Object.assign(new Error('the published release no longer matches the commercial selection; rebuild it'), { status: 503 });
    }
    const providers = providersOf(release.providers);
    const profile = record.profile || 'default';
    if ((release.profile && release.profile !== profile) ||
        (record.providers && profileOf(record.providers) !== profileOf(providers))) {
      throw Object.assign(new Error('the release provider configuration differs from the access grant'), { status: 503 });
    }
    if (profile !== 'default' && profileOf(providers) !== profile) {
      throw Object.assign(new Error('the release provider profile is invalid'), { status: 503 });
    }
    const edition = profileServices(fragment ? applyBundle(rawEdition, fragment, providers) : rawEdition, profile);
    const services = edition.services.map((s) => {
      const r = release.services[s.id];
      if (!r) throw Object.assign(new Error(`the release has no image for service '${s.id}'`), { status: 503 });
      return { ...s, tag: r.tag, digest: r.digest };
    });
    const t = now();
    const manifest = {
      schema: 1,
      product: 'orkest-ai',
      edition: edition.id,
      version: release.version,
      profile,
      providers,
      ...(release.inventorySha256 ? { inventorySha256: release.inventorySha256 } : {}),
      issuedAt: new Date(t).toISOString(),
      expiresAt: new Date(
        Math.min(Date.parse(record.expiresAt), t + (config.manifestDays || 30) * 86400e3),
      ).toISOString(),
      modules: release.modules,
      registry: {
        host: config.registryHost,
        repositories: [...new Set(services.filter((s) => s.source === 'private').map((s) => s.image))],
      },
      services,
      settings: edition.settings,
      ...(edition.bundle ? { bundle: edition.bundle } : {}),
    };
    if (release.licenseKeyFingerprint !== undefined) {
      const key = config.runtimeSigningKeyPem ?? config.signingKeyPem;
      const publicKey = crypto.createPublicKey(key).export({ type: 'spki', format: 'der' });
      const fingerprint = crypto.createHash('sha256').update(publicKey).digest('hex');
      if (
        fingerprint !== release.licenseKeyFingerprint ||
        !Array.isArray(release.engineModules) ||
        !release.engineModules.every((id) => release.modules.includes(id))
      ) {
        throw Object.assign(new Error('runtime licensing is misconfigured for this release'), { status: 503 });
      }
      const studio = services.find((service) => service.id === 'studio');
      if (!studio) throw Object.assign(new Error('runtime licensing requires a Studio service'), { status: 503 });
      studio.env = { ...studio.env, ORKEST_LICENSE_FILE: '/etc/orkest/runtime-license.json' };
      studio.binds = [
        ...(studio.binds ?? []),
        { path: 'runtime-license.json', target: studio.env.ORKEST_LICENSE_FILE, readOnly: true },
      ];
      manifest.runtimeLicense = signLicense(
        {
          client: record.clientId,
          modules: release.engineModules,
          expiresAt: record.expiresAt,
        },
        key,
      );
    }
    return signManifest(manifest, config.signingKeyPem);
  }
  const repositoriesOf = (record) => {
    try {
      return buildManifest(record).manifest.registry.repositories;
    } catch {
      return [];
    }
  };
  const normalizedIp = (ip) => String(ip || '').replace(/^::ffff:/, '');
  const trustedProxyIps = new Set((config.trustedProxyIps || '').split(',').map((ip) => normalizedIp(ip.trim())).filter((ip) => net.isIP(ip)));
  const ipOf = (req) => {
    const peer = normalizedIp(req.socket.remoteAddress) || 'unknown';
    const forwarded = normalizedIp(String(req.headers['x-forwarded-for'] || '').split(',')[0].trim());
    return config.trustProxy && trustedProxyIps.has(peer) && net.isIP(forwarded) ? forwarded : peer;
  };
  const isLoopback = (ip) => ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';

  const boardUrl = config.boardUrl ? new URL(config.boardUrl) : null;
  if (boardUrl && (typeof config.boardToken !== 'string' || config.boardToken.length < 32 ||
      (boardUrl.protocol !== 'https:' && !(boardUrl.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(boardUrl.hostname))) ||
      boardUrl.username || boardUrl.password || boardUrl.search || boardUrl.hash)) {
    throw new Error('Access Board requires HTTPS (or local HTTP) and a service token.');
  }

  async function boardCall(operation, body) {
    const endpoint = new URL('/api/v1/internal/distribution/' + operation, boardUrl);
    let reply;
    try {
      reply = await fetch(endpoint, {
        method: 'POST',
        headers: { authorization: 'Bearer ' + config.boardToken, 'content-type': 'application/json' },
        body: JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(10000),
      });
    } catch {
      throw Object.assign(new Error('Access Board is unavailable. Retry later.'), { status: 503 });
    }
    if (reply.status === 403) throw Object.assign(new Error('this access code is not valid'), { status: 403 });
    if (!reply.ok) throw Object.assign(new Error('Access Board is unavailable. Retry later.'), { status: 503 });
    return reply.json();
  }

  /** A provider may be sold only when its own module.json marks it customer-selectable (never a test double, placeholder or unqualified adapter). */
  function customerProviders(providers) {
    try {
      return Object.entries(providersOf(providers)).every(([kind, name]) => {
        const meta = JSON.parse(fs.readFileSync(path.join(config.providersDir || path.join(__dirname, '..', '..', 'modules', 'providers'), kind, name, 'module.json'), 'utf8'));
        return meta.profile?.customerSelectable === true;
      });
    } catch {
      return false; // unknown or unreadable provider metadata is never offered
    }
  }

  function customerRelease(edition, release) {
    return customerProviders(release?.providers) && !!release?.licenseKeyFingerprint && /^[a-f0-9]{64}$/.test(release.inventorySha256 || '') &&
      Array.isArray(release.purchasedModules) && Array.isArray(release.engines) &&
      JSON.stringify([...release.engines].sort()) === JSON.stringify([...editions.get(edition).expectedEngines].sort()) &&
      JSON.stringify([...release.purchasedModules].sort()) === JSON.stringify([...editions.get(edition).selectModules].sort());
  }

  function boardRecord(grant) {
    const capabilities = grant.capabilities.map((capability) => capability.pack_slug + '/' + capability.capability_slug).sort();
    const edition = editionForCapabilities(capabilities, editions);
    if (!edition) throw Object.assign(new Error('No exact release exists for the purchased capabilities.'), { status: 503 });
    const profile = grant.profile || 'default';
    const release = releaseOf(edition, profile);
    if (!customerRelease(edition, release)) {
      throw Object.assign(new Error('This purchase has no verified customer release yet.'), { status: 503 });
    }
    return {
      id: grant.activation_id, boardActivation: grant.activation_id, clientId: grant.client.id,
      capabilities, edition, profile, providers: providersOf(release.providers), expiresAt: grant.expires_at,
    };
  }

  function availableProfiles(capabilities) {
    const edition = editionForCapabilities(capabilities, editions);
    if (!edition || !fs.existsSync(config.releasesDir)) return [];
    const profiles = [];
    for (const file of fs.readdirSync(config.releasesDir)) {
      if (file !== edition + '.json' && !(file.startsWith(edition + '--') && file.endsWith('.json'))) continue;
      const profile = file === edition + '.json' ? 'default' : file.slice(edition.length + 2, -5);
      try {
        const release = releaseOf(edition, profile);
        if (!customerRelease(edition, release) || profileOf(release.providers) !== profile) continue;
        const record = { clientId: 'release-preview', edition, profile, providers: providersOf(release.providers),
          expiresAt: new Date(now() + 86400e3).toISOString() };
        const manifest = buildManifest(record).manifest;
        profiles.push({ edition, profile, providers: manifest.providers, version: manifest.version,
          modules: manifest.modules, services: manifest.services.map((service) => service.id) });
      } catch {
        // Invalid release metadata is not offered to the operator.
      }
    }
    return profiles;
  }

  async function redeemBoard(body) {
    if (typeof body.code !== 'string' || !/^ork_[A-Za-z0-9_-]{43}$/.test(body.code) ||
        typeof body.machine !== 'string' || !body.machine.trim() || body.machine.length > 160) {
      throw Object.assign(new Error('this access code is not valid'), { status: 403 });
    }
    const request = { code: body.code, machine_id: body.machine, cli_version: String(body.managerVersion || '').slice(0, 40) };
    const preview = boardRecord(await boardCall('preview', request));
    // Resolve and sign before the authoritative installation counter is changed.
    buildManifest(preview);
    const committed = boardRecord(await boardCall('commit', { ...request, expected_capabilities: preview.capabilities }));
    if (!committed.boardActivation || committed.clientId !== preview.clientId || committed.edition !== preview.edition ||
        committed.expiresAt !== preview.expiresAt || committed.profile !== preview.profile || JSON.stringify(committed.capabilities) !== JSON.stringify(preview.capabilities) ||
        profileOf(committed.providers) !== profileOf(preview.providers)) {
      throw Object.assign(new Error('The access grant changed during redemption. Retry.'), { status: 503 });
    }
    return committed;
  }

  async function redeem(req, res) {
    const ip = ipOf(req);
    if (!redeemLimiter.allow(ip)) {
      store.audit('redeem.rate-limited', { ip: store.hash(ip).slice(0, 12) });
      return json(res, 429, { error: 'too many attempts; wait and try again' }, { 'retry-after': '60' });
    }
    const body = await readBody(req);
    if (boardUrl) {
      try {
        const record = await redeemBoard(body);
        const envelope = buildManifest(record);
        const pull = store.issuePullSecret(record, pullSecretSeconds);
        redeemLimiter.succeed(ip);
        store.audit('redeem.board-ok', { clientId: record.clientId, activationId: record.boardActivation, edition: record.edition });
        return json(res, 200, { envelope, registry: { host: config.registryHost,
          username: 'client-' + record.clientId, password: pull.secret, expiresAt: pull.expiresAt } });
      } catch (error) {
        if (error.status === 403) redeemLimiter.fail(ip);
        return json(res, error.status || 503, { error: error.status ? error.message : 'Access Board is unavailable. Retry later.' });
      }
    }
    const check = store.checkCode(body.code);
    if (!check.record || check.reason) {
      redeemLimiter.fail(ip);
      store.audit('redeem.denied', {
        reason: check.reason,
        codeId: check.record && check.record.id,
        ip: store.hash(ip).slice(0, 12),
      });
      return json(res, 403, { error: 'this access code is not valid' }); // the same answer for every reason
    }
    const record = check.record;
    let envelope;
    try {
      envelope = buildManifest(record);
    } catch (e) {
      store.audit('redeem.failed', { codeId: record.id, reason: e.message });
      return json(res, e.status || 500, { error: e.message });
    }
    redeemLimiter.succeed(ip);
    store.markRedeemed(record);
    const pull = store.issuePullSecret(record, pullSecretSeconds);
    store.audit('redeem.ok', {
      codeId: record.id,
      clientId: record.clientId,
      edition: record.edition,
      managerVersion: String(body.managerVersion || '').slice(0, 30),
    });
    return json(res, 200, {
      envelope,
      registry: {
        host: config.registryHost,
        username: `client-${record.clientId}`,
        password: pull.secret,
        expiresAt: pull.expiresAt,
      },
    });
  }

  async function token(req, res, url) {
    const ip = ipOf(req);
    if (!tokenLimiter.allow(ip)) return json(res, 429, { error: 'too many requests' });
    const m = /^Basic (.+)$/.exec(req.headers.authorization || '');
    const [, , password = ''] = m ? /^([^:]*):(.*)$/s.exec(Buffer.from(m[1], 'base64').toString('utf-8')) || [] : [];
    let code = store.checkPullSecret(password);
    if (code?.boardActivation) {
      try {
        if (!boardUrl) throw new Error('Access Board is unavailable');
        const grant = await boardCall('grant', { activation_id: code.boardActivation });
        if (grant.client_id !== code.clientId || grant.expires_at !== code.expiresAt || (grant.profile || 'default') !== code.profile ||
            JSON.stringify(grant.capabilities) !== JSON.stringify(code.capabilities)) code = null;
      } catch {
        code = null;
      }
    } else if (boardUrl) {
      code = null;
    }
    if (!code) {
      tokenLimiter.fail(ip);
      store.audit('token.denied', { ip: store.hash(ip).slice(0, 12) });
      return json(
        res,
        401,
        { errors: [{ code: 'UNAUTHORIZED', message: 'authentication required' }] },
        { 'www-authenticate': 'Basic realm="orkest"' },
      );
    }
    const access = issuer.grant(url.searchParams.getAll('scope'), repositoriesOf(code));
    const out = issuer.issue({ subject: `client-${code.clientId}`, access });
    return json(res, 200, {
      token: out.token,
      access_token: out.token,
      expires_in: out.expires_in,
      issued_at: out.issued_at,
    });
  }

  async function admin(req, res, url) {
    if (adminLocalOnly && !isLoopback(req.socket.remoteAddress))
      return json(res, 403, { error: 'the admin interface answers on this computer only' });
    if (req.method === 'GET' && (url.pathname === '/admin' || url.pathname === '/admin/')) {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy':
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
      });
      return res.end(dashboard);
    }
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    if (!m || !sameSecret(m[1], config.adminToken)) {
      store.audit('admin.denied', { path: url.pathname });
      return json(res, 401, { error: 'admin token required' });
    }
    if (req.method === 'GET' && url.pathname === '/admin/clients') return json(res, 200, store.listClients());
    if (req.method === 'POST' && url.pathname === '/admin/clients')
      return json(res, 201, store.createClient(await readBody(req)));
    if (req.method === 'GET' && url.pathname === '/admin/editions')
      return json(
        res,
        200,
        [...editions.values()].map((e) => ({ id: e.id, title: e.title, released: !!releaseOf(e.id) })),
      );
    if (req.method === 'GET' && url.pathname === '/admin/codes') return json(res, 200, store.listCodes());
    if (req.method === 'POST' && url.pathname === '/admin/codes') {
      if (boardUrl) return json(res, 409, { error: 'Issue access codes in the Access Board.' });
      const b = await readBody(req);
      if (!editions.has(b.edition)) return json(res, 400, { error: 'unknown edition' });
      let profile = b.profile || 'default';
      let release;
      try {
        release = releaseOf(b.edition, profile);
      } catch {
        return json(res, 400, { error: 'unknown release profile' });
      }
      if (profile !== 'default' && (!release || profileOf(release.providers) !== profile)) {
        return json(res, 400, { error: 'unknown release profile' });
      }
      const { code, record } = store.issueCode({
        clientId: b.clientId,
        edition: b.edition,
        profile,
        providers: release ? providersOf(release.providers) : undefined,
        expiresInDays: b.expiresInDays === undefined ? 30 : Number(b.expiresInDays),
        maxRedemptions: b.maxRedemptions === undefined ? 5 : Number(b.maxRedemptions),
      });
      return json(res, 201, {
        code,
        record,
        note: 'This is the only time the code is shown. Send it to the client over a secure channel.',
      });
    }
    const rev = /^\/admin\/codes\/(k[0-9a-f]+)\/revoke$/.exec(url.pathname);
    if (req.method === 'POST' && rev) return json(res, 200, store.revokeCode(rev[1]));
    if (req.method === 'GET' && url.pathname === '/admin/audit')
      return json(res, 200, {
        chain: store.verifyAudit(),
        entries: store.readAudit(Math.min(Number(url.searchParams.get('limit')) || 200, 1000)),
      });
    return json(res, 404, { error: 'not found' });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      if (req.method === 'POST' && url.pathname === '/internal/distribution/profiles') {
        if (!boardUrl || !sameSecret(req.headers.authorization, 'Bearer ' + config.boardToken)) {
          return json(res, 403, { error: 'Distribution service authentication required.' });
        }
        const body = await readBody(req);
        return json(res, 200, { profiles: availableProfiles(body.capabilities) });
      }
      if (req.method === 'POST' && url.pathname === '/internal/distribution/builds') {
        if (!boardUrl || !sameSecret(req.headers.authorization, 'Bearer ' + config.boardToken)) {
          return json(res, 403, { error: 'Distribution service authentication required.' });
        }
        if (!config.builderUrl) {
          return json(res, 503, { error: 'On-demand release builder is not configured.' });
        }
        const body = await readBody(req);
        const headers = { 'content-type': 'application/json' };
        if (config.builderToken) headers.authorization = 'Bearer ' + config.builderToken;
        const reply = await fetch(new URL('/builds', config.builderUrl), {
          method: 'POST',
          headers,
          body: JSON.stringify({ capabilities: body.capabilities }),
          redirect: 'error',
          signal: AbortSignal.timeout(15000),
        });
        const data = await reply.json().catch(() => ({ error: 'Builder returned invalid response.' }));
        return json(res, reply.status, data);
      }
      const buildStatusMatch = /^\/internal\/distribution\/builds\/([a-z0-9][a-z0-9-]{0,63})$/.exec(url.pathname);
      if (req.method === 'GET' && buildStatusMatch) {
        if (!boardUrl || !sameSecret(req.headers.authorization, 'Bearer ' + config.boardToken)) {
          return json(res, 403, { error: 'Distribution service authentication required.' });
        }
        if (!config.builderUrl) {
          return json(res, 503, { error: 'On-demand release builder is not configured.' });
        }
        const headers = {};
        if (config.builderToken) headers.authorization = 'Bearer ' + config.builderToken;
        const reply = await fetch(new URL('/builds/' + buildStatusMatch[1], config.builderUrl), {
          method: 'GET',
          headers,
          redirect: 'error',
          signal: AbortSignal.timeout(10000),
        });
        const data = await reply.json().catch(() => ({ error: 'Builder returned invalid response.' }));
        return json(res, reply.status, data);
      }
      if (req.method === 'GET' && url.pathname === '/v1/client-config') {
        return json(res, 200, {
          registryHost: config.registryHost,
          cliAvailable: !!(config.clientCliTgz && fs.existsSync(config.clientCliTgz)),
        });
      }
      if (req.method === 'GET' && url.pathname === '/download/orkest-cli.tgz') {
        if (!config.clientCliTgz || !fs.existsSync(config.clientCliTgz)) {
          return json(res, 404, { error: 'Client CLI package is not published yet.' });
        }
        const stat = fs.statSync(config.clientCliTgz);
        res.writeHead(200, {
          'content-type': 'application/gzip',
          'content-disposition': 'attachment; filename="orkest-cli.tgz"',
          'content-length': stat.size,
          'cache-control': 'no-store',
        });
        return fs.createReadStream(config.clientCliTgz).pipe(res);
      }
      if (req.method === 'POST' && url.pathname === '/v1/redeem') return await redeem(req, res);
      if (req.method === 'GET' && url.pathname === '/token') return await token(req, res, url);
      if (req.method === 'GET' && url.pathname === '/.well-known/jwks.json') return json(res, 200, issuer.jwks());
      if (req.method === 'GET' && url.pathname === '/healthz') return json(res, 200, { ok: true });
      if (url.pathname.startsWith('/admin')) return await admin(req, res, url);
      return json(res, 404, { error: 'not found' });
    } catch (e) {
      return json(res, e.status || 400, { error: e.status ? e.message : 'bad request' });
    }
  });
  server.store = store;
  server.issuer = issuer;
  return server;
}

function configFromEnv(env = process.env) {
  const need = (k) => {
    if (!env[k]) throw new Error(`${k} is not set`);
    return env[k];
  };
  const pem = (k) => fs.readFileSync(need(k), 'utf-8');
  if (need('ORKEST_ADMIN_TOKEN').length < 32) throw new Error('ORKEST_ADMIN_TOKEN must be at least 32 characters');
  const here = __dirname;
  return {
    dataDir: need('ORKEST_ACCESS_DATA_DIR'),
    pepper: need('ORKEST_ACCESS_PEPPER'),
    adminToken: env.ORKEST_ADMIN_TOKEN,
    registryHost: need('ORKEST_REGISTRY_HOST'),
    signingKeyPem: pem('ORKEST_SIGNING_KEY_FILE'),
    runtimeSigningKeyPem: env.ORKEST_RUNTIME_SIGNING_KEY_FILE ? pem('ORKEST_RUNTIME_SIGNING_KEY_FILE') : undefined,
    tokenKeyPem: pem('ORKEST_TOKEN_KEY_FILE'),
    releasesDir: env.ORKEST_RELEASES_DIR || path.join(here, '..', 'releases'),
    editionsDir: env.ORKEST_EDITIONS_DIR || path.join(here, '..', 'editions'),
    providersDir: env.ORKEST_PROVIDERS_DIR || path.join(here, '..', '..', 'modules', 'providers'),
    adminLocalOnly: env.ORKEST_ADMIN_LOCAL_ONLY !== 'false',
    trustProxy: env.ORKEST_TRUST_PROXY === 'true',
    trustedProxyIps: env.ORKEST_TRUSTED_PROXY_IPS,
    boardUrl: env.ORKEST_ACCESS_BOARD_URL,
    boardToken: env.ORKEST_ACCESS_BOARD_TOKEN,
    builderUrl: env.ORKEST_BUILDER_URL || '',
    builderToken: env.ORKEST_BUILDER_TOKEN || '',
    clientCliTgz: env.ORKEST_CLIENT_CLI_TGZ || '',
  };
}

if (require.main === module) {
  try {
    const cfg = configFromEnv();
    const server = createServer(cfg);
    const port = Number(process.env.ORKEST_PORT || 8443);
    const bind = process.env.ORKEST_BIND || '127.0.0.1';
    server.listen(port, bind, () =>
      console.log(`orkest access server listening on ${bind}:${port} (use a TLS reverse proxy in front of it)`),
    );
  } catch (e) {
    console.error(`access server: ${e.message}`);
    process.exitCode = 1;
  }
}

module.exports = { createServer, configFromEnv };
