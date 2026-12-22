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
 *   Vendor deployment, all optional: ORKEST_ACCESS_BOARD_URL + ORKEST_ACCESS_BOARD_TOKEN (the Access Board that owns codes and licenses),
 *   ORKEST_BUILDER_URL + ORKEST_BUILDER_TOKEN (the image builder), ORKEST_REGISTRY_DELETE_URL (the internal registry that allows deletes; with it, a
 *   client's images are removed one day after activation: image-cleanup.js), ORKEST_CLIENT_CLI_TGZ (the CLI package offered for download),
 *   ORKEST_LICENSE_LEASE_DAYS (7: how long a renewable license lasts between renewals, which is also how long a revoked install keeps working)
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
const { ImageCleanup, CLIENT_ID } = require('./image-cleanup.js');
const { RecordsBackup } = require('./backup.js');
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

const DAY_MS = 86400e3;
/** Where the customer runs the product. Only what the installer can really do is available. */
const DEPLOYMENT_MODELS = [
  { id: 'local-docker', label: 'On the customer\'s own computer or server, with Docker', available: true },
  { id: 'kubernetes', label: 'Kubernetes cluster', available: false },
  { id: 'customer-cloud', label: 'The customer\'s cloud account', available: false },
];
const REMOVED = 'The images for this customer were removed from the Truviq server one day after activation. Ask Truviq to build them again, then use the same access code.';

/** Everything the server needs, injected (tests pass their own folders, keys and clock). Returns an http.Server that is not listening yet. */
function createServer(config) {
  const now = config.now || (() => Date.now());
  const store = new Store({ dir: config.dataDir, pepper: config.pepper, now });
  const { editions, fragment } = loadEditions(config.editionsDir);
  // A release is the edition's own file plus the shared _bundle.json (the images every edition's sign-in and secret store use); the edition's file wins.
  // A release built for one client lives in clients/<client id>/ and wins over the shared one; `own` accepts only that one.
  const releaseOf = (id, profile = 'default', clientId = null, own = false) => {
    const name = releaseFile(id, profile);
    const mine = clientId && CLIENT_ID.test(clientId) ? path.join(config.releasesDir, 'clients', clientId, name) : null;
    const f = mine && fs.existsSync(mine) ? mine : own ? null : path.join(config.releasesDir, name);
    if (!f || !fs.existsSync(f)) return null;
    const r = JSON.parse(fs.readFileSync(f, 'utf-8'));
    if (f === mine && r.clientId !== clientId) return null;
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
  if (config.builderUrl && (typeof config.builderToken !== 'string' || config.builderToken.length < 32)) {
    throw new Error('ORKEST_BUILDER_TOKEN must be at least 32 characters when a builder is set (the same value as in the builder).');
  }
  const adminLocalOnly = config.adminLocalOnly !== false;
  const dashboard = fs.readFileSync(path.join(__dirname, 'dashboard.html'), 'utf-8');

  /** The signed manifest of one edition for one client: the fixed edition plus the release's tags and digests. */
  function buildManifest(record) {
    const rawEdition = editions.get(record.edition);
    const release = rawEdition && releaseOf(rawEdition.id, record.profile, record.clientId);
    if (!rawEdition || !release) throw Object.assign(new Error('this edition has no release yet'), { status: 503 });
    if (cleanup.isRemoved(release)) throw Object.assign(new Error(REMOVED), { status: 410 });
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
      deploymentModel: record.deploymentModel || 'local-docker',
      ...(edition.agents ? { agents: edition.agents } : {}),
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
          expiresAt: record.renewable ? leaseEnd(record.expiresAt) : record.expiresAt,
        },
        key,
      );
    }
    return signManifest(manifest, config.signingKeyPem);
  }

  // --- licenses that are renewed online: each lasts a few days, so a revoked installation stops by itself. Only for an installer that says it renews.
  const leaseMs = (config.licenseLeaseDays || 7) * DAY_MS;
  const leaseEnd = (end) => new Date(Math.min(Date.parse(end), now() + leaseMs)).toISOString();
  const sealOf = (body) => crypto.createHmac('sha256', config.pepper).update('license-renewal:' + body).digest('base64url');
  /** What a renewal presents: which activation and modules, sealed with the server's pepper. It is worth nothing without the Board's yes. */
  function renewalToken(record, modules) {
    const body = Buffer.from(JSON.stringify({ v: 1, activation: record.boardActivation, client: record.clientId, modules })).toString('base64url');
    return `lic_${body}.${sealOf(body)}`;
  }
  async function renewLicense(req, res) {
    const ip = ipOf(req);
    if (!tokenLimiter.allow(ip)) return json(res, 429, { error: 'too many requests' }, { 'retry-after': '60' });
    if (!boardUrl) return json(res, 404, { error: 'not found' });
    const { token: presented } = await readBody(req);
    const m = /^lic_([A-Za-z0-9_-]{1,8000})\.([A-Za-z0-9_-]{43})$/.exec(typeof presented === 'string' ? presented : '');
    if (!m || !sameSecret(m[2], sealOf(m[1]))) {
      tokenLimiter.fail(ip);
      return json(res, 403, { error: 'this installation is not known' });
    }
    const claim = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf-8'));
    let state;
    try {
      state = await boardCall('license', { activation_id: claim.activation });
    } catch (error) {
      return json(res, error.status || 503, { error: error.status === 403 ? 'This license has ended. Ask Truviq to renew it.' : error.message });
    }
    if (state.client_id !== claim.client) return json(res, 403, { error: 'this installation is not known' });
    // `expires_at` is the Board's answer to "until when": the end of the license, or seven days after a revocation.
    if (!(Date.parse(state.expires_at) > now())) return json(res, 403, { error: 'This license has ended. Ask Truviq to renew it.' });
    const runtimeLicense = signLicense({ client: claim.client, modules: claim.modules, expiresAt: leaseEnd(state.expires_at) }, config.runtimeSigningKeyPem ?? config.signingKeyPem);
    return json(res, 200, { runtimeLicense, licenseEndsAt: state.expires_at, revoked: state.revoked === true });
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

  /** Private images of a release: what the registry holds for it. An unknown edition throws, so nothing is removed on a guess. */
  function imagesOf(release) {
    const raw = editions.get(release.edition);
    if (!raw) throw new Error(`unknown edition '${release.edition}' in a release file`);
    const profile = release.profile || 'default';
    const full = profileServices(fragment ? applyBundle(raw, fragment, providersOf(release.providers)) : raw, profile);
    return full.services.filter((s) => s.source === 'private' && release.services[s.id]).map((s) => ({ repository: s.image, digest: release.services[s.id].digest }));
  }
  const cleanup = new ImageCleanup({
    store, now, imagesOf,
    releasesDir: config.releasesDir,
    registryUrl: config.registryDeleteUrl || null,
    delayMs: (config.imageKeepDays || 1) * DAY_MS,
    openCodes: async () => {
      if (!boardUrl) throw new Error('no Access Board: open access codes are not known');
      const { codes } = await boardCall('open-codes', {});
      if (!Array.isArray(codes)) throw new Error('the Access Board gave no list of open codes');
      return codes.map((c) => ({ clientId: c.client_id, edition: editionForCapabilities(c.capabilities, editions), profile: c.profile || 'default' }));
    },
    afterRemoval: async () => { if (config.builderUrl) await builderCall('POST', '/garbage-collect', {}); },
  });

  async function builderCall(method, route, body) {
    let reply;
    try {
      reply = await fetch(new URL(route, config.builderUrl), {
        method, headers: { authorization: 'Bearer ' + config.builderToken, ...(body ? { 'content-type': 'application/json' } : {}) },
        ...(body ? { body: JSON.stringify(body) } : {}), redirect: 'error', signal: AbortSignal.timeout(15000),
      });
    } catch {
      return { status: 503, data: { error: 'The image builder does not answer. Try again in a minute.' } };
    }
    return { status: reply.status, data: await reply.json().catch(() => ({ error: 'The image builder gave an answer that cannot be read.' })) };
  }

  const boardCall = (operation, body) => boardRequest(config, operation, body);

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

  /** What the operator can choose. A provider counts as available only when its own module.json says a customer may have it; test doubles are not listed. */
  function customerOptions() {
    const root = config.providersDir || path.join(__dirname, '..', '..', 'modules', 'providers');
    const list = (kind) => fs.readdirSync(path.join(root, kind)).flatMap((id) => {
      const file = path.join(root, kind, id, 'module.json');
      if (!fs.existsSync(file)) return [];
      const meta = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (meta.profile?.qualification === 'test-double') return [];
      return [{ id, label: meta.title || id, available: meta.profile?.customerSelectable === true }];
    }).sort((a, b) => Number(b.available) - Number(a.available) || a.label.localeCompare(b.label));
    return { auth: list('auth'), memory: list('memory'), secrets: list('secrets'), deployment: DEPLOYMENT_MODELS,
      builder: !!config.builderUrl, cli: { available: !!(config.clientCliTgz && fs.existsSync(config.clientCliTgz)), path: '/download/orkest-cli.tgz' } };
  }

  async function startBuild(body) {
    if (!config.builderUrl) return { status: 503, data: { error: 'The image builder is not set up on this server.' } };
    const refuse = (error) => ({ status: 400, data: { error } });
    const edition = Array.isArray(body.capabilities) ? editionForCapabilities(body.capabilities, editions) : null;
    if (!edition) return refuse('These technologies cannot be combined in one release.');
    if (!CLIENT_ID.test(body.client_id || '')) return refuse('A business client is needed: images are built for one client.');
    if (!customerProviders(body.providers)) return refuse('The chosen sign-in, memory or secret store is not available yet.');
    const deploymentModel = body.deployment_model || 'local-docker';
    if (!DEPLOYMENT_MODELS.some((d) => d.id === deploymentModel && d.available)) return refuse('This deployment model is not available yet.');
    const providers = providersOf(body.providers);
    const profile = profileOf(providers);
    if (!body.rebuild && availableProfiles(body.capabilities, body.client_id).some((p) => p.profile === profile)) {
      return { status: 200, data: { id: null, edition, profile, clientId: body.client_id, state: 'ready', phase: 'ready', logTail: [], error: null } };
    }
    return builderCall('POST', '/builds', { clientId: body.client_id, capabilities: body.capabilities, providers, deploymentModel });
  }

  function boardRecord(grant) {
    const capabilities = grant.capabilities.map((capability) => capability.pack_slug + '/' + capability.capability_slug).sort();
    const edition = editionForCapabilities(capabilities, editions);
    if (!edition) throw Object.assign(new Error('No exact release exists for the purchased capabilities.'), { status: 503 });
    const profile = grant.profile || 'default';
    const release = releaseOf(edition, profile, grant.client.id);
    if (release && cleanup.isRemoved(release)) throw Object.assign(new Error(REMOVED), { status: 410 });
    if (!customerRelease(edition, release)) {
      throw Object.assign(new Error('This purchase has no verified customer release yet.'), { status: 503 });
    }
    return {
      id: grant.activation_id, boardActivation: grant.activation_id, clientId: grant.client.id,
      capabilities, edition, profile, providers: providersOf(release.providers), expiresAt: grant.expires_at,
      licenseDays: grant.license_days ?? null, deploymentModel: grant.deployment_model || 'local-docker',
    };
  }

  /** With a client: only the releases built for that client whose images are still here. */
  function availableProfiles(capabilities, clientId = null) {
    const edition = editionForCapabilities(capabilities, editions);
    if (clientId !== null && !CLIENT_ID.test(clientId)) return [];
    const dir = clientId === null ? config.releasesDir : path.join(config.releasesDir, 'clients', clientId);
    if (!edition || !fs.existsSync(dir)) return [];
    const profiles = [];
    for (const file of fs.readdirSync(dir)) {
      if (file !== edition + '.json' && !(file.startsWith(edition + '--') && file.endsWith('.json'))) continue;
      const profile = file === edition + '.json' ? 'default' : file.slice(edition.length + 2, -5);
      try {
        const release = releaseOf(edition, profile, clientId, clientId !== null);
        if (!customerRelease(edition, release) || cleanup.isRemoved(release) || profileOf(release.providers) !== profile) continue;
        const record = { clientId: clientId || 'release-preview', edition, profile, providers: providersOf(release.providers),
          expiresAt: new Date(now() + 86400e3).toISOString() };
        const manifest = buildManifest(record).manifest;
        profiles.push({ edition, profile, deploymentModel: release.deploymentModel || 'local-docker', providers: manifest.providers, version: manifest.version,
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
        committed.licenseDays !== preview.licenseDays || (committed.licenseDays === null && committed.expiresAt !== preview.expiresAt) ||
        committed.deploymentModel !== preview.deploymentModel || committed.profile !== preview.profile || JSON.stringify(committed.capabilities) !== JSON.stringify(preview.capabilities) ||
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
        const release = releaseOf(record.edition, record.profile, record.clientId);
        record.renewable = body.renewal === true && Array.isArray(release.engineModules);
        const envelope = buildManifest(record);
        cleanup.activated(release);
        const pull = store.issuePullSecret(record, pullSecretSeconds);
        redeemLimiter.succeed(ip);
        store.audit('redeem.board-ok', { clientId: record.clientId, activationId: record.boardActivation, edition: record.edition });
        return json(res, 200, { envelope, registry: { host: config.registryHost,
          username: 'client-' + record.clientId, password: pull.secret, expiresAt: pull.expiresAt },
          ...(record.renewable ? { renewal: { token: renewalToken(record, release.engineModules), licenseEndsAt: record.expiresAt } } : {}) });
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
        if (grant.client_id !== code.clientId || Date.parse(grant.expires_at) !== Date.parse(code.expiresAt) || (grant.profile || 'default') !== code.profile ||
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

  if (!(leaseMs > 0)) throw new Error('ORKEST_LICENSE_LEASE_DAYS must be a number of days above 0.');
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      if (url.pathname.startsWith('/internal/distribution/')) {
        if (!boardUrl || !sameSecret(req.headers.authorization, 'Bearer ' + config.boardToken)) {
          return json(res, 403, { error: 'Distribution service authentication required.' });
        }
        const operation = url.pathname.slice('/internal/distribution/'.length);
        if (req.method === 'GET' && operation === 'options') return json(res, 200, customerOptions());
        if (req.method === 'POST' && operation === 'profiles') {
          const body = await readBody(req);
          return json(res, 200, { profiles: availableProfiles(body.capabilities, body.client_id ?? null) });
        }
        if (req.method === 'POST' && operation === 'builds') {
          const { status, data } = await startBuild(await readBody(req));
          return json(res, status, data);
        }
        const build = /^builds\/(b[0-9a-f]{16})$/.exec(operation);
        if (req.method === 'GET' && build) {
          if (!config.builderUrl) return json(res, 503, { error: 'The image builder is not set up on this server.' });
          const { status, data } = await builderCall('GET', '/builds/' + build[1]);
          return json(res, status, data);
        }
        return json(res, 404, { error: 'not found' });
      }
      if (req.method === 'POST' && url.pathname === '/v1/license') return await renewLicense(req, res);
      if (req.method === 'GET' && url.pathname === '/v1/client-config') {
        return json(res, 200, { registryHost: config.registryHost, cliAvailable: customerOptions().cli.available });
      }
      if (req.method === 'GET' && url.pathname === '/download/orkest-cli.tgz') {
        if (!config.clientCliTgz || !fs.existsSync(config.clientCliTgz)) return json(res, 404, { error: 'The CLI package is not published yet.' });
        res.writeHead(200, { 'content-type': 'application/gzip', 'content-disposition': 'attachment; filename="orkest-cli.tgz"',
          'content-length': fs.statSync(config.clientCliTgz).size, 'cache-control': 'no-store' });
        return void fs.createReadStream(config.clientCliTgz).on('error', () => res.destroy()).pipe(res);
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
  server.cleanup = cleanup;
  server.backup = boardUrl ? new RecordsBackup({ store, send: (copy) => boardRequest(config, 'backup', copy, 60e3) }) : null;
  return server;
}

/** One call to the Access Board with this server's service token. */
async function boardRequest({ boardUrl, boardToken }, operation, body, timeoutMs = 10000) {
  const unavailable = () => Object.assign(new Error('Access Board is unavailable. Retry later.'), { status: 503 });
  let reply;
  try {
    reply = await fetch(new URL('/api/v1/internal/distribution/' + operation, boardUrl), {
      method: 'POST',
      headers: { authorization: 'Bearer ' + boardToken, 'content-type': 'application/json' },
      body: JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw unavailable();
  }
  if (reply.status === 403) throw Object.assign(new Error('this access code is not valid'), { status: 403 });
  if (!reply.ok && operation.startsWith('backup')) {
    const { detail } = await reply.json().catch(() => ({}));
    throw Object.assign(new Error(typeof detail === 'string' ? detail : `The Access Board answered ${reply.status}.`), { status: reply.status });
  }
  if (!reply.ok) throw unavailable();
  return reply.json();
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
    registryDeleteUrl: env.ORKEST_REGISTRY_DELETE_URL || '',
    clientCliTgz: env.ORKEST_CLIENT_CLI_TGZ || '',
    licenseLeaseDays: Number(env.ORKEST_LICENSE_LEASE_DAYS || 7),
  };
}

if (require.main === module) {
  try {
    const cfg = configFromEnv();
    const server = createServer(cfg);
    const port = Number(process.env.ORKEST_PORT || 8443);
    const bind = process.env.ORKEST_BIND || '127.0.0.1';
    if (cfg.registryDeleteUrl) {
      const sweep = () => server.cleanup.sweep().catch((e) => console.error(`image cleanup: ${e.message}; it is tried again in 15 minutes`));
      setTimeout(sweep, 60e3).unref();
      setInterval(sweep, 15 * 60e3).unref();
    }
    server.backup?.start();
    server.listen(port, bind, () =>
      console.log(`orkest access server listening on ${bind}:${port} (use a TLS reverse proxy in front of it)`),
    );
  } catch (e) {
    console.error(`access server: ${e.message}`);
    process.exitCode = 1;
  }
}

module.exports = { createServer, configFromEnv, boardRequest };
