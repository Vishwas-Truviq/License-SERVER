'use strict';
/**
 * The product manifest: the contract between the access server (which builds and signs it) and the distribution manager (which verifies and
 * follows it). Plain Node, no packages. Both sides require this one file, so the format is written once.
 *
 * A manifest says WHICH images make up one edition, how they connect, and WHICH settings the client must give. It never holds a secret value.
 *
 *   {
 *     schema: 1, product: 'orkest-ai', edition: 'temporal-only', version: '0.1.0', issuedAt, expiresAt,
 *     modules: ['common-core', ...],                      // which modules the images were built from (for the client's records)
 *     registry: { host, repositories: ['orkest/studio-temporal', ...] },
 *     services: [{ id, kind: 'app'|'dependency', connect?: { env, label, internalValue, example }, source: 'private'|'public', host? (public only), image, tag, digest,
 *                  ports, volumes: [{ name, target, readOnly?, secret? }], binds: [{ path, target, readOnly }], env, settings, healthcheck: { path, port, hostPort? },
 *                  dependsOn, connectExisting, internalOnly, networks?, networkMode?, user?, command?, entrypoint?, profiles?, tmpfs?, restart?, hardening }],
 *     settings: [{ key, label, secret, required, service, default?, help? }],
 *     bundle?: { realm, clientId, audience, adminRole, developerRole, roleClaim, callbackPath, studioPort, keycloakPort, openbaoUser, keyShares, keyThreshold, generated: [KEY] }
 *   }
 * `bundle` says the edition brings its own sign-in (Keycloak) and secret store (OpenBao); `generated` names the secrets the manager makes itself (they are
 * written only to .env). A `binds` path is relative to the install's .orkest folder and may not leave it.
 *
 * The manifest is signed (Ed25519) over its canonical JSON; the manager checks the signature against a public key it was given out of band.
 */
const crypto = require('crypto');

const ID = /^[a-z][a-z0-9-]{0,40}$/;
const KEY = /^[A-Z][A-Z0-9_]{1,60}$/;
const REPO = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/;
const TAG = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const KINDS = new Set(['app', 'dependency']);
const NETWORKS = new Set(['default', 'internal', 'backend', 'agent', 'checks']);
const PROFILES = new Set(['init']);
const HOST = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(?::\d+)?$/i;
const BIND_PATH = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
const WORD = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const isPort = (n) => Number.isInteger(n) && n >= 1 && n <= 65535;
const stringList = (v) => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string' && x.length > 0 && x.length <= 300 && !x.includes('$'));
const BUNDLE_SERVICES = ['postgres', 'keycloak', 'edge', 'studio'];
/** Only with the bundled secret store; an edition that uses the customer's own cloud secret service has none of them. */
const VAULT_SERVICES = ['openbao', 'openbao-ctl', 'bundle-init'];

/** Stable JSON: object keys sorted at every level, so the same manifest always has the same bytes to sign. */
function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).filter((k) => value[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
  return JSON.stringify(value);
}

/** Every problem with a manifest, as plain sentences ([] when valid). Checks shape only; whether the images exist is the registry's business. */
function validateManifest(m) {
  const p = [];
  const need = (cond, text) => { if (!cond) p.push(text); };
  if (!m || typeof m !== 'object') return ['the manifest is not an object'];
  need(m.schema === 1, '"schema" must be 1');
  need(m.product === 'orkest-ai', '"product" must be orkest-ai');
  need(typeof m.edition === 'string' && ID.test(m.edition), '"edition" must be a short lower-case name');
  need(typeof m.version === 'string' && /^\d+\.\d+\.\d+(?:[-+][\w.]+)?$/.test(m.version), '"version" must look like 1.2.3');
  need(!Number.isNaN(Date.parse(m.issuedAt)) && !Number.isNaN(Date.parse(m.expiresAt)), '"issuedAt" and "expiresAt" must be dates');
  need(Array.isArray(m.modules) && m.modules.length > 0 && m.modules.every((x) => typeof x === 'string'), '"modules" must be a list of module ids');
  need(m.registry && typeof m.registry.host === 'string' && /^[a-z0-9.-]+(?::\d+)?$/i.test(m.registry.host), '"registry.host" must be a host name');
  if (m.runtimeLicense !== undefined) {
    const { license, signature } = m.runtimeLicense || {};
    need(typeof signature === 'string' && /^[A-Za-z0-9+/]{86}==$/.test(signature) &&
      typeof license?.client === 'string' && license.client.length > 0 &&
      typeof license.expiresAt === 'string' && Number.isFinite(Date.parse(license.expiresAt)) &&
      Array.isArray(license.modules) && license.modules.every((id) => m.modules?.includes(id)),
      '"runtimeLicense" must contain a signed license for modules in this manifest');
  }
  const services = Array.isArray(m.services) ? m.services : [];
  need(services.length > 0, '"services" must list at least one service');
  const ids = new Set();
  const settingKeys = new Set((Array.isArray(m.settings) ? m.settings : []).map((s) => s && s.key));
  for (const s of services) {
    const at = `service '${s && s.id}'`;
    if (!s || typeof s !== 'object') { p.push('a service is not an object'); continue; }
    need(typeof s.id === 'string' && ID.test(s.id), `${at}: "id" must be a short lower-case name`);
    need(!ids.has(s.id), `${at}: id is used twice`);
    ids.add(s.id);
    need(KINDS.has(s.kind), `${at}: "kind" must be app or dependency`);
    need(typeof s.image === 'string' && REPO.test(s.image), `${at}: "image" must be a repository path without a host, like orkest/studio-temporal`);
    need(s.source === 'private' || s.source === 'public', `${at}: "source" must be private (our registry, pulled with the client's short-lived access) or public (pinned by digest)`);
    need(typeof s.tag === 'string' && TAG.test(s.tag), `${at}: "tag" is not valid`);
    need(typeof s.digest === 'string' && DIGEST.test(s.digest), `${at}: "digest" must be sha256:<64 hex> (images are pulled by digest, never by tag alone)`);
    for (const port of s.ports || []) need(Number.isInteger(port.container) && Number.isInteger(port.host) && (port.bind === '127.0.0.1' || port.bind === '0.0.0.0'), `${at}: a port needs container, host and bind`);
    for (const v of s.volumes || []) need(v && typeof v.name === 'string' && typeof v.target === 'string' && v.target.startsWith('/') && (v.readOnly === undefined || typeof v.readOnly === 'boolean') && (v.secret === undefined || typeof v.secret === 'boolean'), `${at}: a volume needs a name and an absolute target`);
    for (const k of s.settings || []) need(settingKeys.has(k), `${at}: uses setting '${k}', which is not in "settings"`);
    need(!s.env || Object.values(s.env).every((x) => typeof x === 'string'), `${at}: "env" values must be strings`);
    if (s.connect !== undefined) need(s.kind === 'dependency' && s.connectExisting === true && KEY.test(s.connect.env || '') && typeof s.connect.label === 'string' && typeof s.connect.internalValue === 'string', `${at}: "connect" needs kind dependency, connectExisting true, and env, label, internalValue`);
    if (s.host !== undefined) need(s.source === 'public' && typeof s.host === 'string' && HOST.test(s.host), `${at}: "host" is only for a public image and must be a registry host name`);
    if (s.networks !== undefined) need(Array.isArray(s.networks) && s.networks.length > 0 && s.networks.every((n) => NETWORKS.has(n)) && new Set(s.networks).size === s.networks.length, `${at}: "networks" must be a list of default, internal or backend`);
    if (s.networkMode !== undefined) need(s.networks === undefined && (s.networkMode === 'none' || /^service:[a-z][a-z0-9-]{0,40}$/.test(s.networkMode)), `${at}: "networkMode" must be none or service:<id>, and cannot be combined with "networks"`);
    if (s.user !== undefined) need(typeof s.user === 'string' && (/^\d+(?::\d+)?$/.test(s.user) || (s.id === 'postgres' && s.user === 'postgres')), `${at}: "user" must be a numeric user id or the database service's named non-root account`);
    for (const k of ['command', 'entrypoint']) if (s[k] !== undefined) need(stringList(s[k]), `${at}: "${k}" must be a list of plain text (no $ in it: secrets and settings go in "env")`);
    if (s.profiles !== undefined) need(Array.isArray(s.profiles) && s.profiles.every((x) => PROFILES.has(x)), `${at}: "profiles" may only name: ${[...PROFILES].join(', ')}`);
    if (s.tmpfs !== undefined) need(Array.isArray(s.tmpfs) && s.tmpfs.every((x) => typeof x === 'string' && x.startsWith('/') && !x.includes(':')), `${at}: "tmpfs" must be a list of absolute paths`);
    if (s.restart !== undefined) need(s.restart === 'no' || s.restart === 'unless-stopped', `${at}: "restart" must be no or unless-stopped`);
    for (const b of s.binds || []) need(b && typeof b.path === 'string' && BIND_PATH.test(b.path) && !b.path.split('/').includes('..') && typeof b.target === 'string' && b.target.startsWith('/') && !b.target.includes(':') && b.readOnly === true, `${at}: a bind needs a path inside the install's .orkest folder, an absolute target and readOnly true`);
    if (s.healthcheck !== undefined) need(s.healthcheck && typeof s.healthcheck.path === 'string' && s.healthcheck.path.startsWith('/') && isPort(s.healthcheck.port) && (s.healthcheck.containerOnly === undefined || s.healthcheck.containerOnly === true) && (s.healthcheck.hostPort === undefined || isPort(s.healthcheck.hostPort)), `${at}: "healthcheck" needs a path and a port`);
    if (s.hardening) need(s.hardening.privileged !== true && !(s.hardening.mounts || []).some((x) => /docker\.sock/.test(String(x))), `${at}: a service may not be privileged or mount the Docker socket`);
  }
  for (const s of services) for (const d of (s && s.dependsOn) || []) need(ids.has(d), `service '${s.id}' depends on '${d}', which is not a service`);
  const connectKeys = new Set(services.filter((s) => s && s.connect).map((s) => s.connect.env));
  const b = m.bundle;
  if (b !== undefined) {
    need(b && typeof b === 'object' && !Array.isArray(b), '"bundle" must be an object');
    if (b && typeof b === 'object') {
      for (const k of ['realm', 'clientId', 'audience', 'adminRole', 'developerRole', 'roleClaim']) need(typeof b[k] === 'string' && WORD.test(b[k]), `bundle: "${k}" must be plain letters, digits, dashes and underscores`);
      need(b.adminRole !== b.developerRole, 'bundle: adminRole and developerRole must differ');
      need(b.audience !== b.clientId, 'bundle: audience must differ from clientId');
      need(typeof b.callbackPath === 'string' && /^\/[A-Za-z0-9/_-]{1,60}$/.test(b.callbackPath), 'bundle: "callbackPath" must be a plain path');
      need(isPort(b.studioPort) && isPort(b.keycloakPort) && b.studioPort !== b.keycloakPort, 'bundle: studioPort and keycloakPort must be two different ports');
      need(typeof b.openbaoUser === 'string' && /^\d+:\d+$/.test(b.openbaoUser), 'bundle: "openbaoUser" must look like 100:1000');
      need(Number.isInteger(b.keyShares) && Number.isInteger(b.keyThreshold) && b.keyThreshold >= 2 && b.keyThreshold <= b.keyShares && b.keyShares <= 10, 'bundle: keyShares and keyThreshold must be whole numbers, threshold 2 or more and not above the shares');
      need(Array.isArray(b.generated) && b.generated.length > 0 && b.generated.every((k) => KEY.test(k)) && !b.generated.some((k) => settingKeys.has(k) || connectKeys.has(k)), 'bundle: "generated" must list secret names that are not also settings');
      for (const id of BUNDLE_SERVICES) need(ids.has(id), `bundle: the service '${id}' is missing`);
      const vault = VAULT_SERVICES.filter((id) => ids.has(id));
      need(vault.length === 0 || vault.length === VAULT_SERVICES.length, `bundle: the secret store needs all of ${VAULT_SERVICES.join(', ')}`);
    }
  }
  if (m.agents !== undefined) {
    const ok = m.agents && typeof m.agents === 'object' && !Array.isArray(m.agents) && Object.keys(m.agents).length > 0;
    need(ok, '"agents" must name at least one coding agent');
    for (const [id, x] of Object.entries(ok ? m.agents : {})) {
      need(ID.test(id) && x && typeof x.label === 'string' && Array.isArray(x.hosts) && x.hosts.every((h) => HOST.test(h)) && stringList(x.login) && stringList(x.status) && (x.logout === null || stringList(x.logout)) && typeof x.bin === 'string' && x.bin.startsWith('/') && (x.installer === undefined || /^https:\/\/[a-z0-9.-]+\/[A-Za-z0-9._/-]*$/.test(x.installer)), `agent '${id}' is not described correctly`);
    }
  }
  const generatedKeys = new Set((b && Array.isArray(b.generated)) ? b.generated : []);
  for (const s of services) for (const v of Object.values((s && s.env) || {})) for (const ref of String(v).matchAll(/\$\{([A-Z0-9_]+)\}/g)) need(settingKeys.has(ref[1]) || connectKeys.has(ref[1]) || generatedKeys.has(ref[1]), `service '${s.id}' refers to \${${ref[1]}}, which is neither a setting, a connection address nor a secret the manager makes`);
  const seen = new Set();
  for (const s of Array.isArray(m.settings) ? m.settings : []) {
    need(s && KEY.test(s.key || ''), `a setting has an invalid key '${s && s.key}'`);
    need(!seen.has(s && s.key), `setting '${s && s.key}' is listed twice`);
    seen.add(s && s.key);
    need(typeof s.label === 'string' && s.label.length > 0, `setting '${s.key}' needs a label`);
    need(typeof s.secret === 'boolean' && typeof s.required === 'boolean', `setting '${s.key}' needs "secret" and "required"`);
    need(!(s.secret && s.default !== undefined), `setting '${s.key}' is secret and may not have a default value in the manifest`);
    need(s.file === undefined || (s.file === true && s.secret === true), `setting '${s.key}': "file" is only for a secret that is read from a file`);
    need(ids.has(s.service), `setting '${s.key}' names service '${s.service}', which is not a service`);
  }
  return p;
}

const toPem = (k, type) => (typeof k === 'string' ? k : k.export({ type, format: 'pem' }));

/** A new Ed25519 signing key pair (PEM strings). */
function generateSigningKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { publicKeyPem: toPem(publicKey, 'spki'), privateKeyPem: toPem(privateKey, 'pkcs8') };
}

/** `{ manifest, signature }` where signature is base64 of an Ed25519 signature over the canonical manifest. */
function signManifest(manifest, privateKeyPem) {
  const problems = validateManifest(manifest);
  if (problems.length) throw new Error(`the manifest is not valid: ${problems.join('; ')}`);
  const signature = crypto.sign(null, Buffer.from(canonicalize(manifest)), crypto.createPrivateKey(privateKeyPem)).toString('base64');
  return { manifest, signature };
}

/** The manifest when the envelope is signed by the given public key, was not altered and is valid and unexpired; otherwise throws with the reason. */
function verifyEnvelope(envelope, publicKeyPem, now = Date.now()) {
  if (!envelope || typeof envelope.signature !== 'string' || !envelope.manifest) throw new Error('the answer is not a signed manifest');
  const ok = crypto.verify(null, Buffer.from(canonicalize(envelope.manifest)), crypto.createPublicKey(publicKeyPem), Buffer.from(envelope.signature, 'base64'));
  if (!ok) throw new Error('the manifest signature does not match the pinned Truviq key; refusing it');
  const problems = validateManifest(envelope.manifest);
  if (problems.length) throw new Error(`the manifest is not valid: ${problems.join('; ')}`);
  if (Date.parse(envelope.manifest.expiresAt) < now) throw new Error('the manifest has expired');
  return envelope.manifest;
}

module.exports = { canonicalize, validateManifest, generateSigningKey, signManifest, verifyEnvelope };
