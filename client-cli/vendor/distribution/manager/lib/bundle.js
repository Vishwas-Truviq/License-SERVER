'use strict';
/**
 * The bundled sign-in (Keycloak) and secret store (OpenBao): what the manager does for an edition whose manifest has a `bundle` section.
 * Written down in plain words in docs/bundled-login-and-secrets.md. Everything that touches Docker goes through the manager's own `compose`, so the same
 * code runs for real and in tests with a fake Docker.
 *
 * Rules kept here (each has a test):
 *  - every secret is made here with the operating system's random generator and written only to `.env` (mode 600); none is ever on a command line;
 *  - the files written for the containers (`.orkest/bundle/...`) hold NO secret: the first user's password reaches Keycloak through an environment
 *    variable that its realm file refers to, the OpenBao root token and unseal keys are never written anywhere;
 *  - the OpenBao unseal keys are shown to the person ONCE, on the screen, and are never saved by the manager; the root token lives in memory only, is used
 *    once to set OpenBao up, and is revoked;
 *  - the unseal keys and the root token reach the throwaway container through its environment (`-e NAME`, the value taken from this process), not through
 *    the command line, so they do not show in a process list.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { issuerOf } = require('../../../licensing/contract/bundle.js');

const ASSETS = path.join(__dirname, '..', 'bundle');
const USER_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{2,39}$/;
const REALM_MANAGEMENT_ROLES = ['manage-users', 'view-users', 'query-users']; // Keycloak's own fixed names (Studio's people page needs exactly these)

// ------------------------------------------------------------------------------------------------------------------------ files for the containers
/** The Keycloak realm: one client for Studio (no secret, PKCE), the two roles, the token claims Studio and OpenBao check, and the first administrator. */
function realmJson(b, firstUser) {
  const mapper = (name, protocolMapper, config) => ({ name, protocol: 'openid-connect', protocolMapper, consentRequired: false, config });
  return {
    realm: b.realm,
    displayName: 'Orkest AI',
    enabled: true,
    sslRequired: 'external',
    registrationAllowed: false,
    resetPasswordAllowed: false,
    verifyEmail: false,
    loginWithEmailAllowed: true,
    duplicateEmailsAllowed: false,
    bruteForceProtected: true,
    failureFactor: 5,
    passwordPolicy: 'length(12) and notUsername',
    accessTokenLifespan: 900,
    ssoSessionIdleTimeout: 3600,
    ssoSessionMaxLifespan: 28800,
    roles: {
      realm: [
        { name: b.adminRole, description: 'Orkest AI administrator', composites: { client: { 'realm-management': REALM_MANAGEMENT_ROLES } } },
        { name: b.developerRole, description: 'Orkest AI developer' },
      ],
    },
    clients: [
      {
        clientId: b.clientId,
        name: 'Orkest AI Studio',
        enabled: true,
        publicClient: true,
        protocol: 'openid-connect',
        standardFlowEnabled: true,
        implicitFlowEnabled: false,
        directAccessGrantsEnabled: false,
        serviceAccountsEnabled: false,
        fullScopeAllowed: true,
        redirectUris: [`http://127.0.0.1:${b.studioPort}${b.callbackPath}`],
        webOrigins: [],
        attributes: { 'pkce.code.challenge.method': 'S256', 'post.logout.redirect.uris': `http://127.0.0.1:${b.studioPort}/*` },
        protocolMappers: [
          mapper('orkest-audience', 'oidc-audience-mapper', { 'included.custom.audience': b.audience, 'access.token.claim': 'true', 'id.token.claim': 'false' }),
          mapper('orkest-roles', 'oidc-usermodel-realm-role-mapper', { 'claim.name': b.roleClaim, multivalued: 'true', 'jsonType.label': 'String', 'access.token.claim': 'true', 'id.token.claim': 'false', 'userinfo.token.claim': 'false' }),
          mapper('orkest-username', 'oidc-usermodel-property-mapper', { 'user.attribute': 'username', 'claim.name': 'preferred_username', 'jsonType.label': 'String', 'access.token.claim': 'true', 'id.token.claim': 'true', 'userinfo.token.claim': 'true' }),
        ],
      },
    ],
    users: [
      {
        username: firstUser,
        enabled: true,
        emailVerified: false,
        // ${...} is filled in by Keycloak from its own environment when it imports the file: the password is never in this file.
        credentials: [{ type: 'password', value: '${ORKEST_FIRST_USER_PASSWORD}', temporary: true }],
        realmRoles: [b.adminRole, b.developerRole],
      },
    ],
  };
}

/** Studio's sign-in settings (configuration/auth.local.json): the bundled Keycloak, reached on this computer's loopback address (the edge makes that work). */
const authLocalJson = (b) => ({ issuer: issuerOf(b), clientId: b.clientId, caFile: null, audience: b.audience, adminRole: b.adminRole, developerRole: b.developerRole, roleClaim: b.roleClaim, scopes: 'openid profile email' });

/** Studio's secret-store settings (configuration/openbao.local.json): the bundled OpenBao over https with the private authority made at install. */
const openbaoLocalJson = (b) => ({ mode: 'central', central: { address: 'https://openbao:8200', caFile: '/etc/orkest/trust/ca.pem', jwtMount: 'jwt', transitMount: 'transit', approvalKey: 'orkest-approvals', roles: { admin: 'orkest-admin', developer: 'orkest-developer' } } });

const json = (v) => `${JSON.stringify(v, null, 2)}\n`;

function writeFile(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, { mode: 0o644 }); // no secret in any of these files, and the container users must be able to read them
  try { fs.chmodSync(file, 0o644); } catch { /* not supported on this system */ }
}

class Bundle {
  constructor(manager) { this.m = manager; }
  dir(...p) { return path.join(this.m.stateDir, 'bundle', ...p); }
  isOn(manifest) { return !!manifest.bundle; }
  /** The bundled secret store is part of this install (it is not when Studio uses the customer's own cloud secret service). */
  hasVault(manifest) { return !!manifest.bundle && manifest.services.some((s) => s.id === 'openbao'); }

  /** Adds every secret the manifest says the manager makes, keeping the ones already in `.env` (an install that is repeated must not change a database password). */
  ensureSecrets(manifest, values) {
    const out = { ...values };
    for (const k of manifest.bundle.generated) if (!out[k]) out[k] = crypto.randomBytes(33).toString('base64url');
    return out;
  }

  /** The text of the first administrator's name must be plain: it goes into a JSON file (as JSON text) and into what the person types. */
  checkUserName(name) {
    if (!USER_NAME.test(name || '')) throw new Error('The administrator name needs 3 to 40 letters, digits, dots, dashes or underscores, starting with a letter or digit.');
    return name;
  }

  /** Writes the configuration the containers read. Safe to run again; the same manifest gives the same files. */
  render(manifest, firstUser) {
    const b = manifest.bundle;
    writeFile(this.dir('studio', 'auth.local.json'), json(authLocalJson(b)));
    writeFile(this.dir('keycloak', 'import', `${b.realm}-realm.json`), json(realmJson(b, this.checkUserName(firstUser))));
    if (!this.hasVault(manifest)) return;
    writeFile(this.dir('studio', 'openbao.local.json'), json(openbaoLocalJson(b)));
    writeFile(this.dir('openbao', 'config.hcl'), fs.readFileSync(path.join(ASSETS, 'openbao', 'config.hcl'), 'utf-8').replace(/\r\n/g, '\n'));
    writeFile(this.dir('openbao', 'bootstrap.sh'), fs.readFileSync(path.join(ASSETS, 'openbao', 'bootstrap.sh'), 'utf-8').replace(/\r\n/g, '\n'));
    for (const f of fs.readdirSync(path.join(ASSETS, 'openbao', 'policies'))) writeFile(this.dir('openbao', 'policies', f), fs.readFileSync(path.join(ASSETS, 'openbao', 'policies', f), 'utf-8').replace(/\r\n/g, '\n'));
  }

  // ---------------------------------------------------------------------------------------------------------------- one-shot jobs
  /** Runs the one-shot `openbao-ctl` job. `secrets` ({NAME: value}) go in through the environment of the docker command, by name only on the command line. */
  async ctl(args, { entrypoint, secrets = {} } = {}) {
    const names = Object.keys(secrets);
    return this.m.compose(['run', '--rm', '-T', ...(entrypoint ? ['--entrypoint', entrypoint] : []), ...names.flatMap((n) => ['-e', n]), 'openbao-ctl', ...args], { env: { ...this.m.dockerEnv(), ...secrets } });
  }
  /** `bao status`: exit 0 unsealed, 2 sealed or not initialised, anything else means the server did not answer. */
  async vaultState() {
    const r = await this.ctl(['status', '-format=json']);
    if (r.code !== 0 && r.code !== 2) return null;
    try { const j = JSON.parse(r.stdout); return { initialized: !!j.initialized, sealed: !!j.sealed }; } catch { return null; }
  }
  async waitFor(what, test, { tries = 60, delayMs = 2000 } = {}) {
    for (let i = 0; i < tries; i += 1) { const v = await test(); if (v) return v; await this.m.sleep(delayMs); }
    throw new Error(`${what} did not become ready in time. Look at the logs with: docker compose logs (in ${this.m.dir}).`);
  }

  /** Makes the certificate authority and the OpenBao certificate (once; a second run changes nothing). */
  async ensureTls() {
    const r = await this.m.compose(['run', '--rm', '-T', 'bundle-init']);
    if (r.code !== 0) throw new Error(`Making the certificates for the secret store failed: ${(r.stderr || '').trim().split('\n').pop() || 'no reason given'}`);
  }

  async unsealWith(keys) {
    for (const key of keys) {
      const r = await this.ctl(['-c', 'bao operator unseal "$BAO_UNSEAL_KEY" >/dev/null'], { entrypoint: 'sh', secrets: { BAO_UNSEAL_KEY: key } });
      if (r.code !== 0) throw new Error(`OpenBao did not accept an unseal key: ${(r.stderr || '').trim().split('\n').pop() || 'no reason given'}`);
    }
  }

  // ---------------------------------------------------------------------------------------------------------------- first-time set-up
  vaultReadyFile() { return this.dir('vault-ready'); }

  /**
   * First install only: starts the database, Keycloak and OpenBao, initialises OpenBao, shows the unseal keys ONCE, unseals, sets the secret store up
   * (bootstrap.sh) and revokes the root token. `up` starts the rest afterwards.
   */
  async setUpVault(manifest) {
    const b = manifest.bundle;
    const up = await this.m.compose(['up', '-d', 'postgres', 'keycloak', 'openbao']);
    if (up.code !== 0) throw new Error(`Starting the sign-in and the secret store failed: ${(up.stderr || '').trim().split('\n').pop()}`);
    await this.waitFor('Keycloak', async () => (await this.ctl(['-q', '-O', '/dev/null', `http://keycloak:8080/realms/${b.realm}/.well-known/openid-configuration`], { entrypoint: 'wget' })).code === 0, { tries: 90 });
    const state = await this.waitFor('The secret store (OpenBao)', () => this.vaultState());
    if (state.initialized) {
      if (fs.existsSync(this.vaultReadyFile())) return { setUp: false };
      throw new Error('An earlier attempt already initialised the secret store but did not finish setting it up, and its keys were not kept. If nothing is stored in it yet, remove it and try again: run "docker compose down" in the install folder, remove the volumes ending in _openbao-data and _openbao-logs (docker volume rm), then run install again.');
    }
    const init = await this.ctl(['operator', 'init', `-key-shares=${b.keyShares}`, `-key-threshold=${b.keyThreshold}`, '-format=json']);
    if (init.code !== 0) throw new Error(`Initialising the secret store failed: ${(init.stderr || '').trim().split('\n').pop() || 'no reason given'}`);
    let keys; let root;
    try { const j = JSON.parse(init.stdout); keys = j.unseal_keys_b64; root = j.root_token; } catch { /* handled below */ }
    if (!Array.isArray(keys) || keys.length !== b.keyShares || typeof root !== 'string') throw new Error('The secret store answered in a way this manager does not understand. Nothing was saved.');
    await this.showKeys(keys, b);
    await this.unsealWith(keys.slice(0, b.keyThreshold));
    await this.waitFor('The secret store (unsealed)', async () => { const s = await this.vaultState(); return s && !s.sealed; }, { tries: 30 });
    const boot = await this.ctl(['/openbao/bootstrap/bootstrap.sh'], { entrypoint: 'sh', secrets: { BAO_TOKEN: root } });
    if (boot.code !== 0) throw new Error(`Setting up the secret store failed: ${(boot.stderr || '').trim().split('\n').pop() || 'no reason given'}`);
    const revoke = await this.ctl(['token', 'revoke', '-self'], { secrets: { BAO_TOKEN: root } });
    if (revoke.code !== 0) throw new Error('The secret store is set up, but its first administrator token could not be revoked. Do not go on: see docs/bundled-login-and-secrets.md ("If something stops half way").');
    writeFile(this.vaultReadyFile(), 'ok\n');
    return { setUp: true };
  }

  /** Shows the keys once and does not go on until the person says they are kept somewhere safe. They are not written anywhere by this program. */
  async showKeys(keys, b) {
    const say = (t) => this.m.ui.say(t);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      say(`\nYOUR OPENBAO UNSEAL KEYS (shown only now, never saved by this program):\n${keys.map((k, i) => `  Key ${i + 1}: ${k}`).join('\n')}\n` +
        `Any ${b.keyThreshold} of these ${b.keyShares} open the secret store after every restart of this computer or of Docker. Keep them in different safe places\n` +
        '(a password manager, a safe). If they are lost the secrets in it cannot be recovered, and Truviq cannot recover them either.');
      if (await this.m.ui.confirm('Have you saved the keys somewhere safe?', false)) return;
    }
    throw new Error('The keys were not confirmed as saved. Nothing else was changed, but the secret store was already initialised: see docs/bundled-login-and-secrets.md ("If something stops half way").');
  }

  // ---------------------------------------------------------------------------------------------------------------- every restart
  /** Asks for the keys and opens the secret store when it is sealed. Used by the `unseal` command. */
  async unseal(manifest, { keys } = {}) {
    const b = manifest.bundle;
    const s = await this.vaultState();
    if (!s) throw new Error('The secret store (OpenBao) is not answering. Is the product running? Start it with: ' + this.m.cmd('start'));
    if (!s.initialized) throw new Error('The secret store was never set up. Run install first.');
    if (!s.sealed) { this.m.ui.say('The secret store is already open.'); return { unsealed: false, open: true }; }
    const given = [...(keys || [])];
    while (given.length < b.keyThreshold) given.push((await this.m.ui.secret(`Unseal key ${given.length + 1} of ${b.keyThreshold}: `)).trim());
    if (given.some((k) => !k)) throw new Error('An unseal key was empty.');
    await this.unsealWith(given.slice(0, b.keyThreshold));
    const after = await this.vaultState();
    if (!after || after.sealed) throw new Error('The keys were not accepted (or fewer than needed were given). The secret store is still sealed.');
    this.m.ui.say('The secret store is open. Studio can use it now.');
    return { unsealed: true, open: true };
  }
}

module.exports = { Bundle, realmJson, authLocalJson, openbaoLocalJson, USER_NAME };
