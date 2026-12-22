'use strict';
/**
 * The bundled sign-in and secret store, written down ONCE. `applyBundle` takes a fixed edition (its own services: studio, agent, egress-proxy, a technology
 * dependency) and adds what every edition needs to run on its own: a database, Keycloak, OpenBao, the edge, and the two one-shot jobs. It also changes
 * the Studio service so it can reach them. The access server calls it when it loads the editions; the manager only ever sees the finished manifest.
 *
 * The design in one picture (docs/bundled-login-and-secrets.md has the long version):
 *
 *   browser --127.0.0.1:4100--> [studio container: edge + studio share one network] --backend--> keycloak --> postgres
 *   browser --127.0.0.1:18080-> [   same container, edge forwards only the sign-in paths   ] --backend--> keycloak
 *   studio  --https, private CA, openbao:8200 (backend)--> openbao          agent: `internal` only, no route to any of them
 *
 * Networks: `default` (has a route out), `internal` (none; agent and the egress proxy), `backend` (none; postgres, keycloak, openbao, Studio, the edge).
 * Nothing but the two loopback ports of Studio's container is published, and the agent is never on `backend`.
 */
const AGENTS = require('./agents.json').agents;
const GENERATED = ['POSTGRES_PASSWORD', 'ORKEST_FIRST_USER_PASSWORD'];
const HARD = { dropAllCapabilities: true, noNewPrivileges: true };

const issuerOf = (p) => `http://127.0.0.1:${p.keycloakPort}/realms/${p.realm}`;
const internalJwks = (p) => `http://keycloak:8080/realms/${p.realm}/protocol/openid-connect/certs`;

/** The services of the bundle, from the parameters and the image names. Digests and tags are not here: the release step adds them. */
function bundleServices(p, images, { keycloak = true, openbao = true } = {}) {
  const img = (key) => {
    const i = images[key];
    if (!i) throw new Error(`the bundle fragment has no image for '${key}'`);
    return { source: i.source, ...(i.host ? { host: i.host } : {}), image: i.image };
  };
  const tls = { name: 'openbao-tls', target: '/openbao/tls', readOnly: true, secret: true };
  const services = [];
  if (keycloak) {
    services.push(
      {
        id: 'postgres',
        kind: 'app',
        ...img('postgres'),
        user: 'postgres',
        networks: ['backend'],
        tmpfs: ['/var/run/postgresql'],
        env: { POSTGRES_DB: 'keycloak', POSTGRES_USER: 'keycloak', POSTGRES_PASSWORD: '${POSTGRES_PASSWORD}' },
        volumes: [{ name: 'postgres-data', target: '/var/lib/postgresql/data' }],
        hardening: { readOnlyRoot: true, ...HARD },
      },
      {
        id: 'keycloak',
        kind: 'app',
        ...img('keycloak'),
        networks: ['backend'],
        command: ['start', '--import-realm'],
        env: {
          KC_DB: 'postgres',
          KC_DB_URL: 'jdbc:postgresql://postgres:5432/keycloak',
          KC_DB_USERNAME: 'keycloak',
          KC_DB_PASSWORD: '${POSTGRES_PASSWORD}',
          KC_HOSTNAME: `http://127.0.0.1:${p.keycloakPort}`,
          KC_HTTP_ENABLED: 'true',
          ORKEST_FIRST_USER_PASSWORD: '${ORKEST_FIRST_USER_PASSWORD}',
        },
        binds: [{ path: 'bundle/keycloak/import', target: '/opt/keycloak/data/import', readOnly: true }],
        dependsOn: ['postgres'],
        // Keycloak is asked through the edge, from the client's computer: it proves Keycloak, the edge and the published port at once.
        healthcheck: {
          path: `/realms/${p.realm}/.well-known/openid-configuration`,
          port: 8080,
          hostPort: p.keycloakPort,
        },
        // Keycloak builds its configuration at start and writes under /opt/keycloak, so its root filesystem is not read-only (everything else still is).
        hardening: { readOnlyRoot: false, ...HARD },
      },
    );
  }
  if (openbao) {
    services.push(
      {
        id: 'openbao',
        kind: 'app',
        ...img('openbao'),
        networks: ['backend'],
        command: ['bao', 'server', '-config=/openbao/config/config.hcl'],
        env: {
          BAO_API_ADDR: 'https://openbao:8200',
          BAO_CLUSTER_ADDR: 'https://127.0.0.1:8201',
          BAO_ADDR: 'https://127.0.0.1:8200',
          BAO_CACERT: '/openbao/tls/ca.pem',
        },
        volumes: [
          { name: 'openbao-data', target: '/openbao/file' },
          { name: 'openbao-logs', target: '/openbao/logs' },
          tls,
        ],
        binds: [{ path: 'bundle/openbao/config.hcl', target: '/openbao/config/config.hcl', readOnly: true }],
        hardening: { readOnlyRoot: true, ...HARD },
      },
      // One-shot job that talks to OpenBao: started only by the manager (`compose run`), never by `up`. The root token and each unseal key reach it through
      // its environment (`-e NAME`, value taken from the manager's own environment), never on a command line and never in a file.
      {
        id: 'openbao-ctl',
        kind: 'app',
        ...img('openbao'),
        profiles: ['init'],
        restart: 'no',
        networks: ['backend'],
        entrypoint: ['bao'],
        env: {
          BAO_ADDR: 'https://openbao:8200',
          BAO_CACERT: '/openbao/tls/ca.pem',
          BUNDLE_INTERNAL_JWKS: '1',
          KEYCLOAK_ISSUER: issuerOf(p),
          KEYCLOAK_JWKS_URL: internalJwks(p),
          KEYCLOAK_AUDIENCE: p.audience,
          KEYCLOAK_ROLE_CLAIM: p.roleClaim,
          KEYCLOAK_ADMIN_ROLE: p.adminRole,
          KEYCLOAK_DEVELOPER_ROLE: p.developerRole,
        },
        volumes: [tls],
        binds: [
          { path: 'bundle/openbao/bootstrap.sh', target: '/openbao/bootstrap/bootstrap.sh', readOnly: true },
          { path: 'bundle/openbao/policies', target: '/openbao/bootstrap/policies', readOnly: true },
        ],
        hardening: { readOnlyRoot: true, ...HARD },
      },
      // One-shot job with no network at all: makes the private certificate authority and the OpenBao certificate (distribution/docker/bundle-tools/make-tls.sh).
      {
        id: 'bundle-init',
        kind: 'app',
        ...img('tools'),
        profiles: ['init'],
        restart: 'no',
        networkMode: 'none',
        user: p.openbaoUser,
        command: ['sh', '/app/make-tls.sh'],
        volumes: [
          { name: 'openbao-tls', target: '/tls', secret: true },
          { name: 'orkest-trust', target: '/trust' },
        ],
        hardening: { readOnlyRoot: true, ...HARD },
      },
    );
  }
  if (keycloak) {
    services.push({
      id: 'edge',
      kind: 'app',
      ...img('tools'),
      networkMode: 'service:studio',
      command: ['node', '/app/edge-proxy.js'],
      env: {
        EDGE_STUDIO_PORT: String(p.studioPort),
        EDGE_KEYCLOAK_PORT: String(p.keycloakPort),
        EDGE_UPSTREAM: 'keycloak:8080',
        EDGE_REALM: p.realm,
      },
      dependsOn: ['studio', 'keycloak'],
      hardening: { readOnlyRoot: true, ...HARD },
    });
  }
  return services;
}

/** What Studio needs to use the customer's own cloud secret service. Empty access details mean: use the role of the machine this runs on. */
const setting = (key, label, extra = {}) => ({ key, label, secret: false, required: false, service: 'studio', ...extra });
const PREFIX = setting('ORKEST_SECRETS_PREFIX', 'First part of the name of every secret Orkest-AI makes there', { default: 'orkest' });
const CLOUD_SECRETS = {
  'aws-secrets-manager': [
    setting('ORKEST_AWS_REGION', 'AWS region of your Secrets Manager (for example eu-west-1)', { required: true }),
    setting('ORKEST_AWS_ACCESS_KEY_ID', 'AWS access key ID (press Enter to use the role of this machine)'),
    setting('ORKEST_AWS_SECRET_ACCESS_KEY', 'AWS secret access key (press Enter to use the role of this machine)', { secret: true }),
    PREFIX,
  ],
  'azure-key-vault': [
    setting('ORKEST_AZURE_VAULT_URL', 'Address of your Azure Key Vault (for example https://your-vault.vault.azure.net)', { required: true }),
    setting('ORKEST_AZURE_TENANT_ID', 'Azure tenant ID (press Enter to use the managed identity of this machine)'),
    setting('ORKEST_AZURE_CLIENT_ID', 'Azure application (client) ID (press Enter to use the managed identity of this machine)'),
    setting('ORKEST_AZURE_CLIENT_SECRET', 'Azure client secret (press Enter to use the managed identity of this machine)', { secret: true }),
    PREFIX,
  ],
  'gcp-secret-manager': [
    setting('ORKEST_GCP_PROJECT', 'Google Cloud project ID', { required: true }),
    setting('ORKEST_GCP_CREDENTIALS', 'Path of your Google service account key file (press Enter to use the service account of this machine)', { secret: true, file: true }),
    PREFIX,
  ],
};

/** The fixed edition plus the bundle; `edition.bundle === false` leaves it alone (a test edition, or one that is given an outside sign-in later). */
function applyBundle(edition, fragment, providers = { auth: 'keycloak', secrets: 'openbao', memory: 'local' }) {
  if (edition.bundle === false) return edition;
  const needsKeycloak = (providers.auth || 'keycloak') === 'keycloak';
  const needsOpenBao = (providers.secrets || 'openbao') === 'openbao';
  const p = fragment.params;
  const cloud = CLOUD_SECRETS[providers.secrets] || [];
  const e = JSON.parse(JSON.stringify(edition));
  e.settings = [...(e.settings || []), ...cloud];
  const studio = e.services.find((s) => s.id === 'studio');
  if (!studio) throw new Error(`edition '${e.id}' has no studio service, so it cannot be bundled`);
  const agent = e.services.find((s) => s.id === 'agent');
  const add = (list, ...items) => [
    ...(list || []),
    ...items.filter((i) => !(list || []).some((x) => JSON.stringify(x) === JSON.stringify(i))),
  ];
  studio.ports = [
    { container: p.studioPort, host: p.studioPort, bind: '127.0.0.1' },
    ...(needsKeycloak ? [{ container: p.keycloakPort, host: p.keycloakPort, bind: '127.0.0.1' }] : []),
  ];
  studio.healthcheck = { path: '/api/health', port: p.studioPort };
  studio.env = {
    ...(studio.env || {}),
    STUDIO_PORT: String(p.studioPort),
    ...(agent
      ? {
          ORKEST_AGENT_RUNNER_ADDRESS: 'agent:7070',
          ORKEST_RUNNER_TOKEN_FILE: '/run/secrets/orkest_runner_token',
          ORKEST_AGENT_RUNNER_AGENTS: '${ORKEST_AGENTS}',
          ORKEST_AGENT_ROUTES_PORT: '4110',
          ORKEST_CHECKS_ADDRESS: 'checks:7071',
          ORKEST_CHECKS_TOKEN_FILE: '/run/secrets/orkest_checks_token',
          ORKEST_APPROVAL_PUBLIC_DIR: '/data/approval-public',
          PROJECTS_DIR: '/data/projects',
        }
      : {}),
    ...Object.fromEntries(cloud.map((s) => [s.key, `\${${s.key}}`])),
  };
  const studioNetworks = ['default'];
  if (needsKeycloak || needsOpenBao) studioNetworks.push('backend');
  if (agent) studioNetworks.push('agent', 'checks');
  studio.networks = studioNetworks;
  studio.volumes = add(
    studio.volumes,
    ...(needsOpenBao ? [{ name: 'orkest-trust', target: '/etc/orkest/trust', readOnly: true }] : []),
    ...(agent ? [{ name: 'orkest-approval-public', target: '/data/approval-public' }] : []),
  );
  studio.binds = add(
    studio.binds,
    ...(needsKeycloak
      ? [{ path: 'bundle/studio/auth.local.json', target: '/app/modules/providers/auth/keycloak/configuration/auth.local.json', readOnly: true }]
      : []),
    ...(needsOpenBao
      ? [{ path: 'bundle/studio/openbao.local.json', target: '/app/modules/providers/secrets/openbao/configuration/openbao.local.json', readOnly: true }]
      : []),
    ...(agent ? [{ path: 'runner-token', target: '/run/secrets/orkest_runner_token', readOnly: true }, { path: 'checks-token', target: '/run/secrets/orkest_checks_token', readOnly: true }] : []),
  );
  studio.dependsOn = add(
    studio.dependsOn,
    ...(needsKeycloak ? ['keycloak'] : []),
    ...(needsOpenBao ? ['openbao'] : []),
  );
  if (agent) {
    agent.networks = ['internal', 'agent'];
    agent.env = {
      ...(agent.env || {}),
      ANTHROPIC_API_KEY: '${MODEL_API_KEY}',
      ORKEST_RUNNER_TOKEN_FILE: '/run/secrets/orkest_runner_token',
      ORKEST_RUNNER_AGENTS: '${ORKEST_AGENTS}',
      ORKEST_STUDIO_AGENT_ADDRESS: 'studio:4110',
    };
    agent.volumes = add(
      agent.volumes,
      { name: 'orkest-approval-public', target: '/etc/orkest-studio', readOnly: true },
      { name: 'orkest-agent-home', target: '/home/agent', secret: true },
    );
    agent.binds = add(agent.binds, {
      path: 'runner-token',
      target: '/run/secrets/orkest_runner_token',
      readOnly: true,
    });
    // The same image, a second container: the checks Studio signs run here, never beside Studio's key and never with a model key.
    e.services.push({
      id: 'checks',
      kind: 'app',
      source: agent.source,
      image: agent.image,
      command: ['node', '/app/agent-runner/checks-server.js'],
      networks: ['internal', 'checks'],
      env: { HTTPS_PROXY: 'http://egress-proxy:3128', ORKEST_CHECKS_PORT: '7071', ORKEST_CHECKS_TOKEN_FILE: '/run/secrets/orkest_checks_token' },
      volumes: [
        ...(agent.volumes || []).filter((v) => v.name === 'orkest-projects'),
        { name: 'orkest-checks-home', target: '/home/agent' },
      ],
      binds: [{ path: 'checks-token', target: '/run/secrets/orkest_checks_token', readOnly: true }],
      dependsOn: ['egress-proxy'],
      hardening: { readOnlyRoot: true, ...HARD },
    });
    const proxy = e.services.find((s) => s.id === 'egress-proxy');
    if (proxy) proxy.env = { ...proxy.env, ORKEST_ALLOWLIST: `${proxy.env.ORKEST_ALLOWLIST.split(',').filter((h) => h !== 'api.anthropic.com').join(',')},repo.maven.apache.org,repo1.maven.org,${'${ORKEST_AGENT_HOSTS}'}` };
    // Signed with the rest of the manifest: which addresses each agent needs and how a person signs in to it.
    e.agents = AGENTS;
    e.settings = [
      { key: 'ORKEST_AGENTS', label: `Which coding agents do you use? One or more of: ${Object.keys(AGENTS).join(', ')} (separate with commas)`, secret: false, required: true, default: 'claude', service: 'agent' },
      { key: 'ORKEST_AGENT_HOSTS', label: 'Addresses the chosen coding agents need', secret: false, required: false, derived: 'agent-hosts', service: 'agent' },
      ...(e.settings || []).map((s) => (s.key === 'MODEL_API_KEY' ? { ...s, label: 'Anthropic API key for Claude Code (press Enter to sign in with an account later instead)', required: false, forAgent: 'claude' } : s)),
    ];
  }
  const extraServices = bundleServices(p, fragment.images, { keycloak: needsKeycloak, openbao: needsOpenBao });
  e.services = [...e.services, ...extraServices];
  if (needsKeycloak || needsOpenBao) {
    e.bundle = {
      realm: p.realm,
      clientId: p.clientId,
      audience: p.audience,
      adminRole: p.adminRole,
      developerRole: p.developerRole,
      roleClaim: p.roleClaim,
      callbackPath: p.callbackPath,
      studioPort: p.studioPort,
      keycloakPort: p.keycloakPort,
      openbaoUser: p.openbaoUser,
      keyShares: p.keyShares,
      keyThreshold: p.keyThreshold,
      generated: GENERATED,
    };
  }
  return e;
}

module.exports = { applyBundle, bundleServices, issuerOf, internalJwks, GENERATED };
