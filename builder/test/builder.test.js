'use strict';
// node --test builder/test/builder.test.js   (ORKEST_REPO_DIR: the main source folder)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createBuilder, runProgram, pinnedAgentPackage } = require('../server.js');

const SOURCE = process.env.ORKEST_REPO_DIR || path.join(os.homedir(), 'Downloads', 'Orkest_AI-Modularized', 'Orkest_AI-Test');
const TOKEN = 'b'.repeat(40);
const providers = { auth: 'keycloak', memory: 'local', secrets: 'openbao' };
const order = (over = {}) => ({ clientId: 'client-one', capabilities: ['temporal/temporal-e2e'], providers, deploymentModel: 'local-docker', ...over });

/** A source folder with the real contract and provider descriptions, and an empty release folder of its own. */
function folders() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'orkest-builder-test-'));
  const repoDir = path.join(dir, 'src');
  for (const d of ['licensing/contract', 'licensing/editions', 'modules/providers']) fs.cpSync(path.join(SOURCE, d), path.join(repoDir, d), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'licensing', 'releases'));
  return { dir, repoDir, releasesDir: path.join(dir, 'live'), stateDir: path.join(dir, 'state') };
}
const writeRelease = (f, job, over = {}) => fs.writeFileSync(path.join(f.repoDir, 'licensing', 'releases', job.profile && job.profile !== 'default' ? `${job.edition}--${job.profile}.json` : `${job.edition}.json`),
  JSON.stringify({ edition: job.edition, version: job.version, profile: job.profile, providers: job.providers, services: { studio: { tag: job.version, digest: `sha256:${'a'.repeat(64)}` } }, ...over }));

async function start(f, over = {}) {
  const server = createBuilder({ ...f, authToken: TOKEN, publicKeyFile: 'unused', baseImage: 'unused', minFreeGb: 0, buildRunner: async (job) => writeRelease(f, job), ...over });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const call = async (method, route, body, token = TOKEN) => {
    const r = await fetch(`http://127.0.0.1:${server.address().port}${route}`, { method, headers: { authorization: `Bearer ${token}` }, ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: r.status, body: await r.json() };
  };
  return { server, call, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}

test('it does not start without a token, or when builds would write into the live releases', () => {
  const f = folders();
  assert.throws(() => createBuilder({ ...f, authToken: '' }), /TOKEN/);
  assert.throws(() => createBuilder({ ...f, authToken: TOKEN, releasesDir: path.join(f.repoDir, 'licensing', 'releases') }), /live releases folder/);
});

test('every request except the health check needs the token', async () => {
  const s = await start(folders());
  assert.equal((await s.call('POST', '/builds', order(), 'wrong')).status, 401);
  assert.equal((await s.call('GET', '/healthz', undefined, 'wrong')).status, 200);
  await s.close();
});

test('a build is published for its own client, with a version of its own, and the old release is kept as replaced', async () => {
  const f = folders();
  const s = await start(f);
  const first = (await s.call('POST', '/builds', order())).body;
  await s.server.idle();
  const done = (await s.call('GET', `/builds/${first.id}`)).body;
  assert.equal(done.state, 'ready', done.error);
  const live = path.join(f.releasesDir, 'clients', 'client-one', 'temporal-only.json');
  const release = JSON.parse(fs.readFileSync(live, 'utf8'));
  assert.deepEqual([release.clientId, release.deploymentModel, release.version, release.buildId], ['client-one', 'local-docker', first.version, first.id]);
  assert.match(first.version, /^\d+\.\d+\.\d+-[\w.]+$/);
  assert.ok(!first.version.includes('client'));
  const second = (await s.call('POST', '/builds', order())).body;
  await s.server.idle();
  assert.notEqual(second.version, first.version);
  const replaced = fs.readdirSync(path.join(path.dirname(live), 'replaced'));
  assert.deepEqual(replaced, [`temporal-only--${first.version}.json`]);
  assert.ok(Date.parse(JSON.parse(fs.readFileSync(path.join(path.dirname(live), 'replaced', replaced[0]), 'utf8')).replacedAt));
  assert.ok(!fs.existsSync(path.join(f.releasesDir, 'temporal-only.json')), 'the shared release is not touched');
  await s.close();
});

test('the same order twice is one build; two clients are two builds, one after the other', async () => {
  const f = folders();
  let running = 0; let most = 0;
  const s = await start(f, { buildRunner: async (job) => { running += 1; most = Math.max(most, running); await new Promise((r) => setTimeout(r, 30)); writeRelease(f, job); running -= 1; } });
  const [a, b] = [(await s.call('POST', '/builds', order())).body, (await s.call('POST', '/builds', order())).body];
  const c = (await s.call('POST', '/builds', order({ clientId: 'client-two' }))).body;
  assert.equal(a.id, b.id);
  assert.notEqual(a.id, c.id);
  await s.server.idle();
  assert.equal(most, 1);
  assert.equal((await s.call('GET', `/builds/${c.id}`)).body.state, 'ready');
  await s.close();
});

test('options that do not exist are refused in plain words', async () => {
  const s = await start(folders());
  for (const over of [
    { clientId: '../x' }, { clientId: undefined }, { capabilities: ['nope/nope'] }, { deploymentModel: 'kubernetes' }, { providers: undefined, deploymentModel: 'x' },
    { providers: { ...providers, auth: 'entra' } }, { providers: { ...providers, memory: 'in-memory' } }, { providers: { ...providers, auth: '../../x' } },
  ]) {
    const r = await s.call('POST', '/builds', order(over));
    assert.equal(r.status, 400, JSON.stringify(over));
    assert.ok(r.body.error.length > 10);
  }
  await s.close();
});

test('a build that was running when the builder stopped is reported as failed after the restart', async () => {
  const f = folders();
  const s = await start(f, { buildRunner: () => new Promise(() => {}) });
  const job = (await s.call('POST', '/builds', order())).body;
  await s.close();
  const again = await start(f);
  const seen = (await again.call('GET', `/builds/${job.id}`)).body;
  assert.equal(seen.state, 'failed');
  assert.match(seen.error, /restarted/);
  assert.notEqual((await again.call('POST', '/builds', order())).body.id, job.id);
  await again.server.idle();
  await again.close();
});

test('a failed or wrong build publishes nothing and keeps the release that was there', async () => {
  const f = folders();
  const s = await start(f);
  await s.call('POST', '/builds', order());
  await s.server.idle();
  const live = path.join(f.releasesDir, 'clients', 'client-one', 'temporal-only.json');
  const before = fs.readFileSync(live, 'utf8');
  await s.close();
  for (const buildRunner of [
    async (job, out, line) => { line('docker build failed: no space'); throw new Error('it ended with code 1'); },
    async () => {},
    async (job) => writeRelease(f, job, { version: '9.9.9' }),
    async (job) => writeRelease(f, job, { services: { studio: { tag: 'x', digest: 'none' } } }),
  ]) {
    const t = await start(f, { buildRunner });
    const job = (await t.call('POST', '/builds', order())).body;
    await t.server.idle();
    assert.equal((await t.call('GET', `/builds/${job.id}`)).body.state, 'failed');
    assert.equal(fs.readFileSync(live, 'utf8'), before);
    await t.close();
  }
});

test('build-images.js gets the chosen providers, and only the tags of this build are removed', async () => {
  const f = folders();
  const calls = [];
  let version;
  const s = await start(f, {
    buildRunner: undefined,
    commandRunner: async (file, args, { onLine } = {}) => {
      calls.push([file, args]);
      if (file !== 'docker') { version = args[args.indexOf('--version') + 1]; writeRelease(f, { edition: 'temporal-only', version, profile: 'auth-keycloak.memory-local.secrets-aws-secrets-manager', providers: { ...providers, secrets: 'aws-secrets-manager' } }); }
      if (args[1] === 'ls') { onLine(`127.0.0.1:5001/orkest/studio-temporal-only:${version}`); onLine('127.0.0.1:5001/orkest/other:1.0.0'); onLine('postgres:17-alpine'); }
    },
  });
  await s.call('POST', '/builds', order({ providers: { ...providers, secrets: 'aws-secrets-manager' } }));
  await s.server.idle();
  const args = calls[0][1];
  assert.ok(fs.existsSync(path.join(f.releasesDir, 'clients', 'client-one', 'temporal-only--auth-keycloak.memory-local.secrets-aws-secrets-manager.json')));
  for (const [k, v] of [['--auth', 'keycloak'], ['--memory', 'local'], ['--secrets', 'aws-secrets-manager'], ['--agent-package', pinnedAgentPackage(f.repoDir)]]) assert.equal(args[args.indexOf(k) + 1], v);
  assert.ok(args.includes('temporal=1.11.0'));
  assert.deepEqual(calls.filter(([, a]) => a[1] === 'rm').map(([, a]) => a.slice(2)), [[`127.0.0.1:5001/orkest/studio-temporal-only:${version}`]]);
  assert.ok(!calls.some(([, a]) => a.includes('prune')));
  await s.close();
});

test('registry clean-up waits for the running build', async () => {
  const f = folders();
  const seen = [];
  let finish;
  const s = await start(f, {
    registryContainer: 'reg',
    buildRunner: async (job) => { await new Promise((r) => { finish = r; }); seen.push('built'); writeRelease(f, job); },
    commandRunner: async (file, args) => { seen.push(args.slice(0, 4).join(' ')); },
  });
  await s.call('POST', '/builds', order());
  assert.equal((await s.call('POST', '/garbage-collect', {})).status, 202);
  assert.deepEqual(seen, []);
  finish();
  await s.server.idle();
  assert.deepEqual(seen, ['built', 'exec reg orkest-registry-gc']);
  await s.close();
});

test('a step that hangs is stopped', async () => {
  await assert.rejects(() => runProgram(process.execPath, ['-e', 'console.log(1);setInterval(()=>{},1000)'], { stepMs: 700, totalMs: 60e3 }), /One step took longer/);
  await assert.rejects(() => runProgram(process.execPath, ['-e', 'setInterval(()=>console.log(1),50)'], { stepMs: 60e3, totalMs: 700 }), /build took longer/);
});
