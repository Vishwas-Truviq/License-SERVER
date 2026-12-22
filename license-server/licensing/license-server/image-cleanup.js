'use strict';
/**
 * Removes the vendor's copy of a customer's images one day after that customer activated them (the customer keeps the copy on their own computer).
 *
 * What is safe to remove is decided here, from facts read at that moment:
 *  - only a release built for ONE client (releases/clients/<client>/...) is ever scheduled; a shared release is never touched;
 *  - it stays while an unused seat of any active access code could still need it (the Access Board is asked; no answer means nothing is removed);
 *  - a digest that any other release still uses stays, also when it is only a part (platform manifest) of a digest that is used.
 * Removal goes through the registry's own API. The disk space is freed by the registry's garbage collection, which the builder runs between builds.
 * The schedule is in the store's state file, so it survives a restart, and a failed removal is tried again at the next sweep.
 */
const fs = require('fs');
const path = require('path');

const DAY_MS = 86400e3;
const CLIENT_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

const releaseKey = (r) => [r.clientId || '-', r.edition, r.profile || 'default', r.version].join('/');
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf-8'));
const jsonFiles = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.json') && !f.startsWith('.')).map((f) => path.join(dir, f)) : []);

/** Every release on disk: shared ones, each client's current ones, and each client's replaced ones (`replacedAt`). An unreadable file throws: nothing may be removed then. */
function readReleases(releasesDir) {
  const out = jsonFiles(releasesDir).filter((f) => path.basename(f) !== '_bundle.json').map((f) => ({ release: readJson(f), kind: 'shared' }));
  const clients = path.join(releasesDir, 'clients');
  for (const id of fs.existsSync(clients) ? fs.readdirSync(clients) : []) {
    if (!CLIENT_ID.test(id)) continue;
    for (const f of jsonFiles(path.join(clients, id))) out.push({ release: readJson(f), kind: 'client' });
    for (const f of jsonFiles(path.join(clients, id, 'replaced'))) out.push({ release: readJson(f), kind: 'replaced' });
  }
  return out;
}

class ImageCleanup {
  /**
   * deps: store, releasesDir, registryUrl (the internal registry that allows deletes), now, delayMs,
   *   imagesOf(release) -> [{ repository, digest }] (private images only),
   *   openCodes() -> [{ clientId, edition, profile }] (codes with a seat left),
   *   afterRemoval() (asks for the registry's garbage collection)
   */
  constructor(deps) {
    Object.assign(this, { delayMs: DAY_MS, fetch: (...a) => fetch(...a), afterRemoval: async () => {} }, deps);
    this.running = null;
  }

  /** Called after every successful activation: the day starts again, so a download that is still running is not cut off. */
  activated(release) {
    if (!release.clientId) return;
    this.store.scheduleRemoval(releaseKey(release), new Date(this.now() + this.delayMs).toISOString());
  }

  isRemoved(release) {
    const entry = this.store.removal(releaseKey(release));
    return !!entry && entry.status !== 'scheduled';
  }

  async #manifest(repository, digest, method = 'GET') {
    return this.fetch(new URL(`/v2/${repository}/manifests/${digest}`, this.registryUrl), {
      method, headers: { accept: ACCEPT }, redirect: 'error', signal: AbortSignal.timeout(30000),
    });
  }

  /** The digest and, when it is an index, the manifests it points at. An index's parts are listed first so a half-finished removal can be repeated. */
  async #parts({ repository, digest }) {
    const reply = await this.#manifest(repository, digest);
    if (reply.status === 404) return [];
    if (!reply.ok) throw new Error(`the registry answered ${reply.status} for ${repository}`);
    const body = await reply.json();
    const children = (Array.isArray(body.manifests) ? body.manifests : []).map((m) => m.digest).filter((d) => DIGEST.test(d));
    return [...children, digest].map((d) => `${repository}@${d}`);
  }

  /** One sweep; a second call while one runs waits for the same one. */
  sweep() {
    this.running ||= this.#sweep().finally(() => { this.running = null; });
    return this.running;
  }

  async #sweep() {
    const result = { removedReleases: [], removedImages: 0, skipped: null };
    if (!this.registryUrl) return { ...result, skipped: 'no registry address for deletes' };
    const isDue = ({ release, kind }) => {
      if (kind === 'shared') return false;
      const entry = this.store.removal(releaseKey(release));
      if (entry && entry.status === 'removed') return false;
      if (kind === 'replaced') return Date.parse(release.replacedAt) + this.delayMs <= this.now();
      return !!entry && Date.parse(entry.dueAt) <= this.now();
    };
    if (!readReleases(this.releasesDir).some(isDue)) return result;
    const open = await this.openCodes();
    // Read again after the wait: a release may have been built or activated meanwhile. From here to the "removing" mark nothing else can run.
    const releases = readReleases(this.releasesDir);
    const wanted = (r) => open.some((c) => c.clientId === r.clientId && c.edition === r.edition && c.profile === (r.profile || 'default'));
    const due = releases.filter((r) => isDue(r) && (r.kind === 'replaced' || !wanted(r.release)));
    if (!due.length) return result;
    const isGone = (r) => this.store.removal(releaseKey(r.release))?.status === 'removed';
    const kept = releases.filter((r) => !due.includes(r) && !isGone(r));
    const keptParts = new Set();
    for (const r of kept) for (const image of this.imagesOf(r.release)) {
      keptParts.add(`${image.repository}@${image.digest}`);
      for (const part of await this.#parts(image)) keptParts.add(part);
    }
    for (const { release, kind } of due) {
      const images = this.imagesOf(release);
      const parts = [];
      for (const image of images) if (!keptParts.has(`${image.repository}@${image.digest}`)) parts.push(...await this.#parts(image));
      const targets = [...new Set(parts)].filter((p) => !keptParts.has(p));
      const key = releaseKey(release);
      if (!targets.length && images.some((i) => keptParts.has(`${i.repository}@${i.digest}`))) continue; // everything is shared: it stays, and is looked at again later
      const now = this.store.removal(key);
      if (kind === 'client' && now && Date.parse(now.dueAt) > this.now()) continue; // activated again during this sweep
      this.store.markRemoval(key, 'removing');
      for (const target of targets) {
        const at = target.lastIndexOf('@');
        const reply = await this.#manifest(target.slice(0, at), target.slice(at + 1), 'DELETE');
        if (reply.status === 405) throw new Error('the registry does not allow deletes (storage.delete.enabled is off)');
        if (!reply.ok && reply.status !== 404) throw new Error(`the registry answered ${reply.status} to a delete`);
        result.removedImages += 1;
      }
      this.store.markRemoval(key, 'removed');
      this.store.audit('images.removed', { release: key, images: targets.length });
      result.removedReleases.push(key);
    }
    if (result.removedImages) await this.afterRemoval();
    return result;
  }
}

module.exports = { ImageCleanup, releaseKey, readReleases, CLIENT_ID };
