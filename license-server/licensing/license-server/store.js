'use strict';
/**
 * The access server's storage: clients, access codes, pull secrets and an append-only audit log.
 * A JSON file written atomically (one process owns it). Access codes and pull secrets are stored ONLY as keyed hashes (HMAC-SHA256 with the
 * server's pepper): a copy of the data file does not reveal a usable code. The audit log is a hash chain, so a removed or edited line is found.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { canonicalize } = require('../contract/manifest.js');

const b64url = (buf) => buf.toString('base64url');

class Store {
  constructor({ dir, pepper, now = () => Date.now() }) {
    if (typeof pepper !== 'string' || pepper.length < 32) throw new Error('the access-code pepper must be at least 32 characters');
    this.dir = dir;
    this.pepper = pepper;
    this.now = now;
    fs.mkdirSync(dir, { recursive: true });
    this.stateFile = path.join(dir, 'state.json');
    this.auditFile = path.join(dir, 'audit.jsonl');
    this.state = fs.existsSync(this.stateFile) ? JSON.parse(fs.readFileSync(this.stateFile, 'utf-8')) : { clients: [], codes: [], pullSecrets: [] };
    this.lastAudit = this.#readLastAudit();
    this.onChange = () => {}; // backup.js listens here
  }

  hash(secret) { return crypto.createHmac('sha256', this.pepper).update(secret).digest('hex'); }

  #save() {
    const tmp = `${this.stateFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 1), { mode: 0o600 });
    fs.renameSync(tmp, this.stateFile);
    this.onChange();
  }

  /** Everything worth keeping if this disk is lost. Pull secrets are left out: they live for an hour. */
  snapshot() {
    const { pullSecrets, ...state } = this.state;
    return { seq: this.lastAudit.seq, state, audit: fs.existsSync(this.auditFile) ? fs.readFileSync(this.auditFile, 'utf-8') : '' };
  }

  // --- clients -------------------------------------------------------------------------------------------------
  createClient({ name, contact = '' }) {
    if (typeof name !== 'string' || !name.trim() || name.length > 120) throw new Error('a client needs a name (up to 120 characters)');
    const client = { id: `c${crypto.randomBytes(6).toString('hex')}`, name: name.trim(), contact: String(contact).slice(0, 200), createdAt: new Date(this.now()).toISOString() };
    this.state.clients.push(client);
    this.#save();
    this.audit('client.created', { clientId: client.id });
    return client;
  }
  listClients() { return this.state.clients.map((c) => ({ ...c })); }
  client(id) { return this.state.clients.find((c) => c.id === id) || null; }

  // --- access codes --------------------------------------------------------------------------------------------
  /** Makes a code for a client and edition. The code itself is returned ONCE and never stored. */
  issueCode({ clientId, edition, profile, providers, expiresInDays = 30, maxRedemptions = 5 }) {
    if (!this.client(clientId)) throw new Error('unknown client');
    if (!Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > 366) throw new Error('expiresInDays must be between 1 and 366');
    if (!Number.isInteger(maxRedemptions) || maxRedemptions < 1 || maxRedemptions > 100) throw new Error('maxRedemptions must be between 1 and 100');
    const code = `ork_${b64url(crypto.randomBytes(32))}`; // 256 bits
    const record = { id: `k${crypto.randomBytes(6).toString('hex')}`, hash: this.hash(code), clientId, edition, ...(profile ? { profile, providers } : {}), createdAt: new Date(this.now()).toISOString(), expiresAt: new Date(this.now() + expiresInDays * 86400e3).toISOString(), maxRedemptions, redemptions: 0, revokedAt: null, lastUsedAt: null };
    this.state.codes.push(record);
    this.#save();
    this.audit('code.issued', { codeId: record.id, clientId, edition, expiresAt: record.expiresAt, maxRedemptions });
    return { code, record: this.publicCode(record) };
  }
  publicCode(c) { const { hash, ...rest } = c; return { ...rest, status: this.codeStatus(c) }; }
  listCodes() { return this.state.codes.map((c) => this.publicCode(c)); }
  codeStatus(c) {
    if (c.revokedAt) return 'revoked';
    if (Date.parse(c.expiresAt) <= this.now()) return 'expired';
    if (c.redemptions >= c.maxRedemptions) return 'used-up';
    return 'active';
  }
  /** The record for a presented code when it is usable, else { reason }. Never says which part was wrong to the caller; the audit log does. */
  checkCode(presented) {
    if (typeof presented !== 'string' || !/^ork_[A-Za-z0-9_-]{43}$/.test(presented)) return { reason: 'malformed' };
    const h = this.hash(presented);
    const record = this.state.codes.find((c) => c.hash === h);
    if (!record) return { reason: 'unknown' };
    const status = this.codeStatus(record);
    return status === 'active' ? { record } : { reason: status, record };
  }
  markRedeemed(record) { record.redemptions += 1; record.lastUsedAt = new Date(this.now()).toISOString(); this.#save(); }
  revokeCode(id) {
    const c = this.state.codes.find((x) => x.id === id);
    if (!c) throw new Error('unknown code');
    if (!c.revokedAt) { c.revokedAt = new Date(this.now()).toISOString(); this.#save(); this.audit('code.revoked', { codeId: id, clientId: c.clientId }); }
    return this.publicCode(c);
  }

  // --- pull secrets (what the client's `docker login` uses; short-lived, scoped to one code) -----------------------
  issuePullSecret(record, ttlSeconds) {
    const secret = `pull_${b64url(crypto.randomBytes(32))}`;
    const expiresAt = new Date(this.now() + ttlSeconds * 1000).toISOString();
    this.state.pullSecrets = this.state.pullSecrets.filter((p) => Date.parse(p.expiresAt) > this.now()); // forget the expired
    this.state.pullSecrets.push({
      hash: this.hash(secret), codeId: record.id, clientId: record.clientId, expiresAt,
      ...(record.boardActivation ? { externalGrant: record } : {}),
    });
    this.#save();
    return { secret, expiresAt };
  }
  /** The code behind a pull secret when both are still good (a revoked code ends its pull secrets at once). */
  checkPullSecret(secret) {
    if (typeof secret !== 'string') return null;
    const h = this.hash(secret);
    const p = this.state.pullSecrets.find((x) => x.hash === h);
    if (!p || Date.parse(p.expiresAt) <= this.now()) return null;
    if (p.externalGrant) return Date.parse(p.externalGrant.expiresAt) > this.now() ? p.externalGrant : null;
    const code = this.state.codes.find((c) => c.id === p.codeId);
    return code && this.codeStatus(code) !== 'revoked' && Date.parse(code.expiresAt) > this.now() ? code : null;
  }

  // --- removal of the vendor's image copies (image-cleanup.js decides; this only remembers) -------------------------
  removal(key) { return (this.state.imageRemovals || {})[key] || null; }
  scheduleRemoval(key, dueAt) {
    this.state.imageRemovals ||= {};
    this.state.imageRemovals[key] = { status: 'scheduled', dueAt };
    this.#save();
  }
  markRemoval(key, status) {
    this.state.imageRemovals ||= {};
    this.state.imageRemovals[key] = { dueAt: new Date(this.now()).toISOString(), ...this.state.imageRemovals[key], status, at: new Date(this.now()).toISOString() };
    this.#save();
  }

  // --- audit ----------------------------------------------------------------------------------------------------
  #readLastAudit() {
    if (!fs.existsSync(this.auditFile)) return { seq: 0, hash: '0'.repeat(64) };
    const lines = fs.readFileSync(this.auditFile, 'utf-8').split('\n').filter(Boolean);
    if (!lines.length) return { seq: 0, hash: '0'.repeat(64) };
    const last = JSON.parse(lines[lines.length - 1]);
    return { seq: last.seq, hash: last.hash };
  }
  /** Appends an event. `data` must hold no secret and no whole code (only ids and short hash prefixes). */
  audit(event, data = {}) {
    const entry = { seq: this.lastAudit.seq + 1, at: new Date(this.now()).toISOString(), event, data, prev: this.lastAudit.hash };
    entry.hash = crypto.createHash('sha256').update(canonicalize(entry)).digest('hex');
    fs.appendFileSync(this.auditFile, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    this.lastAudit = { seq: entry.seq, hash: entry.hash };
    this.onChange();
  }
  readAudit(limit = 200) {
    if (!fs.existsSync(this.auditFile)) return [];
    return fs.readFileSync(this.auditFile, 'utf-8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).slice(-limit);
  }
  /** { ok, checked, brokenAt } — walks the whole chain. */
  verifyAudit() {
    if (!fs.existsSync(this.auditFile)) return { ok: true, checked: 0, brokenAt: null };
    let prev = '0'.repeat(64);
    let n = 0;
    for (const line of fs.readFileSync(this.auditFile, 'utf-8').split('\n').filter(Boolean)) {
      const { hash, ...rest } = JSON.parse(line);
      n += 1;
      if (rest.prev !== prev || rest.seq !== n || crypto.createHash('sha256').update(canonicalize(rest)).digest('hex') !== hash) return { ok: false, checked: n, brokenAt: n };
      prev = hash;
    }
    return { ok: true, checked: n, brokenAt: null };
  }
}

module.exports = { Store };
