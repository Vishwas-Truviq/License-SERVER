'use strict';
/**
 * Copies this server's records (clients, codes as hashes, the image removal schedule and the audit log) to the Access Board's database, so a lost disk
 * loses nothing. Restore them with restore-backup.js.
 *
 *  - A copy is sent soon after a change, never on a clock: the machine may be asleep at any hour.
 *  - It never delays or fails a customer's request; a copy that could not be sent is tried again.
 *  - Download passwords are left out: they live for an hour. Keys and the pepper are never in it: keep your own offline copy of those.
 *  - The Board refuses a copy that is older than the one it has, so an emptied server cannot push out the good copy.
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const pack = (snapshot) => zlib.gzipSync(JSON.stringify(snapshot)).toString('base64');
const unpack = (data) => JSON.parse(zlib.gunzipSync(Buffer.from(data, 'base64'), { maxOutputLength: 512 * 1024 * 1024 }).toString('utf8'));

class RecordsBackup {
  /** deps: store, send({ seq, data }) (rejects when it was not saved), delayMs (changes close together go in one copy), retryMs, log */
  constructor({ store, send, delayMs = 30e3, retryMs = 15 * 60e3, log = (line) => console.error(line) }) {
    Object.assign(this, { store, send, delayMs, retryMs, log, timer: null, running: null, dirty: false, lastError: '' });
  }

  /** Also sends one copy now: a change may have been left when the server stopped. */
  start() {
    this.store.onChange = () => this.changed();
    this.changed();
  }

  changed() {
    this.dirty = true;
    this.#later(this.delayMs);
  }

  #later(ms) {
    if (this.timer || this.running) return;
    this.timer = setTimeout(() => { this.timer = null; void this.flush(); }, ms);
    this.timer.unref();
  }

  /** Sends the present records. True when the Board has them. */
  flush() {
    this.running ||= this.#flush().finally(() => {
      this.running = null;
      if (this.dirty) this.#later(this.lastError ? this.retryMs : this.delayMs);
    });
    return this.running;
  }

  async #flush() {
    const snapshot = this.store.snapshot();
    this.dirty = false;
    if (!snapshot.seq) return false; // nothing has happened on this server yet
    try {
      await this.send({ seq: snapshot.seq, data: pack(snapshot) });
      if (this.lastError) this.log('records backup: working again');
      this.lastError = '';
      return true;
    } catch (e) {
      this.dirty = true;
      if (this.lastError !== e.message) this.log(`records backup: ${e.message} It is tried again in ${Math.round(this.retryMs / 60e3)} minutes.`);
      this.lastError = e.message;
      return false;
    }
  }
}

/** Writes a copy into an EMPTY data folder. It never overwrites records that are there. */
function restoreInto(dir, data) {
  const stateFile = path.join(dir, 'state.json');
  const auditFile = path.join(dir, 'audit.jsonl');
  for (const f of [stateFile, auditFile]) if (fs.existsSync(f)) throw new Error(`${f} already exists. Nothing was changed; move it away first if you really want the backup.`);
  const snapshot = unpack(data);
  if (!snapshot || typeof snapshot.audit !== 'string' || !snapshot.state) throw new Error('The backup cannot be read.');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(auditFile, snapshot.audit, { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(stateFile, JSON.stringify({ ...snapshot.state, pullSecrets: [] }, null, 1), { mode: 0o600, flag: 'wx' });
  return { seq: snapshot.seq };
}

module.exports = { RecordsBackup, restoreInto, pack, unpack };
