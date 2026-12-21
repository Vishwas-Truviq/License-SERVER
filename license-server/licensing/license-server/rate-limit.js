'use strict';
/** A fixed-window counter per key, plus a lock-out after repeated failures. In memory: enough for one access-server process. */
class RateLimiter {
  constructor({ limit, windowMs, failLimit, lockMs, now = () => Date.now(), maxKeys = 10000 }) {
    Object.assign(this, { limit, windowMs, failLimit, lockMs, now, maxKeys });
    this.hits = new Map();
    this.fails = new Map();
  }
  prune(t) {
    for (const [key, window] of this.hits) if (window.start + this.windowMs <= t) this.hits.delete(key);
    for (const [key, failure] of this.fails) if (failure.expires <= t && failure.until <= t) this.fails.delete(key);
  }

  /** true when this request may go on. Counts it. */
  allow(key) {
    const t = this.now();
    if (this.hits.size >= this.maxKeys || this.fails.size >= this.maxKeys) {
      this.prune(t);
      if (!this.hits.has(key) && this.hits.size >= this.maxKeys) return false;
    }
    const lock = this.fails.get(key);
    if (lock && lock.until > t) return false;
    const w = this.hits.get(key);
    if (!w || w.start + this.windowMs <= t) { this.hits.set(key, { start: t, n: 1 }); return true; }
    w.n += 1;
    return w.n <= this.limit;
  }
  fail(key) {
    const t = this.now();
    this.prune(t);
    if (!this.fails.has(key) && this.fails.size >= this.maxKeys) return;
    const f = this.fails.get(key) || { n: 0, until: 0, expires: t + this.lockMs };
    f.expires = t + this.lockMs;
    f.n += 1;
    if (f.n >= this.failLimit) { f.until = t + this.lockMs; f.n = 0; }
    this.fails.set(key, f);
  }
  succeed(key) { this.fails.delete(key); }
  locked(key) { const f = this.fails.get(key); return !!f && f.until > this.now(); }
}
module.exports = { RateLimiter };
