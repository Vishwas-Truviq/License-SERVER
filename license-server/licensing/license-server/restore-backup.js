#!/usr/bin/env node
'use strict';
/**
 * Brings the license server's records back from the Access Board after its disk was lost. It needs an empty data folder and the same settings and
 * keys as before (your own offline copy). Stop the server first, then on InstaBox:
 *   docker compose run --rm --no-deps license-server node /app/licensing/license-server/restore-backup.js
 */
const { configFromEnv, boardRequest } = require('./server.js');
const { restoreInto } = require('./backup.js');
const { Store } = require('./store.js');

(async () => {
  const cfg = configFromEnv();
  if (!cfg.boardUrl) throw new Error('ORKEST_ACCESS_BOARD_URL is not set.');
  const latest = await boardRequest(cfg, 'backup-latest', {});
  if (!latest.data) throw new Error('The Access Board holds no backup.');
  const { seq } = restoreInto(cfg.dataDir, latest.data);
  const check = new Store({ dir: cfg.dataDir, pepper: cfg.pepper }).verifyAudit();
  if (!check.ok) throw new Error(`The records were written, but the audit log is broken at entry ${check.brokenAt}.`);
  console.log(`Restored: ${check.checked} audit entries (number ${seq} is the last) and the records that belong to them. Start the server now.`);
})().catch((e) => {
  console.error(`restore: ${e.message}`);
  process.exitCode = 1;
});
