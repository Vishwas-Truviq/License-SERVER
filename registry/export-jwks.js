#!/usr/bin/env node
'use strict';
/**
 * Exports ONLY the public JWKS (matching the exact `kid` computed by TokenIssuer)
 * from your local EC P-256 token-key.pem. Never prints or writes any private key field.
 *
 *   node export-jwks.js <path-to-token-key.pem> <output-jwks.json>
 */
const fs = require('node:fs');
const path = require('node:path');

const [keyPath, outPath] = process.argv.slice(2);
if (!keyPath || !outPath) {
  console.error('Usage: node export-jwks.js <path-to-token-key.pem> <output-jwks.json>');
  process.exit(2);
}

const repoTokenModule = path.resolve(
  __dirname,
  '..',
  'license-server',
  'licensing',
  'license-server',
  'registry-token.js',
);
const { TokenIssuer } = require(repoTokenModule);

const privateKeyPem = fs.readFileSync(path.resolve(keyPath), 'utf8');
const issuer = new TokenIssuer({
  privateKeyPem,
  issuer: 'orkest-access',
  service: 'placeholder',
});
const jwks = issuer.jwks();

for (const k of jwks.keys) {
  if ('d' in k || 'p' in k || 'q' in k) {
    throw new Error('Refusing to write JWKS containing private key parameters.');
  }
}

fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
fs.writeFileSync(path.resolve(outPath), `${JSON.stringify(jwks, null, 2)}\n`, 'utf8');
console.log(`Public JWKS written to ${path.resolve(outPath)} (kid: ${jwks.keys[0].kid}, alg: ${jwks.keys[0].alg})`);
