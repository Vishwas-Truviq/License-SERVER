#!/usr/bin/env node
/**
 * Signs a license/manifest JSON file using an Ed25519 private key (from licensing/keys/ or --key).
 *
 *   node licensing/sign-license.js --in license.json --key licensing/keys/private.pem --out license.signed.json
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

export function signLicense(license, privateKeyPem) {
  const signature = crypto
    .sign(null, Buffer.from(canonicalize(license)), crypto.createPrivateKey(privateKeyPem))
    .toString('base64');
  return { license, signature };
}

export function verifyLicense(envelope, publicKeyPem) {
  return crypto.verify(
    null,
    Buffer.from(canonicalize(envelope.license)),
    crypto.createPublicKey(publicKeyPem),
    Buffer.from(envelope.signature, 'base64'),
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))) {
  const args = process.argv.slice(2);
  const get = (k) => {
    const i = args.indexOf(k);
    return i >= 0 ? args[i + 1] : null;
  };
  const inFile = get('--in');
  const keyFile = get('--key');
  const outFile = get('--out');
  if (!inFile || !keyFile || !outFile) {
    console.error('Usage: node licensing/sign-license.js --in <license.json> --key <private.pem> --out <signed.json>');
    process.exit(2);
  }
  const signed = signLicense(JSON.parse(fs.readFileSync(inFile, 'utf-8')), fs.readFileSync(keyFile, 'utf-8'));
  fs.writeFileSync(outFile, `${JSON.stringify(signed, null, 2)}\n`);
  console.log(`Signed license written to ${outFile}`);
}
