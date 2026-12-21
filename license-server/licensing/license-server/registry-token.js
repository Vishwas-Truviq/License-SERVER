'use strict';
/**
 * Docker registry token authentication (the "token server" of the registry's `auth.token` setting): the client's `docker login` presents the pull
 * secret as its password; this module turns a valid one into a SHORT-LIVED signed token that allows pulling only the repositories of the client's
 * edition. ES256 (ECDSA P-256) JWTs, verified by the registry through the public JWKS this module publishes. Plain Node.
 */
const crypto = require('crypto');

class TokenIssuer {
  /** `privateKeyPem`: an EC P-256 private key (PEM). `issuer` and `service` must equal the registry's `auth.token.issuer` and `auth.token.service`. */
  constructor({ privateKeyPem, issuer, service, ttlSeconds = 300, now = () => Date.now() }) {
    this.key = crypto.createPrivateKey(privateKeyPem);
    if (this.key.asymmetricKeyDetails.namedCurve !== 'prime256v1') throw new Error('the registry token key must be an EC P-256 key');
    this.publicKey = crypto.createPublicKey(this.key);
    this.issuer = issuer;
    this.service = service;
    this.ttl = ttlSeconds;
    this.now = now;
    this.jwk = { ...this.publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'ES256' };
    this.kid = crypto.createHash('sha256').update(JSON.stringify({ crv: this.jwk.crv, kty: this.jwk.kty, x: this.jwk.x, y: this.jwk.y })).digest('base64url').slice(0, 32);
    this.jwk.kid = this.kid;
  }

  jwks() { return { keys: [this.jwk] }; }

  /** The scopes asked for ("repository:orkest/x:pull,push") cut down to what the edition allows: pull only, only its repositories. */
  grant(scopes, allowedRepositories) {
    const access = [];
    for (const scope of [].concat(scopes || [])) {
      const m = /^repository:([^:]+):(.+)$/.exec(scope);
      if (!m || !allowedRepositories.includes(m[1])) continue;
      const actions = m[2].split(',').filter((a) => a === 'pull');
      if (actions.length) access.push({ type: 'repository', name: m[1], actions });
    }
    return access;
  }

  issue({ subject, access }) {
    const iat = Math.floor(this.now() / 1000);
    const header = { typ: 'JWT', alg: 'ES256', kid: this.kid };
    const payload = { iss: this.issuer, sub: subject, aud: this.service, exp: iat + this.ttl, nbf: iat - 5, iat, jti: crypto.randomBytes(12).toString('base64url'), access };
    const input = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
    const signature = crypto.sign('sha256', Buffer.from(input), { key: this.key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    return { token: `${input}.${signature}`, expires_in: this.ttl, issued_at: new Date(iat * 1000).toISOString() };
  }
}

/** Checks a token the way a registry would; returns its payload or throws. Used by the tests and by anyone who wants to inspect a token. */
function verifyToken(token, jwks, { service, issuer, now = Date.now() }) {
  const [h, p, s] = String(token).split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url'));
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk || header.alg !== 'ES256') throw new Error('unknown key');
  const ok = crypto.verify('sha256', Buffer.from(`${h}.${p}`), { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'));
  if (!ok) throw new Error('bad signature');
  const payload = JSON.parse(Buffer.from(p, 'base64url'));
  if (payload.aud !== service || payload.iss !== issuer) throw new Error('wrong audience or issuer');
  if (payload.exp * 1000 <= now) throw new Error('expired');
  return payload;
}

module.exports = { TokenIssuer, verifyToken };
