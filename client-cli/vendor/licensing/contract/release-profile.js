'use strict';

const DEFAULT_PROVIDERS = Object.freeze({ auth: 'keycloak', memory: 'local', secrets: 'openbao' });

function providersOf(value = DEFAULT_PROVIDERS) {
  const result = {};
  for (const kind of Object.keys(DEFAULT_PROVIDERS)) {
    const name = value?.[kind];
    if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(name)) throw new Error('Invalid release provider: ' + kind);
    result[kind] = name;
  }
  return result;
}

function profileOf(value) {
  const providers = providersOf(value);
  return Object.keys(DEFAULT_PROVIDERS).every((kind) => providers[kind] === DEFAULT_PROVIDERS[kind])
    ? 'default'
    : `auth-${providers.auth}.memory-${providers.memory}.secrets-${providers.secrets}`;
}

function releaseFile(edition, profile = 'default') {
  if (!/^[a-z0-9][a-z0-9-]*$/.test(edition) || (profile !== 'default' && !/^auth-[a-z0-9][a-z0-9-]{0,47}\.memory-[a-z0-9][a-z0-9-]{0,47}\.secrets-[a-z0-9][a-z0-9-]{0,47}$/.test(profile))) {
    throw new Error('Invalid release identity');
  }
  return profile === 'default' ? `${edition}.json` : `${edition}--${profile}.json`;
}

function profileServices(edition, profile) {
  releaseFile(edition.id, profile);
  if (profile === 'default') return edition;
  return {
    ...edition,
    services: edition.services.map((service) => service.source === 'private'
      ? { ...service, image: `${service.image}-${profile}` }
      : service),
  };
}

module.exports = { DEFAULT_PROVIDERS, providersOf, profileOf, releaseFile, profileServices };
