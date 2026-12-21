'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Each singleton edition supplies the service contract for one commercial unit.
const SINGLETONS = [
  'camunda7-only',
  'camunda8-only',
  'camunda-c7-to-c8',
  'pega-to-camunda7',
  'pega-to-camunda8',
  'kogito-only',
  'temporal-only',
];

function selectionKey(modules) {
  return JSON.stringify([...modules].sort());
}

function composeEdition(units, catalog) {
  const selected = [...units].sort();
  const presets = SINGLETONS.map((id) => catalog.get(id));
  if (presets.some((e) => !e || e.selectModules.length !== 1)) throw new Error('Missing commercial unit definition');
  if (!selected.length || new Set(selected).size !== selected.length ||
      selected.some((id) => !presets.some((e) => e.selectModules[0] === id))) {
    throw new Error('Select distinct, supported commercial units');
  }
  const mask = presets.reduce((bits, e, index) => selected.includes(e.selectModules[0]) ? bits | (1 << index) : bits, 0);
  const existing = [...catalog.values()].find((e) => selectionKey(e.selectModules) === selectionKey(selected));
  if (existing) return existing;
  const id = 'custom-' + mask.toString(16).padStart(2, '0');
  const inputs = presets.filter((e) => selected.includes(e.selectModules[0]));
  const services = new Map();
  const settings = new Map();
  for (const input of inputs) {
    for (const service of input.services) {
      const normal = structuredClone(service);
      if (normal.source === 'private' && ['studio', 'agent', 'pega-parser'].includes(normal.id)) {
        normal.image = 'orkest/' + normal.id + '-' + id;
      }
      const prior = services.get(normal.id);
      if (!prior) services.set(normal.id, normal);
      else {
        const merge = (left, right) => {
          const out = { ...left };
          for (const [key, value] of Object.entries(right)) {
            if (Object.hasOwn(out, key) && JSON.stringify(out[key]) !== JSON.stringify(value)) {
              throw new Error('Conflicting service configuration: ' + normal.id + '/' + key);
            }
            out[key] = value;
          }
          return out;
        };
        const { env: a = {}, dependsOn: ad = [], ...restA } = prior;
        const { env: b = {}, dependsOn: bd = [], ...restB } = normal;
        services.set(normal.id, {
          ...merge(restA, restB), env: merge(a, b),
          dependsOn: [...new Set([...ad, ...bd])].sort(),
        });
      }
    }
    for (const setting of input.settings || []) {
      const prior = settings.get(setting.key);
      if (prior && JSON.stringify(prior) !== JSON.stringify(setting)) throw new Error('Conflicting setting: ' + setting.key);
      settings.set(setting.key, setting);
    }
  }
  return {
    id, title: 'Orkest AI: ' + inputs.map((e) => e.title.replace(/^Orkest AI[: ]*/, '')).join(' + '),
    selectModules: selected,
    expectedEngines: [...new Set(inputs.flatMap((e) => e.expectedEngines))].sort(),
    forbidden: inputs[0].forbidden.filter((word) => inputs.every((e) => e.forbidden.includes(word))),
    context: structuredClone(inputs[0].context),
    services: [...services.values()],
    settings: [...settings.values()],
  };
}

function expandCatalog(catalog) {
  if (!SINGLETONS.every((id) => catalog.has(id))) return catalog; // isolated test/deployment catalogs
  const original = new Map(catalog);
  const expanded = new Map(catalog);
  const units = SINGLETONS.map((id) => original.get(id).selectModules[0]);
  for (let mask = 1; mask < 1 << units.length; mask++) {
    const edition = composeEdition(units.filter((_, i) => mask & (1 << i)), original);
    if (expanded.has(edition.id) && selectionKey(expanded.get(edition.id).selectModules) !== selectionKey(edition.selectModules)) {
      throw new Error('Conflicting edition identity: ' + edition.id);
    }
    expanded.set(edition.id, edition);
  }
  return expanded;
}

function loadCatalog(dir) {
  const editions = new Map();
  for (const file of fs.readdirSync(dir).filter((name) => name.endsWith('.json') && !name.startsWith('_'))) {
    const edition = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
    if (editions.has(edition.id)) throw new Error('Duplicate edition: ' + edition.id);
    editions.set(edition.id, edition);
  }
  return expandCatalog(editions);
}

module.exports = { composeEdition, expandCatalog, loadCatalog, SINGLETONS: Object.freeze([...SINGLETONS]) };
