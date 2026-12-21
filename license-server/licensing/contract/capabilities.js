'use strict';

// A paid capability identifies an executable module, never a broader edition.
const MODULES = Object.freeze({
  'camunda/camunda7-e2e': 'camunda.new-application.v7',
  'camunda/camunda8-e2e': 'camunda.new-application.v8',
  'camunda/camunda-c7-to-c8': 'camunda.migration.c7-to-c8',
  'camunda/pega-to-camunda7': 'camunda.migration.pega-to-c7',
  'camunda/pega-to-camunda8': 'camunda.migration.pega-to-c8',
  'temporal/temporal-e2e': 'temporal.new-application',
  'kogito/kogito-e2e': 'kogito.new-application',
});

function editionForCapabilities(capabilities, editions) {
  if (!Array.isArray(capabilities) || !capabilities.length || new Set(capabilities).size !== capabilities.length) return null;
  const modules = capabilities.map((id) => Object.hasOwn(MODULES, id) ? MODULES[id] : null);
  if (modules.includes(null)) return null;
  const desired = JSON.stringify(modules.sort());
  const matches = [...editions.values()].filter((edition) => JSON.stringify([...edition.selectModules].sort()) === desired);
  return matches.length === 1 ? matches[0].id : null;
}
module.exports = { editionForCapabilities };
