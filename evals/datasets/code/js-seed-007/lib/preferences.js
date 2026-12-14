'use strict';

const DEFAULTS = Object.freeze({
  theme: 'light',
  notifications: { email: true, sms: false },
  dashboard: { widgets: ['orders', 'revenue'] },
});

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (isObject(source[key])) {
      if (!isObject(target[key])) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function loadPreferences(stored) {
  return deepMerge(JSON.parse(JSON.stringify(DEFAULTS)), stored || {});
}

async function updatePreferences(req, res) {
  const current = loadPreferences(req.user.preferences);
  const merged = deepMerge(current, req.body);
  req.user.preferences = merged;
  await req.user.save();
  res.json(merged);
}

module.exports = { deepMerge, loadPreferences, updatePreferences };
