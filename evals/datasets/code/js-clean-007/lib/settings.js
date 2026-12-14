'use strict';

const BLOCKED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

function isPlainObject(v) {
  return Object.prototype.toString.call(v) === '[object Object]';
}

function safeMerge(target, source, depth = 0) {
  if (depth > 5) throw new Error('settings nested too deeply');
  for (const key of Object.keys(source)) {
    if (BLOCKED_KEYS.has(key)) continue;
    const value = source[key];
    if (isPlainObject(value)) {
      if (!isPlainObject(target[key])) target[key] = Object.create(null);
      safeMerge(target[key], value, depth + 1);
    } else {
      target[key] = value;
    }
  }
  return target;
}

function isSlug(s) {
  return typeof s === 'string' && s.length <= 64 && SLUG_RE.test(s);
}

module.exports = { safeMerge, isSlug };
