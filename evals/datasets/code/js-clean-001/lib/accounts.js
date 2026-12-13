'use strict';

const crypto = require('crypto');
const { execFile } = require('child_process');
const path = require('path');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);
const execFileAsync = promisify(execFile);

const KEY_LEN = 64;
const AVATAR_DIR = '/var/app/avatars';
const SORTABLE = new Map([
  ['name', 'display_name'],
  ['joined', 'created_at'],
]);

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, KEY_LEN);
  return `${salt.toString('hex')}:${key.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, keyHex] = stored.split(':');
  const key = await scrypt(password, Buffer.from(saltHex, 'hex'), KEY_LEN);
  const expected = Buffer.from(keyHex, 'hex');
  return expected.length === key.length && crypto.timingSafeEqual(expected, key);
}

function newSessionToken() {
  return crypto.randomBytes(32).toString('base64url');
}

async function listUsers(db, sortParam, search) {
  const column = SORTABLE.get(sortParam) || 'created_at';
  const sql = `SELECT id, display_name FROM users WHERE display_name ILIKE $1 ORDER BY ${column} LIMIT 50`;
  const result = await db.query(sql, [`%${search}%`]);
  return result.rows;
}

async function avatarInfo(userId) {
  const id = Number.parseInt(userId, 10);
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error('bad user id');
  const filePath = path.join(AVATAR_DIR, `${id}.png`);
  const { stdout } = await execFileAsync('identify', ['-format', '%w %h', filePath], { timeout: 5000 });
  const [width, height] = stdout.trim().split(' ').map(Number);
  return { width, height };
}

function renderGreeting(name) {
  const safe = String(name).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  return `<p>Welcome back, ${safe}!</p>`;
}

module.exports = { hashPassword, verifyPassword, newSessionToken, listUsers, avatarInfo, renderGreeting };
