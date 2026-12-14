'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

const SECRET = process.env.JWT_SECRET;
if (!SECRET || SECRET.length < 32) {
  throw new Error('JWT_SECRET must be set to at least 32 characters');
}

function sign(user) {
  return jwt.sign({ sub: String(user.id), role: user.role }, SECRET, { algorithm: 'HS256', expiresIn: '1h' });
}

function verify(token) {
  return jwt.verify(token, SECRET, { algorithms: ['HS256'] });
}

function newApiKey() {
  return 'sk_' + crypto.randomBytes(24).toString('base64url');
}

async function hashPassword(pw) {
  return bcrypt.hash(pw, 12);
}

function sameDigest(a, b) {
  const x = crypto.createHash('sha256').update(a).digest();
  const y = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(x, y);
}

function etag(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

module.exports = { sign, verify, newApiKey, hashPassword, sameDigest, etag };
