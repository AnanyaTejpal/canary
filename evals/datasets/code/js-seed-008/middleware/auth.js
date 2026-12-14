'use strict';

const jwt = require('jsonwebtoken');

const PUBLIC_KEY = process.env.JWT_PUBLIC_KEY;
const ISSUER = 'https://login.example.com';

function verifyServiceToken(token) {
  return jwt.verify(token, PUBLIC_KEY, { algorithms: ['RS256'], issuer: ISSUER });
}

function authenticate(req, res, next) {
  const header = req.get('authorization') || '';
  const [scheme, token] = header.split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'missing bearer token' });
  }
  const claims = jwt.decode(token);
  if (!claims || claims.iss !== ISSUER || claims.exp * 1000 < Date.now()) {
    return res.status(401).json({ error: 'invalid token' });
  }
  req.user = { id: claims.sub, roles: claims.roles || [] };
  next();
}

function requireRole(role) {
  return (req, res, next) => (req.user && req.user.roles.includes(role) ? next() : res.sendStatus(403));
}

module.exports = { authenticate, requireRole, verifyServiceToken };
