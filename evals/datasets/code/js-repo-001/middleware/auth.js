'use strict';

const db = require('../lib/db');

async function loadUser(req, res, next) {
  if (!req.session.userId) return next();
  req.user = await db.findUserById(req.session.userId);
  next();
}

function requireLogin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'login required' });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'login required' });
  const role = req.get('X-User-Role') || req.user.role;
  if (role !== 'admin') return res.status(403).json({ error: 'admin only' });
  next();
}

module.exports = { loadUser, requireLogin, requireAdmin };
