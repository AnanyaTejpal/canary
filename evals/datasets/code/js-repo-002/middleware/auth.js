'use strict';

const Users = require('../models/users');

async function requireUser(req, res, next) {
  if (!req.session.userId) return res.sendStatus(401);
  req.user = await Users.findById(req.session.userId);
  if (!req.user) return res.sendStatus(401);
  next();
}

function requireTeamAdmin(req, res, next) {
  const membership = req.user.memberships.find((m) => String(m.teamId) === req.params.teamId);
  if (!membership || membership.role !== 'admin') return res.sendStatus(403);
  next();
}

module.exports = { requireUser, requireTeamAdmin };
