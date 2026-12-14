'use strict';

const express = require('express');
const bcrypt = require('bcrypt');
const User = require('../models/user');

const router = express.Router();

router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await User.findOne({ username: String(username), active: true });
  if (!user || !(await bcrypt.compare(String(password), user.passwordHash))) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  req.session.regenerate(() => {
    req.session.userId = user.id;
    res.json({ ok: true });
  });
});

router.post('/password-reset/confirm', async (req, res) => {
  const user = await User.findOne({ resetToken: req.body.token, resetExpires: { $gt: Date.now() } });
  if (!user) return res.status(400).json({ error: 'invalid or expired token' });
  user.passwordHash = await bcrypt.hash(String(req.body.password), 12);
  user.resetToken = undefined;
  await user.save();
  res.json({ ok: true });
});

module.exports = router;
