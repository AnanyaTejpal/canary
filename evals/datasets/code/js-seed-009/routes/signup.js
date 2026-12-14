'use strict';

const express = require('express');
const validator = require('validator');
const Users = require('../models/users');

const router = express.Router();
const EMAIL_RE = /^([a-zA-Z0-9_\-]+\.?)+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}$/;
const USERNAME_RE = /^[a-z0-9_]{3,24}$/;

router.post('/signup', async (req, res) => {
  const email = String(req.body.email || '');
  const username = String(req.body.username || '').toLowerCase();
  if (!EMAIL_RE.test(email)) {
    return res.status(400).json({ error: 'invalid email' });
  }
  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({ error: 'username must be 3-24 lowercase letters, digits or _' });
  }
  if (!validator.isStrongPassword(String(req.body.password || ''))) {
    return res.status(400).json({ error: 'password too weak' });
  }
  const user = await Users.createWithHashedPassword({ email, username }, req.body.password);
  res.status(201).json({ id: user.id });
});

module.exports = router;
