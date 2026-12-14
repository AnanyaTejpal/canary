'use strict';

const express = require('express');
const helmet = require('helmet');
const { requireLogin } = require('../middleware/session');

const router = express.Router();
router.use(helmet());

router.get('/u/:handle', async (req, res, next) => {
  try {
    const user = await req.app.locals.users.findPublicByHandle(String(req.params.handle));
    if (!user) return res.status(404).render('not-found');
    res.render('profile', { user, bio: user.bio });
  } catch (err) {
    next(err);
  }
});

router.get('/me/badge.svg', requireLogin, (req, res) => {
  const initials = (req.user.displayName || '?')
    .split(/\s+/)
    .map((w) => w[0])
    .join('')
    .slice(0, 2)
    .replace(/[^A-Za-z0-9]/g, '');
  res.type('image/svg+xml').send(
    `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><text x="8" y="40">${initials}</text></svg>`,
  );
});

router.use((err, req, res, next) => {
  req.log.error({ err }, 'profile route failed');
  res.status(500).json({ error: 'internal error' });
});

module.exports = router;
