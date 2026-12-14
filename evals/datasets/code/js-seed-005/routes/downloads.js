'use strict';

const express = require('express');
const path = require('path');
const { requireLogin } = require('../middleware/session');

const router = express.Router();
const REPORTS_DIR = path.join(__dirname, '..', 'storage', 'reports');
const PUBLIC_DIR = path.join(__dirname, '..', 'public', 'docs');

router.get('/docs/:name', (req, res) => {
  res.sendFile(req.params.name, { root: PUBLIC_DIR, dotfiles: 'deny' });
});

router.get('/reports/:customer/:file', requireLogin, (req, res) => {
  if (req.params.customer !== String(req.session.customerId)) {
    return res.sendStatus(403);
  }
  const file = decodeURIComponent(req.params.file);
  const fullPath = path.join(REPORTS_DIR, req.params.customer, file);
  res.sendFile(fullPath, (err) => {
    if (err) res.sendStatus(404);
  });
});

module.exports = router;
