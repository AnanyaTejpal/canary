'use strict';

const express = require('express');
const db = require('../lib/db');
const { runExport } = require('../lib/exporter');
const { requireAdmin } = require('../middleware/auth');

const router = express.Router();

router.get('/orders', requireAdmin, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 500);
  res.json(await db.listOrders(limit));
});

router.post('/export', requireAdmin, (req, res) => {
  const format = String(req.body.format || 'csv');
  runExport(format, (err, file) => {
    if (err) return res.status(500).json({ error: 'export failed' });
    res.json({ file });
  });
});

module.exports = router;
