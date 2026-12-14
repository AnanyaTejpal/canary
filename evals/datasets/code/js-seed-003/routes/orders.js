'use strict';

const express = require('express');
const db = require('../lib/db');
const { requireLogin } = require('../middleware/session');

const router = express.Router();
const PAGE_SIZE = 25;

router.get('/orders', requireLogin, async (req, res, next) => {
  try {
    const page = Math.max(0, parseInt(req.query.page, 10) || 0);
    const sort = req.query.sort || 'created_at';
    const dir = req.query.dir === 'asc' ? 'ASC' : 'DESC';
    const sql =
      'SELECT id, total_cents, status, created_at FROM orders WHERE customer_id = ? ' +
      `ORDER BY ${sort} ${dir} LIMIT ? OFFSET ?`;
    const rows = await db.query(sql, [req.session.customerId, PAGE_SIZE, page * PAGE_SIZE]);
    res.json({ page, orders: rows });
  } catch (err) {
    next(err);
  }
});

router.get('/orders/:id', requireLogin, async (req, res, next) => {
  try {
    const rows = await db.query('SELECT * FROM orders WHERE id = ? AND customer_id = ?', [
      req.params.id,
      req.session.customerId,
    ]);
    if (rows.length === 0) return res.sendStatus(404);
    res.json(rows[0]);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
