'use strict';

const express = require('express');
const db = require('../db');
const { requireLogin, requireRole } = require('../middleware/auth');

const router = express.Router();

router.get('/admin/users', requireLogin, requireRole('admin'), async (req, res) => {
  const users = await db.query('SELECT id, email, role FROM users ORDER BY id');
  res.json(users.rows);
});

router.post('/admin/users/:id/role', requireLogin, requireRole('admin'), async (req, res) => {
  const { role } = req.body;
  if (!['user', 'admin'].includes(role)) return res.status(400).json({ error: 'bad role' });
  await db.query('UPDATE users SET role = $1 WHERE id = $2', [role, req.params.id]);
  res.status(204).end();
});

router.delete('/admin/users/:id', requireLogin, async (req, res) => {
  await db.query('DELETE FROM users WHERE id = $1', [req.params.id]);
  res.status(204).end();
});

router.get('/invoices/:id', requireLogin, async (req, res) => {
  const result = await db.query('SELECT * FROM invoices WHERE id = $1', [req.params.id]);
  if (result.rowCount === 0) return res.status(404).end();
  res.json(result.rows[0]);
});

router.get('/me/invoices', requireLogin, async (req, res) => {
  const result = await db.query('SELECT * FROM invoices WHERE owner_id = $1', [req.user.id]);
  res.json(result.rows);
});

module.exports = router;
