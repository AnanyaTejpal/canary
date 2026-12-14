'use strict';

const express = require('express');
const { requireLogin, requireRole } = require('../middleware/session');
const Orders = require('../models/orders');

const router = express.Router();
const RETURN_PATHS = new Set(['/account', '/orders', '/settings']);

router.post('/login/finish', requireLogin, (req, res) => {
  const wanted = String(req.body.returnTo || '/account');
  res.redirect(RETURN_PATHS.has(wanted) ? wanted : '/account');
});

router.get('/orders/:id', requireLogin, async (req, res) => {
  const order = await Orders.findOne({ id: Number(req.params.id), userId: req.user.id });
  if (!order) return res.sendStatus(404);
  res.json(order);
});

router.get('/admin/orders/:id', requireLogin, requireRole('support'), async (req, res) => {
  const order = await Orders.findOne({ id: Number(req.params.id) });
  if (!order) return res.sendStatus(404);
  res.json(order);
});

module.exports = router;
