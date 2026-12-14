'use strict';

const express = require('express');
const Invoice = require('../models/invoice');
const { requireLogin } = require('../middleware/session');

const router = express.Router();

router.get('/invoices', requireLogin, async (req, res) => {
  const invoices = await Invoice.find({ accountId: req.user.accountId }).sort({ issuedAt: -1 }).limit(50);
  res.json(invoices);
});

router.get('/invoices/:id', requireLogin, async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});

router.post('/invoices/:id/pay', requireLogin, async (req, res) => {
  const invoice = await Invoice.findOne({ _id: req.params.id, accountId: req.user.accountId });
  if (!invoice) return res.sendStatus(404);
  invoice.status = 'processing';
  await invoice.save();
  const back = req.query.returnTo || '/invoices';
  res.redirect(back);
});

module.exports = router;
