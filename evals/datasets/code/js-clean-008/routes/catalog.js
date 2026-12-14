'use strict';

const express = require('express');
const Product = require('../models/product');

const router = express.Router();
const PRICING_API = 'https://pricing.internal.example.com/v1';

router.get('/catalog', async (req, res) => {
  const filter = { published: true };
  if (req.query.brand) filter.brand = String(req.query.brand);
  if (req.query.tag) filter.tags = String(req.query.tag);
  const items = await Product.find(filter).select('name brand priceCents tags').limit(50).lean();
  res.json(items);
});

router.get('/catalog/:sku/price', async (req, res) => {
  const sku = String(req.params.sku); if (!/^[A-Za-z0-9_-]{1,32}$/.test(sku)) return res.status(400).json({ error: 'bad sku' });
  const resp = await fetch(`${PRICING_API}/prices/${sku}`, { signal: AbortSignal.timeout(3000) });
  if (!resp.ok) return res.status(502).json({ error: 'pricing unavailable' });
  const { amountCents, currency } = await resp.json();
  res.json({ sku: req.params.sku, amountCents, currency });
});

module.exports = router;
