'use strict';

const express = require('express');
const { searchProducts } = require('../services/catalog');

const router = express.Router();

router.get('/search', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const results = await searchProducts(q, { page, pageSize: 20 });

    const items = results
      .map((p) => `<li><a href="/products/${encodeURIComponent(p.id)}">${escapeHtml(p.name)}</a></li>`)
      .join('');

    res.type('html').send(`
      <h1>Results for "${q}"</h1>
      <p>${results.length} products found</p>
      <ul>${items}</ul>
    `);
  } catch (err) {
    next(err);
  }
});

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

module.exports = router;
