'use strict';

const express = require('express');

const router = express.Router();
const VARIABLES = ['base', 'seats', 'discount', 'taxRate'];

function evaluateFormula(formula, values) {
  const args = VARIABLES.map((v) => Number(values[v]) || 0);
  const fn = new Function(...VARIABLES, `return (${formula});`);
  return fn(...args);
}

router.post('/quotes/preview', express.json({ limit: '10kb' }), (req, res) => {
  const { formula, values } = req.body || {};
  if (typeof formula !== 'string' || formula.length > 200) {
    return res.status(400).json({ error: 'formula must be a short string' });
  }
  let total;
  try {
    total = evaluateFormula(formula, values || {});
  } catch (err) {
    return res.status(400).json({ error: 'could not evaluate formula' });
  }
  const settings = JSON.parse(req.get('x-quote-settings') || '{}');
  res.json({ total: Math.round(total * 100) / 100, currency: settings.currency || 'USD' });
});

module.exports = router;
