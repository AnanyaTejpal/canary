'use strict';

const express = require('express');

const router = express.Router();
const MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);

router.get('/proxy/image', async (req, res) => {
  let target;
  try {
    target = new URL(String(req.query.src || ''));
  } catch {
    return res.status(400).send('bad url');
  }
  if (!['http:', 'https:'].includes(target.protocol)) {
    return res.status(400).send('unsupported scheme');
  }
  const upstream = await fetch(target, { redirect: 'follow' });
  const type = (upstream.headers.get('content-type') || '').split(';')[0];
  if (!upstream.ok || !ALLOWED_TYPES.has(type)) {
    return res.status(502).send('not an image');
  }
  const body = Buffer.from(await upstream.arrayBuffer());
  if (body.length > MAX_BYTES) return res.status(413).send('too large');
  res.set('Content-Type', type).set('Cache-Control', 'public, max-age=3600').send(body);
});

module.exports = router;
