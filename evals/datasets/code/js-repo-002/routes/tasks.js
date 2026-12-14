'use strict';

const express = require('express');
const { requireUser } = require('../middleware/auth');
const taskService = require('../services/taskService');

const router = express.Router();

router.get('/', requireUser, async (req, res) => {
  res.json(await taskService.listForUser(req.user));
});

router.patch('/:id', requireUser, async (req, res, next) => {
  try {
    res.json(await taskService.update(req.user, req.params.id, req.body));
  } catch (err) {
    next(err);
  }
});

module.exports = router;
