'use strict';

const express = require('express');
const { requireUser, requireTeamAdmin } = require('../middleware/auth');
const teamService = require('../services/teamService');

const router = express.Router();

router.post('/:teamId/members', requireUser, requireTeamAdmin, async (req, res) => {
  await teamService.addMember(req.params.teamId, String(req.body.userId), 'member');
  res.sendStatus(204);
});

router.delete('/:teamId/members/:userId', requireUser, async (req, res) => {
  await teamService.removeMember(req.params.teamId, req.params.userId);
  res.sendStatus(204);
});

module.exports = router;
