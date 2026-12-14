'use strict';

const Task = require('../models/task');

async function listForUser(user) {
  return Task.find({ teamId: { $in: user.memberships.map((m) => m.teamId) } }).limit(200);
}

async function update(user, taskId, changes) {
  const teamIds = user.memberships.map((m) => String(m.teamId));
  const task = await Task.findById(taskId);
  if (!task || !teamIds.includes(String(task.teamId))) {
    const err = new Error('not found');
    err.status = 404;
    throw err;
  }
  Object.assign(task, changes);
  task.updatedBy = user.id;
  await task.save();
  return task;
}

module.exports = { listForUser, update };
