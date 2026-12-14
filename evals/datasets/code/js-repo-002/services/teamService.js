'use strict';

const Team = require('../models/team');
const Users = require('../models/users');

async function addMember(teamId, userId, role = 'member') {
  await Users.updateOne({ _id: userId }, { $addToSet: { memberships: { teamId, role } } });
  return Team.updateOne({ _id: teamId }, { $addToSet: { members: userId } });
}

async function removeMember(teamId, userId) {
  await Users.updateOne({ _id: userId }, { $pull: { memberships: { teamId } } });
  return Team.updateOne({ _id: teamId }, { $pull: { members: userId } });
}

module.exports = { addMember, removeMember };
