'use strict';

const express = require('express');
const session = require('express-session');
const tasks = require('./routes/tasks');
const teams = require('./routes/teams');

const app = express();
app.use(express.json({ limit: '100kb' }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use('/api/tasks', tasks);
app.use('/api/teams', teams);

module.exports = app;
