'use strict';

const express = require('express');
const session = require('express-session');
const adminRoutes = require('./routes/admin');
const { loadUser } = require('./middleware/auth');

const app = express();
app.use(express.json());
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(loadUser);
app.use('/admin', adminRoutes);

module.exports = app;
