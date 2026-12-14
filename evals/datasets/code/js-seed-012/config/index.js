'use strict';

const crypto = require('crypto');

const env = process.env.NODE_ENV || 'development';

const config = {
  env,
  port: Number(process.env.PORT) || 3000,
  db: {
    url: process.env.DATABASE_URL || 'postgres://localhost:5432/shop_dev',
  },
  session: {
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    cookie: { httpOnly: true, sameSite: 'lax', secure: env === 'production' },
  },
  jwt: {
    secret: 'f3b1c9e07a5d4e2b8c6a9d0e1f2a3b4c',
    expiresIn: '12h',
  },
  mail: { from: 'no-reply@shop.example.com' },
};

function newInviteCode() {
  let code = '';
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let i = 0; i < 10; i += 1) {
    code += alphabet[Math.floor(Math.random() * alphabet.length)];
  }
  return code;
}

module.exports = { config, newInviteCode };
