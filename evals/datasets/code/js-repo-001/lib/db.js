'use strict';

const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

async function findUserById(id) {
  const result = await pool.query('SELECT id, email, role FROM users WHERE id = $1', [id]);
  return result.rows[0] || null;
}

async function listOrders(limit) {
  const result = await pool.query('SELECT id, total, created_at FROM orders ORDER BY created_at DESC LIMIT $1', [limit]);
  return result.rows;
}

module.exports = { findUserById, listOrders };
