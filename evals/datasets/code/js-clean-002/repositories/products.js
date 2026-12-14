'use strict';

const { pool } = require('../lib/pg');

const SORT_COLUMNS = { name: 'p.name', price: 'p.price_cents', newest: 'p.created_at' };

async function search({ term = '', category, sort = 'name', desc = false, limit = 20 }) {
  const column = SORT_COLUMNS[sort] || SORT_COLUMNS.name;
  const direction = desc ? 'DESC' : 'ASC';
  const params = [`%${term.replace(/[%_\\]/g, (c) => '\\' + c)}%`];
  let where = 'p.name ILIKE $1';
  if (category) {
    params.push(category);
    where += ` AND p.category_id = $${params.length}`;
  }
  params.push(Math.min(Math.max(Number(limit) || 20, 1), 100));
  const sql = `SELECT p.id, p.name, p.price_cents FROM products p WHERE ${where} ORDER BY ${column} ${direction} LIMIT $${params.length}`;
  const { rows } = await pool.query(sql, params);
  return rows;
}

async function byId(id) {
  const { rows } = await pool.query('SELECT * FROM products WHERE id = $1 AND published = true', [id]);
  return rows[0] || null;
}

module.exports = { search, byId };
