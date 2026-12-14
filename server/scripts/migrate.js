#!/usr/bin/env node
/**
 * Apply migrations/*.sql in order. Idempotent — relies on
 * CREATE TABLE IF NOT EXISTS / CREATE INDEX IF NOT EXISTS in the SQL.
 *
 * Usage: node server/scripts/migrate.js
 */
const fs = require('fs');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const { Pool } = require('pg');

for (const k of ['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD']) {
  if (!process.env[k]) {
    console.error(`[migrate] missing env: ${k}`);
    process.exit(2);
  }
}

const MIGRATIONS_DIR = path.join(__dirname, '..', '..', 'migrations');

async function main() {
  const pool = new Pool({
    host: process.env.DB_HOST,
    port: parseInt(process.env.DB_PORT || '5432'),
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
  });

  const files = fs.readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  if (!files.length) { console.log('[migrate] no migrations'); await pool.end(); return; }

  for (const f of files) {
    console.log(`[migrate] applying ${f}`);
    const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, f), 'utf8');
    await pool.query(sql);
  }
  await pool.end();
  console.log(`[migrate] done — ${files.length} file(s) applied`);
}

main().catch((e) => {
  console.error('[migrate] fatal:', e.message);
  process.exit(1);
});
