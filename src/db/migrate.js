import fs from 'node:fs/promises';
import path from 'node:path';
import { pool } from './pool.js';
import { env } from '../config/env.js';

async function runMigrations() {
  const extraDir = path.join(env.sqlScriptsDir, 'extra');
  const client = await pool.connect();

  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS public._node_migrations (
        filename TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    const appliedRes = await client.query('SELECT filename FROM public._node_migrations');
    const applied = new Set(appliedRes.rows.map((r) => r.filename));

    const files = (await fs.readdir(extraDir))
      .filter((f) => f.endsWith('.sql'))
      .sort();

    for (const file of files) {
      if (applied.has(file)) {
        console.log(`[SKIP] ${file} (already applied)`);
        continue;
      }
      const sql = await fs.readFile(path.join(extraDir, file), 'utf8');
      console.log(`[APPLY] ${file}`);
      try {
        await client.query('BEGIN');
        await client.query(sql);
        await client.query('INSERT INTO public._node_migrations (filename) VALUES ($1)', [file]);
        await client.query('COMMIT');
        console.log(`[OK] ${file}`);
      } catch (err) {
        await client.query('ROLLBACK');
        console.error(`[FAIL] ${file}: ${err.message}`);
        throw err;
      }
    }

    const tablesRes = await client.query(`
      SELECT table_schema, count(*)::int AS cnt
      FROM information_schema.tables
      WHERE table_type = 'BASE TABLE' AND table_schema IN ('public', 'auth', 'storage')
      GROUP BY table_schema
      ORDER BY table_schema
    `);
    console.log('[DB] Table counts:', tablesRes.rows);
  } finally {
    client.release();
    await pool.end();
  }
}

runMigrations().catch((err) => {
  console.error('Migration failed:', err);
  process.exit(1);
});
