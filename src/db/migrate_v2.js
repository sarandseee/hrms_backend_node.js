import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool } from './pool.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function runV2Migration() {
  const sqlPath = path.join(__dirname, 'v2_schema.sql');
  const sql = await fs.readFile(sqlPath, 'utf8');
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    await client.query(sql);
    await client.query(`
      CREATE TABLE IF NOT EXISTS public._node_migrations (
        filename TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await client.query(
      "INSERT INTO public._node_migrations (filename) VALUES ('v2_schema.sql') ON CONFLICT (filename) DO UPDATE SET applied_at = NOW()"
    );
    await client.query('COMMIT');
    console.log('[OK] v2_schema.sql applied successfully.');

    const cnt = await client.query(`
      SELECT count(*)::int AS public_tables
      FROM information_schema.tables
      WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
    `);
    console.log('[DB] Public table count:', cnt.rows[0].public_tables);
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[FAIL] v2_schema.sql:', err.message);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

runV2Migration();
