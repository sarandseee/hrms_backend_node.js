import pg from 'pg';
import { env } from '../config/env.js';

const { Pool } = pg;

export const pool = new Pool({
  host: env.db.host,
  port: env.db.port,
  database: env.db.database,
  user: env.db.user,
  password: env.db.password,
  max: env.db.max,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});

pool.on('error', (err) => {
  console.error('[DB] Unexpected idle client error:', err.message);
});

export async function query(text, params = []) {
  return pool.query(text, params);
}

/**
 * Execute callback inside a PostgreSQL transaction.
 */
export async function withTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Equivalent of Java's RlsExecutor: runs SQL inside a transaction with Supabase
 * request.jwt.claims set so SECURITY DEFINER functions and RLS policies see auth.uid().
 */
export async function withRls(userId, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const claims = JSON.stringify({ sub: String(userId), role: 'authenticated' });
    await client.query("SELECT set_config('request.jwt.claims', $1, true)", [claims]);
    await client.query("SELECT set_config('request.jwt.claim.sub', $1, true)", [String(userId)]);
    await client.query("SELECT set_config('role', 'authenticated', true)");
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
