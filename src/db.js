const { Pool } = require('pg');
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const q = (text, args) => pool.query(text, args);

async function init() {
  await q('CREATE SCHEMA IF NOT EXISTS cinema');
  await q('SET search_path TO cinema');
  pool.on('connect', client => client.query('SET search_path TO cinema'));
  await q(`
    CREATE TABLE IF NOT EXISTS members(
      id SERIAL PRIMARY KEY, name TEXT NOT NULL, password_hash TEXT NOT NULL, dp TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS members_name ON members(lower(name));
    CREATE TABLE IF NOT EXISTS sessions(
      token_hash TEXT PRIMARY KEY, member_id INT REFERENCES members(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL);
    CREATE TABLE IF NOT EXISTS seats(
      seat INT PRIMARY KEY CHECK (seat BETWEEN 1 AND 8),
      member_id INT NOT NULL UNIQUE REFERENCES members(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS movie(id INT PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS messages(id SERIAL PRIMARY KEY, name TEXT NOT NULL, text TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now());
    DELETE FROM seats;
    DELETE FROM sessions WHERE expires_at < now();
  `);
}

// Ek seat, ek banda: agar seat bhari ho to purani seat barqarar rehti hai.
async function claimSeat(memberId, seat) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('DELETE FROM seats WHERE member_id=$1', [memberId]);
    const r = await c.query('INSERT INTO seats(seat,member_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [seat, memberId]);
    await c.query(r.rowCount ? 'COMMIT' : 'ROLLBACK');
    return r.rowCount === 1;
  } catch (e) {
    await c.query('ROLLBACK');
    throw e;
  } finally {
    c.release();
  }
}

async function addMember(name, passwordHash) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    // Serialize member creation so concurrent owner requests cannot exceed 8.
    await c.query('SELECT pg_advisory_xact_lock(731905::bigint)');
    const count = await c.query('SELECT count(*)::int AS n FROM members');
    if (count.rows[0].n >= 8) {
      await c.query('ROLLBACK');
      return { full: true };
    }
    await c.query('INSERT INTO members(name,password_hash) VALUES($1,$2)', [name, passwordHash]);
    await c.query('COMMIT');
    return { full: false };
  } catch (e) {
    await c.query('ROLLBACK');
    throw e;
  } finally {
    c.release();
  }
}

module.exports = { q, init, claimSeat, addMember };
