/**
 * models/User.js
 * Data-access layer for the `users` table.
 *
 * All queries use parameterised statements (pool.execute with ? placeholders)
 * which the mysql2 driver passes to MySQL as prepared statements —
 * this is the primary defence against SQL injection at the query level.
 *
 * Security notes:
 *  - Passwords are hashed with bcrypt (12 rounds) before storage.
 *  - password_hash is never returned by any public method.
 *  - Input sanitisation also happens upstream in validationMiddleware.js.
 */

const bcrypt       = require('bcryptjs');
const { pool }     = require('../config/db');

const BCRYPT_ROUNDS = 12;

/* ─── READ ──────────────────────────────────────────── */

/**
 * Find a user by their numeric primary key.
 * Does NOT return password_hash.
 * @param {number} id
 * @returns {Promise<object|null>}
 */
const findById = async (id) => {
  const [rows] = await pool.execute(
    'SELECT id, username, email, role, created_at FROM users WHERE id = ? LIMIT 1',
    [id]
  );
  return rows[0] || null;
};

/**
 * Find a user by username OR email (case-insensitive, utf8mb4_unicode_ci).
 * Returns password_hash so the caller can verify credentials.
 * Only used by the login controller.
 * @param {string} identifier  username or email
 * @returns {Promise<object|null>}
 */
const findByIdentifier = async (identifier) => {
  const [rows] = await pool.execute(
    `SELECT id, username, email, role, created_at, password_hash
       FROM users
      WHERE username = ? OR email = ?
      LIMIT 1`,
    [identifier, identifier]
  );
  return rows[0] || null;
};

/**
 * Check whether a username or email is already taken.
 * @param {string} username
 * @param {string} email
 * @returns {Promise<{ usernameTaken: boolean, emailTaken: boolean }>}
 */
const checkDuplicates = async (username, email) => {
  const [rows] = await pool.execute(
    `SELECT
       SUM(username = ?) AS usernameTaken,
       SUM(email    = ?) AS emailTaken
     FROM users`,
    [username, email]
  );
  return {
    usernameTaken: rows[0].usernameTaken > 0,
    emailTaken:    rows[0].emailTaken    > 0,
  };
};

/* ─── WRITE ─────────────────────────────────────────── */

/**
 * Create a new user.  Password is hashed here — callers pass plain text.
 * @param {{ username: string, email: string, password: string, role?: string }} data
 * @returns {Promise<object>} the newly created user (without password_hash)
 */
const create = async ({ username, email, password, role = 'user' }) => {
  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

  const [result] = await pool.execute(
    'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)',
    [username, email, passwordHash, role]
  );

  // Return the new user from the DB (so created_at etc. are accurate)
  return findById(result.insertId);
};

/* ─── UTILITIES ─────────────────────────────────────── */

/**
 * Compare a plain-text password against a stored bcrypt hash.
 * @param {string} plainPassword
 * @param {string} hash
 * @returns {Promise<boolean>}
 */
const verifyPassword = (plainPassword, hash) => bcrypt.compare(plainPassword, hash);

/**
 * Strip sensitive fields before sending a user object to the client.
 * @param {object} user  raw DB row
 * @returns {object}
 */
const toPublicJSON = (user) => ({
  id:        user.id,
  username:  user.username,
  email:     user.email,
  role:      user.role,
  createdAt: user.created_at,
});

module.exports = {
  findById,
  findByIdentifier,
  checkDuplicates,
  create,
  verifyPassword,
  toPublicJSON,
};
