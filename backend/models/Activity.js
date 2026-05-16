/**
 * models/Activity.js
 * Data-access layer for the `activity` table.
 *
 * All queries use parameterised statements to prevent SQL injection.
 */

const { pool } = require('../config/db');

/**
 * Insert a new activity record.
 * @param {{ userId: number, type: string, message: string }} data
 * @returns {Promise<object>} the inserted row
 */
const create = async ({ userId, type = 'other', message }) => {
  const [result] = await pool.execute(
    'INSERT INTO activity (user_id, type, message) VALUES (?, ?, ?)',
    [userId, type, message]
  );

  const [rows] = await pool.execute(
    'SELECT id, user_id, type, message, created_at FROM activity WHERE id = ?',
    [result.insertId]
  );
  return rows[0];
};

/**
 * Get the most recent N activity records for a user, newest first.
 * @param {number} userId
 * @param {number} [limit=10]
 * @returns {Promise<object[]>}
 */
const findByUser = async (userId, limit = 10) => {
  // Note: LIMIT cannot be parameterised with a placeholder in mysql2,
  // so we cast to integer to stay safe (no string interpolation of user input).
  const safeLimit = Math.max(1, Math.min(100, parseInt(limit, 10)));

  const [rows] = await pool.execute(
    `SELECT type, message, created_at AS createdAt
       FROM activity
      WHERE user_id = ?
      ORDER BY created_at DESC
      LIMIT ${safeLimit}`,
    [userId]
  );
  return rows;
};

/**
 * Delete activity records older than `days` days.
 * Useful for scheduled cleanup jobs.
 * @param {number} [days=30]
 */
const deleteOlderThan = async (days = 30) => {
  const [result] = await pool.execute(
    'DELETE FROM activity WHERE created_at < DATE_SUB(NOW(), INTERVAL ? DAY)',
    [days]
  );
  return result.affectedRows;
};

module.exports = { create, findByUser, deleteOlderThan };
