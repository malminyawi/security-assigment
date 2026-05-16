/**
 * config/db.js
 * Creates and exports a mysql2 promise-based connection pool.
 */

const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host:               process.env.DB_HOST     || 'localhost',
  port:               Number(process.env.DB_PORT) || 3306,
  user:               process.env.DB_USER     || 'root',
  password:           process.env.DB_PASSWORD || '',
  database:           process.env.DB_NAME     || 'secureapp',

  // Pool sizing
  waitForConnections: true,
  connectionLimit:    10,      
  queueLimit:         0,       

  dateStrings: false,
  charset: 'utf8mb4',
});

/**
 * Test the connection on startup and log the result.
 */
const connectDB = async () => {
  try {
    const conn = await pool.getConnection();
    const [rows] = await conn.query('SELECT VERSION() AS version');
    console.log(`✅  MySQL connected — version: ${rows[0].version}`);
    conn.release();
  } catch (err) {
    console.error('❌  MySQL connection error:', err.message);
    process.exit(1);
  }
};

// Export BOTH the promise-pool and the connection check function
module.exports = { pool, connectDB };