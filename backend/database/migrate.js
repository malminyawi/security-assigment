/**
 * database/migrate.js
 * Creates all required tables in MySQL if they don't already exist.
 *
 * Run:  node database/migrate.js
 *
 * Safe to run multiple times — all statements use IF NOT EXISTS.
 *
 * Tables created:
 *   users      — registered accounts
 *   sessions   — express-mysql-session storage (auto-managed)
 *   activity   — per-user activity log
 */

require('dotenv').config({ path: require('path').join(__dirname, '../.env') });

const { pool, connectDB } = require('../config/db');

const migrations = [
  /* ── 1. users ─────────────────────────────────────────────── */
  `CREATE TABLE IF NOT EXISTS users (
    id            INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    username      VARCHAR(32)     NOT NULL,
    email         VARCHAR(100)    NOT NULL,
    password_hash VARCHAR(255)    NOT NULL COMMENT 'bcrypt hash — never plain text',
    role          ENUM('user','admin') NOT NULL DEFAULT 'user',
    created_at    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (id),

    -- Case-insensitive unique indexes (utf8mb4_unicode_ci collation)
    UNIQUE KEY uq_username (username),
    UNIQUE KEY uq_email    (email),

    -- Speeds up login lookups
    INDEX idx_username (username),
    INDEX idx_email    (email)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

  /* ── 2. sessions ───────────────────────────────────────────── */
  /* express-mysql-session creates this itself, but we define it
     here for documentation and to ensure the correct schema.    */
  `CREATE TABLE IF NOT EXISTS sessions (
    session_id  VARCHAR(128)    NOT NULL COLLATE utf8mb4_bin,
    expires     INT UNSIGNED    NOT NULL,
    data        MEDIUMTEXT,
    PRIMARY KEY (session_id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

  /* ── 3. activity ───────────────────────────────────────────── */
  `CREATE TABLE IF NOT EXISTS activity (
    id          INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    user_id     INT UNSIGNED    NOT NULL,
    type        ENUM('register','login','logout','other') NOT NULL DEFAULT 'other',
    message     VARCHAR(200)    NOT NULL,
    created_at  TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (id),
    INDEX idx_user_id   (user_id),
    INDEX idx_created   (created_at),

    CONSTRAINT fk_activity_user
      FOREIGN KEY (user_id) REFERENCES users(id)
      ON DELETE CASCADE     -- remove activity when user is deleted
      ON UPDATE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
];

(async () => {
  await connectDB();

  console.log('⏳  Running migrations…\n');

  for (const sql of migrations) {
    // Extract table name for logging
    const match = sql.match(/CREATE TABLE IF NOT EXISTS (\w+)/i);
    const name  = match ? match[1] : 'unknown';

    try {
      await pool.execute(sql);
      console.log(`  ✅  Table "${name}" — OK`);
    } catch (err) {
      console.error(`  ❌  Table "${name}" — ${err.message}`);
      process.exit(1);
    }
  }

  console.log('\n✅  All migrations complete.');
  process.exit(0);
})();
