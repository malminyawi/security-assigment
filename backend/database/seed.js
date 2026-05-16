/**
 * database/seed.js
 * Inserts a sample admin user for development/testing.
 *
 * Run:  node database/seed.js
 *
 * Safe to run multiple times — skips if username already exists.
 */

require('dotenv').config({ path: require('path').join(__dirname, '../.env') });

const bcrypt         = require('bcryptjs');
const { pool, connectDB } = require('../config/db');

const SEED_USERS = [
  {
    username: 'admin',
    email:    'admin@secureapp.dev',
    password: 'Admin@1234!',
    role:     'admin',
  },
  {
    username: 'demo_user',
    email:    'demo@secureapp.dev',
    password: 'Demo@1234!',
    role:     'user',
  },
];

(async () => {
  await connectDB();
  console.log('⏳  Seeding database…\n');

  for (const u of SEED_USERS) {
    try {
      // Check for existing user
      const [rows] = await pool.execute(
        'SELECT id FROM users WHERE username = ? OR email = ?',
        [u.username, u.email]
      );

      if (rows.length > 0) {
        console.log(`  ⚠️   Skipped "${u.username}" — already exists.`);
        continue;
      }

      const passwordHash = await bcrypt.hash(u.password, 12);

      await pool.execute(
        'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)',
        [u.username, u.email, passwordHash, u.role]
      );

      console.log(`  ✅  Created user "${u.username}" (${u.role})`);
    } catch (err) {
      console.error(`  ❌  Failed to seed "${u.username}": ${err.message}`);
    }
  }

  console.log('\n✅  Seeding complete.');
  process.exit(0);
})();
