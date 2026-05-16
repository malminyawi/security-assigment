/**
 * server.js — Entry Point
 * Configures Express, all middleware, session (stored in MySQL), and routes.
 */

require('dotenv').config();

const express            = require('express');
const session            = require('express-session');
const MySQLStore         = require('express-mysql-session')(session);
const helmet             = require('helmet');
const cors               = require('cors');

const { pool, connectDB }  = require('./config/db');
const { sanitizeInputs }   = require('./middleware/sanitizeMiddleware');
const authRoutes           = require('./routes/authRoutes');
const activityRoutes       = require('./routes/activityRoutes');

const app  = express();
const PORT = process.env.PORT || 5000;

/* ═══════════════════════════════════════════
   DATABASE — connect & verify on startup
═══════════════════════════════════════════ */
connectDB();

/* ═══════════════════════════════════════════
   SECURITY HEADERS — Helmet
   Adds: X-Frame-Options, X-Content-Type-Options,
   Strict-Transport-Security, Referrer-Policy, etc.
═══════════════════════════════════════════ */
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
}));

/* ═══════════════════════════════════════════
   CORS
   Accepts any origin in CORS_ORIGIN (.env, comma-separated).
   In development, common local ports are auto-allowed.
═══════════════════════════════════════════ */
const rawOrigins     = process.env.CORS_ORIGIN || 'http://localhost:3000';
const allowedOrigins = rawOrigins.split(',').map(o => o.trim());

if (process.env.NODE_ENV !== 'production') {
  [3000, 3001, 5500, 5501, 8080, 8081].forEach(port => {
    allowedOrigins.push(`http://localhost:${port}`);
    allowedOrigins.push(`http://127.0.0.1:${port}`);
  });
}

app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);          // curl / Postman / same-origin
    if (allowedOrigins.includes(origin)) return callback(null, true);
    console.warn(`CORS blocked: ${origin}`);
    callback(new Error(`CORS: origin '${origin}' is not allowed.`));
  },
  credentials:    true,                               // needed for cookie-based sessions
  methods:        ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

/* ═══════════════════════════════════════════
   BODY PARSING
═══════════════════════════════════════════ */
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

/* ═══════════════════════════════════════════
   SQL INJECTION PREVENTION — extra sanitisation layer
   Primary defence: parameterised queries in all models.
   Secondary: express-validator in validationMiddleware.
   Tertiary: this middleware strips known SQL patterns.
═══════════════════════════════════════════ */
app.use(sanitizeInputs);

/* ═══════════════════════════════════════════
   SESSION — stored in MySQL via express-mysql-session
   Sessions survive server restarts and work across
   multiple Node processes (horizontal scaling).
═══════════════════════════════════════════ */
const sessionStore = new MySQLStore(
  {
    clearExpired:            true,
    checkExpirationInterval: 900000,
    expiration:              86400000,
    createDatabaseTable:     true,
  },
  pool.pool
);

app.use(session({
  secret:            process.env.SESSION_SECRET || 'dev_secret_change_in_production',
  resave:            false,
  saveUninitialized: false,
  store:             sessionStore,
  cookie: {
    httpOnly: true,              // JS cannot access → mitigates XSS session theft
    secure:   process.env.NODE_ENV === 'production',  // HTTPS only in prod
    sameSite: 'lax',             // CSRF mitigation
    maxAge:   24 * 60 * 60 * 1000,  // 1 day
  },
  name: 'sid',                   // hide default 'connect.sid' name
}));

/* ═══════════════════════════════════════════
   ROUTES
═══════════════════════════════════════════ */
app.use('/api/auth',     authRoutes);
app.use('/api/activity', activityRoutes);

// Health check — useful to verify server + DB are reachable from the browser
app.get('/api/health', async (_req, res) => {
  try {
    await pool.execute('SELECT 1');
    res.json({ status: 'ok', db: 'mysql', timestamp: new Date().toISOString() });
  } catch (err) {
    res.status(503).json({ status: 'error', message: err.message });
  }
});

/* ═══════════════════════════════════════════
   404 HANDLER
═══════════════════════════════════════════ */
app.use((_req, res) => {
  res.status(404).json({ success: false, message: 'Route not found.' });
});

/* ═══════════════════════════════════════════
   GLOBAL ERROR HANDLER
═══════════════════════════════════════════ */
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  console.error('Unhandled error:', err.stack);
  res.status(500).json({
    success: false,
    message: process.env.NODE_ENV === 'production'
      ? 'Internal server error.'
      : err.message,
  });
});

/* ═══════════════════════════════════════════
   START
═══════════════════════════════════════════ */
app.listen(PORT, () => {
  console.log(`🚀  Server running on http://localhost:${PORT}`);
  console.log(`🌍  Environment : ${process.env.NODE_ENV || 'development'}`);
  console.log(`🗄️   Database    : MySQL — ${process.env.DB_HOST}:${process.env.DB_PORT || 3306}/${process.env.DB_NAME}`);
  console.log(`✅  CORS origins: ${allowedOrigins.join(', ')}`);
});
