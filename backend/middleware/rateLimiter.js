/**
 * middleware/rateLimiter.js
 * Brute-force and abuse protection via express-rate-limit.
 */

const rateLimit = require('express-rate-limit');

/**
 * Strict limiter for auth endpoints (login / register).
 * 10 failed attempts per IP per 15 minutes.
 * Successful requests are NOT counted against the limit.
 */
const authLimiter = rateLimit({
  windowMs:               15 * 60 * 1000,   // 15 minutes
  max:                    10,
  standardHeaders:        true,
  legacyHeaders:          false,
  skipSuccessfulRequests: true,
  message: {
    success: false,
    message: 'Too many attempts from this IP. Please try again in 15 minutes.',
  },
});

/**
 * General API limiter — 100 requests per minute per IP.
 * Applied to all /api/* routes.
 */
const apiLimiter = rateLimit({
  windowMs:        60 * 1000,   // 1 minute
  max:             100,
  standardHeaders: true,
  legacyHeaders:   false,
  message: {
    success: false,
    message: 'Too many requests. Please slow down.',
  },
});

module.exports = { authLimiter, apiLimiter };
