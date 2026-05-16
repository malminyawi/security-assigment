/**
 * routes/authRoutes.js
 * Auth endpoints mounted at /api/auth
 *
 *  POST  /api/auth/register  — create account
 *  POST  /api/auth/login     — sign in, sets session cookie
 *  POST  /api/auth/logout    — destroy session
 *  GET   /api/auth/me        — verify session & return current user
 */

const express = require('express');
const router  = express.Router();

const { register, login, logout, me } = require('../controllers/authController');
const { validateRegister, validateLogin } = require('../middleware/validationMiddleware');
const { requireAuth }  = require('../middleware/authMiddleware');
const { authLimiter }  = require('../middleware/rateLimiter');

// Rate-limit all auth routes
router.use(authLimiter);

router.post('/register', validateRegister, register);
router.post('/login',    validateLogin,    login);
router.post('/logout',   requireAuth,      logout);
router.get ('/me',       requireAuth,      me);

module.exports = router;
