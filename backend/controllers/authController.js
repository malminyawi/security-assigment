/**
 * controllers/authController.js
 * Handles registration, login, logout, and session verification.
 *
 * Security practices:
 *  - All DB calls use parameterised queries (in models) → SQL injection prevention.
 *  - Passwords hashed with bcrypt 12 rounds → never stored plain.
 *  - Generic "Invalid credentials" message → prevents username enumeration.
 *  - session.regenerate() on login → prevents session fixation.
 *  - Input validation handled upstream by validationMiddleware.js.
 */

const { validationResult } = require('express-validator');
const User                 = require('../models/User');
const Activity             = require('../models/Activity');

/* ─── REGISTER ─────────────────────────────────────────── */
const register = async (req, res) => {
  // 1. Check express-validator results (rules in validationMiddleware.js)
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(422).json({
      success: false,
      message: errors.array()[0].msg,
      errors:  errors.array(),
    });
  }

  const { username, email, password } = req.body;

  try {
    // 2. Duplicate check (single efficient query)
    const dupes = await User.checkDuplicates(username, email);
    if (dupes.usernameTaken) {
      return res.status(409).json({ success: false, message: 'Username is already taken.' });
    }
    if (dupes.emailTaken) {
      return res.status(409).json({ success: false, message: 'Email is already registered.' });
    }

    // 3. Create user (password hashed inside User.create)
    const user = await User.create({ username, email, password });

    // 4. Log activity
    await Activity.create({
      userId:  user.id,
      type:    'register',
      message: `Account created for ${user.username}`,
    });

    return res.status(201).json({
      success: true,
      message: 'Account created successfully.',
      user:    User.toPublicJSON(user),
    });

  } catch (err) {
    console.error('Register error:', err);

    // MySQL duplicate entry error (race condition safety net)
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ success: false, message: 'Username or email already exists.' });
    }

    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
};

/* ─── LOGIN ─────────────────────────────────────────────── */
const login = async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(422).json({ success: false, message: errors.array()[0].msg });
  }

  const { identifier, password } = req.body;

  try {
    // 1. Find user — includes password_hash
    const user = await User.findByIdentifier(identifier);

    // 2. Use the SAME generic message for "not found" and "wrong password"
    //    to prevent username/email enumeration.
    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid credentials.' });
    }

    const isMatch = await User.verifyPassword(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Invalid credentials.' });
    }

    // 3. Regenerate session to prevent fixation attacks
    req.session.regenerate(async (err) => {
      if (err) {
        console.error('Session regenerate error:', err);
        return res.status(500).json({ success: false, message: 'Session error.' });
      }

      // 4. Store only the user ID in the session (never the full object)
      req.session.userId = user.id;

      // 5. Log activity
      await Activity.create({
        userId:  user.id,
        type:    'login',
        message: `Signed in from ${req.ip || 'unknown IP'}`,
      });

      return res.status(200).json({
        success: true,
        message: 'Login successful.',
        user:    User.toPublicJSON(user),
      });
    });

  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
};

/* ─── LOGOUT ─────────────────────────────────────────────── */
const logout = async (req, res) => {
  const userId = req.session?.userId;

  req.session.destroy(async (err) => {
    if (err) {
      console.error('Session destroy error:', err);
      return res.status(500).json({ success: false, message: 'Could not log out.' });
    }

    res.clearCookie('sid');

    if (userId) {
      try {
        await Activity.create({ userId, type: 'logout', message: 'Signed out' });
      } catch (_) { /* best-effort — don't fail logout on activity error */ }
    }

    return res.status(200).json({ success: true, message: 'Logged out successfully.' });
  });
};

/* ─── ME (session check) ─────────────────────────────────── */
const me = async (req, res) => {
  if (!req.session?.userId) {
    return res.status(401).json({ success: false, message: 'Not authenticated.' });
  }

  try {
    const user = await User.findById(req.session.userId);
    if (!user) {
      return res.status(401).json({ success: false, message: 'User not found.' });
    }
    return res.status(200).json({ success: true, user: User.toPublicJSON(user) });

  } catch (err) {
    console.error('Me error:', err);
    return res.status(500).json({ success: false, message: 'Server error.' });
  }
};

module.exports = { register, login, logout, me };
