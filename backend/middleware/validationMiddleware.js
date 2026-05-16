/**
 * middleware/validationMiddleware.js
 * Input validation + sanitisation using express-validator.
 *
 * Defence-in-depth layers this provides:
 *   XSS          → .escape() HTML-encodes special characters in string fields.
 *   SQL Injection → .trim() + strict type/pattern checks reject malformed input
 *                   before it ever reaches the query layer; parameterised queries
 *                   in the models are the primary DB-level defence.
 *   Over-posting  → Only explicitly named fields are validated; extras are ignored.
 */

const { body } = require('express-validator');

/* ── Registration validation rules ── */
const validateRegister = [
  body('username')
    .trim()
    .notEmpty().withMessage('Username is required.')
    .isLength({ min: 3, max: 32 }).withMessage('Username must be 3–32 characters.')
    .matches(/^[a-zA-Z0-9_]+$/).withMessage('Username may only contain letters, numbers, and underscores.')
    .escape(),   // converts <, >, &, ", ' → HTML entities

  body('email')
    .trim()
    .notEmpty().withMessage('Email is required.')
    .isEmail().withMessage('Please provide a valid email address.')
    .normalizeEmail()
    .isLength({ max: 100 }).withMessage('Email is too long.'),

  body('password')
    .notEmpty().withMessage('Password is required.')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters.')
    .isLength({ max: 128 }).withMessage('Password is too long.'),
    // Do NOT call .escape() on passwords — it mutates the value before hashing.
];

/* ── Login validation rules ── */
const validateLogin = [
  body('identifier')
    .trim()
    .notEmpty().withMessage('Username or email is required.')
    .isLength({ max: 100 }).withMessage('Input is too long.')
    .escape(),

  body('password')
    .notEmpty().withMessage('Password is required.')
    .isLength({ max: 128 }).withMessage('Password is too long.'),
];

module.exports = { validateRegister, validateLogin };
