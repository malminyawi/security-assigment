/**
 * middleware/sanitizeMiddleware.js
 * Extra input-sanitisation layer — strips common SQL injection patterns
 * from string fields in req.body, req.query, and req.params.
 *
 * This is a DEFENCE-IN-DEPTH measure. The primary SQL injection defences are:
 *   1. Parameterised queries with mysql2 (prepared statements)
 *   2. express-validator type/pattern validation in validationMiddleware.js
 *
 * This middleware acts as a final backstop to catch anything that slips through.
 */

// Patterns that signal SQL injection attempts
const SQL_PATTERNS = [
  /(\b)(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|EXEC|UNION|SCRIPT)\b/gi,
  /--|\/\*|\*\//g,          // comment sequences: -- and /* */
  /;\s*(DROP|DELETE|UPDATE|INSERT|EXEC)/gi,  // statement chaining
  /'\s*(OR|AND)\s*'?\d/gi,  // classic ' OR '1'='1
  /xp_\w+/gi,               // MSSQL extended procs (belt + suspenders)
];

/**
 * Recursively sanitise a value (string, object, or array).
 * @param {*} value
 * @returns {*} sanitised value
 */
function sanitize(value) {
  if (typeof value === 'string') {
    let result = value;
    for (const pattern of SQL_PATTERNS) {
      result = result.replace(pattern, '');
    }
    return result;
  }

  if (Array.isArray(value)) {
    return value.map(sanitize);
  }

  if (value !== null && typeof value === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      clean[k] = sanitize(v);
    }
    return clean;
  }

  return value;
}

/**
 * Express middleware that sanitises body, query, and params.
 */
const sanitizeInputs = (req, _res, next) => {
  req.body   = sanitize(req.body   || {});
  req.query  = sanitize(req.query  || {});
  req.params = sanitize(req.params || {});
  next();
};

module.exports = { sanitizeInputs };
