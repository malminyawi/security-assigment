/**
 * middleware/authMiddleware.js
 * Route guard — rejects unauthenticated requests with 401.
 *
 * Usage:  router.get('/protected', requireAuth, handler)
 */

const requireAuth = (req, res, next) => {
  if (!req.session?.userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication required. Please log in.',
    });
  }
  next();
};

module.exports = { requireAuth };
