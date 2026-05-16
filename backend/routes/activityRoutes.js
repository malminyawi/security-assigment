/**
 * routes/activityRoutes.js
 * Activity endpoints mounted at /api/activity
 *
 *  GET  /api/activity  — recent activity log (auth required)
 */

const express = require('express');
const router  = express.Router();

const { getActivity }  = require('../controllers/activityController');
const { requireAuth }  = require('../middleware/authMiddleware');
const { apiLimiter }   = require('../middleware/rateLimiter');

router.use(apiLimiter);

router.get('/', requireAuth, getActivity);

module.exports = router;
