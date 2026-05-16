/**
 * controllers/activityController.js
 * Returns the authenticated user's recent activity log.
 */

const Activity = require('../models/Activity');

/**
 * GET /api/activity
 * Returns the 10 most recent activity entries for the logged-in user.
 */
const getActivity = async (req, res) => {
  try {
    const activities = await Activity.findByUser(req.session.userId, 10);
    return res.status(200).json({ success: true, activities });

  } catch (err) {
    console.error('Activity fetch error:', err);
    return res.status(500).json({ success: false, message: 'Server error.' });
  }
};

module.exports = { getActivity };
