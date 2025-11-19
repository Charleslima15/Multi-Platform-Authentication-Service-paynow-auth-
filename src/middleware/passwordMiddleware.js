// src/middlewares/passwordMiddleware.js
const bcrypt = require('bcrypt');
const { pgPool } = require('../config/database'); // ✅ Use your pgPool
const logger = require('../config/logger'); // ✅ Use your logger path

/**
 * Middleware to require password confirmation for sensitive operations
 * User must send their current password in the request body
 */
const requirePassword = async (req, res, next) => {
  try {
    const { password } = req.body;
    const userId = req.user.id;

    // Check if password is provided
    if (!password) {
      return res.status(400).json({
        success: false,
        message: 'Password confirmation required for this operation',
        field: 'password'
      });
    }

    // Fetch user's password hash
    const result = await pgPool.query(
      'SELECT password_hash FROM users WHERE id = $1',
      [userId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    const user = result.rows[0];

    // Verify password
    const isValidPassword = await bcrypt.compare(password, user.password_hash);

    if (!isValidPassword) {
      logger.warn(`Failed password confirmation attempt for user ${userId}`);
      
      return res.status(401).json({
        success: false,
        message: 'Incorrect password'
      });
    }

    // Password confirmed, proceed to next middleware
    next();

  } catch (error) {
    logger.error('Password confirmation middleware error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to verify password'
    });
  }
};

module.exports = {
  requirePassword
};