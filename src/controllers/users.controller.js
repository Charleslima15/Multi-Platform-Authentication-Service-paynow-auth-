// src/controllers/users.controller.js
/**
 * User Controller
 * Handles user-related endpoints (profile, settings, etc.)
 */

const User = require('../models/User');
const logger = require('../config/logger');

class UsersController {
  /**
   * Get current user profile
   * GET /users/me
   * 
   * Requires: authenticate middleware (req.user populated)
   * Returns: Full user profile with latest data from database
   */
  static async getMe(req, res) {
    try {
      const userId = req.user.id;

      logger.debug('Get current user profile', {
        userId,
        ip: req.ip
      });

      // Fetch fresh user data from database
      // This ensures we return the latest profile data, not stale JWT data
      const user = await User.findById(userId);

      if (!user) {
        // This shouldn't happen since authenticate middleware verified the token
        // But handle it defensively
        logger.error('Authenticated user not found in database', {
          userId,
          tokenEmail: req.user.email
        });

        return res.status(404).json({
          success: false,
          error: 'User not found',
          message: 'Your account no longer exists. Please contact support.'
        });
      }

      // Remove sensitive fields (password_hash, etc.)
      const sanitizedUser = {
        id: user.id,
        email: user.email,
        phone: user.phone_number,
        firstName: user.first_name,
        lastName: user.last_name,
        countryCode: user.country_code,
        isVerified: user.is_verified,
        isEmailVerified: user.is_email_verified,
        isPhoneVerified: user.is_phone_verified,
        createdAt: user.created_at,
        updatedAt: user.updated_at
      };

      logger.info('User profile retrieved successfully', {
        userId,
        email: user.email
      });

      return res.status(200).json({
        success: true,
        data: {
          user: sanitizedUser
        }
      });

    } catch (error) {
      logger.error('Get user profile error', {
        error: error.message,
        stack: error.stack,
        userId: req.user?.id
      });

      return res.status(500).json({
        success: false,
        error: 'Failed to retrieve profile',
        message: 'An error occurred while fetching your profile. Please try again.'
      });
    }
  }

  /**
   * Update current user profile
   * PATCH /users/me
   * 
   * TODO: Implement in Phase 4
   * Allows users to update firstName, lastName, etc.
   */
  static async updateMe(req, res) {
    return res.status(501).json({
      success: false,
      message: 'Profile updates not yet implemented. Coming in Phase 4.'
    });
  }

  /**
   * Delete current user account
   * DELETE /users/me
   * 
   * TODO: Implement in Phase 4
   * Requires password confirmation for security
   */
  static async deleteMe(req, res) {
    return res.status(501).json({
      success: false,
      message: 'Account deletion not yet implemented. Coming in Phase 4.'
    });
  }
}

module.exports = UsersController;