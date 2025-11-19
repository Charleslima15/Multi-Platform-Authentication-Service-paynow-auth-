// src/routes/auth.routes.js
// Authentication routes - Updated with password reset validation and rate limiting
const { requirePassword } = require('../middleware/passwordMiddleware');
const express = require('express');
const AuthController = require('../controllers/auth.controller');
const AuthValidator = require('../validators/auth.validator');
const { body } = require('express-validator');// Add this import at the top of auth.routes.js
const twoFactorController = require('../controllers/twoFactorController');

// Replace old phase-2 limiter with the advanced rate limiters
const {
  authRateLimiter,
  registrationRateLimiter,
  otpVerificationRateLimiter,
  blockBlacklisted,
  passwordResetRateLimiter
} = require('../middleware/advancedRateLimit');
const authMiddleware = require('../middleware/auth.middleware');
const router = express.Router();

// Block requests from IPs on the blacklist before any route-level handling
router.use(blockBlacklisted);

// ============================================
// PASSWORD RESET VALIDATION RULES
// ============================================

const resetPasswordValidation = [
  body('token')
    .trim()
    .notEmpty()
    .withMessage('Reset token is required')
    .isLength({ min: 10, max: 500 })
    .withMessage('Invalid token format'),
  
  body('newPassword')
    .trim()
    .notEmpty()
    .withMessage('New password is required')
    .isLength({ min: 8, max: 128 })
    .withMessage('Password must be 8-128 characters')
    .matches(/[A-Z]/)
    .withMessage('Password must contain at least one uppercase letter')
    .matches(/[a-z]/)
    .withMessage('Password must contain at least one lowercase letter')
    .matches(/\d/)
    .withMessage('Password must contain at least one number')
    .matches(/[!@#$%^&*(),.?":{}|<>]/)
    .withMessage('Password must contain at least one special character')
];

// ============================================
// PASSWORD CHANGE VALIDATION (NEW FROM CLAUDE)
// ============================================

const changePasswordValidation = [
  body('currentPassword')
    .trim()
    .notEmpty()
    .withMessage('Current password is required')
    .isLength({ min: 8, max: 128 })
    .withMessage('Invalid password format'),
  
  body('newPassword')
    .trim()
    .notEmpty()
    .withMessage('New password is required')
    .isLength({ min: 8, max: 128 })
    .withMessage('Password must be 8-128 characters')
    .matches(/[A-Z]/)
    .withMessage('Password must contain at least one uppercase letter')
    .matches(/[a-z]/)
    .withMessage('Password must contain at least one lowercase letter')
    .matches(/\d/)
    .withMessage('Password must contain at least one number')
    .matches(/[!@#$%^&*(),.?":{}|<>]/)
    .withMessage('Password must contain at least one special character'),
  
  body('logoutAllDevices')
    .optional()
    .isBoolean()
    .withMessage('logoutAllDevices must be a boolean')
];

// ============================================
// PASSWORD STRENGTH VALIDATION
// ============================================

/**
 * @route   POST /auth/check-password-strength
 * @desc    Check password strength before registration/password change
 * @access  Public
 * @body    { password, email?, firstName?, lastName?, phone? }
 */
router.post(
  '/check-password-strength',
  AuthController.checkPasswordStrength
);

// ============================================
// PHASE 2: REGISTRATION & OTP ROUTES
// ============================================

/**
 * @route   POST /auth/register
 * @desc    Register a new user (email or phone)
 * @access  Public
 * @body    { email?, phone?, password, firstName?, lastName?, countryCode }
 */
router.post(
  '/register',
  registrationRateLimiter, // moderate limits for registrations
  AuthValidator.register(),
  AuthValidator.validate,
  AuthController.register
);

/**
 * @route   POST /auth/verify-otp
 * @desc    Verify OTP and activate account
 * @access  Public
 * @body    { email?, phone?, otp }
 */
router.post(
  '/verify-otp',
  otpVerificationRateLimiter,
  AuthValidator.verifyOTP(),
  AuthValidator.validate,
  AuthController.verifyOTP
);

/**
 * @route   POST /auth/resend-otp
 * @desc    Resend verification OTP
 * @access  Public
 * @body    { email?, phone? }
 */
router.post(
  '/resend-otp',
  registrationRateLimiter,
  AuthValidator.resendOTP(),
  AuthValidator.validate,
  AuthController.resendOTP
);

// ============================================
// PHASE 3: LOGIN ROUTES
// ============================================

/**
 * @route   POST /auth/login
 * @desc    Login with email/phone and password
 * @access  Public
 * @body    { identifier, password }
 */
router.post('/login',
  authRateLimiter,
   AuthValidator.login(),
   AuthValidator.validate,
   AuthController.login);

// ============================================
// PHASE 3: TOKEN REFRESH
// ============================================

/**
 * @route   POST /auth/refresh
 * @desc    Get new access token using refresh token
 * @access  Public (requires refresh token cookie)
 */
router.post('/refresh', authRateLimiter, AuthController.refreshToken);

// ============================================
// PHASE 3: LOGOUT & SESSION MANAGEMENT
// ============================================

/**
 * @route   POST /auth/logout
 * @desc    Logout user and invalidate session
 * @access  Protected (requires access token)
 */
router.post('/logout', authMiddleware.authenticate, AuthController.logout);

/**
 * @route   GET /auth/sessions
 * @desc    Get all active sessions for current user
 * @access  Protected (requires access token)
 */
router.get('/sessions', authMiddleware.authenticate, AuthController.getSessions);

/**
 * @route   DELETE /auth/sessions/:sessionId
 * @desc    Revoke specific session
 * @access  Protected (requires access token)
 */
router.delete('/sessions/:sessionId', authMiddleware.authenticate, AuthController.revokeSession);

// ============================================
// PHASE 4: PASSWORD RESET FLOW
// ============================================

/**
 * @route   POST /auth/forgot-password
 * @desc    Initiate password reset flow
 * @access  Public
 * @body    { identifier } - email or phone number
 */
router.post(
  '/forgot-password', 
  passwordResetRateLimiter, // Use your existing password reset rate limiter
  AuthController.forgotPassword
);

/**
 * @route   POST /auth/reset-password
 * @desc    Reset password using valid token
 * @access  Public
 * @body    { token, newPassword }
 */
router.post(
  '/reset-password',
  passwordResetRateLimiter, // Use your existing rate limiter instead of Claude's
  resetPasswordValidation,
  AuthValidator.validate, // Use your existing AuthValidator.validate
  AuthController.resetPassword
);

// ============================================
// NEW: PASSWORD CHANGE ROUTE 
// ============================================

/**
 * @route   PUT /auth/change-password
 * @desc    Change password for authenticated users
 * @access  Protected (requires access token)
 * @body    { currentPassword, newPassword, logoutAllDevices? }
 */
router.put(
  '/change-password',
  authMiddleware.authenticate, // Use your existing auth middleware
  passwordResetRateLimiter, // Reuse your existing rate limiter
  changePasswordValidation,
  AuthValidator.validate, // Use your existing validator
  AuthController.changePassword // You'll need to implement this in your controller
);


// ============================================
// PHASE 4: TWO-FACTOR AUTHENTICATION ROUTES
// ============================================


/**
 * @route   POST /auth/2fa/enable
 * @desc    Initiate 2FA setup (requires password confirmation)
 * @access  Private
 */
router.post('/2fa/enable', 
  authMiddleware.authenticate, 
  requirePassword, // User must confirm password before enabling 2FA
  twoFactorController.enable2FA
);


module.exports = router;







