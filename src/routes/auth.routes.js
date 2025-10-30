// src/routes/auth.routes.js
// Authentication routes
const express = require('express');
const AuthController = require('../controllers/auth.controller');
const AuthValidator = require('../validators/auth.validator');
const { authLimiter } = require('../middleware/rateLimiter'); // From Phase 2
const router = express.Router();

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
  authLimiter, // 5 requests per 15 minutes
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
  authLimiter, // 5 requests per 15 minutes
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
  authLimiter, // 5 requests per 15 minutes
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
router.post(
  '/login',
  authLimiter, // 5 requests per 15 minutes (reuse existing limiter)
  AuthValidator.login(), // NEW: Need to add this validator
  AuthValidator.validate,
  AuthController.login
);

// ============================================
// PHASE 3: TOKEN REFRESH (Coming next)
// ============================================

/**
 * @route   POST /auth/refresh
 * @desc    Get new access token using refresh token
 * @access  Public (requires refresh token cookie)
 * TODO: Implement in next step
 */
// router.post('/refresh', authLimiter, AuthController.refresh);

// ============================================
// PHASE 3: LOGOUT (Coming later)
// ============================================

/**
 * @route   POST /auth/logout
 * @desc    Logout user and invalidate session
 * @access  Protected (requires access token)
 * TODO: Implement later
 */
// router.post('/logout', authMiddleware, AuthController.logout);

module.exports = router;

// // src/routes/auth.routes.js
// // Authentication routes
// const express = require('express');
// const AuthController = require('../controllers/auth.controller');
// const AuthValidator = require('../validators/auth.validator');

// const router = express.Router();

// /**
//  * @route   POST /auth/register
//  * @desc    Register a new user (email or phone)
//  * @access  Public
//  * @body    { email?, phone?, password, firstName?, lastName?, countryCode }
//  */
// router.post(
//   '/register',
//   AuthValidator.register(),
//   AuthValidator.validate,
//   AuthController.register
// );

// /**
//  * @route   POST /auth/verify-otp
//  * @desc    Verify OTP and activate account
//  * @access  Public
//  * @body    { email?, phone?, otp }
//  */
// router.post(
//   '/verify-otp',
//   AuthValidator.verifyOTP(),
//   AuthValidator.validate,
//   AuthController.verifyOTP
// );

// /**
//  * @route   POST /auth/resend-otp
//  * @desc    Resend verification OTP
//  * @access  Public
//  * @body    { email?, phone? }
//  */
// router.post(
//   '/resend-otp',
//   AuthValidator.resendOTP(),
//   AuthValidator.validate,
//   AuthController.resendOTP
// );

// module.exports = router;