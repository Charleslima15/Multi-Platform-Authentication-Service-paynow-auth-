// src/controllers/auth.controller.js
// Business logic for authentication endpoints
const User = require('../models/User');
const OTPManager = require('../utils/otp');
const NotificationService = require('../services/notifications');
const authService = require('../services/auth.service'); // NEW: Phase 3
const logger = require('../config/logger');

class AuthController {
  // ============================================
  // PHASE 2: REGISTRATION & OTP
  // ============================================

  /**
   * Register a new user (email or phone)
   * POST /auth/register
   */
  static async register(req, res) {
    try {
      const { email, phone, password, firstName, lastName, countryCode } = req.body;
      // Log registration attempt (without sensitive data)
      logger.info(`Registration attempt: ${email || phone} (${countryCode})`);
      // Check if user already exists
      let existingUser = null;
      if (email) {
        existingUser = await User.findByEmail(email);
        if (existingUser) {
          return res.status(409).json({
            success: false,
            message: 'Email already registered'
          });
        }
      }
      if (phone) {
        existingUser = await User.findByPhone(phone);
        if (existingUser) {
          return res.status(409).json({
            success: false,
            message: 'Phone number already registered'
          });
        }
      }
      // Create user in database (unverified)
      const user = await User.create({
        email,
        phone,
        password,
        firstName,
        lastName,
        countryCode
      });
      // Generate and store OTP
      const verificationType = email ? 'email' : 'sms';
      const identifier = email || phone;
      const otp = await OTPManager.storeOTP(identifier, verificationType);
      // Update rate limiting counters
      await OTPManager.updateResendCounters(identifier, verificationType);
      // Send OTP via email or SMS
      try {
        if (verificationType === 'email') {
          await NotificationService.sendEmailOTP(email, otp);
        } else {
          await NotificationService.sendSMSOTP(phone, otp, countryCode);
        }
      } catch (notificationError) {
        logger.error('Failed to send OTP:', notificationError);
        // Don't fail registration if notification fails
        // User can request resend
      }
      logger.info(`User registered successfully: ${user.id}`);
      // Return success (without sensitive data)
      return res.status(201).json({
        success: true,
        message: `Verification code sent to your ${verificationType === 'email' ? 'email' : 'phone'}`,
        data: {
          userId: user.id,
          verificationType,
          expiresIn: '10 minutes'
        }
      });
    } catch (error) {
      logger.error('Registration error:', error);
      // Handle specific errors
      if (error.message === 'Email already registered' || 
          error.message === 'Phone number already registered') {
        return res.status(409).json({
          success: false,
          message: error.message
        });
      }
      return res.status(500).json({
        success: false,
        message: 'Registration failed. Please try again.'
      });
    }
  }

  /**
   * Verify OTP and activate account
   * POST /auth/verify-otp
   */
  static async verifyOTP(req, res) {
    try {
      const { email, phone, otp } = req.body;
      const verificationType = email ? 'email' : 'sms';
      const identifier = email || phone;
      logger.info(`OTP verification attempt: ${identifier}`);
      // Find user
      const user = email 
        ? await User.findByEmail(email)
        : await User.findByPhone(phone);
      if (!user) {
        return res.status(404).json({
          success: false,
          message: 'User not found'
        });
      }
      // Check if already verified
      if (verificationType === 'email' && user.isEmailVerified) {
        return res.status(400).json({
          success: false,
          message: 'Email already verified'
        });
      }
      if (verificationType === 'sms' && user.isPhoneVerified) {
        return res.status(400).json({
          success: false,
          message: 'Phone already verified'
        });
      }
      // Verify OTP
      const verificationResult = await OTPManager.verifyOTP(identifier, verificationType, otp);
      if (!verificationResult.valid) {
        return res.status(400).json({
          success: false,
          message: verificationResult.message
        });
      }
      // Mark user as verified
      if (verificationType === 'email') {
        await User.markEmailAsVerified(user.id);
      } else {
        await User.markPhoneAsVerified(user.id);
      }
      // Send welcome notification
      try {
        if (verificationType === 'email') {
          await NotificationService.sendWelcomeEmail(email, user.firstName || 'User');
        }
        // Could add welcome SMS here if needed
      } catch (notificationError) {
        logger.error('Failed to send welcome notification:', notificationError);
        // Don't fail verification if welcome message fails
      }
      logger.info(`User verified successfully: ${user.id}`);
      // TODO: Generate JWT tokens (Phase 3)
      // For now, just return success
      return res.status(200).json({
        success: true,
        message: 'Account verified successfully',
        data: {
          userId: user.id,
          verified: true
        }
      });
    } catch (error) {
      logger.error('OTP verification error:', error);
      return res.status(500).json({
        success: false,
        message: 'Verification failed. Please try again.'
      });
    }
  }

  /**
   * Resend OTP code
   * POST /auth/resend-otp
   */
  static async resendOTP(req, res) {
    try {
      const { email, phone } = req.body;
      const verificationType = email ? 'email' : 'sms';
      const identifier = email || phone;
      logger.info(`OTP resend attempt: ${identifier}`);
      // Find user
      const user = email 
        ? await User.findByEmail(email)
        : await User.findByPhone(phone);
      if (!user) {
        return res.status(404).json({
          success: false,
          message: 'User not found'
        });
      }
      // Check if already verified
      if (verificationType === 'email' && user.isEmailVerified) {
        return res.status(400).json({
          success: false,
          message: 'Email already verified'
        });
      }
      if (verificationType === 'sms' && user.isPhoneVerified) {
        return res.status(400).json({
          success: false,
          message: 'Phone already verified'
        });
      }
      // Check rate limiting
      const canResend = await OTPManager.canResendOTP(identifier, verificationType);
      if (!canResend.allowed) {
        return res.status(429).json({
          success: false,
          message: canResend.message,
          retryAfter: canResend.waitSeconds
        });
      }
      // Generate new OTP
      const otp = await OTPManager.storeOTP(identifier, verificationType);
      // Update rate limiting counters
      await OTPManager.updateResendCounters(identifier, verificationType);
      // Send OTP
      try {
        if (verificationType === 'email') {
          await NotificationService.sendEmailOTP(email, otp);
        } else {
          await NotificationService.sendSMSOTP(phone, otp, user.countryCode);
        }
      } catch (notificationError) {
        logger.error('Failed to resend OTP:', notificationError);
        return res.status(500).json({
          success: false,
          message: 'Failed to send verification code. Please try again.'
        });
      }
      logger.info(`OTP resent successfully: ${identifier}`);
      return res.status(200).json({
        success: true,
        message: `Verification code resent to your ${verificationType === 'email' ? 'email' : 'phone'}`,
        data: {
          expiresIn: '10 minutes'
        }
      });
    } catch (error) {
      logger.error('OTP resend error:', error);
      return res.status(500).json({
        success: false,
        message: 'Failed to resend code. Please try again.'
      });
    }
  }

  // ============================================
  // PHASE 3: LOGIN & AUTHENTICATION
  // ============================================

  /**
   * Login user with email/phone and password
   * POST /auth/login
   */
  static async login(req, res) {
    try {
      const { identifier, password } = req.body;

      // Attempt login via auth service
      const result = await authService.login(identifier, password, req);

      // Set refresh token in httpOnly cookie
      res.cookie('refreshToken', result.tokens.refreshToken, {
        httpOnly: true, // Cannot be accessed by JavaScript (XSS protection)
        secure: process.env.NODE_ENV === 'production', // HTTPS only in production
        sameSite: 'strict', // CSRF protection
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days in milliseconds
        path: '/api/v1/auth/refresh' // Only send to refresh endpoint
      });

      // Return user data and access token (not refresh token)
      return res.status(200).json({
        success: true,
        message: 'Login successful',
        data: {
          user: result.user,
          accessToken: result.tokens.accessToken,
          tokenType: result.tokens.tokenType,
          expiresIn: result.tokens.expiresIn,
          session: result.session
        }
      });

    } catch (error) {
      logger.error('Login error:', { 
        error: error.message,
        identifier: req.body.identifier 
      });

      // Generic error message for security (don't reveal if user exists)
      if (error.message === 'Invalid credentials') {
        return res.status(401).json({
          success: false,
          message: 'Invalid email/phone or password'
        });
      }

      if (error.message === 'Please verify your account first') {
        return res.status(403).json({
          success: false,
          message: 'Please verify your account before logging in',
          code: 'ACCOUNT_NOT_VERIFIED'
        });
      }

      // Generic server error
      return res.status(500).json({
        success: false,
        message: 'Login failed. Please try again.'
      });
    }
  }
}

module.exports = AuthController;

// // src/controllers/auth.controller.js
// // Business logic for authentication endpoints
// const User = require('../models/User');
// const OTPManager = require('../utils/otp');
// const NotificationService = require('../services/notifications');
// const logger = require('../config/logger');

// class AuthController {
//   /**
//    * Register a new user (email or phone)
//    * POST /auth/register
//    */
//   static async register(req, res) {
//     try {
//       const { email, phone, password, firstName, lastName, countryCode } = req.body;

//       // Log registration attempt (without sensitive data)
//       logger.info(`Registration attempt: ${email || phone} (${countryCode})`);

//       // Check if user already exists
//       let existingUser = null;
//       if (email) {
//         existingUser = await User.findByEmail(email);
//         if (existingUser) {
//           return res.status(409).json({
//             success: false,
//             message: 'Email already registered'
//           });
//         }
//       }

//       if (phone) {
//         existingUser = await User.findByPhone(phone);
//         if (existingUser) {
//           return res.status(409).json({
//             success: false,
//             message: 'Phone number already registered'
//           });
//         }
//       }

//       // Create user in database (unverified)
//       const user = await User.create({
//         email,
//         phone,
//         password,
//         firstName,
//         lastName,
//         countryCode
//       });

//       // Generate and store OTP
//       const verificationType = email ? 'email' : 'sms';
//       const identifier = email || phone;
//       const otp = await OTPManager.storeOTP(identifier, verificationType);

//       // Update rate limiting counters
//       await OTPManager.updateResendCounters(identifier, verificationType);

//       // Send OTP via email or SMS
//       try {
//         if (verificationType === 'email') {
//           await NotificationService.sendEmailOTP(email, otp);
//         } else {
//           await NotificationService.sendSMSOTP(phone, otp, countryCode);
//         }
//       } catch (notificationError) {
//         logger.error('Failed to send OTP:', notificationError);
//         // Don't fail registration if notification fails
//         // User can request resend
//       }

//       logger.info(`User registered successfully: ${user.id}`);

//       // Return success (without sensitive data)
//       return res.status(201).json({
//         success: true,
//         message: `Verification code sent to your ${verificationType === 'email' ? 'email' : 'phone'}`,
//         data: {
//           userId: user.id,
//           verificationType,
//           expiresIn: '10 minutes'
//         }
//       });

//     } catch (error) {
//       logger.error('Registration error:', error);

//       // Handle specific errors
//       if (error.message === 'Email already registered' || 
//           error.message === 'Phone number already registered') {
//         return res.status(409).json({
//           success: false,
//           message: error.message
//         });
//       }

//       return res.status(500).json({
//         success: false,
//         message: 'Registration failed. Please try again.'
//       });
//     }
//   }

//   /**
//    * Verify OTP and activate account
//    * POST /auth/verify-otp
//    */
//   static async verifyOTP(req, res) {
//     try {
//       const { email, phone, otp } = req.body;

//       const verificationType = email ? 'email' : 'sms';
//       const identifier = email || phone;

//       logger.info(`OTP verification attempt: ${identifier}`);

//       // Find user
//       const user = email 
//         ? await User.findByEmail(email)
//         : await User.findByPhone(phone);

//       if (!user) {
//         return res.status(404).json({
//           success: false,
//           message: 'User not found'
//         });
//       }

//       // Check if already verified
//       if (verificationType === 'email' && user.isEmailVerified) {
//         return res.status(400).json({
//           success: false,
//           message: 'Email already verified'
//         });
//       }

//       if (verificationType === 'sms' && user.isPhoneVerified) {
//         return res.status(400).json({
//           success: false,
//           message: 'Phone already verified'
//         });
//       }

//       // Verify OTP
//       const verificationResult = await OTPManager.verifyOTP(identifier, verificationType, otp);

//       if (!verificationResult.valid) {
//         return res.status(400).json({
//           success: false,
//           message: verificationResult.message
//         });
//       }

//       // Mark user as verified
//       if (verificationType === 'email') {
//         await User.markEmailAsVerified(user.id);
//       } else {
//         await User.markPhoneAsVerified(user.id);
//       }

//       // Send welcome notification
//       try {
//         if (verificationType === 'email') {
//           await NotificationService.sendWelcomeEmail(email, user.firstName || 'User');
//         }
//         // Could add welcome SMS here if needed
//       } catch (notificationError) {
//         logger.error('Failed to send welcome notification:', notificationError);
//         // Don't fail verification if welcome message fails
//       }

//       logger.info(`User verified successfully: ${user.id}`);

//       // TODO: Generate JWT tokens (Phase 3)
//       // For now, just return success
//       return res.status(200).json({
//         success: true,
//         message: 'Account verified successfully',
//         data: {
//           userId: user.id,
//           verified: true
//         }
//       });

//     } catch (error) {
//       logger.error('OTP verification error:', error);

//       return res.status(500).json({
//         success: false,
//         message: 'Verification failed. Please try again.'
//       });
//     }
//   }

//   /**
//    * Resend OTP code
//    * POST /auth/resend-otp
//    */
//   static async resendOTP(req, res) {
//     try {
//       const { email, phone } = req.body;

//       const verificationType = email ? 'email' : 'sms';
//       const identifier = email || phone;

//       logger.info(`OTP resend attempt: ${identifier}`);

//       // Find user
//       const user = email 
//         ? await User.findByEmail(email)
//         : await User.findByPhone(phone);

//       if (!user) {
//         return res.status(404).json({
//           success: false,
//           message: 'User not found'
//         });
//       }

//       // Check if already verified
//       if (verificationType === 'email' && user.isEmailVerified) {
//         return res.status(400).json({
//           success: false,
//           message: 'Email already verified'
//         });
//       }

//       if (verificationType === 'sms' && user.isPhoneVerified) {
//         return res.status(400).json({
//           success: false,
//           message: 'Phone already verified'
//         });
//       }

//       // Check rate limiting
//       const canResend = await OTPManager.canResendOTP(identifier, verificationType);

//       if (!canResend.allowed) {
//         return res.status(429).json({
//           success: false,
//           message: canResend.message,
//           retryAfter: canResend.waitSeconds
//         });
//       }

//       // Generate new OTP
//       const otp = await OTPManager.storeOTP(identifier, verificationType);

//       // Update rate limiting counters
//       await OTPManager.updateResendCounters(identifier, verificationType);

//       // Send OTP
//       try {
//         if (verificationType === 'email') {
//           await NotificationService.sendEmailOTP(email, otp);
//         } else {
//           await NotificationService.sendSMSOTP(phone, otp, user.countryCode);
//         }
//       } catch (notificationError) {
//         logger.error('Failed to resend OTP:', notificationError);
//         return res.status(500).json({
//           success: false,
//           message: 'Failed to send verification code. Please try again.'
//         });
//       }

//       logger.info(`OTP resent successfully: ${identifier}`);

//       return res.status(200).json({
//         success: true,
//         message: `Verification code resent to your ${verificationType === 'email' ? 'email' : 'phone'}`,
//         data: {
//           expiresIn: '10 minutes'
//         }
//       });

//     } catch (error) {
//       logger.error('OTP resend error:', error);

//       return res.status(500).json({
//         success: false,
//         message: 'Failed to resend code. Please try again.'
//       });
//     }
//   }
// }

// module.exports = AuthController;