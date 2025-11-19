// src/controllers/auth.controller.js
// Business logic for authentication endpoints
const User = require("../models/User");
const OTPManager = require("../utils/otp");
const NotificationService = require("../services/notifications");
const authService = require("../services/auth.service");
const logger = require("../config/logger");
const { extractDeviceInfo } = require("../utils/device.util");
const accountLockoutService = require('../services/accountLockoutService');
const passwordValidator = require('../utils/passwordValidator');
const crypto = require('crypto');

class AuthController {
  // ============================================
  // PASSWORD STRENGTH VALIDATION
  // ============================================

  /**
   * Check password strength (before registration/password change)
   * POST /auth/check-password-strength
   */
  static async checkPasswordStrength(req, res) {
    try {
      const { password, email, firstName, lastName, phone } = req.body;

      if (!password) {
        return res.status(400).json({
          success: false,
          message: 'Password is required',
        });
      }

      // Analyze password with user context
      const userInfo = {
        email: email || null,
        firstName: firstName || null,
        lastName: lastName || null,
        phone: phone || null,
      };

      const analysis = passwordValidator.analyzePasswordStrength(password, userInfo);
      const meter = passwordValidator.getPasswordStrengthMeter(analysis.score);

      return res.status(200).json({
        success: true,
        data: {
          isStrong: analysis.isStrong,
          score: analysis.score,
          meter,
          entropy: Math.round(analysis.entropy),
          estimatedCrackTime: analysis.estimatedCrackTime,
          issues: analysis.issues,
          suggestions: analysis.suggestions,
        },
      });
    } catch (error) {
      logger.error('Error checking password strength:', error);
      return res.status(500).json({
        success: false,
        message: "Failed to check password strength",
      });
    }
  }

  // ============================================
  // PHASE 2: REGISTRATION & OTP
  // ============================================

  /**
   * Register a new user (email or phone)
   * POST /auth/register
   */
  static async register(req, res) {
    try {
      const { email, phone, password, firstName, lastName, countryCode } =
        req.body;
      
      // Log registration attempt (without sensitive data)
      logger.info(`Registration attempt: ${email || phone} (${countryCode})`);

      // Validate password strength before proceeding
      const userInfo = { email, firstName, lastName, phone };
      const passwordAnalysis = passwordValidator.analyzePasswordStrength(password, userInfo);
      
      if (!passwordAnalysis.isStrong) {
        return res.status(400).json({
          success: false,
          message: "Password is too weak",
          data: {
            issues: passwordAnalysis.issues,
            suggestions: passwordAnalysis.suggestions,
            score: passwordAnalysis.score
          }
        });
      }

      // Check if user already exists
      let existingUser = null;
      if (email) {
        existingUser = await User.findByEmail(email);
        if (existingUser) {
          return res.status(409).json({
            success: false,
            message: "Email already registered",
          });
        }
      }
      if (phone) {
        existingUser = await User.findByPhone(phone);
        if (existingUser) {
          return res.status(409).json({
            success: false,
            message: "Phone number already registered",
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
        countryCode,
      });

      // Generate and store OTP
      const verificationType = email ? "email" : "sms";
      const identifier = email || phone;
      const otp = await OTPManager.storeOTP(identifier, verificationType);

      // Update rate limiting counters
      await OTPManager.updateResendCounters(identifier, verificationType);

      // Send OTP via email or SMS
      try {
        if (verificationType === "email") {
          await NotificationService.sendEmailOTP(email, otp);
        } else {
          await NotificationService.sendSMSOTP(phone, otp, countryCode);
        }
      } catch (notificationError) {
        logger.error("Failed to send OTP:", notificationError);
        // Don't fail registration if notification fails
        // User can request resend
      }

      logger.info(`User registered successfully: ${user.id}`);

      // Return success (without sensitive data)
      return res.status(201).json({
        success: true,
        message: `Verification code sent to your ${
          verificationType === "email" ? "email" : "phone"
        }`,
        data: {
          userId: user.id,
          verificationType,
          expiresIn: "10 minutes",
        },
      });
    } catch (error) {
      logger.error("Registration error:", error);
      // Handle specific errors
      if (
        error.message === "Email already registered" ||
        error.message === "Phone number already registered"
      ) {
        return res.status(409).json({
          success: false,
          message: error.message,
        });
      }
      return res.status(500).json({
        success: false,
        message: "Registration failed. Please try again.",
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
      const verificationType = email ? "email" : "sms";
      const identifier = email || phone;
      logger.info(`OTP verification attempt: ${identifier}`);

      // Find user
      const user = email
        ? await User.findByEmail(email)
        : await User.findByPhone(phone);
      if (!user) {
        return res.status(404).json({
          success: false,
          message: "User not found",
        });
      }

      // Check if already verified
      if (verificationType === "email" && user.isEmailVerified) {
        return res.status(400).json({
          success: false,
          message: "Email already verified",
        });
      }
      if (verificationType === "sms" && user.isPhoneVerified) {
        return res.status(400).json({
          success: false,
          message: "Phone already verified",
        });
      }

      // Verify OTP
      const verificationResult = await OTPManager.verifyOTP(
        identifier,
        verificationType,
        otp
      );
      if (!verificationResult.valid) {
        return res.status(400).json({
          success: false,
          message: verificationResult.message,
        });
      }

      // Mark user as verified
      if (verificationType === "email") {
        await User.markEmailAsVerified(user.id);
      } else {
        await User.markPhoneAsVerified(user.id);
      }

      // Send welcome notification
      try {
        if (verificationType === "email") {
          await NotificationService.sendWelcomeEmail(
            email,
            user.firstName || "User"
          );
        }
        // Could add welcome SMS here if needed
      } catch (notificationError) {
        logger.error("Failed to send welcome notification:", notificationError);
        // Don't fail verification if welcome message fails
      }

      logger.info(`User verified successfully: ${user.id}`);

      return res.status(200).json({
        success: true,
        message: "Account verified successfully",
        data: {
          userId: user.id,
          verified: true,
        },
      });
    } catch (error) {
      logger.error("OTP verification error:", error);
      return res.status(500).json({
        success: false,
        message: "Verification failed. Please try again.",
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
      const verificationType = email ? "email" : "sms";
      const identifier = email || phone;
      logger.info(`OTP resend attempt: ${identifier}`);

      // Find user
      const user = email
        ? await User.findByEmail(email)
        : await User.findByPhone(phone);
      if (!user) {
        return res.status(404).json({
          success: false,
          message: "User not found",
        });
      }

      // Check if already verified
      if (verificationType === "email" && user.isEmailVerified) {
        return res.status(400).json({
          success: false,
          message: "Email already verified",
        });
      }
      if (verificationType === "sms" && user.isPhoneVerified) {
        return res.status(400).json({
          success: false,
          message: "Phone already verified",
        });
      }

      // Check rate limiting
      const canResend = await OTPManager.canResendOTP(
        identifier,
        verificationType
      );
      if (!canResend.allowed) {
        return res.status(429).json({
          success: false,
          message: canResend.message,
          retryAfter: canResend.waitSeconds,
        });
      }

      // Generate new OTP
      const otp = await OTPManager.storeOTP(identifier, verificationType);

      // Update rate limiting counters
      await OTPManager.updateResendCounters(identifier, verificationType);

      // Send OTP
      try {
        if (verificationType === "email") {
          await NotificationService.sendEmailOTP(email, otp);
        } else {
          await NotificationService.sendSMSOTP(phone, otp, user.countryCode);
        }
      } catch (notificationError) {
        logger.error("Failed to resend OTP:", notificationError);
        return res.status(500).json({
          success: false,
          message: "Failed to send verification code. Please try again.",
        });
      }

      logger.info(`OTP resent successfully: ${identifier}`);
      return res.status(200).json({
        success: true,
        message: `Verification code resent to your ${
          verificationType === "email" ? "email" : "phone"
        }`,
        data: {
          expiresIn: "10 minutes",
        },
      });
    } catch (error) {
      logger.error("OTP resend error:", error);
      return res.status(500).json({
        success: false,
        message: "Failed to resend code. Please try again.",
      });
    }
  }

  // ============================================
  // PHASE 3: LOGIN & AUTHENTICATION
  // ============================================

  /**
   * Login user with email/phone and password
   * POST /auth/login
   * Enhanced with account lockout protection
   */
  static async login(req, res) {
    try {
      // Update to handle both 'identifier' and 'email'
      const { identifier, email, password } = req.body;
      const loginIdentifier = identifier || email; // Support both
      
      // Extract device information and IP
      const deviceInfo = extractDeviceInfo(req);
      const ipAddress = req.ip || req.connection?.remoteAddress;
      const userAgent = req.get('user-agent');

      // Log login attempt
      logger.info('Login attempt', {
        identifier: loginIdentifier.includes('@') ? loginIdentifier : loginIdentifier.substring(0, 4) + '****',
        ipAddress
      });

      // Find user by identifier
      const user = await User.findByEmailOrPhone(loginIdentifier);
      if (!user) {
        logger.warn('Login attempt with non-existent identifier', {
          identifier: loginIdentifier.includes('@') ? loginIdentifier : loginIdentifier.substring(0, 4) + '****',
          ipAddress
        });
        
        // Return generic error to prevent user enumeration
        return res.status(401).json({
          success: false,
          message: "Invalid email/phone or password",
        });
      }

      // Check if account is locked
      const lockStatus = await User.getLockoutStatus(user.id);
      if (lockStatus && new Date(lockStatus.locked_until) > new Date()) {
        const minutesRemaining = Math.ceil(
          (new Date(lockStatus.locked_until) - new Date()) / 1000 / 60
        );
        
        logger.warn('Login attempt on locked account', {
          userId: user.id,
          ipAddress,
          lockedUntil: lockStatus.locked_until,
          reason: lockStatus.lockout_reason
        });
        
        return res.status(423).json({ // 423 Locked
          success: false,
          message: `Account is temporarily locked due to ${lockStatus.lockout_reason}. Please try again in ${minutesRemaining} minutes.`,
          locked: true,
          lockedUntil: lockStatus.locked_until,
          minutesRemaining
        });
      }

      // Check if user is verified
      const isVerified = user.email ? user.isEmailVerified : user.isPhoneVerified;
      if (!isVerified) {
        return res.status(403).json({
          success: false,
          message: "Please verify your account before logging in",
          code: "ACCOUNT_NOT_VERIFIED",
        });
      }

      // Verify password
      const isValidPassword = await User.verifyPassword(user.id, password);

      if (!isValidPassword) {
        // Record failed login attempt
        await User.recordFailedLogin(user.id);
        
        // Log security event
        await User.logSecurityEvent({
          userId: user.id,
          eventType: 'login_failed',
          severity: 'medium',
          ipAddress,
          userAgent,
          details: { reason: 'invalid_password' }
        });

        // Check if account should be locked after this attempt
        const shouldLock = await User.shouldLockAccount(user.id);
        if (shouldLock) {
          await User.lockAccount(user.id, 30, 'too_many_attempts');
          
          logger.warn('Account locked due to too many failed attempts', {
            userId: user.id,
            ipAddress
          });
          
          return res.status(423).json({
            success: false,
            message: "Account locked due to too many failed login attempts. Please try again in 30 minutes.",
            locked: true,
            lockoutMinutes: 30
          });
        }

        // Get current failed attempts for response
        const userWithAttempts = await User.findById(user.id);
        
        logger.warn('Failed login attempt', {
          userId: user.id,
          attempts: userWithAttempts.failedLoginAttempts,
          remainingAttempts: Math.max(0, 5 - userWithAttempts.failedLoginAttempts),
          ipAddress
        });
        
        return res.status(401).json({
          success: false,
          message: "Invalid email/phone or password",
          attemptsRemaining: Math.max(0, 5 - userWithAttempts.failedLoginAttempts)
        });
      }

      // Successful login - reset failed attempts and update last login
      await User.resetFailedLoginAttempts(user.id);

      // Log security event for successful login
      await User.logSecurityEvent({
        userId: user.id,
        eventType: 'login_success',
        severity: 'low',
        ipAddress,
        userAgent,
        details: { deviceInfo }
      });

      // Proceed with normal login flow using auth service
      const result = await authService.login(loginIdentifier, password, deviceInfo);

      // Set refresh token in httpOnly cookie
      res.cookie("refreshToken", result.tokens.refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000,
        path: "/",
      });

      logger.info('User logged in successfully', {
        userId: user.id,
        email: user.email,
        ipAddress
      });

      // Return user data and access token
      return res.status(200).json({
        success: true,
        message: "Login successful",
        data: {
          user: result.user,
          accessToken: result.tokens.accessToken,
          tokenType: result.tokens.tokenType,
          expiresIn: result.tokens.expiresIn,
          session: result.session,
        },
      });
    } catch (error) {
      logger.error("Login error:", {
        error: error.message,
        identifier: req.body.identifier || req.body.email,
        ipAddress: req.ip
      });

      // Handle specific error cases
      if (
        error.message === "INVALID_CREDENTIALS" ||
        error.message === "Invalid credentials"
      ) {
        return res.status(401).json({
          success: false,
          message: "Invalid email/phone or password",
        });
      }

      if (
        error.message === "USER_NOT_VERIFIED" ||
        error.message === "Please verify your account first"
      ) {
        return res.status(403).json({
          success: false,
          message: "Please verify your account before logging in",
          code: "ACCOUNT_NOT_VERIFIED",
        });
      }

      // Generic server error
      return res.status(500).json({
        success: false,
        message: "Login failed. Please try again.",
      });
    }
  }

  /**
   * Refresh access token using refresh token from cookie
   * POST /auth/refresh
   */
  static async refreshToken(req, res) {
    try {
      // 1. Extract refresh token from httpOnly cookie
      const refreshToken = req.cookies?.refreshToken;

      if (!refreshToken) {
        return res.status(401).json({
          success: false,
          error: {
            code: "REFRESH_TOKEN_REQUIRED",
            message: "Refresh token is required",
          },
        });
      }

      // 2. Call auth service to rotate tokens
      const result = await authService.refreshToken(refreshToken);

      // 3. Log success BEFORE sending response
      logger.info("Token refreshed successfully", {
        userId: result.user.id,
        ip: req.ip,
      });

      // 4. Set new refresh token as httpOnly cookie
      res.cookie("refreshToken", result.refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000,
        path: "/",
      });

      // 5. Return new access token (NOT the refresh token)
      return res.status(200).json({
        success: true,
        data: {
          accessToken: result.accessToken,
          tokenType: "Bearer",
          expiresIn: 900,
          user: result.user,
        },
      });
    } catch (error) {
      // Handle specific error cases
      if (
        error.message === "INVALID_REFRESH_TOKEN" ||
        error.message === "Refresh token expired"
      ) {
        return res.status(401).json({
          success: false,
          error: {
            code: "INVALID_REFRESH_TOKEN",
            message: "Invalid or expired refresh token. Please log in again.",
          },
        });
      }

      if (error.message === "TOKEN_REUSE_DETECTED") {
        return res.status(401).json({
          success: false,
          error: {
            code: "TOKEN_REUSE_DETECTED",
            message:
              "Security alert: Token reuse detected. Session has been terminated. Please log in again.",
          },
        });
      }

      if (
        error.message === "SESSION_NOT_FOUND" ||
        error.message === "SESSION_INACTIVE" ||
        error.message === "SESSION_EXPIRED"
      ) {
        return res.status(401).json({
          success: false,
          error: {
            code: "SESSION_INVALID",
            message: "Session is no longer valid. Please log in again.",
          },
        });
      }

      // Generic error
      logger.error("Token refresh failed", {
        error: error.message,
        ip: req.ip,
      });

      return res.status(500).json({
        success: false,
        message: "Token refresh failed. Please try again.",
      });
    }
  }

  /**
   * Logout user (revoke tokens)
   * POST /auth/logout
   */
  static async logout(req, res) {
    try {
      const refreshToken = req.cookies?.refreshToken;
      const { userId } = req.user;

      if (refreshToken) {
        await authService.logout(userId, refreshToken);
      }

      // Clear the refresh token cookie
      res.clearCookie("refreshToken", {
        path: "/",
      });

      return res.status(200).json({
        success: true,
        message: "Logged out successfully",
      });
    } catch (error) {
      logger.error("Logout error:", error);
      return res.status(500).json({
        success: false,
        message: "Logout failed. Please try again.",
      });
    }
  }

  /**
   * Get current user sessions
   * GET /auth/sessions
   */
  static async getSessions(req, res) {
    try {
      const { userId } = req.user;
      const sessions = await authService.getUserSessions(userId);

      return res.status(200).json({
        success: true,
        data: {
          sessions,
        },
      });
    } catch (error) {
      logger.error("Get sessions error:", error);
      return res.status(500).json({
        success: false,
        message: "Failed to retrieve sessions",
      });
    }
  }

  /**
   * Revoke specific session
   * DELETE /auth/sessions/:sessionId
   */
  static async revokeSession(req, res) {
    try {
      const { userId } = req.user;
      const { sessionId } = req.params;

      await authService.revokeSession(userId, sessionId);

      return res.status(200).json({
        success: true,
        message: "Session revoked successfully",
      });
    } catch (error) {
      logger.error("Revoke session error:", error);

      if (error.message === "SESSION_NOT_FOUND") {
        return res.status(404).json({
          success: false,
          message: "Session not found",
        });
      }

      return res.status(500).json({
        success: false,
        message: "Failed to revoke session",
      });
    }
  }

  // ============================================
  // PHASE 5: PASSWORD MANAGEMENT
  // ============================================

  /**
   * Initiate password reset flow
   * POST /auth/forgot-password
   * Security: Always returns success to prevent user enumeration
   */
  static async forgotPassword(req, res) {
    const { identifier } = req.body; // email or phone
    const ipAddress = req.ip || req.connection?.remoteAddress;
    const userAgent = req.get('user-agent') || 'Unknown';

    try {
      if (!identifier || typeof identifier !== 'string') {
        return res.status(400).json({
          success: false,
          message: 'Email or phone number is required',
        });
      }

      const cleanIdentifier = identifier.trim().toLowerCase();

      // Find user by email or phone
      const user = await User.findByEmailOrPhone(cleanIdentifier);

      // Always log the event, even if user doesn't exist
      await User.logSecurityEvent({
        userId: user ? user.id : null,
        eventType: 'password_reset_requested',
        severity: 'low',
        ipAddress,
        userAgent,
        details: { identifier: cleanIdentifier },
      });

      // SECURITY: Always return success (don't reveal existence)
      if (!user) {
        logger.warn('Password reset for non-existent user', { identifier: cleanIdentifier, ip: ipAddress });
        return res.json({
          success: true,
          message: 'If that account exists, we sent a password reset link. Check your email/phone.',
        });
      }

      // Only allow verified users
      if (!user.isEmailVerified && !user.isPhoneVerified) {
        logger.warn('Password reset attempted for unverified account', { userId: user.id });
        return res.json({
          success: true,
          message: 'If that account exists, we sent a password reset link. Check your email/phone.',
        });
      }

      // Prevent rapid consecutive resets
      const recentReset = await User.hasRecentPasswordReset(user.id, 5);
      if (recentReset) {
        logger.info('Password reset request rate limited', { userId: user.id, ipAddress });
        return res.json({
          success: true,
          message: 'If that account exists, we sent a password reset link. Check your email/phone.',
        });
      }

      // Generate secure token
      const resetToken = crypto.randomBytes(32).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(resetToken).digest('hex');

      await User.storePasswordResetToken(user.id, tokenHash, ipAddress, userAgent);

      // Send via email or SMS
      try {
        if (user.email) {
          await NotificationService.sendPasswordResetEmail(
            user.email, 
            user.firstName || 'User',
            resetToken, 
            ipAddress
          );
        } else if (user.phone) {
          await NotificationService.sendPasswordResetSMS(
            user.phone, 
            resetToken, 
            user.countryCode
          );
        }
      } catch (err) {
        logger.error('Password reset notification failed', {
          userId: user.id,
          error: err.message
        });
      }

      logger.info('Password reset token generated', { userId: user.id });
      return res.json({
        success: true,
        message: 'If that account exists, we sent a password reset link. Check your email/phone.',
      });
    } catch (error) {
      logger.error('Forgot password error:', error);
      return res.status(500).json({
        success: false,
        message: 'Failed to initiate password reset. Please try again.',
      });
    }
  }

  /**
   * Reset password using valid token
   * POST /auth/reset-password
   * Complete password reset with token
   * Security: Token must be valid, not expired, not used
   * Invalidates all existing sessions after password change
   */
  static async resetPassword(req, res) {
    const { token, newPassword } = req.body;
    const ipAddress = req.ip || req.connection?.remoteAddress;
    const userAgent = req.get('user-agent') || 'Unknown';

    try {
      // Input validation
      if (!token || typeof token !== 'string') {
        return res.status(400).json({
          success: false,
          message: 'Reset token is required'
        });
      }

      if (!newPassword || typeof newPassword !== 'string') {
        return res.status(400).json({
          success: false,
          message: 'New password is required'
        });
      }

      // Use your existing password validator
      const passwordAnalysis = passwordValidator.analyzePasswordStrength(newPassword);
      if (!passwordAnalysis.isStrong) {
        return res.status(400).json({
          success: false,
          message: 'Password is too weak',
          data: {
            issues: passwordAnalysis.issues,
            suggestions: passwordAnalysis.suggestions,
            score: passwordAnalysis.score,
          }
        });
      }

      // Hash the token to match database storage
      const tokenHash = crypto
        .createHash('sha256')
        .update(token.trim())
        .digest('hex');

      // Find valid reset token
      const resetRecord = await User.findResetToken(tokenHash);
      
      // SECURITY: Generic error message to prevent token enumeration
      if (!resetRecord || resetRecord.isUsed || resetRecord.expiresAt < new Date()) {
        logger.warn('Password reset attempted with invalid token', {
          tokenHash: tokenHash.substring(0, 8) + '...',
          ip: ipAddress
        });

        await User.logSecurityEvent({
          userId: null,
          eventType: 'password_reset_failed',
          severity: 'medium',
          ipAddress,
          userAgent,
          details: { reason: 'invalid_token' }
        });

        return res.status(400).json({
          success: false,
          message: 'Invalid or expired reset token'
        });
      }

      // Check if new password is same as current password (prevent reuse)
      const isSamePassword = await User.verifyPassword(resetRecord.userId, newPassword);
      if (isSamePassword) {
        logger.info('User attempted to reuse current password', {
          userId: resetRecord.userId
        });

        return res.status(400).json({
          success: false,
          message: 'New password cannot be the same as your current password'
        });
      }

      // Update password and mark token as used
      await User.updatePassword(resetRecord.userId, newPassword);
      await User.markResetTokenAsUsed(resetRecord.id);

      // Invalidate all existing sessions for security
      await authService.revokeAllUserSessions(resetRecord.userId);

      // Log security event
      await User.logSecurityEvent({
        userId: resetRecord.userId,
        eventType: 'password_reset_success',
        severity: 'medium',
        ipAddress,
        userAgent,
        details: { sessionsInvalidated: true }
      });

      logger.info('Password reset successful', {
        userId: resetRecord.userId,
        sessionsInvalidated: true
      });

      // Send confirmation notification
      try {
        const user = await User.findById(resetRecord.userId);
        if (user && user.email) {
          await NotificationService.sendPasswordChangedEmail(
            user.email,
            user.firstName || 'User',
            ipAddress
          );
        }
      } catch (notificationError) {
        logger.error('Failed to send password changed notification', {
          userId: resetRecord.userId,
          error: notificationError.message
        });
      }

      // Success response
      return res.status(200).json({
        success: true,
        message: 'Password reset successful. Please login with your new password.',
        data: {
          sessionsInvalidated: true,
          loginRequired: true
        }
      });

    } catch (error) {
      logger.error('Reset password error:', {
        error: error.message,
        stack: error.stack,
        ip: ipAddress
      });

      // Generic error response (don't leak details)
      return res.status(500).json({
        success: false,
        message: 'An error occurred while resetting your password. Please try again.'
      });
    }
  }

  /**
   * Change password for authenticated users
   * PUT /auth/change-password
   * Requires current password verification
   * Options: Can invalidate all sessions or keep current one
   */
  static async changePassword(req, res) {
    const { currentPassword, newPassword, logoutAllDevices = true } = req.body;
    const userId = req.user.userId || req.user.id; // Support both formats
    const currentSessionId = req.sessionId || req.user.sessionId;
    const ipAddress = req.ip || req.connection?.remoteAddress;
    const userAgent = req.get('user-agent') || 'Unknown';

    try {
      // Input validation
      if (!currentPassword || typeof currentPassword !== 'string') {
        return res.status(400).json({
          success: false,
          message: 'Current password is required'
        });
      }

      if (!newPassword || typeof newPassword !== 'string') {
        return res.status(400).json({
          success: false,
          message: 'New password is required'
        });
      }

      // Check if new password is same as current
      if (currentPassword === newPassword) {
        return res.status(400).json({
          success: false,
          message: 'New password must be different from current password'
        });
      }

      // Validate password strength
      const passwordAnalysis = passwordValidator.analyzePasswordStrength(newPassword);
      if (!passwordAnalysis.isStrong) {
        return res.status(400).json({
          success: false,
          message: 'Password is too weak',
          data: {
            issues: passwordAnalysis.issues,
            suggestions: passwordAnalysis.suggestions,
            score: passwordAnalysis.score
          }
        });
      }

      // Get user data
      const user = await User.findById(userId);

      if (!user) {
        logger.error('User not found during password change', { userId });
        return res.status(404).json({
          success: false,
          message: 'User not found'
        });
      }

      // Check if account is active
      if (!user.isActive) {
        return res.status(403).json({
          success: false,
          message: 'Account is not active'
        });
      }

      // Verify current password
      const isCurrentPasswordValid = await User.verifyPassword(userId, currentPassword);

      if (!isCurrentPasswordValid) {
        logger.warn('Invalid current password during password change', {
          userId,
          ip: ipAddress
        });

        await User.logSecurityEvent({
          userId,
          eventType: 'password_change_failed',
          severity: 'medium',
          ipAddress,
          userAgent,
          details: { reason: 'invalid_current_password' }
        });

        return res.status(401).json({
          success: false,
          message: 'Current password is incorrect'
        });
      }

      // Check if new password is same as current (hash comparison)
      const isSamePassword = await User.verifyPassword(userId, newPassword);
      if (isSamePassword) {
        return res.status(400).json({
          success: false,
          message: 'New password cannot be the same as your current password'
        });
      }

      // Update password
      await User.updatePassword(userId, newPassword);

      // Handle session invalidation
      let sessionsInvalidated = 0;

      if (logoutAllDevices) {
        // Invalidate ALL sessions
        sessionsInvalidated = await authService.revokeAllUserSessions(userId);
        
        logger.info('All sessions invalidated during password change', {
          userId,
          sessionsInvalidated
        });
      } else if (currentSessionId) {
        // Invalidate all sessions EXCEPT current one
        sessionsInvalidated = await authService.revokeAllUserSessionsExcept(userId, currentSessionId);
        
        logger.info('Other sessions invalidated, current session kept', {
          userId,
          currentSessionId,
          sessionsInvalidated
        });
      }

      // Log security event
      await User.logSecurityEvent({
        userId,
        eventType: 'password_changed',
        severity: 'medium',
        ipAddress,
        userAgent,
        details: {
          logout_all_devices: logoutAllDevices,
          sessions_invalidated: sessionsInvalidated
        }
      });

      logger.info('Password changed successfully', {
        userId,
        logoutAllDevices,
        sessionsInvalidated
      });

      // Send confirmation email (async)
      try {
        if (user.email) {
          await NotificationService.sendPasswordChangedEmail(
            user.email,
            user.firstName || 'User',
            ipAddress
          );
        }
      } catch (emailError) {
        logger.error('Failed to send password changed email', {
          userId,
          error: emailError.message
        });
      }

      // Success response
      return res.json({
        success: true,
        message: 'Password changed successfully',
        data: {
          sessionsInvalidated,
          logoutAllDevices,
          currentSessionActive: !logoutAllDevices
        }
      });

    } catch (error) {
      logger.error('Password change error', {
        userId,
        error: error.message,
        stack: error.stack
      });

      return res.status(500).json({
        success: false,
        message: 'An error occurred while changing your password'
      });
    }
  }
}

module.exports = AuthController;







