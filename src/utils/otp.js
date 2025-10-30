// src/utils/otp.js
// OTP generation and management utilities
const crypto = require('crypto');
const redis = require('../config/redis');
const logger = require('../config/logger');

const OTP_LENGTH = 6;
const OTP_EXPIRY_MINUTES = 10; // OTP valid for 10 minutes
const MAX_OTP_ATTEMPTS = 3; // Maximum verification attempts
const RESEND_COOLDOWN_SECONDS = 60; // Wait 60 seconds between resends
const MAX_RESENDS_PER_HOUR = 3; // Maximum resends per hour per user

class OTPManager {
  /**
   * Generate a cryptographically secure 6-digit OTP
   * @returns {string} 6-digit OTP code
   */
  static generateOTP() {
    // Use crypto.randomInt for cryptographically secure random numbers
    // Generates number between 100000 and 999999 (inclusive)
    const otp = crypto.randomInt(100000, 1000000).toString();
    return otp;
  }

  /**
   * Store OTP in Redis with expiry
   * @param {string} identifier - Email or phone number
   * @param {string} type - 'email' or 'sms'
   * @returns {Promise<string>} Generated OTP code
   */
  static async storeOTP(identifier, type) {
    const otp = this.generateOTP();
    const key = `otp:${type}:${identifier}`;
    const attemptsKey = `otp:attempts:${type}:${identifier}`;
    
    // Store OTP with expiry
    await redis.setex(key, OTP_EXPIRY_MINUTES * 60, otp);
    
    // Initialize attempts counter
    await redis.setex(attemptsKey, OTP_EXPIRY_MINUTES * 60, '0');
    
    logger.info(`OTP generated for ${type}: ${identifier}`);
    
    return otp;
  }

  /**
   * Verify OTP code
   * @param {string} identifier - Email or phone number
   * @param {string} type - 'email' or 'sms'
   * @param {string} providedOTP - OTP code provided by user
   * @returns {Promise<Object>} Verification result { valid, message }
   */
  static async verifyOTP(identifier, type, providedOTP) {
    const key = `otp:${type}:${identifier}`;
    const attemptsKey = `otp:attempts:${type}:${identifier}`;
    
    // Get stored OTP
    const storedOTP = await redis.get(key);
    
    if (!storedOTP) {
      return {
        valid: false,
        message: 'OTP expired or not found. Please request a new one.'
      };
    }
    
    // Get current attempts
    const attempts = parseInt(await redis.get(attemptsKey) || '0');
    
    // Check if max attempts exceeded
    if (attempts >= MAX_OTP_ATTEMPTS) {
      // Delete OTP to prevent further attempts
      await redis.del(key);
      await redis.del(attemptsKey);
      
      logger.warn(`Max OTP attempts exceeded for ${type}: ${identifier}`);
      
      return {
        valid: false,
        message: 'Maximum verification attempts exceeded. Please request a new OTP.'
      };
    }
    
    // Verify OTP
    if (storedOTP === providedOTP) {
      // OTP is valid - delete from Redis
      await redis.del(key);
      await redis.del(attemptsKey);
      
      logger.info(`OTP verified successfully for ${type}: ${identifier}`);
      
      return {
        valid: true,
        message: 'OTP verified successfully'
      };
    } else {
      // Increment attempts
      await redis.incr(attemptsKey);
      
      const remainingAttempts = MAX_OTP_ATTEMPTS - attempts - 1;
      
      logger.warn(`Invalid OTP attempt for ${type}: ${identifier}. Remaining: ${remainingAttempts}`);
      
      return {
        valid: false,
        message: `Invalid OTP. ${remainingAttempts} attempt(s) remaining.`
      };
    }
  }

  /**
   * Check if user can request a new OTP (rate limiting)
   * @param {string} identifier - Email or phone number
   * @param {string} type - 'email' or 'sms'
   * @returns {Promise<Object>} { allowed, message, waitSeconds }
   */
  static async canResendOTP(identifier, type) {
    const cooldownKey = `otp:cooldown:${type}:${identifier}`;
    const hourlyCountKey = `otp:hourly:${type}:${identifier}`;
    
    // Check cooldown (60 seconds between resends)
    const cooldownTTL = await redis.ttl(cooldownKey);
    if (cooldownTTL > 0) {
      return {
        allowed: false,
        message: `Please wait ${cooldownTTL} seconds before requesting a new OTP`,
        waitSeconds: cooldownTTL
      };
    }
    
    // Check hourly limit (3 resends per hour)
    const hourlyCount = parseInt(await redis.get(hourlyCountKey) || '0');
    if (hourlyCount >= MAX_RESENDS_PER_HOUR) {
      const hourlyTTL = await redis.ttl(hourlyCountKey);
      return {
        allowed: false,
        message: `Maximum OTP requests reached. Please try again in ${Math.ceil(hourlyTTL / 60)} minutes`,
        waitSeconds: hourlyTTL
      };
    }
    
    return {
      allowed: true,
      message: 'Can send OTP'
    };
  }

  /**
   * Update rate limiting counters after sending OTP
   * @param {string} identifier - Email or phone number
   * @param {string} type - 'email' or 'sms'
   * @returns {Promise<void>}
   */
  static async updateResendCounters(identifier, type) {
    const cooldownKey = `otp:cooldown:${type}:${identifier}`;
    const hourlyCountKey = `otp:hourly:${type}:${identifier}`;
    
    // Set cooldown (60 seconds)
    await redis.setex(cooldownKey, RESEND_COOLDOWN_SECONDS, '1');
    
    // Increment hourly counter
    const currentCount = await redis.get(hourlyCountKey);
    if (currentCount) {
      await redis.incr(hourlyCountKey);
    } else {
      // First request in this hour - set with 1 hour expiry
      await redis.setex(hourlyCountKey, 3600, '1');
    }
    
    logger.info(`Rate limit counters updated for ${type}: ${identifier}`);
  }

  /**
   * Delete OTP (useful for testing or manual invalidation)
   * @param {string} identifier - Email or phone number
   * @param {string} type - 'email' or 'sms'
   * @returns {Promise<void>}
   */
  static async deleteOTP(identifier, type) {
    const key = `otp:${type}:${identifier}`;
    const attemptsKey = `otp:attempts:${type}:${identifier}`;
    
    await redis.del(key);
    await redis.del(attemptsKey);
    
    logger.info(`OTP deleted for ${type}: ${identifier}`);
  }

  /**
   * Get OTP expiry time (for testing/debugging)
   * @param {string} identifier - Email or phone number
   * @param {string} type - 'email' or 'sms'
   * @returns {Promise<number>} TTL in seconds, -1 if not found
   */
  static async getOTPExpiry(identifier, type) {
    const key = `otp:${type}:${identifier}`;
    return await redis.ttl(key);
  }
}

module.exports = OTPManager;