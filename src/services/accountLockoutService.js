// src/services/accountLockoutService.js
const User = require('../models/User');
const redisClient = require('../config/redis');
const logger = require('../config/logger');
const emailService = require('./emailService');

/**
 * Account Lockout Service
 * Delegates database operations to User model, handles business logic & auditing
 */

// Configuration from environment variables
const MAX_LOGIN_ATTEMPTS = parseInt(process.env.MAX_LOGIN_ATTEMPTS || '5', 10);
const LOCKOUT_DURATION_MINUTES = parseInt(process.env.ACCOUNT_LOCKOUT_DURATION || '30', 10);
const SUSPICIOUS_ACTIVITY_THRESHOLD = parseInt(process.env.SUSPICIOUS_ACTIVITY_THRESHOLD || '10', 10);

/**
 * Log a security event (delegates to User model)
 */
async function logSecurityEvent(userId, eventType, severity, ipAddress, userAgent, details = {}) {
  try {
    await User.logSecurityEvent({
      userId,
      eventType,
      severity,
      ipAddress,
      userAgent,
      details: JSON.stringify(details)
    });
    
    // Also cache recent security events in Redis for quick access
    const cacheKey = `security:events:${userId}`;
    const event = {
      eventType,
      severity,
      ipAddress,
      timestamp: new Date().toISOString(),
      details
    };
    
    await redisClient.lpush(cacheKey, JSON.stringify(event));
    await redisClient.ltrim(cacheKey, 0, 99); // Keep last 100 events
    await redisClient.expire(cacheKey, 30 * 24 * 60 * 60); // 30 days
    
    logger.info('Security event logged', {
      userId,
      eventType,
      severity
    });
    
    return event;
  } catch (error) {
    logger.error('Failed to log security event:', error);
    throw error;
  }
}

/**
 * Check if account is currently locked
 */
async function isAccountLocked(userId) {
  try {
    // First check Redis cache for performance
    const cacheKey = `lockout:${userId}`;
    const cached = await redisClient.get(cacheKey);
    
    if (cached) {
      const lockData = JSON.parse(cached);
      if (new Date(lockData.lockedUntil) > new Date()) {
        return {
          locked: true,
          lockedUntil: lockData.lockedUntil,
          reason: lockData.reason
        };
      }
    }
    
    // Check database using User model
    const lockStatus = await User.getLockoutStatus(userId);
    
    if (lockStatus) {
      // Cache the lockout status
      const ttl = Math.floor((new Date(lockStatus.locked_until) - new Date()) / 1000);
      if (ttl > 0) {
        await redisClient.setex(
          cacheKey,
          ttl,
          JSON.stringify({
            lockedUntil: lockStatus.locked_until,
            reason: lockStatus.lockout_reason
          })
        );
      }
      
      return {
        locked: true,
        lockedUntil: lockStatus.locked_until,
        reason: lockStatus.lockout_reason,
        attempts: lockStatus.failed_login_attempts
      };
    }
    
    return { locked: false };
  } catch (error) {
    logger.error('Error checking account lock status:', error);
    throw error;
  }
}

/**
 * Record a failed login attempt
 */
async function recordFailedLogin(userId, ipAddress, userAgent, reason = 'invalid_credentials') {
  try {
    // Increment failed attempts using User model
    const attempts = await User.recordFailedLogin(userId);
    
    // Log security event
    await logSecurityEvent(
      userId,
      'login_failed',
      'medium',
      ipAddress,
      userAgent,
      { reason, attempts }
    );
    
    // Check if we should lock the account
    const shouldLock = await User.shouldLockAccount(userId, MAX_LOGIN_ATTEMPTS);
    
    if (shouldLock) {
      await lockAccount(
        userId,
        'too_many_attempts',
        LOCKOUT_DURATION_MINUTES,
        ipAddress,
        userAgent
      );
      
      return {
        locked: true,
        attempts,
        lockoutMinutes: LOCKOUT_DURATION_MINUTES
      };
    }
    
    return {
      locked: false,
      attempts,
      remainingAttempts: MAX_LOGIN_ATTEMPTS - attempts
    };
  } catch (error) {
    logger.error('Error recording failed login:', error);
    throw error;
  }
}

/**
 * Lock an account
 */
async function lockAccount(userId, reason, durationMinutes, ipAddress, userAgent) {
  try {
    // Lock account using User model
    await User.lockAccount(userId, durationMinutes, reason);
    
    const lockedUntil = new Date(Date.now() + durationMinutes * 60 * 1000);
    
    // Cache lockout in Redis
    const cacheKey = `lockout:${userId}`;
    await redisClient.setex(
      cacheKey,
      durationMinutes * 60,
      JSON.stringify({ lockedUntil, reason })
    );
    
    // Log security event
    await logSecurityEvent(
      userId,
      'account_locked',
      'high',
      ipAddress,
      userAgent,
      { reason, durationMinutes, lockedUntil }
    );
    
    // Get user data for email notification
    const user = await User.findById(userId);
    
    // Send notification email
    if (user && user.email) {
      try {
        await emailService.sendAccountLockedEmail(
          user.email,
          durationMinutes,
          reason
        );
      } catch (emailError) {
        logger.error('Failed to send lockout email:', emailError);
        // Don't fail the lockout if email fails
      }
    }
    
    logger.warn('Account locked', {
      userId,
      reason,
      durationMinutes,
      lockedUntil
    });
    
    return { lockedUntil, reason };
  } catch (error) {
    logger.error('Error locking account:', error);
    throw error;
  }
}

/**
 * Unlock an account (manual or automatic)
 */
async function unlockAccount(userId, unlockedBy = 'system') {
  try {
    // Unlock account using User model
    await User.unlockAccount(userId);
    
    // Remove from Redis cache
    await redisClient.del(`lockout:${userId}`);
    
    // Log security event
    await logSecurityEvent(
      userId,
      'account_unlocked',
      'low',
      null,
      null,
      { unlockedBy }
    );
    
    logger.info('Account unlocked', { userId, unlockedBy });
    
    return true;
  } catch (error) {
    logger.error('Error unlocking account:', error);
    throw error;
  }
}

/**
 * Reset failed login attempts (called on successful login)
 */
async function resetFailedAttempts(userId) {
  try {
    // Reset attempts using User model
    await User.resetFailedLoginAttempts(userId);
    
    logger.info('Reset failed login attempts', { userId });
    
    return true;
  } catch (error) {
    logger.error('Error resetting failed attempts:', error);
    throw error;
  }
}

/**
 * Detect suspicious activity patterns
 */
async function detectSuspiciousActivity(userId, ipAddress) {
  try {
    // Get recent security events
    const events = await User.getSecurityEvents(userId, 100);
    
    // Count failed logins in last hour
    const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
    const recentFailures = events.filter(event => 
      event.event_type === 'login_failed' && 
      new Date(event.created_at) > oneHourAgo
    ).length;
    
    if (recentFailures >= SUSPICIOUS_ACTIVITY_THRESHOLD) {
      await logSecurityEvent(
        userId,
        'suspicious_activity',
        'critical',
        ipAddress,
        null,
        {
          pattern: 'excessive_failed_logins',
          count: recentFailures,
          threshold: SUSPICIOUS_ACTIVITY_THRESHOLD
        }
      );
      
      logger.warn('Suspicious activity detected', {
        userId,
        ipAddress,
        failedAttempts: recentFailures
      });
      
      return true;
    }
    
    return false;
  } catch (error) {
    logger.error('Error detecting suspicious activity:', error);
    return false;
  }
}

/**
 * Get account security status
 */
async function getAccountSecurityStatus(userId) {
  try {
    const [user, events] = await Promise.all([
      User.findById(userId),
      User.getSecurityEvents(userId, 10)
    ]);
    
    if (!user) {
      throw new Error('User not found');
    }
    
    const lockStatus = await isAccountLocked(userId);
    
    return {
      failedAttempts: user.failedLoginAttempts,
      locked: lockStatus.locked,
      lockedUntil: lockStatus.lockedUntil || null,
      lockoutReason: lockStatus.reason || null,
      lastFailedLogin: user.lastFailedLogin,
      recentEvents: events
    };
  } catch (error) {
    logger.error('Error getting account security status:', error);
    throw error;
  }
}

module.exports = {
  logSecurityEvent,
  isAccountLocked,
  recordFailedLogin,
  lockAccount,
  unlockAccount,
  resetFailedAttempts,
  detectSuspiciousActivity,
  getAccountSecurityStatus,
  MAX_LOGIN_ATTEMPTS,
  LOCKOUT_DURATION_MINUTES
};