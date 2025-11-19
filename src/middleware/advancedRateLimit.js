const rateLimit = require('express-rate-limit');
// rate-limit-redis v4 may export a default when used with ESM builds,
// support both CommonJS and default export shapes.
const RawRedisStore = require('rate-limit-redis');
const RedisStore = RawRedisStore && RawRedisStore.default ? RawRedisStore.default : RawRedisStore;
const redisClient = require('../config/redis');
const logger = require('../config/logger');
const { ipKeyGenerator } = require('express-rate-limit');

/**
 * Advanced Rate Limiting with Redis backing
 * Provides distributed rate limiting across multiple server instances
 */

// IP Whitelist (trusted IPs - e.g., internal monitoring, trusted partners)
const IP_WHITELIST = new Set(
  (process.env.IP_WHITELIST || '').split(',').map(s => s.trim()).filter(Boolean)
);

// IP Blacklist (blocked IPs - loaded from Redis/database)
let ipBlacklist = new Set();

// Load blacklist from Redis on startup
const loadBlacklist = async () => {
  try {
    // ioredis uses lowercase command names
    const blocked = await redisClient.smembers('security:ip_blacklist');
    ipBlacklist = new Set(blocked || []);
    logger.info(`Loaded ${blocked ? blocked.length : 0} IPs from blacklist`);
  } catch (error) {
    logger.error('Failed to load IP blacklist:', error);
  }
};

// Initialize blacklist
loadBlacklist();

// Helper: Check if IP is blocked
const isBlocked = (ip) => {
  return ipBlacklist.has(ip);
};

// Helper: Add IP to blacklist
const blockIP = async (ip, reason, duration = 3600) => {
  try {
    await redisClient.sadd('security:ip_blacklist', ip);
    // ioredis has setex
    await redisClient.setex(
      `security:block_reason:${ip}`,
      duration,
      JSON.stringify({ reason, timestamp: Date.now() })
    );
    ipBlacklist.add(ip);
    logger.warn(`Blocked IP ${ip} - Reason: ${reason}`);
    return true;
  } catch (error) {
    logger.error('Failed to block IP:', error);
    return false;
  }
};

// Helper: Remove IP from blacklist
const unblockIP = async (ip) => {
  try {
    await redisClient.srem('security:ip_blacklist', ip);
    await redisClient.del(`security:block_reason:${ip}`);
    ipBlacklist.delete(ip);
    logger.info(`Unblocked IP ${ip}`);
    return true;
  } catch (error) {
    logger.error('Failed to unblock IP:', error);
    return false;
  }
};

// Skip rate limiting for whitelisted IPs
const skipWhitelisted = (req) => {
  const ip = req.ip || (req.connection && req.connection.remoteAddress);
  return IP_WHITELIST.has(ip);
};

// Block requests from blacklisted IPs
const blockBlacklisted = (req, res, next) => {
  const ip = req.ip || (req.connection && req.connection.remoteAddress);
  
  if (isBlocked(ip)) {
    logger.warn(`Blocked request from blacklisted IP: ${ip}`);
    return res.status(403).json({
      success: false,
      error: 'Access denied. Your IP has been blocked due to suspicious activity.'
    });
  }
  
  next();
};

// Create Redis store for distributed rate limiting
const createRedisStore = (prefix) => {
  return new RedisStore({
    // Provide a sendCommand wrapper expected by rate-limit-redis.
    // Use ioredis `call` which accepts (command, ...args).
    sendCommand: (...args) => redisClient.call(...args),
    prefix: `ratelimit:${prefix}:`,
  });
};

/**
 * Tier 1: Strict limits for authentication endpoints
 * Protects against credential stuffing and brute force
 */
const authRateLimiter = rateLimit({
  store: createRedisStore('auth'),
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 attempts per window
  skipSuccessfulRequests: false,
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipWhitelisted,
  handler: (req, res) => {
    const ip = req.ip || (req.connection && req.connection.remoteAddress);
    logger.warn(`Auth rate limit exceeded for IP: ${ip}`);
    
    res.status(429).json({
      success: false,
      error: 'Too many authentication attempts. Please try again later.',
      retryAfter: 900 // 15 minutes in seconds
    });
  },
  keyGenerator: (req) => {
    // Rate limit by IP + user identifier (email/phone) if provided
    const ip = req.ip || (req.connection && req.connection.remoteAddress);
    const identifier = (req.body && (req.body.email || req.body.phone_number)) || '';
    return `${ipKeyGenerator(ip)}:${identifier}`;
  }
});

/**
 * Tier 2: Moderate limits for registration/OTP endpoints
 * Prevents spam and abuse of notification services
 */
const registrationRateLimiter = rateLimit({
  store: createRedisStore('registration'),
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 3, // 3 registrations per hour per IP
  skipSuccessfulRequests: false,
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipWhitelisted,
  handler: (req, res) => {
    const ip = req.ip || (req.connection && req.connection.remoteAddress);
    logger.warn(`Registration rate limit exceeded for IP: ${ip}`);
    
    res.status(429).json({
      success: false,
      error: 'Too many registration attempts. Please try again in an hour.',
      retryAfter: 3600
    });
  }
});

/**
 * Tier 3: Standard limits for general API endpoints
 * Protects against API abuse and DoS
 */
const apiRateLimiter = rateLimit({
  store: createRedisStore('api'),
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // 100 requests per 15 minutes
  skipSuccessfulRequests: false,
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipWhitelisted,
  handler: (req, res) => {
    logger.warn(`API rate limit exceeded for IP: ${req.ip}`);
    
    res.status(429).json({
      success: false,
      error: 'Too many requests. Please slow down.',
      retryAfter: 900
    });
  }
});

/**
 * Tier 4: Very strict limits for password reset endpoints
 * Prevents password reset abuse and account enumeration
 */
const passwordResetRateLimiter = rateLimit({
  store: createRedisStore('password_reset'),
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 3, // 3 attempts per hour
  skipSuccessfulRequests: false,
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipWhitelisted,
  handler: (req, res) => {
    const ip = req.ip || (req.connection && req.connection.remoteAddress);
    logger.warn(`Password reset rate limit exceeded for IP: ${ip}`);
    
    res.status(429).json({
      success: false,
      error: 'Too many password reset attempts. Please try again later.',
      retryAfter: 3600
    });
  }
});

/**
 * Tier 5: Strict limits for OTP verification
 * Prevents OTP brute forcing
 */
const otpVerificationRateLimiter = rateLimit({
  store: createRedisStore('otp_verify'),
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 attempts per 15 minutes
  skipSuccessfulRequests: true, // Don't count successful verifications
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipWhitelisted,
  handler: (req, res) => {
    const ip = req.ip || (req.connection && req.connection.remoteAddress);
    logger.warn(`OTP verification rate limit exceeded for IP: ${ip}`);
    
    res.status(429).json({
      success: false,
      error: 'Too many OTP verification attempts. Please request a new code.',
      retryAfter: 900
    });
  },
  keyGenerator: (req) => {
    // Rate limit by IP + user identifier
    const ip = req.ip || (req.connection && req.connection.remoteAddress);
    const identifier = (req.body && (req.body.email || req.body.phone_number)) || '';
    return `${ipKeyGenerator(ip)}:${identifier}`;
  }
});

/**
 * Cost-based rate limiter
 * Different endpoints have different "costs" - expensive operations get lower limits
 */
const createCostBasedLimiter = (pointsPerWindow = 100) => {
  const costs = {
    '/auth/register': 10,
    '/auth/login': 5,
    '/auth/send-otp': 8,
    '/auth/verify-otp': 5,
    '/auth/refresh': 2,
    '/auth/logout': 1,
    'default': 1
  };

  return async (req, res, next) => {
    if (skipWhitelisted(req)) {
      return next();
    }

  const ip = req.ip || (req.connection && req.connection.remoteAddress);
  const key = `ratelimit:cost:${ipKeyGenerator(ip)}`;
    const cost = costs[req.path] || costs.default;
    
    try {
      const current = await redisClient.get(key);
      const points = current ? parseInt(current, 10) : 0;
      
      if (points + cost > pointsPerWindow) {
        logger.warn(`Cost-based rate limit exceeded for IP: ${ip} (${points}/${pointsPerWindow})`);
        return res.status(429).json({
          success: false,
          error: 'Rate limit exceeded. Please slow down.',
          retryAfter: 900
        });
      }
      
      // Increment points with 15-minute expiry
      const newPoints = points + cost;
      // ioredis setex expects (key, seconds, value)
      await redisClient.setex(key, 15 * 60, newPoints.toString());
      
      next();
    } catch (error) {
      logger.error('Cost-based rate limit error:', error);
      next(); // Fail open
    }
  };
};

module.exports = {
  authRateLimiter,
  registrationRateLimiter,
  apiRateLimiter,
  passwordResetRateLimiter,
  otpVerificationRateLimiter,
  costBasedLimiter: createCostBasedLimiter(),
  blockBlacklisted,
  blockIP,
  unblockIP,
  isBlocked,
  loadBlacklist
};
