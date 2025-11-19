const rateLimit = require('express-rate-limit');
let RedisStore = require('rate-limit-redis');
if (RedisStore && RedisStore.default) RedisStore = RedisStore.default;
const { redisClient } = require('../config/database');

/**
 * Rate Limiter Configuration
 * Using existing Phase 2 rate limiters for Phase 3
 * 
 * Note: authLimiter is now used for:
 * - Registration
 * - OTP verification
 * - OTP resend
 * - Login (NEW in Phase 3)
 */

// General API rate limiter
const apiLimiter = rateLimit({
  store: new RedisStore({
    client: redisClient,
    prefix: 'rl:api:',
    sendCommand: (...args) => redisClient.call(...args),
  }),
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // 100 requests per window
  message: {
    success: false,
    error: {
      message: 'Too many requests, please try again later.',
    },
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// Strict limiter for auth endpoints
// Used for: register, verify-otp, resend-otp, login
const authLimiter = rateLimit({
  store: new RedisStore({
    client: redisClient,
    prefix: 'rl:auth:',
    sendCommand: (...args) => redisClient.call(...args),
  }),
  windowMs: 15 * 60 * 1000,
  max: 5, // Only 5 auth attempts per 15 minutes
  skipSuccessfulRequests: true, // Only count failed attempts
  message: {
    success: false,
    error: {
      message: 'Too many authentication attempts, please try again later.',
    },
  },
});

module.exports = {
  apiLimiter,
  authLimiter,
};

