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


// const rateLimit = require('express-rate-limit');
// let RedisStore = require('rate-limit-redis');
// if (RedisStore && RedisStore.default) RedisStore = RedisStore.default;
// const { redisClient } = require('../config/database');

// // General API rate limiter
// const apiLimiter = rateLimit({
//   store: new RedisStore({
//     // For ioredis, use the client property
//     client: redisClient,
//     prefix: 'rl:api:',
//     // Optional: Custom function for ioredis
//     sendCommand: (...args) => redisClient.call(...args),
//   }),
//   windowMs: 15 * 60 * 1000, // 15 minutes
//   max: 100, // 100 requests per window
//   message: {
//     success: false,
//     error: {
//       message: 'Too many requests, please try again later.',
//     },
//   },
//   standardHeaders: true,
//   legacyHeaders: false,
// });

// // Strict limiter for auth endpoints
// const authLimiter = rateLimit({
//   store: new RedisStore({
//     client: redisClient,
//     prefix: 'rl:auth:',
//     sendCommand: (...args) => redisClient.call(...args),
//   }),
//   windowMs: 15 * 60 * 1000,
//   max: 5, // Only 5 auth attempts per 15 minutes
//   skipSuccessfulRequests: true,
//   message: {
//     success: false,
//     error: {
//       message: 'Too many authentication attempts, please try again later.',
//     },
//   },
// });

// module.exports = {
//   apiLimiter,
//   authLimiter,
// };









// const rateLimit = require('express-rate-limit');
// // rate-limit-redis may export a default on some installs (ESM interop).
// // Handle both CommonJS and ESM-style default exports.
// let RedisStore = require('rate-limit-redis');
// if (RedisStore && RedisStore.default) RedisStore = RedisStore.default;
// const { redisClient } = require('../config/database');

// // General API rate limiter
// const apiLimiter = rateLimit({
//   store: new RedisStore({
//     // rate-limit-redis supports both `client` (ioredis) and `sendCommand` (node-redis v4).
//     // We pass the ioredis client instance (redisClient) which works with ioredis.
//     client: redisClient,
//     prefix: 'rl:api:',
//   }),
//   windowMs: 15 * 60 * 1000, // 15 minutes
//   max: 100, // 100 requests per window
//   message: {
//     success: false,
//     error: {
//       message: 'Too many requests, please try again later.',
//     },
//   },
//   standardHeaders: true,
//   legacyHeaders: false,
// });

// // Strict limiter for auth endpoints
// const authLimiter = rateLimit({
//   store: new RedisStore({
//     client: redisClient,
//     prefix: 'rl:auth:',
//   }),
//   windowMs: 15 * 60 * 1000,
//   max: 5, // Only 5 auth attempts per 15 minutes
//   skipSuccessfulRequests: true,
//   message: {
//     success: false,
//     error: {
//       message: 'Too many authentication attempts, please try again later.',
//     },
//   },
// });

// module.exports = {
//   apiLimiter,
//   authLimiter,
// };
