// src/config/redis.js
// Compatibility shim: re-export the ioredis client from the central database config
// so modules that expect `require('../config/redis')` continue to work.
const { redisClient } = require('./database');

// Export the raw client instance which provides setex, get, del, incr, ttl, etc.
module.exports = redisClient;
