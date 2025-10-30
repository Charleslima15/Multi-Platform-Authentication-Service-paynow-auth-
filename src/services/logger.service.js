// src/services/logger.service.js
// Compatibility shim so services can require './logger.service'
// Re-use the central logger at src/config/logger.js
const logger = require('../config/logger');

// Optionally add small helpers or keep the original interface
module.exports = logger;
