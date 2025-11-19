// src/middleware/sanitization.js
const validator = require('validator');
const logger = require('../config/logger');

/**
 * Input Sanitization Middleware
 * Sanitizes user input to prevent XSS, injection attacks, and other security issues
 */

// Dangerous patterns to detect and log
const DANGEROUS_PATTERNS = {
  xss: /<script|<iframe|javascript:|onerror=|onload=/i,
  sqlInjection: /(\bOR\b|\bAND\b).*(=|LIKE|IN).*(--|;|\/\*|\*\/)/i,
  nosqlInjection: /\$where|\$ne|\$gt|\$lt|\$regex|\$expr/i,
  pathTraversal: /\.\.[\/\\]/,
  commandInjection: /[;&|`$()]/,
  htmlTags: /<[^>]*>/g
};

/**
 * Sanitize a string value
 * @param {string} value - Value to sanitize
 * @param {Object} options - Sanitization options
 * @returns {string} Sanitized value
 */
function sanitizeString(value, options = {}) {
  if (typeof value !== 'string') {
    return value;
  }

  let sanitized = value;

  // Trim whitespace
  if (options.trim !== false) {
    sanitized = sanitized.trim();
  }

  // Escape HTML entities (converts < > & " ' to safe entities)
  if (options.escapeHtml !== false) {
    sanitized = validator.escape(sanitized);
  }

  // Remove null bytes (can cause issues in C-based systems)
  sanitized = sanitized.replace(/\0/g, '');

  // Normalize unicode (prevent unicode-based attacks)
  if (options.normalizeUnicode !== false) {
    sanitized = sanitized.normalize('NFKC');
  }

  // Strip HTML tags completely (if specified)
  if (options.stripTags) {
    sanitized = validator.stripLow(sanitized);
    sanitized = sanitized.replace(DANGEROUS_PATTERNS.htmlTags, '');
  }

  // Limit length to prevent DoS
  if (options.maxLength) {
    sanitized = sanitized.substring(0, options.maxLength);
  }

  return sanitized;
}

/**
 * Sanitize an object recursively
 * @param {any} obj - Object to sanitize
 * @param {Object} options - Sanitization options
 * @param {number} depth - Current recursion depth
 * @returns {any} Sanitized object
 */
function sanitizeObject(obj, options = {}, depth = 0) {
  // Prevent deep recursion DoS attacks
  const MAX_DEPTH = options.maxDepth || 10;
  if (depth > MAX_DEPTH) {
    logger.warn('Max sanitization depth exceeded', { depth });
    return obj;
  }

  // Handle null/undefined
  if (obj === null || obj === undefined) {
    return obj;
  }

  // Handle arrays
  if (Array.isArray(obj)) {
    // Limit array size to prevent DoS
    const MAX_ARRAY_SIZE = options.maxArraySize || 1000;
    const sliced = obj.slice(0, MAX_ARRAY_SIZE);
    return sliced.map(item => sanitizeObject(item, options, depth + 1));
  }

  // Handle objects
  if (typeof obj === 'object') {
    const sanitized = {};
    const keys = Object.keys(obj);
    
    // Limit object keys to prevent DoS
    const MAX_KEYS = options.maxKeys || 100;
    const limitedKeys = keys.slice(0, MAX_KEYS);

    for (const key of limitedKeys) {
      // Sanitize the key itself (prevent prototype pollution)
      const sanitizedKey = sanitizeString(key, { stripTags: true, maxLength: 100 });
      
      // Skip dangerous keys that could cause prototype pollution
      if (sanitizedKey === '__proto__' || sanitizedKey === 'constructor' || sanitizedKey === 'prototype') {
        logger.warn('Blocked dangerous key in object', { key: sanitizedKey });
        continue;
      }

      // Recursively sanitize the value
      sanitized[sanitizedKey] = sanitizeObject(obj[key], options, depth + 1);
    }

    return sanitized;
  }

  // Handle strings
  if (typeof obj === 'string') {
    return sanitizeString(obj, options);
  }

  // Handle numbers, booleans, etc. (pass through)
  return obj;
}

/**
 * Detect potentially dangerous input patterns
 * @param {any} value - Value to check
 * @param {string} fieldName - Name of the field being checked
 * @returns {Object|null} Attack details if detected, null otherwise
 */
function detectAttack(value, fieldName = 'unknown') {
  if (typeof value !== 'string') {
    // Check for NoSQL injection in objects
    if (typeof value === 'object' && value !== null) {
      const jsonStr = JSON.stringify(value);
      if (DANGEROUS_PATTERNS.nosqlInjection.test(jsonStr)) {
        return {
          type: 'nosql_injection',
          field: fieldName,
          pattern: 'NoSQL operator detected'
        };
      }
    }
    return null;
  }

  // Check for various attack patterns
  for (const [attackType, pattern] of Object.entries(DANGEROUS_PATTERNS)) {
    if (pattern.test(value)) {
      return {
        type: attackType,
        field: fieldName,
        pattern: pattern.toString(),
        value: value.substring(0, 100) // Log first 100 chars only
      };
    }
  }

  return null;
}

/**
 * Main sanitization middleware
 * Sanitizes req.body, req.query, and req.params
 */
const sanitizeInput = (options = {}) => {
  return (req, res, next) => {
    const startTime = Date.now();
    const ipAddress = req.ip || req.connection?.remoteAddress;

    try {
      // Default options
      const sanitizationOptions = {
        escapeHtml: true,
        stripTags: false, // Don't strip tags by default (may break valid input)
        trim: true,
        normalizeUnicode: true,
        maxLength: 10000, // Max string length
        maxDepth: 10,
        maxArraySize: 1000,
        maxKeys: 100,
        ...options
      };

      // Track detected attacks
      const attacks = [];

      // Sanitize request body
      if (req.body && typeof req.body === 'object') {
        // Check for attacks before sanitization
        Object.keys(req.body).forEach(key => {
          const attack = detectAttack(req.body[key], key);
          if (attack) {
            attacks.push(attack);
          }
        });

        req.body = sanitizeObject(req.body, sanitizationOptions);
      }

      // Sanitize query parameters
      if (req.query && typeof req.query === 'object') {
        Object.keys(req.query).forEach(key => {
          const attack = detectAttack(req.query[key], key);
          if (attack) {
            attacks.push(attack);
          }
        });

        req.query = sanitizeObject(req.query, sanitizationOptions);
      }

      // Sanitize URL parameters
      if (req.params && typeof req.params === 'object') {
        Object.keys(req.params).forEach(key => {
          const attack = detectAttack(req.params[key], key);
          if (attack) {
            attacks.push(attack);
          }
        });

        req.params = sanitizeObject(req.params, sanitizationOptions);
      }

      // Log attacks if detected
      if (attacks.length > 0) {
        logger.warn('Potential attack detected and sanitized', {
          attacks,
          ipAddress,
          userAgent: req.get('user-agent'),
          path: req.path,
          method: req.method
        });

        // Optionally, you could block the request entirely for severe attacks
        // return res.status(400).json({
        //   success: false,
        //   message: 'Invalid input detected'
        // });
      }

      const duration = Date.now() - startTime;
      if (duration > 100) {
        logger.warn('Slow sanitization detected', { duration, path: req.path });
      }

      next();
    } catch (error) {
      logger.error('Sanitization error:', error);
      // Fail open (allow request to continue) to prevent DoS
      next();
    }
  };
};

/**
 * Strict sanitization for sensitive endpoints
 * Blocks requests with any dangerous patterns
 */
const strictSanitize = (req, res, next) => {
  const attacks = [];

  // Check all input sources
  [req.body, req.query, req.params].forEach((source, idx) => {
    if (!source || typeof source !== 'object') return;

    Object.keys(source).forEach(key => {
      const attack = detectAttack(source[key], key);
      if (attack) {
        attacks.push(attack);
      }
    });
  });

  if (attacks.length > 0) {
    logger.error('Attack blocked by strict sanitization', {
      attacks,
      ipAddress: req.ip,
      path: req.path
    });

    return res.status(400).json({
      success: false,
      message: 'Invalid input detected. Request blocked for security reasons.'
    });
  }

  next();
};

/**
 * Sanitize specific fields with custom rules
 */
function createFieldSanitizer(fieldRules) {
  return (req, res, next) => {
    try {
      Object.keys(fieldRules).forEach(field => {
        const rules = fieldRules[field];
        const value = req.body?.[field];

        if (value !== undefined && value !== null) {
          req.body[field] = sanitizeString(value, rules);
        }
      });

      next();
    } catch (error) {
      logger.error('Field sanitization error:', error);
      next();
    }
  };
}

module.exports = {
  sanitizeInput,
  strictSanitize,
  sanitizeString,
  sanitizeObject,
  detectAttack,
  createFieldSanitizer,
  DANGEROUS_PATTERNS
};