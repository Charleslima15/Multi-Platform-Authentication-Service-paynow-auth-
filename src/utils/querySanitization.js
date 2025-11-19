// src/utils/querySanitization.js
const logger = require('../config/logger');

/**
 * Query Sanitization Helpers
 * Additional protection for database operations
 */

/**
 * Validate and sanitize UUID
 * @param {string} uuid - UUID to validate
 * @returns {string|null} Valid UUID or null
 */
function sanitizeUUID(uuid) {
  if (typeof uuid !== 'string') {
    return null;
  }

  // UUID v4 format: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  
  const sanitized = uuid.trim().toLowerCase();
  
  if (!uuidPattern.test(sanitized)) {
    logger.warn('Invalid UUID format', { uuid: uuid.substring(0, 20) });
    return null;
  }

  return sanitized;
}

/**
 * Sanitize email for database queries
 * @param {string} email - Email to sanitize
 * @returns {string|null} Sanitized email or null
 */
function sanitizeEmail(email) {
  if (typeof email !== 'string') {
    return null;
  }

  // Convert to lowercase and trim
  const sanitized = email.toLowerCase().trim();

  // Basic email validation (more strict validation should be done with express-validator)
  const emailPattern = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
  
  if (!emailPattern.test(sanitized)) {
    logger.warn('Invalid email format', { email: sanitized.substring(0, 20) });
    return null;
  }

  // Prevent SQL injection in email field
  if (sanitized.includes('--') || sanitized.includes(';') || sanitized.includes("'")) {
    logger.warn('Suspicious characters in email', { email: sanitized });
    return null;
  }

  return sanitized;
}

/**
 * Sanitize phone number for database queries
 * @param {string} phone - Phone number to sanitize
 * @returns {string|null} Sanitized phone or null
 */
function sanitizePhone(phone) {
  if (typeof phone !== 'string') {
    return null;
  }

  // Remove all non-digit characters except leading +
  const sanitized = phone.trim().replace(/[^\d+]/g, '');

  // Must start with + and have 10-15 digits
  const phonePattern = /^\+\d{10,15}$/;
  
  if (!phonePattern.test(sanitized)) {
    logger.warn('Invalid phone format', { phone: sanitized.substring(0, 10) });
    return null;
  }

  return sanitized;
}

/**
 * Sanitize integer input
 * @param {any} value - Value to sanitize
 * @param {Object} options - Options (min, max)
 * @returns {number|null} Valid integer or null
 */
function sanitizeInteger(value, options = {}) {
  const { min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER } = options;

  // Convert to number
  const num = parseInt(value, 10);

  // Check if valid number
  if (isNaN(num) || !Number.isFinite(num)) {
    return null;
  }

  // Check bounds
  if (num < min || num > max) {
    logger.warn('Integer out of bounds', { value, min, max });
    return null;
  }

  return num;
}

/**
 * Sanitize enum value
 * @param {string} value - Value to check
 * @param {Array} allowedValues - Array of allowed values
 * @returns {string|null} Valid value or null
 */
function sanitizeEnum(value, allowedValues) {
  if (typeof value !== 'string') {
    return null;
  }

  const sanitized = value.trim().toUpperCase();

  if (!allowedValues.includes(sanitized)) {
    logger.warn('Invalid enum value', { value: sanitized, allowed: allowedValues });
    return null;
  }

  return sanitized;
}

/**
 * Prevent NoSQL injection in MongoDB/Redis queries
 * @param {any} value - Value to check
 * @returns {boolean} True if safe, false if dangerous
 */
function isNoSQLSafe(value) {
  if (value === null || value === undefined) {
    return true;
  }

  // Dangerous for objects
  if (typeof value === 'object') {
    const str = JSON.stringify(value);
    
    // Check for MongoDB operators
    const dangerousOperators = ['$where', '$ne', '$gt', '$lt', '$gte', '$lte', '$in', '$nin', '$regex', '$expr', '$jsonSchema'];
    
    for (const op of dangerousOperators) {
      if (str.includes(op)) {
        logger.warn('NoSQL injection attempt detected', { operator: op });
        return false;
      }
    }
  }

  // Dangerous for strings
  if (typeof value === 'string') {
    // Check for JavaScript code injection
    if (value.includes('function') || value.includes('=>') || value.includes('eval')) {
      logger.warn('JavaScript code injection attempt', { value: value.substring(0, 50) });
      return false;
    }
  }

  return true;
}

/**
 * Sanitize Redis key
 * Redis keys should not contain special characters that could cause issues
 * @param {string} key - Redis key to sanitize
 * @returns {string|null} Sanitized key or null
 */
function sanitizeRedisKey(key) {
  if (typeof key !== 'string') {
    return null;
  }

  // Remove dangerous characters
  const sanitized = key.trim().replace(/[^\w:.-]/g, '_');

  // Limit length (Redis keys can be up to 512MB, but we limit for sanity)
  const maxLength = 200;
  if (sanitized.length > maxLength) {
    logger.warn('Redis key too long', { length: sanitized.length });
    return sanitized.substring(0, maxLength);
  }

  // Prevent empty keys
  if (sanitized.length === 0) {
    return null;
  }

  return sanitized;
}

/**
 * Validate parameterized query values
 * Ensures all values in a parameterized query are safe types
 * @param {Array} values - Array of query parameter values
 * @returns {boolean} True if all values are safe
 */
function validateQueryParams(values) {
  if (!Array.isArray(values)) {
    return false;
  }

  for (const value of values) {
    // Null and undefined are safe
    if (value === null || value === undefined) {
      continue;
    }

    // Primitives are safe
    const type = typeof value;
    if (type === 'string' || type === 'number' || type === 'boolean') {
      continue;
    }

    // Dates are safe
    if (value instanceof Date) {
      continue;
    }

    // Arrays of primitives are safe
    if (Array.isArray(value)) {
      if (!validateQueryParams(value)) {
        return false;
      }
      continue;
    }

    // Objects (except plain objects) are unsafe
    logger.warn('Unsafe query parameter type', { type: type, value: String(value).substring(0, 50) });
    return false;
  }

  return true;
}

/**
 * Create a safe LIKE pattern for SQL queries
 * Escapes special characters in LIKE patterns
 * @param {string} pattern - Pattern to sanitize
 * @returns {string} Sanitized pattern
 */
function sanitizeLikePattern(pattern) {
  if (typeof pattern !== 'string') {
    return '';
  }

  // Escape special LIKE characters: % _ [ ] ^
  return pattern
    .replace(/\\/g, '\\\\')
    .replace(/%/g, '\\%')
    .replace(/_/g, '\\_')
    .replace(/\[/g, '\\[')
    .replace(/]/g, '\\]')
    .replace(/\^/g, '\\^');
}

/**
 * Validate ORDER BY clause values
 * Prevents SQL injection in ORDER BY clauses
 * @param {string} column - Column name to sort by
 * @param {string} direction - Sort direction (ASC/DESC)
 * @param {Array} allowedColumns - Whitelist of allowed column names
 * @returns {Object|null} Sanitized order clause or null
 */
function sanitizeOrderBy(column, direction, allowedColumns) {
  if (typeof column !== 'string' || typeof direction !== 'string') {
    return null;
  }

  const sanitizedColumn = column.trim().toLowerCase();
  const sanitizedDirection = direction.trim().toUpperCase();

  // Validate column is in whitelist
  if (!allowedColumns.includes(sanitizedColumn)) {
    logger.warn('Invalid ORDER BY column', { column: sanitizedColumn });
    return null;
  }

  // Validate direction
  if (sanitizedDirection !== 'ASC' && sanitizedDirection !== 'DESC') {
    logger.warn('Invalid ORDER BY direction', { direction: sanitizedDirection });
    return null;
  }

  return {
    column: sanitizedColumn,
    direction: sanitizedDirection
  };
}

module.exports = {
  sanitizeUUID,
  sanitizeEmail,
  sanitizePhone,
  sanitizeInteger,
  sanitizeEnum,
  isNoSQLSafe,
  sanitizeRedisKey,
  validateQueryParams,
  sanitizeLikePattern,
  sanitizeOrderBy
};