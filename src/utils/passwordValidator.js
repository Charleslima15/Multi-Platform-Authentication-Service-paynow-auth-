// src/utils/passwordValidator.js
const logger = require('../config/logger');

/**
 * Enhanced Password Strength Validator
 * Provides comprehensive password security checks
 */

// Common weak passwords (top 100)
const COMMON_PASSWORDS = new Set([
  'password', '123456', '12345678', 'qwerty', 'abc123', 'monkey', '1234567',
  'letmein', 'trustno1', 'dragon', 'baseball', 'iloveyou', 'master', 'sunshine',
  'ashley', 'bailey', 'passw0rd', 'shadow', '123123', '654321', 'superman',
  'qazwsx', 'michael', 'football', 'password1', 'password123', 'admin',
  'welcome', 'login', 'princess', 'solo', 'starwars', 'jordan', 'tiger',
]);

// Keyboard patterns
const KEYBOARD_PATTERNS = [
  'qwerty', 'asdfgh', 'zxcvbn', '12345', '54321', 'qwertyuiop',
  'asdfghjkl', 'zxcvbnm', 'qazwsx', 'zaqwsx', '!@#$%^',
];

// Sequential patterns
const SEQUENTIAL_PATTERNS = [
  'abcd', 'dcba', '1234', '4321', 'xyz', 'zyx'
];

/**
 * Calculate password entropy (randomness/unpredictability)
 * @param {string} password - Password to analyze
 * @returns {number} Entropy in bits
 */
function calculateEntropy(password) {
  // Character set size
  let charsetSize = 0;
  
  if (/[a-z]/.test(password)) charsetSize += 26; // lowercase
  if (/[A-Z]/.test(password)) charsetSize += 26; // uppercase
  if (/[0-9]/.test(password)) charsetSize += 10; // digits
  if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 32; // special chars
  
  // Entropy = log2(charsetSize^length)
  const entropy = password.length * Math.log2(charsetSize);
  
  return entropy;
}

/**
 * Check if password contains keyboard patterns
 * @param {string} password - Password to check
 * @returns {boolean} True if pattern detected
 */
function hasKeyboardPattern(password) {
  const lower = password.toLowerCase();
  
  for (const pattern of KEYBOARD_PATTERNS) {
    if (lower.includes(pattern) || lower.includes([...pattern].reverse().join(''))) {
      return true;
    }
  }
  
  return false;
}

/**
 * Check if password contains sequential patterns
 * @param {string} password - Password to check
 * @returns {boolean} True if pattern detected
 */
function hasSequentialPattern(password) {
  const lower = password.toLowerCase();
  
  for (const pattern of SEQUENTIAL_PATTERNS) {
    if (lower.includes(pattern) || lower.includes([...pattern].reverse().join(''))) {
      return true;
    }
  }
  
  // Check for repeating characters (aaa, 111, etc.)
  if (/(.)\1{2,}/.test(password)) {
    return true;
  }
  
  return false;
}

/**
 * Check if password is in common password list
 * @param {string} password - Password to check
 * @returns {boolean} True if common
 */
function isCommonPassword(password) {
  return COMMON_PASSWORDS.has(password.toLowerCase());
}

/**
 * Check if password contains user-specific information
 * @param {string} password - Password to check
 * @param {Object} userInfo - User information (email, name, phone)
 * @returns {boolean} True if contains user info
 */
function containsUserInfo(password, userInfo = {}) {
  const lower = password.toLowerCase();
  
  // Check email username
  if (userInfo.email) {
    const emailUsername = userInfo.email.split('@')[0].toLowerCase();
    if (emailUsername.length >= 3 && lower.includes(emailUsername)) {
      return true;
    }
  }
  
  // Check first name
  if (userInfo.firstName) {
    const firstName = userInfo.firstName.toLowerCase();
    if (firstName.length >= 3 && lower.includes(firstName)) {
      return true;
    }
  }
  
  // Check last name
  if (userInfo.lastName) {
    const lastName = userInfo.lastName.toLowerCase();
    if (lastName.length >= 3 && lower.includes(lastName)) {
      return true;
    }
  }
  
  // Check phone number digits
  if (userInfo.phone) {
    const phoneDigits = userInfo.phone.replace(/\D/g, '');
    // Check for 4+ consecutive digits from phone
    for (let i = 0; i <= phoneDigits.length - 4; i++) {
      const segment = phoneDigits.substring(i, i + 4);
      if (password.includes(segment)) {
        return true;
      }
    }
  }
  
  return false;
}

/**
 * Analyze password strength
 * @param {string} password - Password to analyze
 * @param {Object} userInfo - User information for personalized checks
 * @returns {Object} Strength analysis
 */
function analyzePasswordStrength(password, userInfo = {}) {
  const analysis = {
    isStrong: true,
    score: 100,
    issues: [],
    suggestions: [],
    entropy: 0,
    estimatedCrackTime: '',
  };
  
  // Check minimum length
  if (password.length < 8) {
    analysis.isStrong = false;
    analysis.score -= 30;
    analysis.issues.push('Password is too short (minimum 8 characters)');
    analysis.suggestions.push('Use at least 8 characters');
  }
  
  // Check character variety
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSpecial = /[^a-zA-Z0-9]/.test(password);
  
  const varietyCount = [hasLower, hasUpper, hasDigit, hasSpecial].filter(Boolean).length;
  
  if (varietyCount < 3) {
    analysis.isStrong = false;
    analysis.score -= 20;
    analysis.issues.push('Password lacks character variety');
    if (!hasUpper) analysis.suggestions.push('Add uppercase letters');
    if (!hasDigit) analysis.suggestions.push('Add numbers');
    if (!hasSpecial) analysis.suggestions.push('Add special characters (!@#$%^&*)');
  }
  
  // Calculate entropy
  analysis.entropy = calculateEntropy(password);
  
  if (analysis.entropy < 50) {
    analysis.isStrong = false;
    analysis.score -= 15;
    analysis.issues.push('Password is too predictable');
    analysis.suggestions.push('Use a more random combination of characters');
  }
  
  // Check for common passwords
  if (isCommonPassword(password)) {
    analysis.isStrong = false;
    analysis.score -= 40;
    analysis.issues.push('Password is too common and easily guessable');
    analysis.suggestions.push('Choose a unique password');
  }
  
  // Check for keyboard patterns
  if (hasKeyboardPattern(password)) {
    analysis.isStrong = false;
    analysis.score -= 25;
    analysis.issues.push('Password contains keyboard patterns');
    analysis.suggestions.push('Avoid keyboard patterns like "qwerty" or "asdf"');
  }
  
  // Check for sequential patterns
  if (hasSequentialPattern(password)) {
    analysis.isStrong = false;
    analysis.score -= 25;
    analysis.issues.push('Password contains sequential or repeating patterns');
    analysis.suggestions.push('Avoid sequences like "abc" or "123" and repeating characters');
  }
  
  // Check for user-specific information
  if (containsUserInfo(password, userInfo)) {
    analysis.isStrong = false;
    analysis.score -= 30;
    analysis.issues.push('Password contains personal information');
    analysis.suggestions.push('Do not use your name, email, or phone number in your password');
  }
  
  // Ensure score doesn't go negative
  analysis.score = Math.max(0, analysis.score);
  
  // Estimate crack time
  analysis.estimatedCrackTime = estimateCrackTime(analysis.entropy);
  
  return analysis;
}

/**
 * Estimate time to crack password based on entropy
 * @param {number} entropy - Password entropy in bits
 * @returns {string} Human-readable crack time estimate
 */
function estimateCrackTime(entropy) {
  // Assuming 10 billion guesses per second (modern GPU)
  const guessesPerSecond = 10_000_000_000;
  const totalGuesses = Math.pow(2, entropy);
  const seconds = totalGuesses / guessesPerSecond / 2; // Divide by 2 for average case
  
  if (seconds < 1) return 'Instantly';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 2592000) return `${Math.round(seconds / 86400)} days`;
  if (seconds < 31536000) return `${Math.round(seconds / 2592000)} months`;
  if (seconds < 31536000000) return `${Math.round(seconds / 31536000)} years`;
  return 'Centuries';
}

/**
 * Validate password meets minimum requirements
 * @param {string} password - Password to validate
 * @param {Object} userInfo - User information for personalized checks
 * @returns {Object} Validation result
 */
function validatePassword(password, userInfo = {}) {
  const analysis = analyzePasswordStrength(password, userInfo);
  
  return {
    isValid: analysis.isStrong && analysis.score >= 60,
    analysis,
  };
}

/**
 * Generate password strength meter data
 * @param {number} score - Password score (0-100)
 * @returns {Object} Meter data
 */
function getPasswordStrengthMeter(score) {
  if (score >= 80) {
    return {
      level: 'strong',
      label: 'Strong',
      color: 'green',
      percentage: score,
    };
  } else if (score >= 60) {
    return {
      level: 'good',
      label: 'Good',
      color: 'blue',
      percentage: score,
    };
  } else if (score >= 40) {
    return {
      level: 'fair',
      label: 'Fair',
      color: 'orange',
      percentage: score,
    };
  } else {
    return {
      level: 'weak',
      label: 'Weak',
      color: 'red',
      percentage: score,
    };
  }
}

module.exports = {
  analyzePasswordStrength,
  validatePassword,
  calculateEntropy,
  isCommonPassword,
  hasKeyboardPattern,
  hasSequentialPattern,
  containsUserInfo,
  getPasswordStrengthMeter,
  estimateCrackTime,
};