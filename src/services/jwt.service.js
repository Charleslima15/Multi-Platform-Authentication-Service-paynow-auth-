const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const logger = require('./logger.service');

/**
 * JWT Service for PayNow Africa Auth System
 * Handles generation and verification of access and refresh tokens
 * 
 * Security Design:
 * - Access tokens: Short-lived (15 min), contain user identity
 * - Refresh tokens: Long-lived (7 days), contain only session ID
 * - All tokens signed with HS256 algorithm
 * - Token family tracking prevents reuse attacks
 */

class JWTService {
  constructor() {
    // Load from environment variables
    this.accessTokenSecret = process.env.JWT_ACCESS_SECRET;
    this.refreshTokenSecret = process.env.JWT_REFRESH_SECRET;
    
    // Token lifespans
    this.accessTokenExpiry = process.env.JWT_ACCESS_EXPIRY || '15m';
    this.refreshTokenExpiry = process.env.JWT_REFRESH_EXPIRY || '7d';
    
    // Validate required secrets exist
    if (!this.accessTokenSecret || !this.refreshTokenSecret) {
      throw new Error('JWT secrets not configured. Set JWT_ACCESS_SECRET and JWT_REFRESH_SECRET in .env');
    }

    // Warn if secrets are weak (less than 32 characters)
    if (this.accessTokenSecret.length < 32 || this.refreshTokenSecret.length < 32) {
      logger.warn('JWT secrets should be at least 32 characters for production security');
    }
  }

  /**
   * Generate Access Token
   * Contains user identity and permissions for API authorization
   * 
   * @param {Object} user - User object from database
   * @returns {string} Signed JWT access token
   */
  generateAccessToken(user) {
    const payload = {
      sub: user.id, // Subject: User ID (standard JWT claim)
      email: user.email,
      phone: user.phone,
      verified: user.is_email_verified || user.is_phone_verified,
      type: 'access' // Token type for validation
    };

    const options = {
      expiresIn: this.accessTokenExpiry,
      issuer: 'paynow-africa-auth',
      audience: 'paynow-africa-api'
    };

    try {
      return jwt.sign(payload, this.accessTokenSecret, options);
    } catch (error) {
      logger.error('Failed to generate access token', { error: error.message, userId: user.id });
      throw new Error('Token generation failed');
    }
  }

  /**
   * Generate Refresh Token
   * Contains minimal data (only session ID) to refresh access tokens
   * 
   * @param {string} sessionId - UUID of session in database
   * @param {string} tokenFamily - UUID linking token pairs (detects reuse)
   * @returns {string} Signed JWT refresh token
   */
  generateRefreshToken(sessionId, tokenFamily = null) {
    const payload = {
      sub: sessionId, // Subject: Session ID
      family: tokenFamily || crypto.randomUUID(), // Token family for rotation tracking
      type: 'refresh' // Token type for validation
    };

    const options = {
      expiresIn: this.refreshTokenExpiry,
      issuer: 'paynow-africa-auth',
      audience: 'paynow-africa-api'
    };

    try {
      return jwt.sign(payload, this.refreshTokenSecret, options);
    } catch (error) {
      logger.error('Failed to generate refresh token', { error: error.message, sessionId });
      throw new Error('Token generation failed');
    }
  }

  /**
   * Generate Both Access and Refresh Tokens
   * Used during login and token refresh
   * 
   * @param {Object} user - User object from database
   * @param {string} sessionId - UUID of session in database
   * @param {string} tokenFamily - Optional existing token family
   * @returns {Object} { accessToken, refreshToken, tokenFamily, expiresIn }
   */
  generateTokenPair(user, sessionId, tokenFamily = null) {
    const family = tokenFamily || crypto.randomUUID();
    
    const accessToken = this.generateAccessToken(user);
    const refreshToken = this.generateRefreshToken(sessionId, family);

    // Calculate access token expiry in seconds
    const expiresIn = this.parseExpiry(this.accessTokenExpiry);

    return {
      accessToken,
      refreshToken,
      tokenFamily: family,
      expiresIn, // For frontend to schedule refresh
      tokenType: 'Bearer'
    };
  }

  /**
   * Verify Access Token
   * Validates signature, expiry, and token type
   * 
   * @param {string} token - JWT access token
   * @returns {Object} Decoded token payload
   * @throws {Error} If token is invalid, expired, or wrong type
   */
  verifyAccessToken(token) {
    try {
      const decoded = jwt.verify(token, this.accessTokenSecret, {
        issuer: 'paynow-africa-auth',
        audience: 'paynow-africa-api'
      });

      // Verify this is an access token
      if (decoded.type !== 'access') {
        throw new Error('Invalid token type');
      }

      return decoded;
    } catch (error) {
      // Log different error types for monitoring
      if (error.name === 'TokenExpiredError') {
        logger.debug('Access token expired', { expiredAt: error.expiredAt });
        throw new Error('Token expired');
      } else if (error.name === 'JsonWebTokenError') {
        logger.warn('Invalid access token', { error: error.message });
        throw new Error('Invalid token');
      } else {
        logger.error('Access token verification failed', { error: error.message });
        throw new Error('Token verification failed');
      }
    }
  }

  /**
   * Verify Refresh Token
   * Validates signature, expiry, and token type
   * 
   * @param {string} token - JWT refresh token
   * @returns {Object} Decoded token payload with sessionId and family
   * @throws {Error} If token is invalid, expired, or wrong type
   */
  verifyRefreshToken(token) {
    try {
      const decoded = jwt.verify(token, this.refreshTokenSecret, {
        issuer: 'paynow-africa-auth',
        audience: 'paynow-africa-api'
      });

      // Verify this is a refresh token
      if (decoded.type !== 'refresh') {
        throw new Error('Invalid token type');
      }

      return {
        sessionId: decoded.sub,
        tokenFamily: decoded.family,
        iat: decoded.iat,
        exp: decoded.exp
      };
    } catch (error) {
      if (error.name === 'TokenExpiredError') {
        logger.debug('Refresh token expired', { expiredAt: error.expiredAt });
        throw new Error('Refresh token expired');
      } else if (error.name === 'JsonWebTokenError') {
        logger.warn('Invalid refresh token', { error: error.message });
        throw new Error('Invalid refresh token');
      } else {
        logger.error('Refresh token verification failed', { error: error.message });
        throw new Error('Token verification failed');
      }
    }
  }

  /**
   * Decode Token Without Verification
   * Useful for logging and debugging (DO NOT use for authorization)
   * 
   * @param {string} token - JWT token
   * @returns {Object|null} Decoded payload or null if invalid format
   */
  decodeToken(token) {
    try {
      return jwt.decode(token);
    } catch (error) {
      logger.debug('Failed to decode token', { error: error.message });
      return null;
    }
  }

  /**
   * Parse Expiry String to Seconds
   * Converts JWT expiry format (15m, 7d) to seconds
   * 
   * @param {string} expiry - Expiry string (e.g., '15m', '7d')
   * @returns {number} Expiry in seconds
   */
  parseExpiry(expiry) {
    const units = {
      s: 1,
      m: 60,
      h: 3600,
      d: 86400
    };

    const match = expiry.match(/^(\d+)([smhd])$/);
    if (!match) {
      logger.warn('Invalid expiry format, defaulting to 15 minutes', { expiry });
      return 900; // 15 minutes
    }

    const [, value, unit] = match;
    return parseInt(value) * units[unit];
  }

  /**
   * Generate Secure Random Secret
   * Utility function for generating JWT secrets
   * 
   * @param {number} length - Length in bytes (default 64)
   * @returns {string} Hex-encoded random string
   */
  static generateSecret(length = 64) {
    return crypto.randomBytes(length).toString('hex');
  }
}

// Export singleton instance
module.exports = new JWTService();




// const jwt = require('jsonwebtoken');
// const crypto = require('crypto');
// const logger = require('./logger.service');

// /**
//  * JWT Service for PayNow Africa Auth System
//  * Handles generation and verification of access and refresh tokens
//  * 
//  * Security Design:
//  * - Access tokens: Short-lived (15 min), contain user identity
//  * - Refresh tokens: Long-lived (7 days), contain only session ID
//  * - All tokens signed with HS256 algorithm
//  * - Token family tracking prevents reuse attacks
//  */

// class JWTService {
//   constructor() {
//     // Load from environment variables
//     this.accessTokenSecret = process.env.JWT_ACCESS_SECRET;
//     this.refreshTokenSecret = process.env.JWT_REFRESH_SECRET;
    
//     // Token lifespans
//     this.accessTokenExpiry = process.env.JWT_ACCESS_EXPIRY || '15m';
//     this.refreshTokenExpiry = process.env.JWT_REFRESH_EXPIRY || '7d';
    
//     // Validate required secrets exist
//     if (!this.accessTokenSecret || !this.refreshTokenSecret) {
//       throw new Error('JWT secrets not configured. Set JWT_ACCESS_SECRET and JWT_REFRESH_SECRET in .env');
//     }

//     // Warn if secrets are weak (less than 32 characters)
//     if (this.accessTokenSecret.length < 32 || this.refreshTokenSecret.length < 32) {
//       logger.warn('JWT secrets should be at least 32 characters for production security');
//     }
//   }

//   /**
//    * Generate Access Token
//    * Contains user identity and permissions for API authorization
//    * 
//    * @param {Object} user - User object from database
//    * @returns {string} Signed JWT access token
//    */
//   generateAccessToken(user) {
//     const payload = {
//       sub: user.id, // Subject: User ID (standard JWT claim)
//       email: user.email,
//       phone: user.phone,
//       // role: user.role || 'user',
//       verified: user.is_verified,
//       type: 'access' // Token type for validation
//     };

//     const options = {
//       expiresIn: this.accessTokenExpiry,
//       issuer: 'paynow-africa-auth',
//       audience: 'paynow-africa-api'
//     };

//     try {
//       return jwt.sign(payload, this.accessTokenSecret, options);
//     } catch (error) {
//       logger.error('Failed to generate access token', { error: error.message, userId: user.id });
//       throw new Error('Token generation failed');
//     }
//   }

//   /**
//    * Generate Refresh Token
//    * Contains minimal data (only session ID) to refresh access tokens
//    * 
//    * @param {string} sessionId - UUID of session in database
//    * @param {string} tokenFamily - UUID linking token pairs (detects reuse)
//    * @returns {string} Signed JWT refresh token
//    */
//   generateRefreshToken(sessionId, tokenFamily = null) {
//     const payload = {
//       sub: sessionId, // Subject: Session ID
//       family: tokenFamily || crypto.randomUUID(), // Token family for rotation tracking
//       type: 'refresh' // Token type for validation
//     };

//     const options = {
//       expiresIn: this.refreshTokenExpiry,
//       issuer: 'paynow-africa-auth',
//       audience: 'paynow-africa-api'
//     };

//     try {
//       return jwt.sign(payload, this.refreshTokenSecret, options);
//     } catch (error) {
//       logger.error('Failed to generate refresh token', { error: error.message, sessionId });
//       throw new Error('Token generation failed');
//     }
//   }

//   /**
//    * Generate Both Access and Refresh Tokens
//    * Used during login and token refresh
//    * 
//    * @param {Object} user - User object from database
//    * @param {string} sessionId - UUID of session in database
//    * @param {string} tokenFamily - Optional existing token family
//    * @returns {Object} { accessToken, refreshToken, tokenFamily, expiresIn }
//    */
//   generateTokenPair(user, sessionId, tokenFamily = null) {
//     const family = tokenFamily || crypto.randomUUID();
    
//     const accessToken = this.generateAccessToken(user);
//     const refreshToken = this.generateRefreshToken(sessionId, family);

//     // Calculate access token expiry in seconds
//     const expiresIn = this.parseExpiry(this.accessTokenExpiry);

//     return {
//       accessToken,
//       refreshToken,
//       tokenFamily: family,
//       expiresIn, // For frontend to schedule refresh
//       tokenType: 'Bearer'
//     };
//   }

//   /**
//    * Verify Access Token
//    * Validates signature, expiry, and token type
//    * 
//    * @param {string} token - JWT access token
//    * @returns {Object} Decoded token payload
//    * @throws {Error} If token is invalid, expired, or wrong type
//    */
//   verifyAccessToken(token) {
//     try {
//       const decoded = jwt.verify(token, this.accessTokenSecret, {
//         issuer: 'paynow-africa-auth',
//         audience: 'paynow-africa-api'
//       });

//       // Verify this is an access token
//       if (decoded.type !== 'access') {
//         throw new Error('Invalid token type');
//       }

//       return decoded;
//     } catch (error) {
//       // Log different error types for monitoring
//       if (error.name === 'TokenExpiredError') {
//         logger.debug('Access token expired', { expiredAt: error.expiredAt });
//         throw new Error('Token expired');
//       } else if (error.name === 'JsonWebTokenError') {
//         logger.warn('Invalid access token', { error: error.message });
//         throw new Error('Invalid token');
//       } else {
//         logger.error('Access token verification failed', { error: error.message });
//         throw new Error('Token verification failed');
//       }
//     }
//   }

//   /**
//    * Verify Refresh Token
//    * Validates signature, expiry, and token type
//    * 
//    * @param {string} token - JWT refresh token
//    * @returns {Object} Decoded token payload with sessionId and family
//    * @throws {Error} If token is invalid, expired, or wrong type
//    */
//   verifyRefreshToken(token) {
//     try {
//       const decoded = jwt.verify(token, this.refreshTokenSecret, {
//         issuer: 'paynow-africa-auth',
//         audience: 'paynow-africa-api'
//       });

//       // Verify this is a refresh token
//       if (decoded.type !== 'refresh') {
//         throw new Error('Invalid token type');
//       }

//       return {
//         sessionId: decoded.sub,
//         tokenFamily: decoded.family,
//         iat: decoded.iat,
//         exp: decoded.exp
//       };
//     } catch (error) {
//       if (error.name === 'TokenExpiredError') {
//         logger.debug('Refresh token expired', { expiredAt: error.expiredAt });
//         throw new Error('Refresh token expired');
//       } else if (error.name === 'JsonWebTokenError') {
//         logger.warn('Invalid refresh token', { error: error.message });
//         throw new Error('Invalid refresh token');
//       } else {
//         logger.error('Refresh token verification failed', { error: error.message });
//         throw new Error('Token verification failed');
//       }
//     }
//   }

//   /**
//    * Decode Token Without Verification
//    * Useful for logging and debugging (DO NOT use for authorization)
//    * 
//    * @param {string} token - JWT token
//    * @returns {Object|null} Decoded payload or null if invalid format
//    */
//   decodeToken(token) {
//     try {
//       return jwt.decode(token);
//     } catch (error) {
//       logger.debug('Failed to decode token', { error: error.message });
//       return null;
//     }
//   }

//   /**
//    * Parse Expiry String to Seconds
//    * Converts JWT expiry format (15m, 7d) to seconds
//    * 
//    * @param {string} expiry - Expiry string (e.g., '15m', '7d')
//    * @returns {number} Expiry in seconds
//    */
//   parseExpiry(expiry) {
//     const units = {
//       s: 1,
//       m: 60,
//       h: 3600,
//       d: 86400
//     };

//     const match = expiry.match(/^(\d+)([smhd])$/);
//     if (!match) {
//       logger.warn('Invalid expiry format, defaulting to 15 minutes', { expiry });
//       return 900; // 15 minutes
//     }

//     const [, value, unit] = match;
//     return parseInt(value) * units[unit];
//   }

//   /**
//    * Generate Secure Random Secret
//    * Utility function for generating JWT secrets
//    * 
//    * @param {number} length - Length in bytes (default 64)
//    * @returns {string} Hex-encoded random string
//    */
//   static generateSecret(length = 64) {
//     return crypto.randomBytes(length).toString('hex');
//   }
// }

// // Export singleton instance
// module.exports = new JWTService();