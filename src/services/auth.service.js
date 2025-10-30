const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { pgPool } = require('../config/database');
const jwtService = require('./jwt.service');
const logger = require('../config/logger');
const { extractDeviceInfo } = require('../utils/device.util');

/**
 * Authentication Service for PayNow Africa
 * Handles login, session management, and token operations
 */

class AuthService {
  async login(identifier, password, req) {
    // Step 1: Find user by email or phone
    logger.debug('Login attempt', { identifier });
    
    const user = await this.findUserByIdentifier(identifier);
    
    if (!user) {
      logger.warn('Login attempt with non-existent user', { identifier });
      throw new Error('Invalid credentials');
    }

    logger.debug('User found', { userId: user.id, hasPassword: !!user.password_hash });

    // Step 2: Verify password
    const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    
    logger.debug('Password verification', { userId: user.id, isValid: isPasswordValid });
    
    if (!isPasswordValid) {
      logger.warn('Login attempt with invalid password', { 
        userId: user.id, 
        identifier 
      });
      throw new Error('Invalid credentials');
    }

    // Step 3: Check if user is verified (email OR phone must be verified)
    const isVerified = user.is_email_verified || user.is_phone_verified;
    
    logger.debug('Verification check', { 
      userId: user.id, 
      isEmailVerified: user.is_email_verified,
      isPhoneVerified: user.is_phone_verified,
      isVerified 
    });
    
    if (!isVerified) {
      logger.info('Login attempt by unverified user', { userId: user.id });
      throw new Error('Please verify your account first');
    }

    // Step 4: Extract device information
    const deviceInfo = extractDeviceInfo(req);
    logger.debug('Extracted device info', { deviceInfo });

    // Step 5: Generate token family BEFORE creating session
    const tokenFamily = crypto.randomUUID();

    // Step 6: Create session in database (with placeholder token)
    const session = await this.createSession(user.id, deviceInfo, tokenFamily);

    // Step 7: Generate JWT token pair with the session ID
    const tokens = jwtService.generateTokenPair(user, session.id, tokenFamily);

    // Step 8: Update with actual refresh token hash
    await this.storeRefreshToken(session.id, tokens.refreshToken, tokens.tokenFamily);

    // Step 9: Log successful login
    logger.info('User logged in successfully', {
      userId: user.id,
      sessionId: session.id,
      deviceType: deviceInfo.deviceType,
      ip: deviceInfo.ip
    });

    // Return sanitized user data (no password hash)
    const sanitizedUser = this.sanitizeUser(user);

    return {
      user: sanitizedUser,
      tokens,
      session: {
        id: session.id,
        deviceType: deviceInfo.deviceType,
        deviceName: deviceInfo.deviceName,
        createdAt: session.created_at
      }
    };
  }

  async findUserByIdentifier(identifier) {
    const query = `
      SELECT 
        id, email, phone, password_hash, 
        is_email_verified, is_phone_verified, created_at
      FROM users
      WHERE email = $1 OR phone = $1
      LIMIT 1
    `;

    try {
      const result = await pgPool.query(query, [identifier]);
      return result.rows[0] || null;
    } catch (error) {
      logger.error('Database error finding user', { 
        error: error.message, 
        identifier 
      });
      throw new Error('Database error');
    }
  }

  async createSession(userId, deviceInfo, tokenFamily) {
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 7);

    // Create a placeholder hash (will be updated with real token later)
    const placeholderHash = await bcrypt.hash('placeholder-' + Date.now(), 10);

    logger.debug('Creating session', { 
      userId, 
      tokenFamily,
      hasPlaceholder: !!placeholderHash 
    });

    const query = `
      INSERT INTO sessions (
        user_id, 
        refresh_token_hash,
        access_token_family,
        device_type, 
        device_name, 
        browser, 
        os, 
        ip_address, 
        user_agent,
        expires_at
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
      RETURNING id, created_at, device_type, device_name, browser, os
    `;

    const values = [
      userId,
      placeholderHash,
      tokenFamily,
      deviceInfo.deviceType || 'unknown',
      deviceInfo.deviceName || 'Unknown Device',
      deviceInfo.browser || 'Unknown Browser',
      deviceInfo.os || 'Unknown OS',
      deviceInfo.ip || 'unknown',
      deviceInfo.userAgent || '',
      expiresAt
    ];

    try {
      const result = await pgPool.query(query, values);
      logger.debug('Session created', { sessionId: result.rows[0].id });
      return result.rows[0];
    } catch (error) {
      logger.error('Database error creating session', { 
        error: error.message,
        errorDetail: error.detail,
        userId
      });
      throw new Error('Failed to create session');
    }
  }

  async storeRefreshToken(sessionId, refreshToken, tokenFamily) {
    const tokenHash = await bcrypt.hash(refreshToken, 10);

    const query = `
      UPDATE sessions
      SET 
        refresh_token_hash = $1,
        access_token_family = $2,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = $3
    `;

    try {
      await pgPool.query(query, [tokenHash, tokenFamily, sessionId]);
      logger.debug('Refresh token stored', { sessionId });
    } catch (error) {
      logger.error('Database error storing refresh token', { 
        error: error.message, 
        sessionId 
      });
      throw new Error('Failed to store refresh token');
    }
  }

  sanitizeUser(user) {
    const { password_hash, ...sanitized } = user;
    return sanitized;
  }

  async getActiveSessions(userId) {
    const query = `
      SELECT 
        id, device_type, device_name, browser, os, ip_address,
        last_activity_at, created_at
      FROM sessions
      WHERE user_id = $1 
        AND is_active = TRUE
        AND expires_at > CURRENT_TIMESTAMP
      ORDER BY last_activity_at DESC
    `;

    try {
      const result = await pgPool.query(query, [userId]);
      return result.rows;
    } catch (error) {
      logger.error('Database error fetching active sessions', { 
        error: error.message, 
        userId 
      });
      throw new Error('Failed to fetch sessions');
    }
  }

  async updateSessionActivity(sessionId) {
    const query = `
      UPDATE sessions
      SET last_activity_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;

    try {
      await pgPool.query(query, [sessionId]);
    } catch (error) {
      logger.debug('Failed to update session activity', { 
        error: error.message, 
        sessionId 
      });
    }
  }
}

module.exports = new AuthService();



// const bcrypt = require('bcrypt');
// const { pgPool } = require('../config/database'); // FIXED: Use pgPool from your database config
// const jwtService = require('./jwt.service');
// const logger = require('../config/logger');
// const { extractDeviceInfo } = require('../utils/device.util');

// /**
//  * Authentication Service for PayNow Africa
//  * Handles login, session management, and token operations
//  */

// class AuthService {
//   /**
//    * Login user with email/phone and password
//    * Creates session and returns JWT tokens
//    * 
//    * @param {string} identifier - Email or phone number
//    * @param {string} password - Plain text password
//    * @param {Object} req - Express request object (for device info)
//    * @returns {Object} { user, tokens, session }
//    */
//   async login(identifier, password, req) {
//     // Step 1: Find user by email or phone
//     const user = await this.findUserByIdentifier(identifier);
    
//     if (!user) {
//       logger.warn('Login attempt with non-existent user', { identifier });
//       throw new Error('Invalid credentials');
//     }

//     // Step 2: Verify password
//     const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    
//     if (!isPasswordValid) {
//       logger.warn('Login attempt with invalid password', { 
//         userId: user.id, 
//         identifier 
//       });
//       throw new Error('Invalid credentials');
//     }

//     // Step 3: Check if user is verified
//     if (!user.is_verified) {
//       logger.info('Login attempt by unverified user', { userId: user.id });
//       throw new Error('Please verify your account first');
//     }

//     // Step 4: Extract device information
//     const deviceInfo = extractDeviceInfo(req);
    
//     // DEBUG: Log what we extracted
//     logger.debug('Extracted device info', { deviceInfo });

//     // Step 5: Create session in database
//     const session = await this.createSession(user.id, deviceInfo);

//     // Step 6: Generate JWT token pair
//     const tokens = jwtService.generateTokenPair(user, session.id);

//     // Step 7: Hash and store refresh token
//     await this.storeRefreshToken(session.id, tokens.refreshToken, tokens.tokenFamily);

//     // Step 8: Log successful login
//     logger.info('User logged in successfully', {
//       userId: user.id,
//       sessionId: session.id,
//       deviceType: deviceInfo.deviceType,
//       ip: deviceInfo.ip
//     });

//     // Return sanitized user data (no password hash)
//     const sanitizedUser = this.sanitizeUser(user);

//     return {
//       user: sanitizedUser,
//       tokens,
//       session: {
//         id: session.id,
//         deviceType: deviceInfo.deviceType,
//         deviceName: deviceInfo.deviceName,
//         createdAt: session.created_at
//       }
//     };
//   }

//   /**
//    * Find user by email or phone number
//    * 
//    * @param {string} identifier - Email or phone number
//    * @returns {Object|null} User object or null
//    */
//   async findUserByIdentifier(identifier) {
//     const query = `
//       SELECT 
//         id, email, phone, password_hash, 
//         is_verified, role, created_at
//       FROM users
//       WHERE email = $1 OR phone = $1
//       LIMIT 1
//     `;

//     try {
//       const result = await pgPool.query(query, [identifier]);
//       return result.rows[0] || null;
//     } catch (error) {
//       logger.error('Database error finding user', { 
//         error: error.message, 
//         identifier 
//       });
//       throw new Error('Database error');
//     }
//   }

//   /**
//    * Create session in database
//    * UPDATED: Added fallback values for missing device info
//    * 
//    * @param {string} userId - User UUID
//    * @param {Object} deviceInfo - Device information
//    * @returns {Object} Session object
//    */
//   async createSession(userId, deviceInfo) {
//     const expiresAt = new Date();
//     expiresAt.setDate(expiresAt.getDate() + 7); // 7 days from now

//     // Provide fallback values if device info is missing
//     const query = `
//       INSERT INTO sessions (
//         user_id, 
//         device_type, 
//         device_name, 
//         browser, 
//         os, 
//         ip_address, 
//         user_agent,
//         expires_at
//       )
//       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
//       RETURNING id, created_at, device_type, device_name, browser, os
//     `;

//     const values = [
//       userId,
//       deviceInfo.deviceType || 'unknown',
//       deviceInfo.deviceName || 'Unknown Device',
//       deviceInfo.browser || 'Unknown Browser',
//       deviceInfo.os || 'Unknown OS',
//       deviceInfo.ip || 'unknown',
//       deviceInfo.userAgent || '',
//       expiresAt
//     ];

//     try {
//       const result = await pgPool.query(query, values);
//       return result.rows[0];
//     } catch (error) {
//       logger.error('Database error creating session', { 
//         error: error.message, 
//         userId,
//         deviceInfo // Log device info to debug
//       });
//       throw new Error('Failed to create session');
//     }
//   }

//   /**
//    * Store hashed refresh token in session
//    * 
//    * @param {string} sessionId - Session UUID
//    * @param {string} refreshToken - JWT refresh token
//    * @param {string} tokenFamily - Token family UUID
//    */
//   async storeRefreshToken(sessionId, refreshToken, tokenFamily) {
//     // Hash the refresh token before storing
//     const tokenHash = await bcrypt.hash(refreshToken, 10);

//     const query = `
//       UPDATE sessions
//       SET 
//         refresh_token_hash = $1,
//         access_token_family = $2,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $3
//     `;

//     try {
//       await pgPool.query(query, [tokenHash, tokenFamily, sessionId]);
//     } catch (error) {
//       logger.error('Database error storing refresh token', { 
//         error: error.message, 
//         sessionId 
//       });
//       throw new Error('Failed to store refresh token');
//     }
//   }

//   /**
//    * Sanitize user object (remove sensitive data)
//    * 
//    * @param {Object} user - User object from database
//    * @returns {Object} Sanitized user object
//    */
//   sanitizeUser(user) {
//     const { password_hash, ...sanitized } = user;
//     return sanitized;
//   }

//   /**
//    * Get active sessions for user
//    * Used for displaying "Active Sessions" in user dashboard
//    * 
//    * @param {string} userId - User UUID
//    * @returns {Array} Array of active sessions
//    */
//   async getActiveSessions(userId) {
//     const query = `
//       SELECT 
//         id,
//         device_type,
//         device_name,
//         browser,
//         os,
//         ip_address,
//         last_activity_at,
//         created_at
//       FROM sessions
//       WHERE user_id = $1 
//         AND is_active = TRUE
//         AND expires_at > CURRENT_TIMESTAMP
//       ORDER BY last_activity_at DESC
//     `;

//     try {
//       const result = await pgPool.query(query, [userId]);
//       return result.rows;
//     } catch (error) {
//       logger.error('Database error fetching active sessions', { 
//         error: error.message, 
//         userId 
//       });
//       throw new Error('Failed to fetch sessions');
//     }
//   }

//   /**
//    * Update session last activity timestamp
//    * Called on each authenticated request
//    * 
//    * @param {string} sessionId - Session UUID
//    */
//   async updateSessionActivity(sessionId) {
//     const query = `
//       UPDATE sessions
//       SET last_activity_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;

//     try {
//       await pgPool.query(query, [sessionId]);
//     } catch (error) {
//       // Non-critical error, just log it
//       logger.debug('Failed to update session activity', { 
//         error: error.message, 
//         sessionId 
//       });
//     }
//   }
// }

// module.exports = new AuthService();







// // const bcrypt = require('bcrypt');
// // const pool = require('../config/database');
// // const jwtService = require('./jwt.service');
// // const logger = require('./logger.service');
// // const { extractDeviceInfo } = require('../utils/device.util');

// // /**
// //  * Authentication Service for PayNow Africa
// //  * Handles login, session management, and token operations
// //  */

// // class AuthService {
// //   /**
// //    * Login user with email/phone and password
// //    * Creates session and returns JWT tokens
// //    * 
// //    * @param {string} identifier - Email or phone number
// //    * @param {string} password - Plain text password
// //    * @param {Object} req - Express request object (for device info)
// //    * @returns {Object} { user, tokens, session }
// //    */
// //   async login(identifier, password, req) {
// //     // Step 1: Find user by email or phone
// //     const user = await this.findUserByIdentifier(identifier);
    
// //     if (!user) {
// //       logger.warn('Login attempt with non-existent user', { identifier });
// //       throw new Error('Invalid credentials');
// //     }

// //     // Step 2: Verify password
// //     const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    
// //     if (!isPasswordValid) {
// //       logger.warn('Login attempt with invalid password', { 
// //         userId: user.id, 
// //         identifier 
// //       });
// //       throw new Error('Invalid credentials');
// //     }

// //     // Step 3: Check if user is verified
// //     if (!user.is_verified) {
// //       logger.info('Login attempt by unverified user', { userId: user.id });
// //       throw new Error('Please verify your account first');
// //     }

// //     // Step 4: Extract device information
// //     const deviceInfo = extractDeviceInfo(req);

// //     // Step 5: Create session in database
// //     const session = await this.createSession(user.id, deviceInfo);

// //     // Step 6: Generate JWT token pair
// //     const tokens = jwtService.generateTokenPair(user, session.id);

// //     // Step 7: Hash and store refresh token
// //     await this.storeRefreshToken(session.id, tokens.refreshToken, tokens.tokenFamily);

// //     // Step 8: Log successful login
// //     logger.info('User logged in successfully', {
// //       userId: user.id,
// //       sessionId: session.id,
// //       deviceType: deviceInfo.deviceType,
// //       ip: deviceInfo.ip
// //     });

// //     // Return sanitized user data (no password hash)
// //     const sanitizedUser = this.sanitizeUser(user);

// //     return {
// //       user: sanitizedUser,
// //       tokens,
// //       session: {
// //         id: session.id,
// //         deviceType: deviceInfo.deviceType,
// //         deviceName: deviceInfo.deviceName,
// //         createdAt: session.created_at
// //       }
// //     };
// //   }

// //   /**
// //    * Find user by email or phone number
// //    * 
// //    * @param {string} identifier - Email or phone number
// //    * @returns {Object|null} User object or null
// //    */
// //   async findUserByIdentifier(identifier) {
// //     const query = `
// //       SELECT 
// //         id, email, phone_number, password_hash, 
// //         is_verified, role, created_at
// //       FROM users
// //       WHERE email = $1 OR phone_number = $1
// //       LIMIT 1
// //     `;

// //     try {
// //       const result = await pool.query(query, [identifier]);
// //       return result.rows[0] || null;
// //     } catch (error) {
// //       logger.error('Database error finding user', { 
// //         error: error.message, 
// //         identifier 
// //       });
// //       throw new Error('Database error');
// //     }
// //   }

// //   /**
// //    * Create session in database
// //    * 
// //    * @param {string} userId - User UUID
// //    * @param {Object} deviceInfo - Device information
// //    * @returns {Object} Session object
// //    */
// //   async createSession(userId, deviceInfo) {
// //     const expiresAt = new Date();
// //     expiresAt.setDate(expiresAt.getDate() + 7); // 7 days from now

// //     const query = `
// //       INSERT INTO sessions (
// //         user_id, 
// //         device_type, 
// //         device_name, 
// //         browser, 
// //         os, 
// //         ip_address, 
// //         user_agent,
// //         expires_at
// //       )
// //       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
// //       RETURNING id, created_at
// //     `;

// //     const values = [
// //       userId,
// //       deviceInfo.deviceType,
// //       deviceInfo.deviceName,
// //       deviceInfo.browser,
// //       deviceInfo.os,
// //       deviceInfo.ip,
// //       deviceInfo.userAgent,
// //       expiresAt
// //     ];

// //     try {
// //       const result = await pool.query(query, values);
// //       return result.rows[0];
// //     } catch (error) {
// //       logger.error('Database error creating session', { 
// //         error: error.message, 
// //         userId 
// //       });
// //       throw new Error('Failed to create session');
// //     }
// //   }

// //   /**
// //    * Store hashed refresh token in session
// //    * 
// //    * @param {string} sessionId - Session UUID
// //    * @param {string} refreshToken - JWT refresh token
// //    * @param {string} tokenFamily - Token family UUID
// //    */
// //   async storeRefreshToken(sessionId, refreshToken, tokenFamily) {
// //     // Hash the refresh token before storing
// //     const tokenHash = await bcrypt.hash(refreshToken, 10);

// //     const query = `
// //       UPDATE sessions
// //       SET 
// //         refresh_token_hash = $1,
// //         access_token_family = $2,
// //         updated_at = CURRENT_TIMESTAMP
// //       WHERE id = $3
// //     `;

// //     try {
// //       await pool.query(query, [tokenHash, tokenFamily, sessionId]);
// //     } catch (error) {
// //       logger.error('Database error storing refresh token', { 
// //         error: error.message, 
// //         sessionId 
// //       });
// //       throw new Error('Failed to store refresh token');
// //     }
// //   }

// //   /**
// //    * Sanitize user object (remove sensitive data)
// //    * 
// //    * @param {Object} user - User object from database
// //    * @returns {Object} Sanitized user object
// //    */
// //   sanitizeUser(user) {
// //     const { password_hash, ...sanitized } = user;
// //     return sanitized;
// //   }

// //   /**
// //    * Get active sessions for user
// //    * Used for displaying "Active Sessions" in user dashboard
// //    * 
// //    * @param {string} userId - User UUID
// //    * @returns {Array} Array of active sessions
// //    */
// //   async getActiveSessions(userId) {
// //     const query = `
// //       SELECT 
// //         id,
// //         device_type,
// //         device_name,
// //         browser,
// //         os,
// //         ip_address,
// //         last_activity_at,
// //         created_at
// //       FROM sessions
// //       WHERE user_id = $1 
// //         AND is_active = TRUE
// //         AND expires_at > CURRENT_TIMESTAMP
// //       ORDER BY last_activity_at DESC
// //     `;

// //     try {
// //       const result = await pool.query(query, [userId]);
// //       return result.rows;
// //     } catch (error) {
// //       logger.error('Database error fetching active sessions', { 
// //         error: error.message, 
// //         userId 
// //       });
// //       throw new Error('Failed to fetch sessions');
// //     }
// //   }

// //   /**
// //    * Update session last activity timestamp
// //    * Called on each authenticated request
// //    * 
// //    * @param {string} sessionId - Session UUID
// //    */
// //   async updateSessionActivity(sessionId) {
// //     const query = `
// //       UPDATE sessions
// //       SET last_activity_at = CURRENT_TIMESTAMP
// //       WHERE id = $1
// //     `;

// //     try {
// //       await pool.query(query, [sessionId]);
// //     } catch (error) {
// //       // Non-critical error, just log it
// //       logger.debug('Failed to update session activity', { 
// //         error: error.message, 
// //         sessionId 
// //       });
// //     }
// //   }
// // }

// // module.exports = new AuthService();


// const bcrypt = require('bcrypt');
// const pool = require('../config/database');
// const jwtService = require('./jwt.service');
// const logger = require('../config/logger');
// const { extractDeviceInfo } = require('../utils/device.util');

// /**
//  * Authentication Service for PayNow Africa
//  * Handles login, session management, and token operations
//  */

// class AuthService {
//   /**
//    * Login user with email/phone and password
//    * Creates session and returns JWT tokens
//    * 
//    * @param {string} identifier - Email or phone number
//    * @param {string} password - Plain text password
//    * @param {Object} req - Express request object (for device info)
//    * @returns {Object} { user, tokens, session }
//    */
//   async login(identifier, password, req) {
//     // Step 1: Find user by email or phone
//     const user = await this.findUserByIdentifier(identifier);
    
//     if (!user) {
//       logger.warn('Login attempt with non-existent user', { identifier });
//       throw new Error('Invalid credentials');
//     }

//     // Step 2: Verify password
//     const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    
//     if (!isPasswordValid) {
//       logger.warn('Login attempt with invalid password', { 
//         userId: user.id, 
//         identifier 
//       });
//       throw new Error('Invalid credentials');
//     }

//     // Step 3: Check if user is verified
//     if (!user.is_verified) {
//       logger.info('Login attempt by unverified user', { userId: user.id });
//       throw new Error('Please verify your account first');
//     }

//     // Step 4: Extract device information
//     const deviceInfo = extractDeviceInfo(req);
    
//     // DEBUG: Log what we extracted
//     logger.debug('Extracted device info', { deviceInfo });

//     // Step 5: Create session in database
//     const session = await this.createSession(user.id, deviceInfo);

//     // Step 6: Generate JWT token pair
//     const tokens = jwtService.generateTokenPair(user, session.id);

//     // Step 7: Hash and store refresh token
//     await this.storeRefreshToken(session.id, tokens.refreshToken, tokens.tokenFamily);

//     // Step 8: Log successful login
//     logger.info('User logged in successfully', {
//       userId: user.id,
//       sessionId: session.id,
//       deviceType: deviceInfo.deviceType,
//       ip: deviceInfo.ip
//     });

//     // Return sanitized user data (no password hash)
//     const sanitizedUser = this.sanitizeUser(user);

//     return {
//       user: sanitizedUser,
//       tokens,
//       session: {
//         id: session.id,
//         deviceType: deviceInfo.deviceType,
//         deviceName: deviceInfo.deviceName,
//         createdAt: session.created_at
//       }
//     };
//   }

//   /**
//    * Find user by email or phone number
//    * 
//    * @param {string} identifier - Email or phone number
//    * @returns {Object|null} User object or null
//    */
//   async findUserByIdentifier(identifier) {
//     const query = `
//       SELECT 
//         id, email, phone_number, password_hash, 
//         is_verified, role, created_at
//       FROM users
//       WHERE email = $1 OR phone_number = $1
//       LIMIT 1
//     `;

//     try {
//       const result = await pool.query(query, [identifier]);
//       return result.rows[0] || null;
//     } catch (error) {
//       logger.error('Database error finding user', { 
//         error: error.message, 
//         identifier 
//       });
//       throw new Error('Database error');
//     }
//   }

//   /**
//    * Create session in database
//    * UPDATED: Added fallback values for missing device info
//    * 
//    * @param {string} userId - User UUID
//    * @param {Object} deviceInfo - Device information
//    * @returns {Object} Session object
//    */
//   async createSession(userId, deviceInfo) {
//     const expiresAt = new Date();
//     expiresAt.setDate(expiresAt.getDate() + 7); // 7 days from now

//     // Provide fallback values if device info is missing
//     const query = `
//       INSERT INTO sessions (
//         user_id, 
//         device_type, 
//         device_name, 
//         browser, 
//         os, 
//         ip_address, 
//         user_agent,
//         expires_at
//       )
//       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
//       RETURNING id, created_at, device_type, device_name, browser, os
//     `;

//     const values = [
//       userId,
//       deviceInfo.deviceType || 'unknown',
//       deviceInfo.deviceName || 'Unknown Device',
//       deviceInfo.browser || 'Unknown Browser',
//       deviceInfo.os || 'Unknown OS',
//       deviceInfo.ip || 'unknown',
//       deviceInfo.userAgent || '',
//       expiresAt
//     ];

//     try {
//       const result = await pool.query(query, values);
//       return result.rows[0];
//     } catch (error) {
//       logger.error('Database error creating session', { 
//         error: error.message, 
//         userId,
//         deviceInfo // Log device info to debug
//       });
//       throw new Error('Failed to create session');
//     }
//   }

//   /**
//    * Store hashed refresh token in session
//    * 
//    * @param {string} sessionId - Session UUID
//    * @param {string} refreshToken - JWT refresh token
//    * @param {string} tokenFamily - Token family UUID
//    */
//   async storeRefreshToken(sessionId, refreshToken, tokenFamily) {
//     // Hash the refresh token before storing
//     const tokenHash = await bcrypt.hash(refreshToken, 10);

//     const query = `
//       UPDATE sessions
//       SET 
//         refresh_token_hash = $1,
//         access_token_family = $2,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $3
//     `;

//     try {
//       await pool.query(query, [tokenHash, tokenFamily, sessionId]);
//     } catch (error) {
//       logger.error('Database error storing refresh token', { 
//         error: error.message, 
//         sessionId 
//       });
//       throw new Error('Failed to store refresh token');
//     }
//   }

//   /**
//    * Sanitize user object (remove sensitive data)
//    * 
//    * @param {Object} user - User object from database
//    * @returns {Object} Sanitized user object
//    */
//   sanitizeUser(user) {
//     const { password_hash, ...sanitized } = user;
//     return sanitized;
//   }

//   /**
//    * Get active sessions for user
//    * Used for displaying "Active Sessions" in user dashboard
//    * 
//    * @param {string} userId - User UUID
//    * @returns {Array} Array of active sessions
//    */
//   async getActiveSessions(userId) {
//     const query = `
//       SELECT 
//         id,
//         device_type,
//         device_name,
//         browser,
//         os,
//         ip_address,
//         last_activity_at,
//         created_at
//       FROM sessions
//       WHERE user_id = $1 
//         AND is_active = TRUE
//         AND expires_at > CURRENT_TIMESTAMP
//       ORDER BY last_activity_at DESC
//     `;

//     try {
//       const result = await pool.query(query, [userId]);
//       return result.rows;
//     } catch (error) {
//       logger.error('Database error fetching active sessions', { 
//         error: error.message, 
//         userId 
//       });
//       throw new Error('Failed to fetch sessions');
//     }
//   }

//   /**
//    * Update session last activity timestamp
//    * Called on each authenticated request
//    * 
//    * @param {string} sessionId - Session UUID
//    */
//   async updateSessionActivity(sessionId) {
//     const query = `
//       UPDATE sessions
//       SET last_activity_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;

//     try {
//       await pool.query(query, [sessionId]);
//     } catch (error) {
//       // Non-critical error, just log it
//       logger.debug('Failed to update session activity', { 
//         error: error.message, 
//         sessionId 
//       });
//     }
//   }
// }

// module.exports = new AuthService();



