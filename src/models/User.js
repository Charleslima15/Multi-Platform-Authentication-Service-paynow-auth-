// src/models/User.js
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { pgPool: pool } = require("../config/database");

const BCRYPT_ROUNDS = 12; // Cost factor for password hashing

class User {
  constructor(userData) {
    this.id = userData.id;
    this.email = userData.email;
    this.phone = userData.phone;
    this.firstName = userData.first_name;
    this.lastName = userData.last_name;
    this.countryCode = userData.country_code;
    this.isEmailVerified = userData.is_email_verified;
    this.isPhoneVerified = userData.is_phone_verified;
    this.is2faEnabled = userData.is_2fa_enabled;
    this.kycStatus = userData.kyc_status;
    this.accountStatus = userData.account_status;
    this.failedLoginAttempts = userData.failed_login_attempts;
    this.lockedUntil = userData.locked_until;
    this.lastFailedLogin = userData.last_failed_login;
    this.lockoutReason = userData.lockout_reason;
    this.lastLoginAt = userData.last_login_at;
    this.passwordChangedAt = userData.password_changed_at;
    this.createdAt = userData.created_at;
    this.updatedAt = userData.updated_at;
    this.password_hash = userData.password_hash;
    // NEVER store password_hash in memory
  }

  /**
   * Log security event
   * @param {Object} eventData - Security event data
   * @returns {Promise<Object>} - The inserted security event
   */
  static async logSecurityEvent(eventData) {
    const {
      userId,
      eventType,
      severity = "medium",
      ipAddress = null,
      userAgent = null,
      details = null,
    } = eventData;

    const query = `
      INSERT INTO security_events (
        user_id, event_type, severity, ip_address, user_agent, details
      )
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING id
    `;

    try {
      const result = await pool.query(query, [
        userId,
        eventType,
        severity,
        ipAddress,
        userAgent,
        details,
      ]);
      return result.rows[0];
    } catch (error) {
      // Don't fail the main operation if logging fails
      console.error('Failed to log security event:', error);
      return null;
    }
  }

  /**
   * Create a new user in the database
   * @param {Object} userData - User registration data
   * @returns {Promise<User>} Created user instance (without password)
   */
  static async create({
    email,
    phone,
    password,
    firstName,
    lastName,
    countryCode,
  }) {
    // Validate that at least email or phone is provided
    if (!email && !phone) {
      throw new Error("Either email or phone number is required");
    }

    // Hash password
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

    const query = `
      INSERT INTO users (
        email, 
        phone, 
        password_hash, 
        first_name, 
        last_name, 
        country_code,
        password_changed_at
      )
      VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
      RETURNING 
        id, email, phone, first_name, last_name, country_code,
        is_email_verified, is_phone_verified, is_2fa_enabled,
        kyc_status, account_status, failed_login_attempts,
        locked_until, last_failed_login, lockout_reason,
        last_login_at, password_changed_at, created_at, updated_at
    `;

    const values = [
      email || null,
      phone || null,
      passwordHash,
      firstName || null,
      lastName || null,
      countryCode,
    ];

    try {
      const result = await pool.query(query, values);
      return new User(result.rows[0]);
    } catch (error) {
      // Handle unique constraint violations
      if (error.code === "23505") {
        if (error.constraint === "users_email_key") {
          throw new Error("Email already registered");
        }
        if (error.constraint === "users_phone_key") {
          throw new Error("Phone number already registered");
        }
      }
      throw error;
    }
  }

  /**
   * Find user by email
   * @param {string} email - User email
   * @returns {Promise<User|null>} User instance or null
   */
  static async findByEmail(email) {
    const query = `
      SELECT 
        id, email, phone, first_name, last_name, country_code,
        is_email_verified, is_phone_verified, is_2fa_enabled,
        kyc_status, account_status, failed_login_attempts,
        locked_until, last_failed_login, lockout_reason,
        last_login_at, password_changed_at, password_hash,
        created_at, updated_at
      FROM users 
      WHERE email = $1
    `;

    const result = await pool.query(query, [email]);
    return result.rows[0] ? new User(result.rows[0]) : null;
  }

  /**
   * Find user by phone
   * @param {string} phone - User phone in E.164 format
   * @returns {Promise<User|null>} User instance or null
   */
  static async findByPhone(phone) {
    const query = `
      SELECT 
        id, email, phone, first_name, last_name, country_code,
        is_email_verified, is_phone_verified, is_2fa_enabled,
        kyc_status, account_status, failed_login_attempts,
        locked_until, last_failed_login, lockout_reason,
        last_login_at, password_changed_at, password_hash,
        created_at, updated_at
      FROM users 
      WHERE phone = $1
    `;

    const result = await pool.query(query, [phone]);
    return result.rows[0] ? new User(result.rows[0]) : null;
  }

  /**
   * Find user by ID
   * @param {string} id - User UUID
   * @returns {Promise<User|null>} User instance or null
   */
  static async findById(id) {
    const query = `
      SELECT 
        id, email, phone, first_name, last_name, country_code,
        is_email_verified, is_phone_verified, is_2fa_enabled,
        kyc_status, account_status, failed_login_attempts,
        locked_until, last_failed_login, lockout_reason,
        last_login_at, password_changed_at, password_hash,
        created_at, updated_at
      FROM users 
      WHERE id = $1
    `;

    const result = await pool.query(query, [id]);
    return result.rows[0] ? new User(result.rows[0]) : null;
  }

  /**
   * Find user by email or phone
   * @param {string} identifier - User email or phone
   * @returns {Promise<User|null>} User instance or null
   */
  static async findByEmailOrPhone(identifier) {
    // Basic heuristic: if it contains '@', assume it's an email
    if (identifier.includes("@")) {
      return await this.findByEmail(identifier);
    } else {
      return await this.findByPhone(identifier);
    }
  }

  /**
   * Verify user's password
   * @param {string} userId - User UUID
   * @param {string} password - Plain text password to verify
   * @returns {Promise<boolean>} True if password matches
   */
  static async verifyPassword(userId, password) {
    const query = "SELECT password_hash FROM users WHERE id = $1";
    const result = await pool.query(query, [userId]);

    if (result.rows.length === 0) {
      return false;
    }

    return await bcrypt.compare(password, result.rows[0].password_hash);
  }

  /**
   * Update user's email verification status
   * @param {string} userId - User UUID
   * @returns {Promise<void>}
   */
  static async markEmailAsVerified(userId) {
    const query = `
      UPDATE users 
      SET is_email_verified = TRUE, updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;
    await pool.query(query, [userId]);
  }

  /**
   * Update user's phone verification status
   * @param {string} userId - User UUID
   * @returns {Promise<void>}
   */
  static async markPhoneAsVerified(userId) {
    const query = `
      UPDATE users 
      SET is_phone_verified = TRUE, updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;
    await pool.query(query, [userId]);
  }

  /**
   * Increment failed login attempts and record timestamp
   * @param {string} userId - User UUID
   * @returns {Promise<number>} New failed attempts count
   */
  static async recordFailedLogin(userId) {
    const query = `
      UPDATE users 
      SET 
        failed_login_attempts = failed_login_attempts + 1,
        last_failed_login = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
      RETURNING failed_login_attempts
    `;
    const result = await pool.query(query, [userId]);
    return result.rows[0]?.failed_login_attempts || 0;
  }

  /**
   * Reset failed login attempts (called on successful login)
   * @param {string} userId - User UUID
   * @returns {Promise<void>}
   */
  static async resetFailedLoginAttempts(userId) {
    const query = `
      UPDATE users 
      SET 
        failed_login_attempts = 0,
        last_failed_login = NULL,
        lockout_reason = NULL,
        last_login_at = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;
    await pool.query(query, [userId]);
  }

  /**
   * Lock user account temporarily (for brute-force protection)
   * @param {string} userId - User UUID
   * @param {number} lockMinutes - Number of minutes to lock account
   * @param {string} reason - Reason for lockout
   * @returns {Promise<void>}
   */
  static async lockAccount(
    userId,
    lockMinutes = 30,
    reason = "too_many_attempts"
  ) {
    const query = `
      UPDATE users 
      SET 
        locked_until = CURRENT_TIMESTAMP + INTERVAL '${lockMinutes} minutes',
        lockout_reason = $2,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;
    await pool.query(query, [userId, reason]);
  }

  /**
   * Unlock user account manually
   * @param {string} userId - User UUID
   * @returns {Promise<void>}
   */
  static async unlockAccount(userId) {
    const query = `
      UPDATE users 
      SET 
        locked_until = NULL,
        failed_login_attempts = 0,
        lockout_reason = NULL,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;
    await pool.query(query, [userId]);
  }

  /**
   * Check if user account is currently locked
   * @param {string} userId - User UUID
   * @returns {Promise<boolean>} True if account is locked
   */
  static async isAccountLocked(userId) {
    const query = `
      SELECT locked_until 
      FROM users 
      WHERE id = $1 AND locked_until > CURRENT_TIMESTAMP
    `;
    const result = await pool.query(query, [userId]);
    return result.rows.length > 0;
  }

  /**
   * Get account lockout status with details
   * @param {string} userId - User UUID
   * @returns {Promise<Object|null>} Lockout details or null if not locked
   */
  static async getLockoutStatus(userId) {
    const query = `
      SELECT 
        locked_until, 
        lockout_reason,
        failed_login_attempts,
        last_failed_login
      FROM users 
      WHERE id = $1 AND locked_until > CURRENT_TIMESTAMP
    `;
    const result = await pool.query(query, [userId]);
    return result.rows[0] || null;
  }

  /**
   * Update user's password
   * @param {string} userId - User UUID
   * @param {string} newPassword - New plain text password
   * @returns {Promise<void>}
   */
  static async updatePassword(userId, newPassword) {
    const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    const query = `
      UPDATE users 
      SET 
        password_hash = $1,
        password_changed_at = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = $2
    `;
    await pool.query(query, [passwordHash, userId]);
  }

  /**
   * Get user's full profile (including sensitive fields for internal use)
   * @param {string} userId - User UUID
   * @returns {Promise<Object|null>} Full user data
   */
  static async getFullProfile(userId) {
    const query = `
      SELECT 
        id, email, phone, first_name, last_name, country_code,
        is_email_verified, is_phone_verified, is_2fa_enabled,
        totp_secret, kyc_status, kyc_data, account_status,
        failed_login_attempts, locked_until, last_failed_login,
        lockout_reason, last_login_at, password_changed_at,
        created_at, updated_at
      FROM users 
      WHERE id = $1
    `;
    const result = await pool.query(query, [userId]);
    return result.rows[0] || null;
  }

  /**
   * Get security events for a user
   * @param {string} userId - User UUID
   * @param {number} limit - Number of events to return
   * @returns {Promise<Array>} Security events
   */
  static async getSecurityEvents(userId, limit = 50) {
    const query = `
      SELECT 
        event_type, severity, ip_address, user_agent, details, created_at
      FROM security_events 
      WHERE user_id = $1 
      ORDER BY created_at DESC 
      LIMIT $2
    `;
    const result = await pool.query(query, [userId, limit]);
    return result.rows;
  }

  /**
   * Check if account needs to be locked based on failed attempts
   * @param {string} userId - User UUID
   * @param {number} maxAttempts - Maximum allowed failed attempts
   * @returns {Promise<boolean>} True if account should be locked
   */
  static async shouldLockAccount(userId, maxAttempts = 5) {
    const query = `
      SELECT failed_login_attempts 
      FROM users 
      WHERE id = $1
    `;
    const result = await pool.query(query, [userId]);
    const attempts = result.rows[0]?.failed_login_attempts || 0;
    return attempts >= maxAttempts;
  }

  // NEW METHODS FROM YOUR SECOND FILE (MERGED AND IMPROVED)

  /**
   * Check if user has recent password reset request (prevent spam)
   * @param {string} userId - User ID
   * @param {number} minutes - Time window in minutes (default 5)
   * @returns {Promise<boolean>}
   */
  static async hasRecentPasswordReset(userId, minutes = 5) {
    const query = `
      SELECT id 
      FROM password_reset_tokens
      WHERE user_id = $1 
      AND created_at > NOW() - INTERVAL '${minutes} minutes'
      AND is_used = false
      LIMIT 1
    `;
    
    const result = await pool.query(query, [userId]);
    return result.rows.length > 0;
  }

  /**
   * Store password reset token with additional security context
   * @param {string} userId - User ID
   * @param {string} tokenHash - SHA-256 hash of the reset token
   * @param {string} ipAddress - Requester's IP address
   * @param {string} userAgent - Requester's user agent
   * @returns {Promise<object>} - Created reset record
   */
  static async storePasswordResetToken(userId, tokenHash, ipAddress = null, userAgent = null) {
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes

    const query = `
      INSERT INTO password_reset_tokens 
      (user_id, token_hash, expires_at, ip_address, user_agent)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING id, expires_at
    `;

    const result = await pool.query(query, [
      userId,
      tokenHash,
      expiresAt,
      ipAddress,
      userAgent
    ]);

    return result.rows[0];
  }

  /**
   * Find password reset token by hash with user info
   * @param {string} tokenHash - SHA-256 hash of the reset token
   * @returns {Promise<object|null>} - Reset record with user info
   */
  static async findResetToken(tokenHash) {
    const query = `
      SELECT 
        pr.id,
        pr.user_id as "userId",
        pr.expires_at as "expiresAt",
        pr.is_used as "isUsed",
        u.email,
        u.phone,
        u.first_name as "firstName",
        u.last_name as "lastName",
        u.password_hash,
        u.account_status
      FROM password_reset_tokens pr
      INNER JOIN users u ON pr.user_id = u.id
      WHERE pr.token_hash = $1
      AND u.account_status = 'active'
      LIMIT 1
    `;

    const result = await pool.query(query, [tokenHash]);
    return result.rows.length > 0 ? result.rows[0] : null;
  }

  /**
   * Mark password reset token as used
   * @param {string} resetId - Reset record ID
   * @returns {Promise<void>}
   */
  static async markResetTokenAsUsed(resetId) {
    const query = `
      UPDATE password_reset_tokens 
      SET is_used = true, 
          used_at = CURRENT_TIMESTAMP,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = $1
    `;

    await pool.query(query, [resetId]);
  }

  /**
   * Generate a secure random token for password reset
   * @returns {string} - Random token
   */
  static generateResetToken() {
    return crypto.randomBytes(32).toString('hex');
  }

  /**
   * Hash a token using SHA-256
   * @param {string} token - Plain token
   * @returns {string} - SHA-256 hash
   */
  static hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
  }

  toJSON() {
    return {
      id: this.id,
      email: this.email,
      phone: this.phone,
      firstName: this.firstName,
      lastName: this.lastName,
      countryCode: this.countryCode,
      isEmailVerified: this.isEmailVerified,
      isPhoneVerified: this.isPhoneVerified,
      is2faEnabled: this.is2faEnabled,
      kycStatus: this.kycStatus,
      accountStatus: this.accountStatus,
      failedLoginAttempts: this.failedLoginAttempts,
      isLocked: this.lockedUntil && new Date(this.lockedUntil) > new Date(),
      lockedUntil: this.lockedUntil,
      lastLoginAt: this.lastLoginAt,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  }

  /**
   * Get minimal user data for internal use
   * @returns {Object} User data with security fields
   */
  toInternalJSON() {
    return {
      id: this.id,
      email: this.email,
      phone: this.phone,
      firstName: this.firstName,
      lastName: this.lastName,
      countryCode: this.countryCode,
      isEmailVerified: this.isEmailVerified,
      isPhoneVerified: this.isPhoneVerified,
      is2faEnabled: this.is2faEnabled,
      kycStatus: this.kycStatus,
      accountStatus: this.accountStatus,
      failedLoginAttempts: this.failedLoginAttempts,
      lockedUntil: this.lockedUntil,
      lastFailedLogin: this.lastFailedLogin,
      lockoutReason: this.lockoutReason,
      lastLoginAt: this.lastLoginAt,
      passwordChangedAt: this.passwordChangedAt,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  }
}

module.exports = User;









// // src/models/User.js
// const bcrypt = require("bcryptjs");
// const { pgPool: pool } = require("../config/database");

// const BCRYPT_ROUNDS = 12; // Cost factor for password hashing

// class User {
//   constructor(userData) {
//     this.id = userData.id;
//     this.email = userData.email;
//     this.phone = userData.phone;
//     this.firstName = userData.first_name;
//     this.lastName = userData.last_name;
//     this.countryCode = userData.country_code;
//     this.isEmailVerified = userData.is_email_verified;
//     this.isPhoneVerified = userData.is_phone_verified;
//     this.is2faEnabled = userData.is_2fa_enabled;
//     this.kycStatus = userData.kyc_status;
//     this.accountStatus = userData.account_status;
//     this.failedLoginAttempts = userData.failed_login_attempts;
//     this.lockedUntil = userData.locked_until;
//     this.lastFailedLogin = userData.last_failed_login;
//     this.lockoutReason = userData.lockout_reason;
//     this.lastLoginAt = userData.last_login_at;
//     this.passwordChangedAt = userData.password_changed_at;
//     this.createdAt = userData.created_at;
//     this.updatedAt = userData.updated_at;
//     this.password_hash = userData.password_hash;
//     // NEVER store password_hash in memory
//     // Add to your User constructor in user.js:
//     this.lockedUntil = userData.locked_until;
//     this.lastFailedLogin = userData.last_failed_login; // You might want to add this column
//     this.lockoutReason = userData.lockout_reason; // You might want to add this column
//   }

//   /**
//    * Log security event
//    * @param {Object} eventData - Security event data
//    * @returns {Promise<Object>} - The inserted security event
//    */
//   static async logSecurityEvent(eventData) {
//     const {
//       userId,
//       eventType,
//       severity = "medium",
//       ipAddress = null,
//       userAgent = null,
//       details = null,
//     } = eventData;

//     const query = `
//       INSERT INTO security_events (
//         user_id, event_type, severity, ip_address, user_agent, details
//       )
//       VALUES ($1, $2, $3, $4, $5, $6)
//       RETURNING id
//     `;

//     const result = await pool.query(query, [
//       userId,
//       eventType,
//       severity,
//       ipAddress,
//       userAgent,
//       details,
//     ]);

//     return result.rows[0];
//   }

//   /**
//    * Create a new user in the database
//    * @param {Object} userData - User registration data
//    * @returns {Promise<User>} Created user instance (without password)
//    */
//   static async create({
//     email,
//     phone,
//     password,
//     firstName,
//     lastName,
//     countryCode,
//   }) {
//     // Validate that at least email or phone is provided
//     if (!email && !phone) {
//       throw new Error("Either email or phone number is required");
//     }

//     // Hash password
//     const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

//     const query = `
//       INSERT INTO users (
//         email, 
//         phone, 
//         password_hash, 
//         first_name, 
//         last_name, 
//         country_code,
//         password_changed_at
//       )
//       VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
//       RETURNING 
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         kyc_status, account_status, failed_login_attempts,
//         locked_until, last_failed_login, lockout_reason,
//         last_login_at, password_changed_at, created_at, updated_at
//     `;

//     const values = [
//       email || null,
//       phone || null,
//       passwordHash,
//       firstName || null,
//       lastName || null,
//       countryCode,
//     ];

//     try {
//       const result = await pool.query(query, values);
//       return new User(result.rows[0]);
//     } catch (error) {
//       // Handle unique constraint violations
//       if (error.code === "23505") {
//         if (error.constraint === "users_email_key") {
//           throw new Error("Email already registered");
//         }
//         if (error.constraint === "users_phone_key") {
//           throw new Error("Phone number already registered");
//         }
//       }
//       throw error;
//     }
//   }

//   /**
//    * Find user by email
//    * @param {string} email - User email
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findByEmail(email) {
//     const query = `
//       SELECT 
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         kyc_status, account_status, failed_login_attempts,
//         locked_until, last_failed_login, lockout_reason,
//         last_login_at, password_changed_at, password_hash,
//         created_at, updated_at
//       FROM users 
//       WHERE email = $1
//     `;

//     const result = await pool.query(query, [email]);
//     return result.rows[0] ? new User(result.rows[0]) : null;
//   }

//   /**
//    * Find user by phone
//    * @param {string} phone - User phone in E.164 format
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findByPhone(phone) {
//     const query = `
//       SELECT 
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         kyc_status, account_status, failed_login_attempts,
//         locked_until, last_failed_login, lockout_reason,
//         last_login_at, password_changed_at, password_hash,
//         created_at, updated_at
//       FROM users 
//       WHERE phone = $1
//     `;

//     const result = await pool.query(query, [phone]);
//     return result.rows[0] ? new User(result.rows[0]) : null;
//   }

//   /**
//    * Find user by ID
//    * @param {string} id - User UUID
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findById(id) {
//     const query = `
//       SELECT 
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         kyc_status, account_status, failed_login_attempts,
//         locked_until, last_failed_login, lockout_reason,
//         last_login_at, password_changed_at, password_hash,
//         created_at, updated_at
//       FROM users 
//       WHERE id = $1
//     `;

//     const result = await pool.query(query, [id]);
//     return result.rows[0] ? new User(result.rows[0]) : null;
//   }

//   /**
//    * Find user by email or phone
//    * @param {string} identifier - User email or phone
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findByEmailOrPhone(identifier) {
//     // Basic heuristic: if it contains '@', assume it's an email
//     if (identifier.includes("@")) {
//       return await this.findByEmail(identifier);
//     } else {
//       return await this.findByPhone(identifier);
//     }
//   }

//   /**
//    * Verify user's password
//    * @param {string} userId - User UUID
//    * @param {string} password - Plain text password to verify
//    * @returns {Promise<boolean>} True if password matches
//    */
//   static async verifyPassword(userId, password) {
//     const query = "SELECT password_hash FROM users WHERE id = $1";
//     const result = await pool.query(query, [userId]);

//     if (result.rows.length === 0) {
//       return false;
//     }

//     return await bcrypt.compare(password, result.rows[0].password_hash);
//   }

//   /**
//    * Update user's email verification status
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async markEmailAsVerified(userId) {
//     const query = `
//       UPDATE users 
//       SET is_email_verified = TRUE, updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Update user's phone verification status
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async markPhoneAsVerified(userId) {
//     const query = `
//       UPDATE users 
//       SET is_phone_verified = TRUE, updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Increment failed login attempts and record timestamp
//    * @param {string} userId - User UUID
//    * @returns {Promise<number>} New failed attempts count
//    */
//   static async recordFailedLogin(userId) {
//     const query = `
//       UPDATE users 
//       SET 
//         failed_login_attempts = failed_login_attempts + 1,
//         last_failed_login = CURRENT_TIMESTAMP,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//       RETURNING failed_login_attempts
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows[0]?.failed_login_attempts || 0;
//   }

//   /**
//    * Reset failed login attempts (called on successful login)
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async resetFailedLoginAttempts(userId) {
//     const query = `
//       UPDATE users 
//       SET 
//         failed_login_attempts = 0,
//         last_failed_login = NULL,
//         lockout_reason = NULL,
//         last_login_at = CURRENT_TIMESTAMP,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Lock user account temporarily (for brute-force protection)
//    * @param {string} userId - User UUID
//    * @param {number} lockMinutes - Number of minutes to lock account
//    * @param {string} reason - Reason for lockout
//    * @returns {Promise<void>}
//    */
//   static async lockAccount(
//     userId,
//     lockMinutes = 30,
//     reason = "too_many_attempts"
//   ) {
//     const query = `
//       UPDATE users 
//       SET 
//         locked_until = CURRENT_TIMESTAMP + INTERVAL '${lockMinutes} minutes',
//         lockout_reason = $2,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId, reason]);
//   }

//   /**
//    * Unlock user account manually
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async unlockAccount(userId) {
//     const query = `
//       UPDATE users 
//       SET 
//         locked_until = NULL,
//         failed_login_attempts = 0,
//         lockout_reason = NULL,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Check if user account is currently locked
//    * @param {string} userId - User UUID
//    * @returns {Promise<boolean>} True if account is locked
//    */
//   static async isAccountLocked(userId) {
//     const query = `
//       SELECT locked_until 
//       FROM users 
//       WHERE id = $1 AND locked_until > CURRENT_TIMESTAMP
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows.length > 0;
//   }

//   /**
//    * Get account lockout status with details
//    * @param {string} userId - User UUID
//    * @returns {Promise<Object|null>} Lockout details or null if not locked
//    */
//   static async getLockoutStatus(userId) {
//     const query = `
//       SELECT 
//         locked_until, 
//         lockout_reason,
//         failed_login_attempts,
//         last_failed_login
//       FROM users 
//       WHERE id = $1 AND locked_until > CURRENT_TIMESTAMP
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows[0] || null;
//   }

//   /**
//    * Update user's password
//    * @param {string} userId - User UUID
//    * @param {string} newPassword - New plain text password
//    * @returns {Promise<void>}
//    */
//   static async updatePassword(userId, newPassword) {
//     const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
//     const query = `
//       UPDATE users 
//       SET 
//         password_hash = $1,
//         password_changed_at = CURRENT_TIMESTAMP,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $2
//     `;
//     await pool.query(query, [passwordHash, userId]);
//   }

//   /**
//    * Get user's full profile (including sensitive fields for internal use)
//    * @param {string} userId - User UUID
//    * @returns {Promise<Object|null>} Full user data
//    */
//   static async getFullProfile(userId) {
//     const query = `
//       SELECT 
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         totp_secret, kyc_status, kyc_data, account_status,
//         failed_login_attempts, locked_until, last_failed_login,
//         lockout_reason, last_login_at, password_changed_at,
//         created_at, updated_at
//       FROM users 
//       WHERE id = $1
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows[0] || null;
//   }

//   /**
//    * Log security event
//    * @param {Object} eventData - Security event data
//    * @returns {Promise<void>}
//    */
//   static async logSecurityEvent(eventData) {
//     const {
//       userId,
//       eventType,
//       severity = "medium",
//       ipAddress = null,
//       userAgent = null,
//       details = null,
//     } = eventData;

//     const query = `
//       INSERT INTO security_events (
//         user_id, event_type, severity, ip_address, user_agent, details
//       )
//       VALUES ($1, $2, $3, $4, $5, $6)
//     `;

//     await pool.query(query, [
//       userId,
//       eventType,
//       severity,
//       ipAddress,
//       userAgent,
//       details,
//     ]);
//   }

//   /**
//    * Get security events for a user
//    * @param {string} userId - User UUID
//    * @param {number} limit - Number of events to return
//    * @returns {Promise<Array>} Security events
//    */
//   static async getSecurityEvents(userId, limit = 50) {
//     const query = `
//       SELECT 
//         event_type, severity, ip_address, user_agent, details, created_at
//       FROM security_events 
//       WHERE user_id = $1 
//       ORDER BY created_at DESC 
//       LIMIT $2
//     `;
//     const result = await pool.query(query, [userId, limit]);
//     return result.rows;
//   }

//   /**
//    * Check if account needs to be locked based on failed attempts
//    * @param {string} userId - User UUID
//    * @param {number} maxAttempts - Maximum allowed failed attempts
//    * @returns {Promise<boolean>} True if account should be locked
//    */
//   static async shouldLockAccount(userId, maxAttempts = 5) {
//     const query = `
//       SELECT failed_login_attempts 
//       FROM users 
//       WHERE id = $1
//     `;
//     const result = await pool.query(query, [userId]);
//     const attempts = result.rows[0]?.failed_login_attempts || 0;
//     return attempts >= maxAttempts;
//   }

//   /**
//    * Get sanitized user data for API responses
//    * @returns {Object} Safe user data (no sensitive fields)
//    */

//     /**
//    * Store password reset token for a user
//    * @param {string} userId - User UUID
//    * @param {string} tokenHash - Hashed password reset token
//    * @returns {Promise<void>}
//    */
//   static async storePasswordResetToken(userId, tokenHash) {
//     const query = `
//       INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
//       VALUES ($1, $2, CURRENT_TIMESTAMP + INTERVAL '15 minutes')
//     `;
//     await pool.query(query, [userId, tokenHash]);
//   }

//   /**
//    * Find a password reset token record
//    * @param {string} tokenHash - SHA256 hashed reset token
//    * @returns {Promise<Object|null>} Token record or null
//    */
//   static async findResetToken(tokenHash) {
//     const query = `
//       SELECT id, user_id, token_hash, is_used, expires_at, created_at
//       FROM password_reset_tokens
//       WHERE token_hash = $1
//     `;
//     const result = await pool.query(query, [tokenHash]);
//     return result.rows[0] || null;
//   }

//   /**
//    * Mark password reset token as used
//    * @param {string} tokenId - Token record ID
//    * @returns {Promise<void>}
//    */
//   static async markResetTokenAsUsed(tokenId) {
//     const query = `
//       UPDATE password_reset_tokens
//       SET is_used = TRUE, used_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [tokenId]);
//   }

//   /**
//    * Check if user has requested a password reset recently (rate limiting)
//    * @param {string} userId - User UUID
//    * @param {number} minutes - Cooldown period (e.g. 5 minutes)
//    * @returns {Promise<boolean>} True if recent reset found
//    */
//   static async hasRecentPasswordReset(userId, minutes = 5) {
//     const query = `
//       SELECT 1 
//       FROM password_reset_tokens
//       WHERE user_id = $1
//         AND created_at > CURRENT_TIMESTAMP - INTERVAL '${minutes} minutes'
//       ORDER BY created_at DESC
//       LIMIT 1
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows.length > 0;
//   }

//   toJSON() {
//     return {
//       id: this.id,
//       email: this.email,
//       phone: this.phone,
//       firstName: this.firstName,
//       lastName: this.lastName,
//       countryCode: this.countryCode,
//       isEmailVerified: this.isEmailVerified,
//       isPhoneVerified: this.isPhoneVerified,
//       is2faEnabled: this.is2faEnabled,
//       kycStatus: this.kycStatus,
//       accountStatus: this.accountStatus,
//       failedLoginAttempts: this.failedLoginAttempts,
//       isLocked: this.lockedUntil && new Date(this.lockedUntil) > new Date(),
//       lockedUntil: this.lockedUntil,
//       lastLoginAt: this.lastLoginAt,
//       createdAt: this.createdAt,
//       updatedAt: this.updatedAt,
//     };
//   }

//   /**
//    * Get minimal user data for internal use
//    * @returns {Object} User data with security fields
//    */
//   toInternalJSON() {
//     return {
//       id: this.id,
//       email: this.email,
//       phone: this.phone,
//       firstName: this.firstName,
//       lastName: this.lastName,
//       countryCode: this.countryCode,
//       isEmailVerified: this.isEmailVerified,
//       isPhoneVerified: this.isPhoneVerified,
//       is2faEnabled: this.is2faEnabled,
//       kycStatus: this.kycStatus,
//       accountStatus: this.accountStatus,
//       failedLoginAttempts: this.failedLoginAttempts,
//       lockedUntil: this.lockedUntil,
//       lastFailedLogin: this.lastFailedLogin,
//       lockoutReason: this.lockoutReason,
//       lastLoginAt: this.lastLoginAt,
//       passwordChangedAt: this.passwordChangedAt,
//       createdAt: this.createdAt,
//       updatedAt: this.updatedAt,
//     };
//   }
// }

// module.exports = User;








// // src/models/User.js
// const bcrypt = require("bcryptjs");
// // `src/config/database` exports { pgPool, redisClient }.
// // Use the named `pgPool` and alias to `pool` so the rest of this module
// // can continue calling `pool.query` / `pool.end`.
// const { pgPool: pool } = require("../config/database");

// const BCRYPT_ROUNDS = 12; // Cost factor for password hashing

// class User {
//   constructor(userData) {
//     this.id = userData.id;
//     this.email = userData.email;
//     this.phone = userData.phone;
//     this.firstName = userData.first_name;
//     this.lastName = userData.last_name;
//     this.countryCode = userData.country_code;
//     this.isEmailVerified = userData.is_email_verified;
//     this.isPhoneVerified = userData.is_phone_verified;
//     this.is2faEnabled = userData.is_2fa_enabled;
//     this.kycStatus = userData.kyc_status;
//     this.accountStatus = userData.account_status;
//     this.failedLoginAttempts = userData.failed_login_attempts;
//     this.lastLoginAt = userData.last_login_at;
//     this.passwordChangedAt = userData.password_changed_at;
//     this.createdAt = userData.created_at;
//     this.updatedAt = userData.updated_at;
//     this.password_hash = userData.password_hash; // ✅ Add this
//     // NEVER store password_hash in memory
//   }

//   /**
//    * Create a new user in the database
//    * @param {Object} userData - User registration data
//    * @returns {Promise<User>} Created user instance (without password)
//    */
//   static async create({
//     email,
//     phone,
//     password,
//     firstName,
//     lastName,
//     countryCode,
//   }) {
//     // Validate that at least email or phone is provided
//     if (!email && !phone) {
//       throw new Error("Either email or phone number is required");
//     }

//     // Hash password
//     const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

//     const query = `
//       INSERT INTO users (
//         email,
//         phone,
//         password_hash,
//         first_name,
//         last_name,
//         country_code,
//         password_changed_at
//       )
//       VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
//       RETURNING
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         kyc_status, account_status, failed_login_attempts,
//         last_login_at, password_changed_at, created_at, updated_at
//     `;

//     const values = [
//       email || null,
//       phone || null,
//       passwordHash,
//       firstName || null,
//       lastName || null,
//       countryCode,
//     ];

//     try {
//       const result = await pool.query(query, values);
//       return new User(result.rows[0]);
//     } catch (error) {
//       // Handle unique constraint violations
//       if (error.code === "23505") {
//         if (error.constraint === "users_email_key") {
//           throw new Error("Email already registered");
//         }
//         if (error.constraint === "users_phone_key") {
//           throw new Error("Phone number already registered");
//         }
//       }
//       throw error;
//     }
//   }

//   /**
//    * Find user by email
//    * @param {string} email - User email
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findByEmail(email) {
//     const query = `
//     SELECT
//       id, email, phone, first_name, last_name, country_code,
//       is_email_verified, is_phone_verified, is_2fa_enabled,
//       kyc_status, account_status, failed_login_attempts,
//       last_login_at, password_changed_at, password_hash,
//       created_at, updated_at
//     FROM users
//     WHERE email = $1
//   `;

//     const result = await pool.query(query, [email]);
//     return result.rows[0] ? new User(result.rows[0]) : null;
//   }

//   /**

//   * Find user by phone
//  * @param {string} phone - User phone in E.164 format
//  * @returns {Promise<User|null>} User instance or null
//  */
//   static async findByPhone(phone) {
//     const query = `
//     SELECT
//       id, email, phone, first_name, last_name, country_code,
//       is_email_verified, is_phone_verified, is_2fa_enabled,
//       kyc_status, account_status, failed_login_attempts,
//       last_login_at, password_changed_at, password_hash,
//       created_at, updated_at
//     FROM users
//     WHERE phone = $1
//   `;

//     const result = await pool.query(query, [phone]);
//     return result.rows[0] ? new User(result.rows[0]) : null;
//   }

//   /**
//    * Find user by ID
//    * @param {string} id - User UUID
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findById(id) {
//     const query = `
//       SELECT
//       id, email, phone, first_name, last_name, country_code,
//       is_email_verified, is_phone_verified, is_2fa_enabled,
//       kyc_status, account_status, failed_login_attempts,
//       last_login_at, password_changed_at, password_hash,
//       created_at, updated_at
//     FROM users
//       WHERE id = $1
//     `;

//     const result = await pool.query(query, [id]);
//     return result.rows[0] ? new User(result.rows[0]) : null;
//   }

//   /**
//    * Find user by email or phone
//    * @param {string} identifier - User email or phone
//    * @returns {Promise<User|null>} User instance or null
//    */
//   static async findByEmailOrPhone(identifier) {
//     // Basic heuristic: if it contains '@', assume it's an email
//     if (identifier.includes("@")) {
//       return await this.findByEmail(identifier);
//     } else {
//       return await this.findByPhone(identifier);
//     }
//   }

//   /**
//    * Verify user's password
//    * @param {string} userId - User UUID
//    * @param {string} password - Plain text password to verify
//    * @returns {Promise<boolean>} True if password matches
//    */
//   static async verifyPassword(userId, password) {
//     const query = "SELECT password_hash FROM users WHERE id = $1";
//     const result = await pool.query(query, [userId]);

//     if (result.rows.length === 0) {
//       return false;
//     }

//     return await bcrypt.compare(password, result.rows[0].password_hash);
//   }

//   /**
//    * Update user's email verification status
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async markEmailAsVerified(userId) {
//     const query = `
//       UPDATE users
//       SET is_email_verified = TRUE, updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Update user's phone verification status
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async markPhoneAsVerified(userId) {
//     const query = `
//       UPDATE users
//       SET is_phone_verified = TRUE, updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Increment failed login attempts
//    * @param {string} userId - User UUID
//    * @returns {Promise<number>} New failed attempts count
//    */
//   static async incrementFailedLoginAttempts(userId) {
//     const query = `
//       UPDATE users
//       SET
//         failed_login_attempts = failed_login_attempts + 1,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//       RETURNING failed_login_attempts
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows[0]?.failed_login_attempts || 0;
//   }

//   /**
//    * Reset failed login attempts (called on successful login)
//    * @param {string} userId - User UUID
//    * @returns {Promise<void>}
//    */
//   static async resetFailedLoginAttempts(userId) {
//     const query = `
//       UPDATE users
//       SET
//         failed_login_attempts = 0,
//         last_login_at = CURRENT_TIMESTAMP,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Lock user account temporarily (for brute-force protection)
//    * @param {string} userId - User UUID
//    * @param {number} lockMinutes - Number of minutes to lock account
//    * @returns {Promise<void>}
//    */
//   static async lockAccount(userId, lockMinutes = 30) {
//     const query = `
//       UPDATE users
//       SET
//         locked_until = CURRENT_TIMESTAMP + INTERVAL '${lockMinutes} minutes',
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $1
//     `;
//     await pool.query(query, [userId]);
//   }

//   /**
//    * Check if user account is currently locked
//    * @param {string} userId - User UUID
//    * @returns {Promise<boolean>} True if account is locked
//    */
//   static async isAccountLocked(userId) {
//     const query = `
//       SELECT locked_until
//       FROM users
//       WHERE id = $1 AND locked_until > CURRENT_TIMESTAMP
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows.length > 0;
//   }

//   /**
//    * Update user's password
//    * @param {string} userId - User UUID
//    * @param {string} newPassword - New plain text password
//    * @returns {Promise<void>}
//    */
//   static async updatePassword(userId, newPassword) {
//     const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
//     const query = `
//       UPDATE users
//       SET
//         password_hash = $1,
//         password_changed_at = CURRENT_TIMESTAMP,
//         updated_at = CURRENT_TIMESTAMP
//       WHERE id = $2
//     `;
//     await pool.query(query, [passwordHash, userId]);
//   }

//   /**
//    * Get user's full profile (including sensitive fields for internal use)
//    * @param {string} userId - User UUID
//    * @returns {Promise<Object|null>} Full user data
//    */
//   static async getFullProfile(userId) {
//     const query = `
//       SELECT
//         id, email, phone, first_name, last_name, country_code,
//         is_email_verified, is_phone_verified, is_2fa_enabled,
//         totp_secret, kyc_status, kyc_data, account_status,
//         failed_login_attempts, locked_until, last_login_at,
//         password_changed_at, created_at, updated_at
//       FROM users
//       WHERE id = $1
//     `;
//     const result = await pool.query(query, [userId]);
//     return result.rows[0] || null;
//   }

//   /**
//    * Get sanitized user data for API responses
//    * @returns {Object} Safe user data (no sensitive fields)
//    */
//   toJSON() {
//     return {
//       id: this.id,
//       email: this.email,
//       phone: this.phone,
//       firstName: this.firstName,
//       lastName: this.lastName,
//       countryCode: this.countryCode,
//       isEmailVerified: this.isEmailVerified,
//       isPhoneVerified: this.isPhoneVerified,
//       is2faEnabled: this.is2faEnabled,
//       kycStatus: this.kycStatus,
//       accountStatus: this.accountStatus,
//       createdAt: this.createdAt,
//       updatedAt: this.updatedAt,
//     };
//   }
// }

// module.exports = User;
