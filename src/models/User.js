// src/models/User.js
const bcrypt = require('bcryptjs');
// `src/config/database` exports { pgPool, redisClient }.
// Use the named `pgPool` and alias to `pool` so the rest of this module
// can continue calling `pool.query` / `pool.end`.
const { pgPool: pool } = require('../config/database');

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
    this.lastLoginAt = userData.last_login_at;
    this.passwordChangedAt = userData.password_changed_at;
    this.createdAt = userData.created_at;
    this.updatedAt = userData.updated_at;
    // NEVER store password_hash in memory
  }

  /**
   * Create a new user in the database
   * @param {Object} userData - User registration data
   * @returns {Promise<User>} Created user instance (without password)
   */
  static async create({ email, phone, password, firstName, lastName, countryCode }) {
    // Validate that at least email or phone is provided
    if (!email && !phone) {
      throw new Error('Either email or phone number is required');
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
        last_login_at, password_changed_at, created_at, updated_at
    `;

    const values = [
      email || null,
      phone || null,
      passwordHash,
      firstName || null,
      lastName || null,
      countryCode
    ];

    try {
      const result = await pool.query(query, values);
      return new User(result.rows[0]);
    } catch (error) {
      // Handle unique constraint violations
      if (error.code === '23505') {
        if (error.constraint === 'users_email_key') {
          throw new Error('Email already registered');
        }
        if (error.constraint === 'users_phone_key') {
          throw new Error('Phone number already registered');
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
        last_login_at, password_changed_at, created_at, updated_at
      FROM users 
      WHERE email = $1
    `;

    const result = await pool.query(query, [email]);
    return result.rows[0] ? new User(result.rows[0]) : null;
  }

  /**
   * Find user by phone number
   * @param {string} phone - User phone in E.164 format
   * @returns {Promise<User|null>} User instance or null
   */
  static async findByPhone(phone) {
    const query = `
      SELECT 
        id, email, phone, first_name, last_name, country_code,
        is_email_verified, is_phone_verified, is_2fa_enabled,
        kyc_status, account_status, failed_login_attempts,
        last_login_at, password_changed_at, created_at, updated_at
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
        last_login_at, password_changed_at, created_at, updated_at
      FROM users 
      WHERE id = $1
    `;

    const result = await pool.query(query, [id]);
    return result.rows[0] ? new User(result.rows[0]) : null;
  }

  /**
   * Verify user's password
   * @param {string} userId - User UUID
   * @param {string} password - Plain text password to verify
   * @returns {Promise<boolean>} True if password matches
   */
  static async verifyPassword(userId, password) {
    const query = 'SELECT password_hash FROM users WHERE id = $1';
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
   * Increment failed login attempts
   * @param {string} userId - User UUID
   * @returns {Promise<number>} New failed attempts count
   */
  static async incrementFailedLoginAttempts(userId) {
    const query = `
      UPDATE users 
      SET 
        failed_login_attempts = failed_login_attempts + 1,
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
   * @returns {Promise<void>}
   */
  static async lockAccount(userId, lockMinutes = 30) {
    const query = `
      UPDATE users 
      SET 
        locked_until = CURRENT_TIMESTAMP + INTERVAL '${lockMinutes} minutes',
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
        failed_login_attempts, locked_until, last_login_at,
        password_changed_at, created_at, updated_at
      FROM users 
      WHERE id = $1
    `;
    const result = await pool.query(query, [userId]);
    return result.rows[0] || null;
  }

  /**
   * Get sanitized user data for API responses
   * @returns {Object} Safe user data (no sensitive fields)
   */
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
      createdAt: this.createdAt,
      updatedAt: this.updatedAt
    };
  }
}

module.exports = User;