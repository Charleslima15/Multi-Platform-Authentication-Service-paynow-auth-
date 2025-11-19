// src/services/twoFactor.service.js
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const { pgPool } = require('../config/database'); // ✅ Use your pgPool
const logger = require('../config/logger'); // ✅ Use your logger path

// Encryption key for secrets (should be in .env in production)
const ENCRYPTION_KEY = process.env.TWOFA_ENCRYPTION_KEY || crypto.randomBytes(32).toString('hex');
const ALGORITHM = 'aes-256-gcm';

class TwoFactorService {
  /**
   * Encrypt a secret before storing in database
   */
  encryptSecret(text) {
    const iv = crypto.randomBytes(16);
    const key = Buffer.from(ENCRYPTION_KEY.slice(0, 64), 'hex');
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
    
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    
    const authTag = cipher.getAuthTag();
    
    // Return: iv:authTag:encrypted
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted}`;
  }

  /**
   * Decrypt a secret retrieved from database
   */
  decryptSecret(encryptedText) {
    const parts = encryptedText.split(':');
    const iv = Buffer.from(parts[0], 'hex');
    const authTag = Buffer.from(parts[1], 'hex');
    const encrypted = parts[2];
    
    const key = Buffer.from(ENCRYPTION_KEY.slice(0, 64), 'hex');
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    
    return decrypted;
  }

  /**
   * Generate a new TOTP secret for a user
   */
  generateSecret(userEmail) {
    const secret = speakeasy.generateSecret({
      name: `PayNow Africa (${userEmail})`,
      issuer: 'PayNow Africa',
      length: 32 // 256-bit secret
    });

    return {
      secret: secret.base32, // Store this (encrypted)
      otpauthUrl: secret.otpauth_url // For QR code generation
    };
  }

  /**
   * Generate cryptographically secure backup codes
   */
  async generateBackupCodes(count = 10) {
    const codes = [];
    
    for (let i = 0; i < count; i++) {
      // Generate 8-character alphanumeric code
      const code = crypto.randomBytes(4).toString('hex').toUpperCase();
      codes.push(code);
    }

    // Hash the codes before storing (like passwords)
    const hashedCodes = await Promise.all(
      codes.map(code => bcrypt.hash(code, 10))
    );

    return {
      plainCodes: codes, // Show to user once
      hashedCodes // Store in database
    };
  }

  /**
   * Generate QR code as data URL
   */
  async generateQRCode(otpauthUrl) {
    try {
      const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl, {
        width: 300,
        margin: 1,
        color: {
          dark: '#000000',
          light: '#FFFFFF'
        }
      });
      return qrCodeDataUrl;
    } catch (error) {
      logger.error('QR code generation failed:', error);
      throw new Error('Failed to generate QR code');
    }
  }

  /**
   * Verify a TOTP token
   */
  verifyToken(secret, token) {
    return speakeasy.totp.verify({
      secret: secret,
      encoding: 'base32',
      token: token,
      window: 1 // Accept tokens from ±30 seconds (prevents clock drift issues)
    });
  }

  /**
   * Verify a backup code
   */
  async verifyBackupCode(hashedCodes, providedCode) {
    for (let i = 0; i < hashedCodes.length; i++) {
      const isValid = await bcrypt.compare(providedCode, hashedCodes[i]);
      if (isValid) {
        return { valid: true, codeIndex: i };
      }
    }
    return { valid: false, codeIndex: -1 };
  }

  /**
   * Initialize 2FA setup for a user (create pending configuration)
   */
  async initiate2FA(userId, userEmail) {
    const client = await pgPool.connect(); // ✅ Use pgPool
    
    try {
      await client.query('BEGIN');

      // Check if user already has 2FA
      const existingResult = await client.query(
        'SELECT id, enabled FROM two_factor_auth WHERE user_id = $1',
        [userId]
      );

      if (existingResult.rows.length > 0 && existingResult.rows[0].enabled) {
        throw new Error('2FA is already enabled for this account');
      }

      // Generate secret and backup codes
      const { secret, otpauthUrl } = this.generateSecret(userEmail);
      const { plainCodes, hashedCodes } = await this.generateBackupCodes();
      
      // Encrypt the secret
      const encryptedSecret = this.encryptSecret(secret);

      // Store or update 2FA configuration (not enabled yet)
      if (existingResult.rows.length > 0) {
        // Update existing pending setup
        await client.query(
          `UPDATE two_factor_auth 
           SET secret = $1, backup_codes = $2, enabled = false, 
               verified_at = NULL, updated_at = CURRENT_TIMESTAMP
           WHERE user_id = $3`,
          [encryptedSecret, hashedCodes, userId]
        );
      } else {
        // Create new pending setup
        await client.query(
          `INSERT INTO two_factor_auth (user_id, secret, backup_codes, enabled)
           VALUES ($1, $2, $3, false)`,
          [userId, encryptedSecret, hashedCodes]
        );
      }

      await client.query('COMMIT');

      // Generate QR code
      const qrCode = await this.generateQRCode(otpauthUrl);

      logger.info(`2FA setup initiated for user ${userId}`);

      return {
        qrCode,
        secret, // Return unencrypted for manual entry (some apps don't support QR)
        backupCodes: plainCodes // Show these ONCE - user must save them
      };

    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('2FA initiation failed:', error);
      throw error;
    } finally {
      client.release();
    }
  }

  /**
   * Get 2FA configuration for a user
   */
  async get2FAConfig(userId) {
    const result = await pgPool.query( // ✅ Use pgPool directly for simple queries
      'SELECT * FROM two_factor_auth WHERE user_id = $1',
      [userId]
    );

    return result.rows[0] || null;
  }

  /**
   * Complete 2FA setup by verifying first token
   */
  async verifyAndEnable2FA(userId, token) {
    const client = await pgPool.connect(); // ✅ Use pgPool
    
    try {
      await client.query('BEGIN');

      // Get the pending 2FA config
      const configResult = await client.query(
        'SELECT * FROM two_factor_auth WHERE user_id = $1',
        [userId]
      );

      if (configResult.rows.length === 0) {
        throw new Error('2FA configuration not found');
      }

      const config = configResult.rows[0];
      
      if (config.enabled) {
        throw new Error('2FA is already enabled');
      }

      // Decrypt and verify the token
      const decryptedSecret = this.decryptSecret(config.secret);
      const isValid = this.verifyToken(decryptedSecret, token);

      if (!isValid) {
        throw new Error('Invalid verification code');
      }

      // Enable 2FA
      await client.query(
        `UPDATE two_factor_auth 
         SET enabled = true, verified_at = CURRENT_TIMESTAMP, 
             updated_at = CURRENT_TIMESTAMP
         WHERE user_id = $1`,
        [userId]
      );

      // Update users table to reflect 2FA status
      await client.query(
        `UPDATE users SET is_2fa_enabled = true, updated_at = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [userId]
      );

      await client.query('COMMIT');

      logger.info(`2FA enabled successfully for user ${userId}`);

      return { success: true };

    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('2FA verification failed:', error);
      throw error;
    } finally {
      client.release();
    }
  }

  /**
   * Disable 2FA for a user
   */
  async disable2FA(userId) {
    const client = await pgPool.connect(); // ✅ Use pgPool
    
    try {
      await client.query('BEGIN');

      // Remove 2FA configuration
      await client.query(
        'DELETE FROM two_factor_auth WHERE user_id = $1',
        [userId]
      );

      // Update users table
      await client.query(
        `UPDATE users SET is_2fa_enabled = false, updated_at = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [userId]
      );

      await client.query('COMMIT');

      logger.info(`2FA disabled for user ${userId}`);

      return { success: true };

    } catch (error) {
      await client.query('ROLLBACK');
      logger.error('2FA disable failed:', error);
      throw error;
    } finally {
      client.release();
    }
  }
}

module.exports = new TwoFactorService();







