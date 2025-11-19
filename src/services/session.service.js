// src/services/session.service.js
const { pgPool } = require("../config/database");
// 💡 REQUIRED: Assuming you have a Redis client setup for blacklisting
const redisClient = require("../config/redis"); 
const logger = require("../config/logger");
const crypto = require("crypto");

class SessionService {
  /**
   * Create new session for user.
   * @param {string} userId - User UUID
   * @param {Object} deviceInfo - Device fingerprint data
   * @param {Object} opts - Optional session details (id, refreshTokenHash, tokenFamily)
   * @returns {Promise<Object>} - Session object
   */
  async createSession(userId, deviceInfo, opts = {}) {
    try {
      // Session expiry: 7 days
      const expiresAt = new Date();
      expiresAt.setDate(expiresAt.getDate() + 7);

      const id = opts.id || crypto.randomUUID();
      const refreshHash = opts.refreshTokenHash || null;
      const accessTokenFamily = opts.tokenFamily || null;

      const insertValues = [
        id,
        userId,
        deviceInfo.deviceType || "unknown",
        deviceInfo.deviceName || "Unknown Device",
        deviceInfo.browser || "Unknown Browser",
        deviceInfo.os || "Unknown OS",
        deviceInfo.ip || deviceInfo.ipAddress || "unknown",
        deviceInfo.userAgent || "",
        deviceInfo.countryCode || "XX",
        deviceInfo.city || "Unknown",
        expiresAt,
        refreshHash,
        accessTokenFamily,
        true,
        // Assuming your sessions table supports these extra columns for future use
        deviceInfo.deviceId || null, 
        deviceInfo.deviceFingerprint || null,
        deviceInfo.deviceInfo || null, 
      ];
      
      const result = await pgPool.query(
        `INSERT INTO sessions (
          id, user_id, device_type, device_name, browser, os,
          ip_address, user_agent, country_code, city,
          expires_at, refresh_token_hash, access_token_family, is_active,
          device_id, device_fingerprint, device_info 
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
        RETURNING *`,
        insertValues
      );

      logger.debug("✅ Session created", {
        sessionId: id,
        userId,
        hasRefreshHash: !!refreshHash,
        tokenFamily: accessTokenFamily,
      });

      return result.rows[0];
    } catch (error) {
      logger.error("Failed to create session", {
        userId,
        error: error.message,
      });
      throw error;
    }
  }

  // --- New/Updated Methods from Claude ---

  /**
   * Get session by ID. This is a helper for the blacklisting logic.
   * @param {string} sessionId - Session UUID
   * @returns {Promise<Object|null>} Session object or null
   */
  async getSessionById(sessionId) {
    try {
      const query = `
        SELECT 
          id,
          user_id,
          refresh_token_hash,
          ip_address,
          user_agent,
          device_id,
          device_fingerprint,
          device_info,
          is_active,
          last_activity_at,
          expires_at,
          created_at
        FROM sessions
        WHERE id = $1
      `;

      const result = await pgPool.query(query, [sessionId]);
      return result.rows[0] || null;
    } catch (error) {
      logger.error('Error getting session by ID:', error);
      throw error;
    }
  }
  
  /**
   * Get all active (non-expired) sessions for a user.
   * This is typically used for displaying "Your Active Sessions" in account settings.
   * @param {string} userId - User UUID
   * @returns {Promise<Array>} Array of active sessions
   */
  async getUserSessions(userId) {
    try {
      const query = `
        SELECT 
          id,
          user_id,
          ip_address,
          user_agent,
          device_id,
          device_fingerprint,
          device_info,
          is_active,
          last_activity_at,
          expires_at,
          created_at
        FROM sessions
        WHERE 
          user_id = $1 
          AND is_active = TRUE
          AND expires_at > NOW()
        ORDER BY last_activity_at DESC
      `;

      const result = await pgPool.query(query, [userId]);
      return result.rows;
    } catch (error) {
      logger.error('Error getting user sessions:', error);
      throw error;
    }
  }
  
  /**
   * Revoke (invalidate) a specific session by ID.
   * Includes Redis blacklisting for immediate token invalidation.
   * @param {string} sessionId - Session UUID
   * @returns {Promise<boolean>} True if revoked
   */
  async revokeSession(sessionId) {
    try {
      // 1. Get session details for blacklisting
      const session = await this.getSessionById(sessionId);
      
      // 2. Revoke in database
      const query = `
        UPDATE sessions
        SET 
          is_active = FALSE,
          updated_at = NOW()
        WHERE id = $1
        RETURNING id
      `;

      const result = await pgPool.query(query, [sessionId]);
      
      if (result.rows.length > 0) {
        // 3. Blacklist refresh token in Redis
        if (session && session.refresh_token_hash) {
          // Token lifetime: 7 days
          const expirySeconds = 7 * 24 * 60 * 60; 
          
          await redisClient.setex(
            `blacklist:${session.refresh_token_hash}`,
            expirySeconds, 
            'revoked'
          );
        }
        
        logger.info('Session revoked', { sessionId, blacklisted: !!session?.refresh_token_hash });
        return true;
      }
      
      return false;
    } catch (error) {
      logger.error('Error revoking session:', error);
      throw error;
    }
  }
  
  /**
   * Revoke all user sessions except the current one.
   * Includes Redis blacklisting.
   * @param {string} userId - User UUID
   * @param {string} currentSessionId - Current session to keep active
   * @returns {Promise<number>} Number of sessions revoked
   */
  async revokeAllUserSessionsExcept(userId, currentSessionId) {
    try {
      // 1. Get all sessions to revoke (for blacklisting tokens)
      const sessionsQuery = `
        SELECT id, refresh_token_hash
        FROM sessions
        WHERE 
          user_id = $1 
          AND id != $2
          AND is_active = TRUE
      `;
      
      const sessionsResult = await pgPool.query(sessionsQuery, [userId, currentSessionId]);
      
      // 2. Blacklist all refresh tokens
      const blacklistPromises = sessionsResult.rows.map(session => {
        if (session.refresh_token_hash) {
          const expirySeconds = 7 * 24 * 60 * 60;
          return redisClient.setex(
            `blacklist:${session.refresh_token_hash}`,
            expirySeconds,
            'revoked'
          );
        }
        return Promise.resolve();
      });
      
      await Promise.all(blacklistPromises);

      // 3. Revoke sessions in database
      const revokeQuery = `
        UPDATE sessions
        SET 
          is_active = FALSE,
          updated_at = NOW()
        WHERE 
          user_id = $1 
          AND id != $2
          AND is_active = TRUE
        RETURNING id
      `;

      const result = await pgPool.query(revokeQuery, [userId, currentSessionId]);
      
      logger.info('Revoked all other sessions', {
        userId,
        keptSessionId: currentSessionId,
        revokedCount: result.rowCount,
      });

      return result.rowCount;
    } catch (error) {
      logger.error('Error revoking all user sessions:', error);
      throw error;
    }
  }

  /**
   * Update session last activity timestamp.
   * @param {string} sessionId - Session UUID
   * @returns {Promise<void>}
   */
  async updateSessionActivity(sessionId) {
    try {
      const query = `
        UPDATE sessions
        SET last_activity_at = NOW()
        WHERE id = $1 AND is_active = TRUE
      `;

      await pgPool.query(query, [sessionId]);
    } catch (error) {
      logger.error('Error updating session activity:', error);
      // Don't throw - this is non-critical for the request flow
    }
  }

  /**
   * Clean up expired sessions.
   * @returns {Promise<number>} Number of sessions cleaned up
   */
  async cleanupExpiredSessions() {
    try {
      const query = `
        DELETE FROM sessions
        WHERE expires_at < NOW() OR (is_active = FALSE AND updated_at < NOW() - INTERVAL '30 days')
        RETURNING id
      `;

      const result = await pgPool.query(query);
      
      logger.info('Cleaned up expired sessions', {
        deletedCount: result.rowCount,
      });

      return result.rowCount;
    } catch (error) {
      logger.error('Error cleaning up expired sessions:', error);
      throw error;
    }
  }
  
  // --- Adjusted Original Methods for Consistency ---
  
  /**
   * Internal helper for AuthService.logout
   * @param {string} userId
   * @returns {Promise<Array>} Array of active session objects (minimal)
   */
  async getActiveSessionsForUser(userId) {
    // Only fetch id and hash to avoid querying all columns if not needed
    const sessionsRes = await pgPool.query(
      'SELECT id, refresh_token_hash FROM sessions WHERE user_id = $1 AND is_active = true AND expires_at > NOW()',
      [userId]
    );
    return sessionsRes.rows || [];
  }

  /**
   * Invalidate a session (used for token reuse detection and general logout)
   * 💡 NOTE: Now calls the more robust revokeSession method.
   * @param {string} sessionId - Session UUID
   * @returns {Promise<boolean>}
   */
  async invalidateSession(sessionId) {
    // Use the comprehensive revokeSession method
    return this.revokeSession(sessionId);
  }

  /**
   * Invalidate all active sessions for a user
   * 💡 NOTE: Now calls revokeAllUserSessionsExcept (passing a dummy session ID if needed)
   * @param {string} userId
   * @returns {Promise<number>} Number of sessions invalidated
   */
  async invalidateAllUserSessions(userId) {
    // Pass a non-existent ID so all sessions are revoked.
    // We use the more robust revokeAllUserSessionsExcept logic.
    return this.revokeAllUserSessionsExcept(userId, '00000000-0000-0000-0000-000000000000');
  }
}

module.exports = new SessionService();