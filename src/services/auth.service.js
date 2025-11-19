// src/services/auth.service.js
const bcrypt = require("bcrypt");
const { pgPool } = require("../config/database");
const User = require("../models/User");
const jwtService = require("./jwt.service");
const sessionService = require("./session.service"); // 💡 NEW: Import the SessionService
const logger = require("../config/logger");
const crypto = require("crypto");

class AuthService {
  /**
   * Authenticate user and create session
   * @param {string} emailOrPhone - Email or phone number
   * @param {string} password - Plain text password
   * @param {Object} deviceInfo - Device fingerprint data
   * @returns {Promise<Object>} - { user, tokens, session }
   */
  async login(emailOrPhone, password, deviceInfo) {
    try {
      // 1️⃣ Find user
      const user = await User.findByEmailOrPhone(emailOrPhone);
      if (!user) {
        throw new Error("INVALID_CREDENTIALS");
      }

      // 2️⃣ Verify password
      const isValidPassword = await bcrypt.compare(
        password,
        user.password_hash
      );
      if (!isValidPassword) {
        throw new Error("INVALID_CREDENTIALS");
      }

      // 3️⃣ Check verification (either email OR phone must be verified)
      const isVerified = user.isEmailVerified || user.isPhoneVerified;
      if (!isVerified) {
        throw new Error("USER_NOT_VERIFIED");
      }

      // 4️⃣ Create a unique token family and session id for this login session
      const tokenFamily = `${user.id}-${Date.now()}`;
      const sessionId = crypto.randomUUID();

      // 5️⃣ Generate token pair using the pre-generated sessionId
      const tokens = jwtService.generateTokenPair(user, sessionId, tokenFamily);

      // 6️⃣ Hash refresh token so we can store it together with the session atomically
      const refreshTokenHash = await bcrypt.hash(tokens.refreshToken, 10);

      // 7️⃣ Create session using the dedicated service
      const session = await sessionService.createSession(user.id, deviceInfo, {
        id: sessionId,
        refreshTokenHash,
        tokenFamily,
      });

      // 8️⃣ Log successful login
      logger.info("User logged in successfully", {
        userId: user.id,
        sessionId: session.id,
        deviceType: deviceInfo.deviceType,
        ip: deviceInfo.ip,
      });

      // 9️⃣ Return sanitized data
      return {
        user: this.sanitizeUser(user),
        tokens,
        session: {
          id: session.id,
          deviceType: session.device_type,
          deviceName: session.device_name,
          createdAt: session.created_at,
        },
      };
    } catch (error) {
      logger.error("Login error", { error: error.message });
      throw error;
    }
  }

  /**
   * Refresh access token using a refresh token (with rotation)
   * NOTE: This method remains largely in AuthService because it requires a 
   * critical database transaction (FOR UPDATE lock) and user loading.
   */
  async refreshToken(refreshToken) {
    const client = await pgPool.connect();

    try {
      await client.query('BEGIN');

      // 1) Verify token and load session
      const payload = jwtService.verifyRefreshToken(refreshToken);
      const { sessionId, tokenFamily, jti } = payload;

      logger.debug("🔍 Token refresh attempt", { sessionId, tokenFamily, jti, tokenLength: refreshToken.length });

      // Load session with a FOR UPDATE lock (requires direct client interaction)
      const sessionRes = await client.query(
        "SELECT * FROM sessions WHERE id = $1 FOR UPDATE",
        [sessionId]
      );

      if (sessionRes.rows.length === 0) {
        throw new Error("SESSION_NOT_FOUND");
      }

      const session = sessionRes.rows[0];

      // ... (Skipping verbose debug logs for brevity, but they are still valid)

      // 2) Validate session state (kept in AuthService for transactional rollback logic)
      if (!session.is_active || (session.expires_at && new Date(session.expires_at) < new Date())) {
        await client.query('ROLLBACK');
        logger.warn("⚠️ Session is inactive or expired", { sessionId });
        throw new Error("SESSION_INACTIVE_OR_EXPIRED");
      }

      if (!session.refresh_token_hash) {
        await client.query('ROLLBACK');
        throw new Error("INVALID_SESSION_STATE");
      }

      // Token comparison
      const tokenMatches = await bcrypt.compare(refreshToken, session.refresh_token_hash);

      if (!tokenMatches) {
        // SECURITY BREACH DETECTED: Use the dedicated service method for revocation
        logger.error("🚨 TOKEN REUSE DETECTED - Invalidating session", { sessionId });
        
        // 💡 CHANGE: Use the session service to revoke (will handle blacklisting)
        await sessionService.revokeSession(sessionId); 

        await client.query('COMMIT'); // Commit the revocation
        throw new Error("TOKEN_REUSE_DETECTED");
      }

      // 4) Load user
      const userRes = await client.query('SELECT * FROM users WHERE id = $1', [session.user_id]);
      if (userRes.rows.length === 0) {
        await client.query('ROLLBACK');
        throw new Error("USER_NOT_FOUND");
      }
      const user = userRes.rows[0];

      // 5) Generate NEW token pair
      const newRefreshToken = jwtService.generateRefreshToken(sessionId, tokenFamily);
      
      // 6) Hash the NEW refresh token
      const newRefreshHash = await bcrypt.hash(newRefreshToken, 10);

      // 7) ATOMIC UPDATE: Store new token hash (must use the same client/transaction)
      await client.query(
        `UPDATE sessions SET refresh_token_hash = $1, last_activity_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = $2`,
        [newRefreshHash, sessionId]
      );
      
      await client.query('COMMIT');

      // 8) Generate new access token
      const newAccessToken = jwtService.generateAccessToken(user);

      logger.info("✅ Refresh token rotated securely", {
        sessionId,
        userId: user.id,
        tokenFamily,
      });

      return {
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
        user: this.sanitizeUser(user)
      };

    } catch (error) {
      await client.query('ROLLBACK');
      logger.error("❌ Token refresh failed", { error: error.message });
      throw error;
    } finally {
      client.release();
    }
  }

  /**
   * Invalidate a session (used for token reuse detection and logout)
   * 💡 CHANGE: Delegates to SessionService
   * @param {string} sessionId - Session UUID
   */
  async invalidateSession(sessionId) {
    return sessionService.invalidateSession(sessionId);
  }

  /**
   * Logout user by invalidating their session(s)
   * 💡 CHANGE: Uses SessionService methods for database operations
   * @param {string} userId
   * @param {string|null} refreshToken
   * @returns {Promise<Object>} { success: boolean, sessionsInvalidated: number }
   */
  async logout(userId, refreshToken = null) {
    try {
      if (refreshToken) {
        // Find all active sessions for the user to compare the hash
        const sessions = await sessionService.getActiveSessionsForUser(userId);

        if (sessions.length === 0) {
          logger.warn('Logout attempted but no active sessions found', { userId });
          return { success: true, sessionsInvalidated: 0, message: 'No active sessions found' };
        }

        let matchingSessionId = null;
        for (const session of sessions) {
          if (!session.refresh_token_hash) continue;
          const isMatch = await bcrypt.compare(refreshToken, session.refresh_token_hash);
          if (isMatch) {
            matchingSessionId = session.id;
            break;
          }
        }

        if (!matchingSessionId) {
          logger.warn('Logout attempted with invalid refresh token', { userId });
          return { success: true, sessionsInvalidated: 0, message: 'Session already invalidated or token mismatch' };
        }

        // Revoke the matching session using the dedicated service method
        await sessionService.revokeSession(matchingSessionId);

        logger.info('User logged out successfully', { userId, sessionId: matchingSessionId, method: 'specific_session' });

        return { success: true, sessionsInvalidated: 1, sessionId: matchingSessionId };
      } else {
        // Invalidate all active sessions for the user
        const sessionsInvalidated = await sessionService.invalidateAllUserSessions(userId);

        logger.info('User logged out from all sessions', {
          userId,
          sessionsInvalidated,
          method: 'all_sessions'
        });

        return {
          success: true,
          sessionsInvalidated,
          method: 'all_sessions'
        };
      }
    } catch (error) {
      logger.error('Logout error', { error: error.message, userId });
      throw new Error('Failed to logout user');
    }
  }

  /**
   * Helper: Invalidate all sessions for a user
   * 💡 CHANGE: Delegates to SessionService
   * @param {string} userId
   * @returns {Promise<number>} Number of sessions invalidated
   */
  async invalidateAllUserSessions(userId) {
    return sessionService.invalidateAllUserSessions(userId);
  }

  /**
   * Remove sensitive fields from user object
   * @param {Object} user - User object
   * @returns {Object} - Sanitized user
   */
  sanitizeUser(user) {
    const { password_hash, ...sanitized } = user;
    return sanitized;
  }
}

module.exports = new AuthService();



