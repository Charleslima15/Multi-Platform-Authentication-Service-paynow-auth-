// src/controllers/sessionController.js
const SessionService = require('../services/session.service');
const auditLogService = require('../services/auditLogService');
const { AuditEventTypes, SeverityLevels } = auditLogService;
const logger = require('../config/logger');

/**
 * Get all active sessions for current user
 * GET /api/v1/sessions
 */
exports.getMySessions = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const currentSessionId = req.sessionId; // From auth middleware

    // Get all active sessions
    const sessions = await sessionService.getUserSessions(userId);

    // Parse and enhance session data
    const enhancedSessions = sessions.map(session => {
      const deviceInfo = session.device_info || {};
      
      return {
        id: session.id,
        deviceName: deviceInfo.deviceName || 'Unknown Device',
        deviceType: deviceInfo.deviceType || 'unknown',
        browser: deviceInfo.browser || 'Unknown Browser',
        os: deviceInfo.os || 'Unknown OS',
        ipAddress: session.ip_address,
        location: deviceInfo.location || 'Unknown Location',
        isCurrent: session.id === currentSessionId,
        lastActivity: session.last_activity_at,
        createdAt: session.created_at,
        expiresAt: session.expires_at,
      };
    });

    // Sort: current session first, then by last activity
    enhancedSessions.sort((a, b) => {
      if (a.isCurrent) return -1;
      if (b.isCurrent) return 1;
      return new Date(b.lastActivity) - new Date(a.lastActivity);
    });

    res.json({
      success: true,
      data: {
        sessions: enhancedSessions,
        total: enhancedSessions.length,
      },
    });
  } catch (error) {
    logger.error('Error fetching user sessions:', error);
    next(error);
  }
};

/**
 * Revoke a specific session
 * DELETE /api/v1/sessions/:sessionId
 */
exports.revokeSession = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const sessionIdToRevoke = req.params.sessionId;
    const currentSessionId = req.sessionId;
    const ipAddress = req.ip || req.connection?.remoteAddress;
    const userAgent = req.get('user-agent');

    // Prevent user from revoking their current session (use logout instead)
    if (sessionIdToRevoke === currentSessionId) {
      return res.status(400).json({
        success: false,
        message: 'Cannot revoke current session. Use logout endpoint instead.',
      });
    }

    // Verify session belongs to user
    const session = await sessionService.getSessionById(sessionIdToRevoke);
    
    if (!session) {
      return res.status(404).json({
        success: false,
        message: 'Session not found',
      });
    }

    if (session.user_id !== userId) {
      return res.status(403).json({
        success: false,
        message: 'Unauthorized to revoke this session',
      });
    }

    // Revoke the session
    await sessionService.revokeSession(sessionIdToRevoke);

    // Log the action
    await auditLogService.logAuditEvent({
      userId,
      eventType: AuditEventTypes.SESSION_REVOKED,
      severity: SeverityLevels.MEDIUM,
      ipAddress,
      userAgent,
      details: {
        revokedSessionId: sessionIdToRevoke,
        revokedDeviceInfo: session.device_info,
        revokedIpAddress: session.ip_address,
      },
    });

    logger.info('Session revoked by user', {
      userId,
      sessionId: sessionIdToRevoke,
      ipAddress,
    });

    res.json({
      success: true,
      message: 'Session revoked successfully',
    });
  } catch (error) {
    logger.error('Error revoking session:', error);
    next(error);
  }
};

/**
 * Revoke all other sessions (keep current session active)
 * POST /api/v1/sessions/revoke-all
 */
exports.revokeAllOtherSessions = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const currentSessionId = req.sessionId;
    const ipAddress = req.ip || req.connection?.remoteAddress;
    const userAgent = req.get('user-agent');

    // Get all sessions before revoking
    const allSessions = await sessionService.getUserSessions(userId);
    const sessionsToRevoke = allSessions.filter(s => s.id !== currentSessionId);

    // Revoke all except current
    await sessionService.revokeAllUserSessionsExcept(userId, currentSessionId);

    // Log the action
    await auditLogService.logAuditEvent({
      userId,
      eventType: AuditEventTypes.LOGOUT_ALL,
      severity: SeverityLevels.HIGH,
      ipAddress,
      userAgent,
      details: {
        sessionsRevoked: sessionsToRevoke.length,
        keptSessionId: currentSessionId,
      },
    });

    logger.info('All other sessions revoked by user', {
      userId,
      revokedCount: sessionsToRevoke.length,
      ipAddress,
    });

    res.json({
      success: true,
      message: `${sessionsToRevoke.length} session(s) revoked successfully`,
      data: {
        revokedCount: sessionsToRevoke.length,
      },
    });
  } catch (error) {
    logger.error('Error revoking all sessions:', error);
    next(error);
  }
};

/**
 * Get session details by ID
 * GET /api/v1/sessions/:sessionId
 */
exports.getSessionById = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const sessionId = req.params.sessionId;

    const session = await sessionService.getSessionById(sessionId);

    if (!session) {
      return res.status(404).json({
        success: false,
        message: 'Session not found',
      });
    }

    // Verify session belongs to user
    if (session.user_id !== userId) {
      return res.status(403).json({
        success: false,
        message: 'Unauthorized to view this session',
      });
    }

    const deviceInfo = session.device_info || {};

    res.json({
      success: true,
      data: {
        id: session.id,
        deviceName: deviceInfo.deviceName || 'Unknown Device',
        deviceType: deviceInfo.deviceType || 'unknown',
        browser: deviceInfo.browser || 'Unknown Browser',
        os: deviceInfo.os || 'Unknown OS',
        ipAddress: session.ip_address,
        location: deviceInfo.location || 'Unknown Location',
        isCurrent: session.id === req.sessionId,
        lastActivity: session.last_activity_at,
        createdAt: session.created_at,
        expiresAt: session.expires_at,
        isActive: session.is_active,
      },
    });
  } catch (error) {
    logger.error('Error fetching session details:', error);
    next(error);
  }
};