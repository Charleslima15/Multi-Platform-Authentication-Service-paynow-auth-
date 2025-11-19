// src/controllers/auditLogController.js
const auditLogService = require('../services/auditLogService');
const logger = require('../config/logger');

/**
 * Get current user's activity logs
 * GET /api/v1/users/me/activity
 */
exports.getMyActivity = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const {
      limit = 50,
      offset = 0,
      eventTypes,
      startDate,
      endDate,
      severity,
    } = req.query;

    // Parse eventTypes if provided as comma-separated string
    const eventTypesArray = eventTypes
      ? eventTypes.split(',').map(t => t.trim())
      : [];

    const options = {
      limit: parseInt(limit, 10),
      offset: parseInt(offset, 10),
      eventTypes: eventTypesArray,
      startDate: startDate ? new Date(startDate) : null,
      endDate: endDate ? new Date(endDate) : null,
      severity,
    };

    const result = await auditLogService.getUserAuditLogs(userId, options);

    res.json({
      success: true,
      data: result,
    });
  } catch (error) {
    logger.error('Error fetching user activity:', error);
    next(error);
  }
};

/**
 * Get current user's activity summary
 * GET /api/v1/users/me/activity/summary
 */
exports.getMyActivitySummary = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const { days = 30 } = req.query;

    const summary = await auditLogService.getUserActivitySummary(
      userId,
      parseInt(days, 10)
    );

    res.json({
      success: true,
      data: summary,
    });
  } catch (error) {
    logger.error('Error fetching activity summary:', error);
    next(error);
  }
};

/**
 * Export user's complete audit log
 * GET /api/v1/users/me/activity/export
 */
exports.exportMyActivity = async (req, res, next) => {
  try {
    const userId = req.user.id;

    const logs = await auditLogService.exportUserLogs(userId);

    // Set headers for file download
    res.setHeader('Content-Type', 'application/json');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="activity-log-${userId}-${Date.now()}.json"`
    );

    res.json({
      userId,
      exportDate: new Date().toISOString(),
      totalEvents: logs.length,
      events: logs,
    });
  } catch (error) {
    logger.error('Error exporting activity:', error);
    next(error);
  }
};

/**
 * Get recent login history
 * GET /api/v1/users/me/login-history
 */
exports.getMyLoginHistory = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const { limit = 20 } = req.query;

    const loginEvents = await auditLogService.getUserAuditLogs(userId, {
      limit: parseInt(limit, 10),
      offset: 0,
      eventTypes: [
        'login_success',
        'login_failed',
        'logout',
        'token_refreshed',
      ],
    });

    res.json({
      success: true,
      data: {
        logins: loginEvents.events,
        total: loginEvents.pagination.total,
      },
    });
  } catch (error) {
    logger.error('Error fetching login history:', error);
    next(error);
  }
};

/**
 * Get security events for current user
 * GET /api/v1/users/me/security-events
 */
exports.getMySecurityEvents = async (req, res, next) => {
  try {
    const userId = req.user.id;
    const { limit = 20, severity } = req.query;

    const options = {
      limit: parseInt(limit, 10),
      offset: 0,
      eventTypes: [
        'account_locked',
        'account_unlocked',
        'suspicious_activity',
        'unauthorized_access',
        'password_changed',
        '2fa_enabled',
        '2fa_disabled',
      ],
    };

    if (severity) {
      options.severity = severity;
    }

    const events = await auditLogService.getUserAuditLogs(userId, options);

    res.json({
      success: true,
      data: events,
    });
  } catch (error) {
    logger.error('Error fetching security events:', error);
    next(error);
  }
};