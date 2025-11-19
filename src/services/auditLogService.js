// src/services/auditLogService.js
const Pgpool = require('../config/database');
const logger = require('../config/logger');

/**
 * Audit Logging Service
 * Comprehensive logging for security and compliance
 */

// Event types for audit logging
const AuditEventTypes = {
  // Authentication events
  LOGIN_SUCCESS: 'login_success',
  LOGIN_FAILED: 'login_failed',
  LOGOUT: 'logout',
  LOGOUT_ALL: 'logout_all',
  TOKEN_REFRESHED: 'token_refreshed',
  
  // Account management
  ACCOUNT_CREATED: 'account_created',
  ACCOUNT_VERIFIED: 'account_verified',
  ACCOUNT_LOCKED: 'account_locked',
  ACCOUNT_UNLOCKED: 'account_unlocked',
  
  // Password operations
  PASSWORD_CHANGED: 'password_changed',
  PASSWORD_RESET_REQUESTED: 'password_reset_requested',
  PASSWORD_RESET_COMPLETED: 'password_reset_completed',
  
  // Profile updates
  EMAIL_CHANGED: 'email_changed',
  PHONE_CHANGED: 'phone_changed',
  PROFILE_UPDATED: 'profile_updated',
  
  // Security events
  TWO_FA_ENABLED: '2fa_enabled',
  TWO_FA_DISABLED: '2fa_disabled',
  SUSPICIOUS_ACTIVITY: 'suspicious_activity',
  SESSION_CREATED: 'session_created',
  SESSION_REVOKED: 'session_revoked',
  
  // Access events
  UNAUTHORIZED_ACCESS: 'unauthorized_access',
  PERMISSION_DENIED: 'permission_denied',
  
  // Data operations (for compliance)
  DATA_EXPORTED: 'data_exported',
  DATA_DELETED: 'data_deleted',
};

// Severity levels
const SeverityLevels = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
};

/**
 * Log an audit event
 * @param {Object} eventData - Event details
 * @returns {Promise<Object>} Created audit log entry
 */
async function logAuditEvent({
  userId,
  eventType,
  severity = SeverityLevels.MEDIUM,
  ipAddress = null,
  userAgent = null,
  details = {},
  sessionId = null,
}) {
  try {
    const query = `
      INSERT INTO security_events (
        user_id,
        event_type,
        severity,
        ip_address,
        user_agent,
        details
      )
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING *
    `;

    const values = [
      userId,
      eventType,
      severity,
      ipAddress,
      userAgent,
      JSON.stringify({
        ...details,
        sessionId,
        timestamp: new Date().toISOString(),
      }),
    ];

    const result = await Pgpool.query(query, values);
    const event = result.rows[0];

    // Log to application logger as well
    logger.info('Audit event logged', {
      userId,
      eventType,
      severity,
      ipAddress,
    });

    return event;
  } catch (error) {
    logger.error('Failed to log audit event:', error);
    throw error;
  }
}

/**
 * Get audit logs for a specific user
 * @param {string} userId - User UUID
 * @param {Object} options - Query options (limit, offset, eventTypes, startDate, endDate)
 * @returns {Promise<Object>} Audit logs and metadata
 */
async function getUserAuditLogs(userId, options = {}) {
  try {
    const {
      limit = 50,
      offset = 0,
      eventTypes = [],
      startDate = null,
      endDate = null,
      severity = null,
    } = options;

    // Build WHERE clause dynamically
    const conditions = ['user_id = $1'];
    const values = [userId];
    let paramCount = 1;

    if (eventTypes.length > 0) {
      paramCount++;
      conditions.push(`event_type = ANY($${paramCount})`);
      values.push(eventTypes);
    }

    if (startDate) {
      paramCount++;
      conditions.push(`created_at >= $${paramCount}`);
      values.push(startDate);
    }

    if (endDate) {
      paramCount++;
      conditions.push(`created_at <= $${paramCount}`);
      values.push(endDate);
    }

    if (severity) {
      paramCount++;
      conditions.push(`severity = $${paramCount}`);
      values.push(severity);
    }

    const whereClause = conditions.join(' AND ');

    // Get total count
    const countQuery = `
      SELECT COUNT(*) as total
      FROM security_events
      WHERE ${whereClause}
    `;

    const countResult = await Pgpool.query(countQuery, values);
    const total = parseInt(countResult.rows[0].total, 10);

    // Get paginated results
    paramCount++;
    const limitParam = paramCount;
    paramCount++;
    const offsetParam = paramCount;

    const query = `
      SELECT 
        id,
        event_type,
        severity,
        ip_address,
        user_agent,
        details,
        created_at
      FROM security_events
      WHERE ${whereClause}
      ORDER BY created_at DESC
      LIMIT $${limitParam} OFFSET $${offsetParam}
    `;

    const result = await Pgpool.query(query, [...values, limit, offset]);

    return {
      events: result.rows.map(row => ({
        ...row,
        details: typeof row.details === 'string' ? JSON.parse(row.details) : row.details,
      })),
      pagination: {
        total,
        limit,
        offset,
        pages: Math.ceil(total / limit),
        currentPage: Math.floor(offset / limit) + 1,
      },
    };
  } catch (error) {
    logger.error('Failed to get user audit logs:', error);
    throw error;
  }
}

/**
 * Get recent critical events across all users (admin view)
 * @param {Object} options - Query options
 * @returns {Promise<Array>} Critical security events
 */
async function getCriticalEvents(options = {}) {
  try {
    const { limit = 100, hours = 24 } = options;

    const query = `
      SELECT 
        se.id,
        se.user_id,
        se.event_type,
        se.severity,
        se.ip_address,
        se.user_agent,
        se.details,
        se.created_at,
        u.email,
        u.phone
      FROM security_events se
      LEFT JOIN users u ON se.user_id = u.id
      WHERE 
        se.severity IN ('high', 'critical')
        AND se.created_at > NOW() - INTERVAL '${hours} hours'
      ORDER BY se.created_at DESC
      LIMIT $1
    `;

    const result = await Pgpool.query(query, [limit]);

    return result.rows.map(row => ({
      ...row,
      details: typeof row.details === 'string' ? JSON.parse(row.details) : row.details,
    }));
  } catch (error) {
    logger.error('Failed to get critical events:', error);
    throw error;
  }
}

/**
 * Get user activity summary
 * @param {string} userId - User UUID
 * @param {number} days - Number of days to look back
 * @returns {Promise<Object>} Activity summary
 */
async function getUserActivitySummary(userId, days = 30) {
  try {
    const query = `
      SELECT 
        event_type,
        severity,
        COUNT(*) as count,
        MAX(created_at) as last_occurrence
      FROM security_events
      WHERE 
        user_id = $1
        AND created_at > NOW() - INTERVAL '${days} days'
      GROUP BY event_type, severity
      ORDER BY count DESC
    `;

    const result = await Pgpool.query(query, [userId]);

    // Calculate summary statistics
    const stats = {
      totalEvents: 0,
      eventsByType: {},
      eventsBySeverity: {
        low: 0,
        medium: 0,
        high: 0,
        critical: 0,
      },
      recentActivity: result.rows,
    };

    result.rows.forEach(row => {
      const count = parseInt(row.count, 10);
      stats.totalEvents += count;
      
      if (!stats.eventsByType[row.event_type]) {
        stats.eventsByType[row.event_type] = 0;
      }
      stats.eventsByType[row.event_type] += count;
      
      stats.eventsBySeverity[row.severity] += count;
    });

    return stats;
  } catch (error) {
    logger.error('Failed to get user activity summary:', error);
    throw error;
  }
}

/**
 * Search audit logs by IP address (for security investigations)
 * @param {string} ipAddress - IP address to search
 * @param {Object} options - Query options
 * @returns {Promise<Array>} Events from this IP
 */
async function getEventsByIP(ipAddress, options = {}) {
  try {
    const { limit = 100, hours = 24 } = options;

    const query = `
      SELECT 
        se.id,
        se.user_id,
        se.event_type,
        se.severity,
        se.user_agent,
        se.details,
        se.created_at,
        u.email
      FROM security_events se
      LEFT JOIN users u ON se.user_id = u.id
      WHERE 
        se.ip_address = $1
        AND se.created_at > NOW() - INTERVAL '${hours} hours'
      ORDER BY se.created_at DESC
      LIMIT $2
    `;

    const result = await Pgpool.query(query, [ipAddress, limit]);

    return result.rows.map(row => ({
      ...row,
      details: typeof row.details === 'string' ? JSON.parse(row.details) : row.details,
    }));
  } catch (error) {
    logger.error('Failed to get events by IP:', error);
    throw error;
  }
}

/**
 * Delete old audit logs (for GDPR compliance and storage management)
 * @param {number} daysToKeep - Number of days to retain logs
 * @returns {Promise<number>} Number of deleted records
 */
async function cleanupOldLogs(daysToKeep = 90) {
  try {
    const query = `
      DELETE FROM security_events
      WHERE created_at < NOW() - INTERVAL '${daysToKeep} days'
      RETURNING id
    `;

    const result = await Pgpool.query(query);
    const deletedCount = result.rowCount;

    logger.info('Cleaned up old audit logs', {
      deletedCount,
      daysToKeep,
    });

    return deletedCount;
  } catch (error) {
    logger.error('Failed to cleanup old logs:', error);
    throw error;
  }
}

/**
 * Export user audit logs (for GDPR data portability)
 * @param {string} userId - User UUID
 * @returns {Promise<Array>} All user audit logs
 */
async function exportUserLogs(userId) {
  try {
    const query = `
      SELECT 
        event_type,
        severity,
        ip_address,
        user_agent,
        details,
        created_at
      FROM security_events
      WHERE user_id = $1
      ORDER BY created_at DESC
    `;

    const result = await Pgpool.query(query, [userId]);

    // Log the export action
    await logAuditEvent({
      userId,
      eventType: AuditEventTypes.DATA_EXPORTED,
      severity: SeverityLevels.MEDIUM,
      details: { exportType: 'audit_logs', recordCount: result.rows.length },
    });

    return result.rows.map(row => ({
      ...row,
      details: typeof row.details === 'string' ? JSON.parse(row.details) : row.details,
    }));
  } catch (error) {
    logger.error('Failed to export user logs:', error);
    throw error;
  }
}

module.exports = {
  logAuditEvent,
  getUserAuditLogs,
  getCriticalEvents,
  getUserActivitySummary,
  getEventsByIP,
  cleanupOldLogs,
  exportUserLogs,
  AuditEventTypes,
  SeverityLevels,
};