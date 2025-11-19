// src/routes/auditLogs.js
const express = require('express');
const router = express.Router();
const auditLogController = require('../controllers/auditLogController');
const { authenticate } = require('../middleware/auth');

/**
 * All routes require authentication
 */
router.use(authenticate);

/**
 * @route   GET /api/v1/audit-logs/me/activity
 * @desc    Get current user's activity logs with pagination and filtering
 * @access  Private
 * @query   limit, offset, eventTypes, startDate, endDate, severity
 */
router.get('/me/activity', auditLogController.getMyActivity);

/**
 * @route   GET /api/v1/audit-logs/me/activity/summary
 * @desc    Get activity summary for current user
 * @access  Private
 * @query   days (default: 30)
 */
router.get('/me/activity/summary', auditLogController.getMyActivitySummary);

/**
 * @route   GET /api/v1/audit-logs/me/activity/export
 * @desc    Export complete activity log (GDPR compliance)
 * @access  Private
 */
router.get('/me/activity/export', auditLogController.exportMyActivity);

/**
 * @route   GET /api/v1/audit-logs/me/login-history
 * @desc    Get recent login/logout history
 * @access  Private
 * @query   limit (default: 20)
 */
router.get('/me/login-history', auditLogController.getMyLoginHistory);

/**
 * @route   GET /api/v1/audit-logs/me/security-events
 * @desc    Get security-related events (lockouts, suspicious activity, etc.)
 * @access  Private
 * @query   limit, severity
 */
router.get('/me/security-events', auditLogController.getMySecurityEvents);

module.exports = router;