/**
 * Authentication Middleware for PayNow Africa
 * * Protects routes by validating JWT access tokens from Authorization header.
 * Populates req.user with decoded token payload for downstream use.
 */

const jwtService = require('../services/jwt.service');
const sessionService = require('../services/session.service'); // 💡 NEW: Import session service
const logger = require('../config/logger');

/**
 * Extract JWT token from Authorization header
 * Expected format: "Bearer <token>"
 * * @param {Object} req - Express request object
 * @returns {string|null} - JWT token or null if not found
 */
const extractTokenFromHeader = (req) => {
  const authHeader = req.headers.authorization;

  // Check if Authorization header exists
  // If no Authorization header, try common cookie names (accessToken) as a fallback
  if (!authHeader) {
    // cookie-parser is used in the app, so req.cookies may be available
    const cookieToken = req.cookies?.accessToken || req.cookies?.access_token || req.cookies?.token || null;
    return cookieToken;
  }

  // Validate Bearer format
  const parts = authHeader.split(' ');
  // Accept case-insensitive 'Bearer'
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
    logger.warn('Invalid Authorization header format', {
      ip: req.ip,
      path: req.path,
      header: authHeader.substring(0, 20) + '...' // Log truncated for security
    });
    return null;
  }

  // Return token (trim whitespace for safety)
  return parts[1].trim();
};

/**
 * Main authentication middleware (REQUIRED)
 * * Validates JWT access token and blocks request if invalid/missing.
 * Attaches user payload and SESSION ID to req for use in route handlers.
 * * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 */
const authenticate = async (req, res, next) => {
  try {
    // Step 1: Extract token from Authorization header
    const token = extractTokenFromHeader(req);

    if (!token) {
      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        message: 'No access token provided'
      });
    }

    // Step 2: Verify token signature and expiration
    let decoded;
    try {
      decoded = jwtService.verifyAccessToken(token);
    } catch (error) {
      // Token verification failed (expired, invalid signature, malformed)
      logger.warn('Access token verification failed', {
        error: error.message,
        ip: req.ip,
        path: req.path
      });

      // Generic error message to prevent information leakage
      return res.status(401).json({
        success: false,
        error: 'Invalid token',
        message: 'Access token is invalid or expired'
      });
    }

    // Step 3a: Check blacklist (if jti present)
    if (decoded.jti) {
      try {
        // NOTE: The blacklist check in your code uses JTI (JWT ID), which is secure.
        // Claude's version checked the whole token in Redis, which is less ideal for long tokens.
        const isBlacklisted = await jwtService.isTokenBlacklisted(decoded.jti); 
        if (isBlacklisted) {
          logger.warn('Blocked request with blacklisted token', { jti: decoded.jti, ip: req.ip, path: req.path });
          return res.status(401).json({ success: false, error: 'Invalid token', message: 'Access token has been revoked' });
        }
      } catch (err) {
        logger.error('Error checking token blacklist', { error: err.message, jti: decoded.jti });
        return res.status(500).json({ success: false, error: 'Authentication error' , message: 'Token blacklist check failed' });
      }
    }

    // Step 3b: Attach user payload and session ID (NEW)
    req.user = {
      id: decoded.sub || decoded.userId || decoded.id,
      email: decoded.email
    };

    // 💡 NEW LOGIC: Attach session ID for controllers (like sessionController)
    if (decoded.sessionId) {
      req.sessionId = decoded.sessionId;

      // 💡 NEW LOGIC: Update session last activity (non-critical, fire-and-forget)
      sessionService.updateSessionActivity(decoded.sessionId).catch(err => {
        // Log a warning but don't block the request if the update fails
        logger.warn('Failed to update session activity:', { sessionId: decoded.sessionId, error: err.message });
      });
    }


    // Step 4: Log successful authentication
    logger.debug('User authenticated successfully', {
      userId: req.user.id,
      email: req.user.email,
      sessionId: req.sessionId, // Include session ID in debug log
      path: req.path,
      method: req.method
    });

    // Step 5: Continue to next middleware/route handler
    next();

  } catch (error) {
    // Catch any unexpected errors
    logger.error('Authentication middleware error', {
      error: error.message,
      stack: error.stack,
      ip: req.ip,
      path: req.path
    });

    return res.status(500).json({
      success: false,
      error: 'Authentication error',
      message: 'An error occurred during authentication'
    });
  }
};

/**
 * Optional authentication middleware
 * (Logic is retained but updated to include session data)
 * * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 */
const authenticateOptional = async (req, res, next) => {
  try {
    // Step 1: Extract token from Authorization header
    const token = extractTokenFromHeader(req);

    if (!token) {
      // No token provided - set user to null and continue
      req.user = null;
      req.sessionId = null; // Ensure session ID is null
      return next();
    }

    // Step 2: Attempt to verify token
    try {
      const decoded = jwtService.verifyAccessToken(token);

      // Check blacklist if jti present; if blacklisted, treat as invalid (anonymous)
      if (decoded.jti) {
        try {
          const isBlacklisted = await jwtService.isTokenBlacklisted(decoded.jti);
          if (isBlacklisted) {
            logger.debug('Optional auth: token is blacklisted, continuing as anonymous', { jti: decoded.jti, path: req.path });
            req.user = null;
            req.sessionId = null;
            return next();
          }
        } catch (err) {
          logger.error('Optional auth: error checking blacklist', { error: err.message, jti: decoded.jti });
          req.user = null;
          req.sessionId = null;
          return next();
        }
      }

      // Token valid - attach user payload and session ID
      req.user = {
        id: decoded.sub || decoded.userId || decoded.id,
        email: decoded.email
      };
      
      // 💡 NEW LOGIC: Attach session ID (optional)
      if (decoded.sessionId) {
        req.sessionId = decoded.sessionId;

        // Optionally update activity, but skip in optional auth to avoid unnecessary DB load 
        // on high-traffic public endpoints, or keep it if desired. 
        // For security, we skip it here and rely on required auth.
      } else {
         req.sessionId = null;
      }

      logger.debug('Optional authentication succeeded', {
        userId: req.user.id,
        sessionId: req.sessionId,
        path: req.path
      });

    } catch (error) {
      // Token invalid/expired - set user to null but allow request
      logger.debug('Optional authentication failed, continuing as anonymous', {
        error: error.message,
        ip: req.ip,
        path: req.path
      });

      req.user = null;
      req.sessionId = null;
    }

    // Step 3: Always continue to next middleware
    next();

  } catch (error) {
    // Unexpected error - log and continue as anonymous user
    logger.error('Optional authentication middleware error', {
      error: error.message,
      stack: error.stack,
      ip: req.ip,
      path: req.path
    });

    req.user = null;
    req.sessionId = null;
    next();
  }
};

module.exports = {
  authenticate,
  authenticateOptional,
  extractTokenFromHeader // Export for testing purposes
};




