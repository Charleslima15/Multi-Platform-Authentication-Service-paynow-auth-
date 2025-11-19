// src/config/security.js
/**
 * Enhanced Security Configuration
 * Comprehensive security headers and CORS setup for production
 */

const helmet = require('helmet');

/**
 * Helmet configuration with strict security policies
 * Provides defense-in-depth against various web vulnerabilities
 */
const helmetConfig = helmet({
  // Content Security Policy - Prevents XSS attacks
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"], // Allow inline styles (adjust as needed)
      imgSrc: ["'self'", 'data:', 'https:'],
      fontSrc: ["'self'"],
      connectSrc: ["'self'"],
      frameSrc: ["'none'"], // Prevent iframe embedding
      objectSrc: ["'none'"], // Prevent plugins
      upgradeInsecureRequests: [], // Force HTTPS in production
    },
  },

  // Strict-Transport-Security - Force HTTPS
  hsts: {
    maxAge: 31536000, // 1 year in seconds
    includeSubDomains: true,
    preload: true, // Submit to browser HSTS preload lists
  },

  // X-Frame-Options - Prevent clickjacking
  frameguard: {
    action: 'deny', // Don't allow any framing
  },

  // X-Content-Type-Options - Prevent MIME sniffing
  noSniff: true,

  // X-DNS-Prefetch-Control - Control DNS prefetching
  dnsPrefetchControl: {
    allow: false,
  },

  // X-Download-Options - Prevent file download execution
  ieNoOpen: true,

  // X-Permitted-Cross-Domain-Policies - Control Adobe Flash/PDF
  permittedCrossDomainPolicies: {
    permittedPolicies: 'none',
  },

  // Referrer-Policy - Control referrer information
  referrerPolicy: {
    policy: 'strict-origin-when-cross-origin',
  },

  // X-XSS-Protection - Legacy XSS protection (deprecated but still useful)
  xssFilter: true,
});

/**
 * Development-friendly helmet config (less restrictive)
 */
const helmetDevConfig = helmet({
  contentSecurityPolicy: false, // Disable CSP in dev for easier debugging
  hsts: false, // No HTTPS enforcement in dev
  frameguard: { action: 'sameorigin' },
  noSniff: true,
  referrerPolicy: { policy: 'no-referrer-when-downgrade' },
});

/**
 * CORS Configuration
 * Restrict cross-origin requests to trusted domains
 */
const getCorsOptions = () => {
  // Parse allowed origins from environment
  const allowedOrigins = process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',').map(origin => origin.trim())
    : [
        'http://localhost:3000',
        'http://localhost:3001',
        'http://localhost:5173', // Vite default port
        'http://localhost:5174',
      ];

  return {
    // Origin validation function
    origin: (origin, callback) => {
      // Allow requests with no origin (mobile apps, Postman, curl)
      if (!origin) {
        return callback(null, true);
      }

      // Check if origin is in whitelist
      if (allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        // Log unauthorized origin attempt
        console.warn('CORS blocked:', origin);
        callback(new Error('Not allowed by CORS policy'));
      }
    },

    // Allow credentials (cookies, authorization headers)
    credentials: true,

    // Success status for legacy browsers
    optionsSuccessStatus: 200,

    // Allowed HTTP methods
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],

    // Allowed request headers
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-Requested-With',
      'X-Device-ID',
      'X-Device-Fingerprint',
      'X-API-Key',
    ],

    // Exposed response headers (what the client can read)
    exposedHeaders: [
      'X-RateLimit-Limit',
      'X-RateLimit-Remaining',
      'X-RateLimit-Reset',
      'Retry-After',
    ],

    // Preflight cache duration (seconds)
    maxAge: 86400, // 24 hours
  };
};

/**
 * Development CORS (more permissive)
 */
const corsDevOptions = {
  origin: true, // Allow all origins in dev
  credentials: true,
  optionsSuccessStatus: 200,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Requested-With',
    'X-Device-ID',
    'X-Device-Fingerprint',
    'X-API-Key',
  ],
  exposedHeaders: [
    'X-RateLimit-Limit',
    'X-RateLimit-Remaining',
    'X-RateLimit-Reset',
    'Retry-After',
  ],
};

/**
 * Additional security middleware
 */
const additionalSecurityHeaders = (req, res, next) => {
  // Permissions Policy (formerly Feature Policy)
  // Restrict browser features to prevent abuse
  res.setHeader(
    'Permissions-Policy',
    'geolocation=(), microphone=(), camera=(), payment=(self)'
  );

  // X-Content-Type-Options (additional enforcement)
  res.setHeader('X-Content-Type-Options', 'nosniff');

  // Cache-Control for sensitive endpoints
  if (req.path.includes('/auth/') || req.path.includes('/users/')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
  }

  // Remove X-Powered-By header (hide Express)
  res.removeHeader('X-Powered-By');

  next();
};

/**
 * CORS error handler
 */
const corsErrorHandler = (err, req, res, next) => {
  if (err.message === 'Not allowed by CORS policy') {
    return res.status(403).json({
      success: false,
      error: 'Cross-Origin Request Blocked',
      message: 'This origin is not allowed to access this resource',
    });
  }
  next(err);
};

/**
 * Get security configuration based on environment
 */
const getSecurityConfig = () => {
  const isDevelopment = process.env.NODE_ENV === 'development';

  return {
    helmet: isDevelopment ? helmetDevConfig : helmetConfig,
    cors: isDevelopment ? corsDevOptions : getCorsOptions(),
    additionalHeaders: additionalSecurityHeaders,
    corsErrorHandler,
  };
};

module.exports = {
  getSecurityConfig,
  helmetConfig,
  helmetDevConfig,
  getCorsOptions,
  corsDevOptions,
  additionalSecurityHeaders,
  corsErrorHandler,
};