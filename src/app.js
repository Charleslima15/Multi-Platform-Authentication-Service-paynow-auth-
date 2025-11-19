// src/app.js
const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const logger = require('./utils/logger');
const errorHandler = require('./middleware/errorHandler');
const { apiRateLimiter, costBasedLimiter } = require('./middleware/advancedRateLimit');
const { getSecurityConfig } = require('./config/security');

// Import routes
const healthRoutes = require('./routes/health');
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const auditLogRoutes = require('./routes/auditLogs'); // 💡 Audit Logs route
const sessionRoutes = require('./routes/sessions');   // 💡 Session route
const passwordRoutes = require('./routes/passwordRoutes'); // 💡 NEW: Password reset route

const app = express();

// Trust proxy - Important for getting real IP addresses behind load balancers
app.set('trust proxy', 1);

// Disable X-Powered-By header
app.disable('x-powered-by');

// Get security configuration
const securityConfig = getSecurityConfig();

// Apply Helmet security headers
app.use(securityConfig.helmet);

// Apply CORS policy
app.use(cors(securityConfig.cors));

// Apply additional security headers
app.use(securityConfig.additionalHeaders);

// Body parsing middleware
app.use(express.json({ 
  limit: '10kb',
  strict: true,
}));
app.use(express.urlencoded({ 
  extended: true, 
  limit: '10kb',
  parameterLimit: 100,
}));

// Input sanitization
const { sanitizeInput } = require('./middleware/sanitization');
app.use(sanitizeInput({
  escapeHtml: true,
  trim: true,
  maxLength: 10000,
  maxDepth: 10
}));

// Logging
if (process.env.NODE_ENV === 'development') {
  app.use(morgan('dev'));
} else {
  app.use(morgan('combined', {
    stream: {
      write: (message) => logger.info(message.trim())
    }
  }));
}

// Rate limiting
app.use(costBasedLimiter);
app.use('/api', apiRateLimiter);

// ---------------------------
// 🚀 Routes
// ---------------------------
app.use('/health', healthRoutes);
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/auth', passwordRoutes);  // 💡 Mount password reset under same auth base
app.use('/api/v1/users', userRoutes);
app.use('/api/v1/sessions', sessionRoutes);
app.use('/api/v1/audit-logs', auditLogRoutes);

// Base route
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: 'PayNow Africa Authentication Service',
    version: '1.0.0',
    environment: process.env.NODE_ENV || 'development',
    security: {
      cors: 'enabled',
      helmet: 'enabled',
      rateLimit: 'enabled',
      sanitization: 'enabled'
    }
  });
});

// 404 Handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Route not found'
  });
});

// CORS error handler
app.use(securityConfig.corsErrorHandler);

// Global error handler
app.use(errorHandler);

module.exports = app;








// // src/app.js
// const express = require('express');
// const cors = require('cors');
// const morgan = require('morgan');
// const logger = require('./utils/logger');
// const errorHandler = require('./middleware/errorHandler');
// const { apiRateLimiter, costBasedLimiter } = require('./middleware/advancedRateLimit');
// const { getSecurityConfig } = require('./config/security');

// // Import routes
// const healthRoutes = require('./routes/health');
// const authRoutes = require('./routes/auth');
// const userRoutes = require('./routes/users');
// const auditLogRoutes = require('./routes/auditLogs'); // 💡 NEW: Audit Logs route import
// const sessionRoutes = require('./routes/sessions');   // 💡 NEW: Session route import

// const app = express();

// // Trust proxy - Important for getting real IP addresses behind load balancers
// // For production, configure based on your infrastructure
// app.set('trust proxy', 1);

// // Disable X-Powered-By header
// app.disable('x-powered-by');

// // Get security configuration based on environment
// const securityConfig = getSecurityConfig();

// // Apply Helmet security headers
// app.use(securityConfig.helmet);

// // Apply CORS policy
// app.use(cors(securityConfig.cors));

// // Apply additional security headers
// app.use(securityConfig.additionalHeaders);

// // Body parsing middleware (with size limits to prevent DoS)
// app.use(express.json({ 
//   limit: '10kb',
//   strict: true, // Only parse arrays and objects
// }));
// app.use(express.urlencoded({ 
//   extended: true, 
//   limit: '10kb',
//   parameterLimit: 100, // Limit number of parameters
// }));

// // Input sanitization (must be after body parser)
// const { sanitizeInput } = require('./middleware/sanitization');
// app.use(sanitizeInput({
//   escapeHtml: true,
//   trim: true,
//   maxLength: 10000,
//   maxDepth: 10
// }));

// // Logging
// if (process.env.NODE_ENV === 'development') {
//   app.use(morgan('dev'));
// } else {
//   app.use(morgan('combined', {
//     stream: {
//       write: (message) => logger.info(message.trim())
//     }
//   }));
// }

// // Apply cost-based rate limiting to all routes
// app.use(costBasedLimiter);

// // Apply general API rate limiting
// app.use('/api', apiRateLimiter);

// // ---------------------------
// // 🚀 Routes
// // ---------------------------
// app.use('/health', healthRoutes);
// app.use('/api/v1/auth', authRoutes);
// app.use('/api/v1/users', userRoutes);
// app.use('/api/v1/sessions', sessionRoutes);       // 💡 NEW: Mount Session Routes
// app.use('/api/v1/audit-logs', auditLogRoutes);    // 💡 NEW: Mount Audit Log Routes

// // Base route
// app.get('/', (req, res) => {
//   res.json({
//     success: true,
//     message: 'PayNow Africa Authentication Service',
//     version: '1.0.0',
//     environment: process.env.NODE_ENV || 'development',
//     security: {
//       cors: 'enabled',
//       helmet: 'enabled',
//       rateLimit: 'enabled',
//       sanitization: 'enabled'
//     }
//   });
// });

// // 404 Handler
// app.use((req, res) => {
//   res.status(404).json({
//     success: false,
//     error: 'Route not found'
//   });
// });

// // CORS error handler (must be before general error handler)
// app.use(securityConfig.corsErrorHandler);

// // Error Handler (must be last)
// app.use(errorHandler);

// module.exports = app;






// // src/app.js
// const express = require('express');
// const cors = require('cors');
// const morgan = require('morgan');
// const logger = require('./utils/logger');
// const errorHandler = require('./middleware/errorHandler');
// const { apiRateLimiter, costBasedLimiter } = require('./middleware/advancedRateLimit');
// const { getSecurityConfig } = require('./config/security');

// // Import routes
// const healthRoutes = require('./routes/health');
// const authRoutes = require('./routes/auth');
// const userRoutes = require('./routes/users');
// const auditLogRoutes = require('./routes/auditLogs');

// const app = express();

// // Trust proxy - Important for getting real IP addresses behind load balancers
// // For production, configure based on your infrastructure
// app.set('trust proxy', 1);

// // Disable X-Powered-By header
// app.disable('x-powered-by');

// // Get security configuration based on environment
// const securityConfig = getSecurityConfig();

// // Apply Helmet security headers
// app.use(securityConfig.helmet);

// // Apply CORS policy
// app.use(cors(securityConfig.cors));

// // Apply additional security headers
// app.use(securityConfig.additionalHeaders);

// // Body parsing middleware (with size limits to prevent DoS)
// app.use(express.json({ 
//   limit: '10kb',
//   strict: true, // Only parse arrays and objects
// }));
// app.use(express.urlencoded({ 
//   extended: true, 
//   limit: '10kb',
//   parameterLimit: 100, // Limit number of parameters
// }));

// // Input sanitization (must be after body parser)
// const { sanitizeInput } = require('./middleware/sanitization');
// app.use(sanitizeInput({
//   escapeHtml: true,
//   trim: true,
//   maxLength: 10000,
//   maxDepth: 10
// }));

// // Logging
// if (process.env.NODE_ENV === 'development') {
//   app.use(morgan('dev'));
// } else {
//   app.use(morgan('combined', {
//     stream: {
//       write: (message) => logger.info(message.trim())
//     }
//   }));
// }

// // Apply cost-based rate limiting to all routes
// app.use(costBasedLimiter);

// // Apply general API rate limiting
// app.use('/api', apiRateLimiter);

// // Routes
// app.use('/health', healthRoutes);
// app.use('/api/v1/auth', authRoutes);
// app.use('/api/v1/users', userRoutes);

// // Base route
// app.get('/', (req, res) => {
//   res.json({
//     success: true,
//     message: 'PayNow Africa Authentication Service',
//     version: '1.0.0',
//     environment: process.env.NODE_ENV || 'development',
//     security: {
//       cors: 'enabled',
//       helmet: 'enabled',
//       rateLimit: 'enabled',
//       sanitization: 'enabled'
//     }
//   });
// });

// // 404 Handler
// app.use((req, res) => {
//   res.status(404).json({
//     success: false,
//     error: 'Route not found'
//   });
// });

// // CORS error handler (must be before general error handler)
// app.use(securityConfig.corsErrorHandler);

// // Error Handler (must be last)
// app.use(errorHandler);

// module.exports = app;



// // src/app.js
// // Express application configuration
// const express = require('express');
// const helmet = require('helmet');
// const cors = require('cors');
// const cookieParser = require('cookie-parser');
// const morgan = require('morgan');
// const logger = require('./config/logger');
// const { apiRateLimiter, costBasedLimiter, blockBlacklisted } = require('./middleware/advancedRateLimit');

// // Import routes
// const healthRoutes = require('./routes/health');
// const authRoutes = require('./routes/auth.routes');
// const usersRoutes = require('./routes/users.routes');

// const app = express();

// // Trust proxy - important when behind a load balancer / reverse proxy
// // so req.ip returns the originating IP
// app.set('trust proxy', 1);

// // ============================================
// // SECURITY MIDDLEWARE
// // ============================================
// app.use(helmet()); // Security headers


// // CORS configuration
// // Allow multiple origins (comma-separated in env) or a single origin
// const corsOrigins = (process.env.CORS_ORIGIN || 'http://localhost:3000').split(',').map(s => s.trim());
// app.use(cors({
//   origin: corsOrigins,
//   credentials: true, // IMPORTANT: Allow cookies to be sent
//   methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
//   allowedHeaders: ['Content-Type', 'Authorization', 'X-Device-ID', 'X-Device-Fingerprint']
// }));

// // Apply rate limiting to specific routes
// app.use('/api/v1/users', costBasedLimiter);
// app.use('/api/v1/users', apiRateLimiter);

// // ============================================
// // PARSING MIDDLEWARE
// // ============================================
// app.use(express.json()); // Parse JSON bodies
// app.use(express.urlencoded({ extended: true })); // Parse URL-encoded bodies
// app.use(cookieParser()); // Parse cookies (NEW: Phase 3)

// // ============================================
// // REQUEST LOGGING
// // ============================================
// // Block blacklisted IPs early
// app.use(blockBlacklisted);

// // Logging
// if (process.env.NODE_ENV === 'development') {
//   app.use(morgan('dev'));
// } else {
//   app.use(morgan('combined', {
//     stream: { write: (msg) => logger.info(msg.trim()) }
//   }));
// }

// // Request logging to structured logger (still useful alongside morgan)
// app.use((req, res, next) => {
//   logger.http(`${req.method} ${req.path}`, {
//     ip: req.ip,
//     userAgent: req.get('user-agent')
//   });
//   next();
// });

// // ============================================
// // RATE LIMITING
// // ============================================
// // Cost-based limiter first (applies global 'points' accounting)
// app.use(costBasedLimiter);

// // Apply general API rate limiting for /api routes
// app.use('/api', apiRateLimiter);

// // ============================================
// // API ROUTES
// // ============================================

// // Health check
// app.get('/health', (req, res) => {
//   res.json({
//     success: true,
//     message: 'PayNow Africa Auth API is running',
//     timestamp: new Date().toISOString()
//   });
// });

// // Auth routes
// app.use('/api/v1/auth', authRoutes);

// // Base API info
// app.get('/api/v1', (req, res) => {
//   res.json({
//     success: true,
//     message: 'PayNow Africa Auth API v1',
//     version: '1.0.0',
//     endpoints: {
//       health: '/health',
//       auth: {
//         register: 'POST /api/v1/auth/register',
//         verifyOtp: 'POST /api/v1/auth/verify-otp',
//         resendOtp: 'POST /api/v1/auth/resend-otp',
//         login: 'POST /api/v1/auth/login' // NEW: Phase 3
//       }
//     }
//   });
// });

// // User routes
// app.use('/api/v1/users', usersRoutes);

// // ============================================
// // ERROR HANDLING
// // ============================================

// // 404 handler
// app.use((req, res) => {
//   res.status(404).json({
//     success: false,
//     message: 'Endpoint not found'
//   });
// });

// // Global error handler
// app.use((err, req, res, next) => {
//   logger.error('Unhandled error:', err);
  
//   res.status(err.status || 500).json({
//     success: false,
//     message: err.message || 'Internal server error'
//   });
// });

// module.exports = app;