// src/server.js
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
const cookieParser = require('cookie-parser'); // ADDED: For reading refresh token cookies
const { pgPool, redisClient } = require('./config/database');
const logger = require('./config/logger');
const { errorHandler, notFound } = require('./middleware/errorHandler');
const { apiLimiter } = require('./middleware/rateLimiter');

// Import routes
const authRoutes = require('./routes/auth.routes');
const usersRoutes = require('./routes/users.routes');

const app = express();
const PORT = process.env.PORT || 3000;

// Security middleware
app.use(helmet());

// CORS configuration
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS?.split(',') || '*',
  credentials: true, // Important: Allow cookies to be sent
}));

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Cookie parsing - CRITICAL for refresh tokens
app.use(cookieParser());

// Logging
if (process.env.NODE_ENV !== 'test') {
  app.use(morgan('combined', {
    stream: { write: (message) => logger.info(message.trim()) },
  }));
}

// Rate limiting - Global (for all /api routes)
app.use('/api', apiLimiter);

// Health check endpoint
app.get('/health', async (req, res) => {
  try {
    // Check PostgreSQL
    const pgResult = await pgPool.query('SELECT NOW()');
    const pgHealthy = pgResult.rows.length > 0;

    // Check Redis
    const redisPing = await redisClient.ping();
    const redisHealthy = redisPing === 'PONG';

    const health = {
      status: pgHealthy && redisHealthy ? 'healthy' : 'degraded',
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
      services: {
        database: pgHealthy ? 'up' : 'down',
        cache: redisHealthy ? 'up' : 'down',
      },
      memory: {
        used: Math.round(process.memoryUsage().heapUsed / 1024 / 1024),
        total: Math.round(process.memoryUsage().heapTotal / 1024 / 1024),
        unit: 'MB',
      },
    };

    res.status(pgHealthy && redisHealthy ? 200 : 503).json(health);
  } catch (error) {
    logger.error('Health check failed:', error);
    res.status(503).json({
      status: 'unhealthy',
      error: error.message,
    });
  }
});

// API base route
app.get('/api/v1', (req, res) => {
  res.json({
    success: true,
    message: 'PayNow Africa Authentication API v1',
    version: '1.0.0',
    endpoints: {
      health: '/health',
      auth: {
        register: 'POST /api/v1/auth/register',
        verifyOTP: 'POST /api/v1/auth/verify-otp',
        resendOTP: 'POST /api/v1/auth/resend-otp',
        login: 'POST /api/v1/auth/login',
        refresh: 'POST /api/v1/auth/refresh'
      }
    },
  });
});

// Mount auth routes (rate limiting is already applied per route in auth.routes.js)
app.use('/api/v1/auth', authRoutes);
// Mount user routes
app.use('/api/v1/users', usersRoutes);

// Error handling (must be last)
app.use(notFound);
app.use(errorHandler);

// Graceful shutdown
const gracefulShutdown = async () => {
  logger.info('Received shutdown signal, closing connections...');
  
  await pgPool.end();
  await redisClient.quit();
  
  process.exit(0);
};

process.on('SIGTERM', gracefulShutdown);
process.on('SIGINT', gracefulShutdown);

// Start server
const server = app.listen(PORT, () => {
  logger.info(`🚀 PayNow Africa Auth Service running on port ${PORT}`);
  logger.info(`📍 Environment: ${process.env.NODE_ENV || 'development'}`);
  logger.info(`🔒 Security headers enabled`);
  logger.info(`🍪 Cookie parser enabled`);
  logger.info(`⚡ Rate limiting active`);
});

module.exports = { app, server };



// require('dotenv').config();
// const express = require('express');
// const helmet = require('helmet');
// const cors = require('cors');
// const morgan = require('morgan');
// const { pgPool, redisClient } = require('./config/database');
// const logger = require('./config/logger');
// const { errorHandler, notFound } = require('./middleware/errorHandler');
// const { apiLimiter } = require('./middleware/rateLimiter');

// const app = express();
// const PORT = process.env.PORT || 3000;
// const rateLimit = require('express-rate-limit');
// const redis = require('./config/redis');

// // Import routes
// const authRoutes = require('./routes/auth.routes');



// // Security middleware
// app.use(helmet());
// app.use(cors({
//   origin: process.env.ALLOWED_ORIGINS?.split(',') || '*',
//   credentials: true,
// }));

// // Body parsing
// app.use(express.json({ limit: '10mb' }));
// app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// // Logging
// if (process.env.NODE_ENV !== 'test') {
//   app.use(morgan('combined', {
//     stream: { write: (message) => logger.info(message.trim()) },
//   }));
// }

// // Rate limiting
// app.use('/api', apiLimiter);

// // Health check endpoint
// app.get('/health', async (req, res) => {
//   try {
//     // Check PostgreSQL
//     const pgResult = await pgPool.query('SELECT NOW()');
//     const pgHealthy = pgResult.rows.length > 0;

//     // Check Redis
//     const redisPing = await redisClient.ping();
//     const redisHealthy = redisPing === 'PONG';

//     const health = {
//       status: pgHealthy && redisHealthy ? 'healthy' : 'degraded',
//       timestamp: new Date().toISOString(),
//       uptime: process.uptime(),
//       services: {
//         database: pgHealthy ? 'up' : 'down',
//         cache: redisHealthy ? 'up' : 'down',
//       },
//       memory: {
//         used: Math.round(process.memoryUsage().heapUsed / 1024 / 1024),
//         total: Math.round(process.memoryUsage().heapTotal / 1024 / 1024),
//         unit: 'MB',
//       },
//     };

//     res.status(pgHealthy && redisHealthy ? 200 : 503).json(health);
//   } catch (error) {
//     logger.error('Health check failed:', error);
//     res.status(503).json({
//       status: 'unhealthy',
//       error: error.message,
//     });
//   }
// });

// // API routes will go here
// app.get('/api/v1', (req, res) => {
//   res.json({
//     success: true,
//     message: 'PayNow Africa Authentication API v1',
//     endpoints: {
//       health: '/health',
//       auth: '/api/v1/auth',
//     },
//   });
// });

// // Error handling
// app.use(notFound);
// app.use(errorHandler);

// // Graceful shutdown
// const gracefulShutdown = async () => {
//   logger.info('Received shutdown signal, closing connections...');
  
//   await pgPool.end();
//   await redisClient.quit();
  
//   process.exit(0);
// };

// process.on('SIGTERM', gracefulShutdown);
// process.on('SIGINT', gracefulShutdown);

// // Start server
// const server = app.listen(PORT, () => {
//   logger.info(`🚀 PayNow Africa Auth Service running on port ${PORT}`);
//   logger.info(`📍 Environment: ${process.env.NODE_ENV || 'development'}`);
//   logger.info(`🔒 Security headers enabled`);
//   logger.info(`⚡ Rate limiting active`);
// });

// module.exports = { app, server };