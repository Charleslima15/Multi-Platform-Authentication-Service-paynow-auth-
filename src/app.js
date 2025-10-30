// src/app.js
// Express application configuration
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const logger = require('./config/logger');
const { apiLimiter } = require('./middleware/rateLimiter');

// Import routes
const authRoutes = require('./routes/auth.routes');

const app = express();

// ============================================
// SECURITY MIDDLEWARE
// ============================================
app.use(helmet()); // Security headers

// CORS configuration
app.use(cors({
  origin: process.env.CORS_ORIGIN || 'http://localhost:3000',
  credentials: true, // IMPORTANT: Allow cookies to be sent
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// ============================================
// PARSING MIDDLEWARE
// ============================================
app.use(express.json()); // Parse JSON bodies
app.use(express.urlencoded({ extended: true })); // Parse URL-encoded bodies
app.use(cookieParser()); // Parse cookies (NEW: Phase 3)

// ============================================
// REQUEST LOGGING
// ============================================
app.use((req, res, next) => {
  logger.http(`${req.method} ${req.path}`, {
    ip: req.ip,
    userAgent: req.get('user-agent')
  });
  next();
});

// ============================================
// RATE LIMITING
// ============================================
app.use(apiLimiter); // Global rate limit: 100 req/15min

// ============================================
// API ROUTES
// ============================================

// Health check
app.get('/health', (req, res) => {
  res.json({
    success: true,
    message: 'PayNow Africa Auth API is running',
    timestamp: new Date().toISOString()
  });
});

// Auth routes
app.use('/api/v1/auth', authRoutes);

// Base API info
app.get('/api/v1', (req, res) => {
  res.json({
    success: true,
    message: 'PayNow Africa Auth API v1',
    version: '1.0.0',
    endpoints: {
      health: '/health',
      auth: {
        register: 'POST /api/v1/auth/register',
        verifyOtp: 'POST /api/v1/auth/verify-otp',
        resendOtp: 'POST /api/v1/auth/resend-otp',
        login: 'POST /api/v1/auth/login' // NEW: Phase 3
      }
    }
  });
});

// ============================================
// ERROR HANDLING
// ============================================

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: 'Endpoint not found'
  });
});

// Global error handler
app.use((err, req, res, next) => {
  logger.error('Unhandled error:', err);
  
  res.status(err.status || 500).json({
    success: false,
    message: err.message || 'Internal server error'
  });
});

module.exports = app;