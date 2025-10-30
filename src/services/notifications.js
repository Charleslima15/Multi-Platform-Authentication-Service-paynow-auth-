// src/services/notifications.js
// Mock notification providers for email and SMS
// TODO: Replace with real SendGrid and Africa's Talking in production
const logger = require('../config/logger');

class NotificationService {
  /**
   * Send OTP via email (MOCK)
   * In production: Use SendGrid API
   * @param {string} email - Recipient email
   * @param {string} otp - 6-digit OTP code
   * @returns {Promise<Object>} Send result
   */
  static async sendEmailOTP(email, otp) {
    try {
      // MOCK: Log instead of sending real email
      logger.info(`📧 [MOCK EMAIL] Sending OTP to ${email}`);
      logger.info(`📧 [MOCK EMAIL] OTP Code: ${otp}`);
      logger.info(`📧 [MOCK EMAIL] Subject: PayNow Africa - Verify Your Account`);
      logger.info(`📧 [MOCK EMAIL] Body: Your verification code is: ${otp}. Valid for 10 minutes.`);
      
      // Simulate API delay
      await this._simulateDelay(500);
      
      // In development, also log to console for easy testing
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📧 EMAIL OTP SENT (MOCK)');
        console.log('='.repeat(60));
        console.log(`To: ${email}`);
        console.log(`OTP: ${otp}`);
        console.log(`Valid for: 10 minutes`);
        console.log('='.repeat(60) + '\n');
      }
      
      return {
        success: true,
        provider: 'mock-email',
        message: 'OTP sent successfully (mock)'
      };
    } catch (error) {
      logger.error('Failed to send email OTP (mock):', error);
      throw new Error('Failed to send verification email');
    }
  }

  /**
   * Send OTP via SMS (MOCK)
   * In production: Use Africa's Talking API
   * @param {string} phone - Recipient phone (E.164 format)
   * @param {string} otp - 6-digit OTP code
   * @param {string} countryCode - Country code (NG, KE, etc.)
   * @returns {Promise<Object>} Send result
   */
  static async sendSMSOTP(phone, otp, countryCode) {
    try {
      // MOCK: Log instead of sending real SMS
      logger.info(`📱 [MOCK SMS] Sending OTP to ${phone} (${countryCode})`);
      logger.info(`📱 [MOCK SMS] OTP Code: ${otp}`);
      logger.info(`📱 [MOCK SMS] Message: PayNow Africa: Your verification code is ${otp}. Valid for 10 minutes.`);
      
      // Simulate API delay (SMS usually slower than email)
      await this._simulateDelay(1000);
      
      // In development, also log to console for easy testing
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📱 SMS OTP SENT (MOCK)');
        console.log('='.repeat(60));
        console.log(`To: ${phone}`);
        console.log(`Country: ${countryCode}`);
        console.log(`OTP: ${otp}`);
        console.log(`Valid for: 10 minutes`);
        console.log('='.repeat(60) + '\n');
      }
      
      return {
        success: true,
        provider: 'mock-sms',
        message: 'OTP sent successfully (mock)',
        countryCode
      };
    } catch (error) {
      logger.error('Failed to send SMS OTP (mock):', error);
      throw new Error('Failed to send verification SMS');
    }
  }

  /**
   * Send welcome email after successful verification (MOCK)
   * @param {string} email - Recipient email
   * @param {string} firstName - User's first name
   * @returns {Promise<Object>} Send result
   */
  static async sendWelcomeEmail(email, firstName) {
    try {
      logger.info(`📧 [MOCK EMAIL] Sending welcome email to ${email}`);
      
      // In development, log to console
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📧 WELCOME EMAIL SENT (MOCK)');
        console.log('='.repeat(60));
        console.log(`To: ${email}`);
        console.log(`Subject: Welcome to PayNow Africa, ${firstName}!`);
        console.log('='.repeat(60) + '\n');
      }
      
      return {
        success: true,
        provider: 'mock-email',
        message: 'Welcome email sent (mock)'
      };
    } catch (error) {
      logger.error('Failed to send welcome email (mock):', error);
      // Don't throw - welcome email failure shouldn't block registration
      return {
        success: false,
        message: 'Failed to send welcome email'
      };
    }
  }

  /**
   * Send password reset OTP (MOCK)
   * @param {string} emailOrPhone - Email or phone number
   * @param {string} otp - 6-digit OTP code
   * @param {string} type - 'email' or 'sms'
   * @returns {Promise<Object>} Send result
   */
  static async sendPasswordResetOTP(emailOrPhone, otp, type) {
    if (type === 'email') {
      logger.info(`📧 [MOCK EMAIL] Sending password reset OTP to ${emailOrPhone}`);
      
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📧 PASSWORD RESET OTP SENT (MOCK)');
        console.log('='.repeat(60));
        console.log(`To: ${emailOrPhone}`);
        console.log(`OTP: ${otp}`);
        console.log(`Subject: PayNow Africa - Password Reset Code`);
        console.log('='.repeat(60) + '\n');
      }
    } else if (type === 'sms') {
      logger.info(`📱 [MOCK SMS] Sending password reset OTP to ${emailOrPhone}`);
      
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📱 PASSWORD RESET OTP SENT (MOCK)');
        console.log('='.repeat(60));
        console.log(`To: ${emailOrPhone}`);
        console.log(`OTP: ${otp}`);
        console.log('='.repeat(60) + '\n');
      }
    }
    
    await this._simulateDelay(500);
    
    return {
      success: true,
      provider: `mock-${type}`,
      message: 'Password reset OTP sent (mock)'
    };
  }

  /**
   * Helper: Simulate API delay for realistic testing
   * @param {number} ms - Delay in milliseconds
   * @returns {Promise<void>}
   * @private
   */
  static _simulateDelay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

// TODO: Production implementations
// 
// For SendGrid (Email):
// - Install: npm install @sendgrid/mail
// - API Key from: https://app.sendgrid.com/settings/api_keys
// - Configure sender email in SendGrid dashboard
//
// For Africa's Talking (SMS):
// - Install: npm install africastalking
// - API Key from: https://account.africastalking.com/apps
// - Configure sender ID per country (varies by telecom)
// - Country-specific routing for NG, KE, ZA, GH, TZ

module.exports = NotificationService;