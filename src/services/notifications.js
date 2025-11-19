// src/services/notifications.js
// Enhanced notification service with password reset features
const logger = require('../config/logger');

// Mock email service (replace with real implementation)
const mockEmailService = {
  async sendPasswordResetEmail(email, userName, resetToken, ipAddress, expiryMinutes) {
    logger.info(`📧 [MOCK] Password reset email to ${email}`);
    logger.info(`📧 [MOCK] Reset token: ${resetToken}`);
    logger.info(`📧 [MOCK] IP: ${ipAddress}, Expires: ${expiryMinutes} minutes`);
    await this._simulateDelay(300);
  },

  async sendPasswordChangedEmail(email, userName, ipAddress) {
    logger.info(`📧 [MOCK] Password changed notification to ${email}`);
    logger.info(`📧 [MOCK] Changed from IP: ${ipAddress}`);
    await this._simulateDelay(300);
  }
};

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

  // NEW METHODS FROM THE SECOND FILE (INTEGRATED)

  /**
   * Send password reset email with token
   * @param {string} email - Recipient email
   * @param {string} userName - User's first name
   * @param {string} resetToken - Plain reset token (not hashed)
   * @param {string} ipAddress - IP address that requested reset
   * @returns {Promise<void>}
   */
  static async sendPasswordResetEmail(email, userName, resetToken, ipAddress) {
    try {
      // Use mock service (replace with real email service in production)
      await mockEmailService.sendPasswordResetEmail(email, userName, resetToken, ipAddress, 15);
      
      logger.info('Password reset email sent', { email });
      
      // Development console log
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📧 PASSWORD RESET EMAIL SENT');
        console.log('='.repeat(60));
        console.log(`To: ${email}`);
        console.log(`User: ${userName}`);
        console.log(`Token: ${resetToken}`);
        console.log(`IP: ${ipAddress}`);
        console.log(`Expires: 15 minutes`);
        console.log('='.repeat(60) + '\n');
      }
    } catch (error) {
      logger.error('Failed to send password reset email', {
        email,
        error: error.message
      });
      throw error;
    }
  }

  /**
   * Send password reset SMS with code
   * @param {string} phone - Phone number
   * @param {string} resetToken - Reset token (first 8 chars will be used as code)
   * @param {string} countryCode - Country code
   * @returns {Promise<void>}
   */
  static async sendPasswordResetSMS(phone, resetToken, countryCode) {
    try {
      // Use first 8 characters of token as SMS code (uppercase for readability)
      const smsCode = resetToken.substring(0, 8).toUpperCase();
      
      const message = `PayNow Africa: Your password reset code is ${smsCode}. Valid for 15 minutes. Never share this code. If you didn't request this, please ignore.`;
      
      // Use existing SMS sending logic (currently mock)
      await this._sendSMS({
        to: phone,
        message,
        countryCode
      });
      
      logger.info('Password reset SMS sent', { phone });
      
      // Development console log
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📱 PASSWORD RESET SMS SENT');
        console.log('='.repeat(60));
        console.log(`To: ${phone}`);
        console.log(`Country: ${countryCode}`);
        console.log(`Code: ${smsCode}`);
        console.log(`Full Token: ${resetToken}`);
        console.log('='.repeat(60) + '\n');
      }
    } catch (error) {
      logger.error('Failed to send password reset SMS', {
        phone,
        error: error.message
      });
      throw error;
    }
  }

  /**
   * Send password changed confirmation email
   * @param {string} email - Recipient email
   * @param {string} userName - User's first name
   * @param {string} ipAddress - IP address where change occurred
   * @returns {Promise<void>}
   */
  static async sendPasswordChangedEmail(email, userName, ipAddress) {
    try {
      // Use mock service (replace with real email service in production)
      await mockEmailService.sendPasswordChangedEmail(email, userName, ipAddress);
      
      logger.info('Password changed notification sent', { email });
      
      // Development console log
      if (process.env.NODE_ENV !== 'production') {
        console.log('\n' + '='.repeat(60));
        console.log('📧 PASSWORD CHANGED NOTIFICATION SENT');
        console.log('='.repeat(60));
        console.log(`To: ${email}`);
        console.log(`User: ${userName}`);
        console.log(`Changed from IP: ${ipAddress}`);
        console.log('='.repeat(60) + '\n');
      }
    } catch (error) {
      logger.error('Failed to send password changed email', {
        email,
        error: error.message
      });
      throw error;
    }
  }

  /**
   * Internal SMS sender (MOCK - replace with actual SMS service)
   * @param {Object} params - SMS parameters
   * @returns {Promise<void>}
   * @private
   */
  static async _sendSMS({ to, message, countryCode }) {
    // TODO: Integrate with actual SMS service (Twilio, Africa's Talking, etc.)
    logger.info('SMS sent (mock)', {
      to,
      countryCode,
      messagePreview: message.substring(0, 50) + '...'
    });
    
    await this._simulateDelay(800);
    
    // In production, use your SMS provider here
    // Example with Twilio:
    // await twilioClient.messages.create({
    //   body: message,
    //   to,
    //   from: process.env.TWILIO_PHONE_NUMBER
    // });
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

module.exports = NotificationService;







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