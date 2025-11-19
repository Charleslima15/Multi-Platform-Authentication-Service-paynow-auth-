// src/services/emailService.js - Add this function to your existing emailService

const fs = require('fs');
const path = require('path');
const logger = require('../config/logger');
const { sendEmail } = require('./mailer/sendgrid'); // adjust path if sendEmail is elsewhere
/**
 * Send account locked notification email
 */

// At the top of src/services/emailService.js
let mailer;

switch (process.env.EMAIL_PROVIDER) {
  case 'gmail':
    mailer = require('./mailer/nodemailer');
    break;
  case 'sendgrid':
    mailer = require('./mailer/sendgrid');  // ✅ This will be used
    break;
  case 'mock':
  default:
    mailer = require('./mailer/mockMailer');
    break;
}
async function sendAccountLockedEmail(email, durationMinutes, reason) {
  const reasonMessages = {
    'too_many_attempts': 'too many failed login attempts',
    'suspicious_activity': 'suspicious activity detected',
    'manual_lock': 'administrative action'
  };
  
  const reasonText = reasonMessages[reason] || reason;
  const unlockTime = new Date(Date.now() + durationMinutes * 60 * 1000);
  
  const subject = '🔒 Security Alert: Your PayNow Africa Account Has Been Locked';
  
  const html = `
    <!DOCTYPE html>
    <html>
    <head>
      <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .header { background-color: #dc3545; color: white; padding: 20px; text-align: center; border-radius: 5px 5px 0 0; }
        .content { background-color: #f8f9fa; padding: 30px; border-radius: 0 0 5px 5px; }
        .warning-box { background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin: 20px 0; }
        .info-box { background-color: #d1ecf1; border-left: 4px solid #17a2b8; padding: 15px; margin: 20px 0; }
        .footer { text-align: center; margin-top: 30px; color: #6c757d; font-size: 12px; }
        .button { display: inline-block; padding: 12px 24px; background-color: #007bff; color: white; text-decoration: none; border-radius: 5px; margin: 10px 0; }
      </style>
    </head>
    <body>
      <div class="container">
        <div class="header">
          <h1>🔒 Account Security Alert</h1>
        </div>
        <div class="content">
          <h2>Your Account Has Been Temporarily Locked</h2>
          
          <div class="warning-box">
            <strong>Reason:</strong> Your account was locked due to ${reasonText}.
          </div>
          
          <p>For your security, we've temporarily restricted access to your PayNow Africa account.</p>
          
          <div class="info-box">
            <p><strong>Lockout Duration:</strong> ${durationMinutes} minutes</p>
            <p><strong>Unlock Time:</strong> ${unlockTime.toLocaleString('en-US', { 
              dateStyle: 'medium', 
              timeStyle: 'short' 
            })}</p>
          </div>
          
          <h3>What This Means:</h3>
          <ul>
            <li>You won't be able to log in until ${unlockTime.toLocaleTimeString()}</li>
            <li>Your account and funds remain secure</li>
            <li>The lockout will automatically expire after ${durationMinutes} minutes</li>
          </ul>
          
          <h3>What You Should Do:</h3>
          <ul>
            <li>Wait for the lockout period to expire</li>
            <li>Ensure you're using the correct password</li>
            <li>If you didn't attempt to log in, change your password immediately after unlocking</li>
            <li>Contact our support team if you need assistance</li>
          </ul>
          
          <div style="text-align: center; margin: 30px 0;">
            <a href="https://support.paynow-africa.com" class="button">Contact Support</a>
          </div>
          
          <p><strong>Didn't try to log in?</strong><br>
          If you didn't attempt to access your account, your credentials may be compromised. Please contact our security team immediately.</p>
        </div>
        <div class="footer">
          <p>This is an automated security notification from PayNow Africa.</p>
          <p>For support, contact: security@paynow-africa.com</p>
          <p>&copy; ${new Date().getFullYear()} PayNow Africa. All rights reserved.</p>
        </div>
      </div>
    </body>
    </html>
  `;
  
  const text = `
    SECURITY ALERT: Your PayNow Africa Account Has Been Locked
    
    Reason: ${reasonText}
    Duration: ${durationMinutes} minutes
    Unlock Time: ${unlockTime.toLocaleString()}
    
    Your account has been temporarily locked for security reasons. You won't be able to log in until ${unlockTime.toLocaleTimeString()}.
    
    What to do:
    - Wait for the lockout period to expire
    - Ensure you're using the correct password
    - Contact support if you need assistance: security@paynow-africa.com
    
    If you didn't attempt to log in, your credentials may be compromised. Please contact our security team immediately.
    
    PayNow Africa Security Team
  `;
  
  try {
    await sendEmail(email, subject, text, html);
    logger.info('Account lockout email sent', { email });
  } catch (error) {
    logger.error('Failed to send account lockout email:', error);
    throw error;
  }
}

// Export this function along with your other email functions
module.exports = {
  // ... your existing exports
  sendAccountLockedEmail,
  sendPasswordResetEmail // ✅ newly added
};



/**
 * Send password reset email
 * @param {string} email - Recipient email address
 * @param {string} userName - Name of the user (optional but nice for personalization)
 * @param {string} resetToken - Plain reset token (will be part of reset URL)
 * @param {string} ipAddress - Requester's IP address
 * @param {number} expiryMinutes - How long before token expires
 */
async function sendPasswordResetEmail(email, userName, resetToken, ipAddress, expiryMinutes = 15) {
  try {
    const templatePath = path.join(__dirname, '../templates/password-reset.html');
    let htmlTemplate = fs.readFileSync(templatePath, 'utf8');

    const resetUrl = `${process.env.FRONTEND_URL}/reset-password?token=${resetToken}`;

    // Replace placeholders
    htmlTemplate = htmlTemplate
      .replace(/{{userName}}/g, userName || 'User')
      .replace(/{{resetUrl}}/g, resetUrl)
      .replace(/{{expiryMinutes}}/g, expiryMinutes)
      .replace(/{{ipAddress}}/g, ipAddress || 'Unknown');

    // Plain text version (fallback)
    const text = `
      Hello ${userName || 'User'},
      
      We received a request to reset your PayNow Africa account password.
      
      Use this link to reset your password (expires in ${expiryMinutes} minutes):
      ${resetUrl}
      
      Request originated from IP: ${ipAddress || 'Unknown'}
      
      If you didn't request this, please ignore this message.
      
      PayNow Africa Security Team
    `;

    const subject = '🔐 Reset Your PayNow Africa Password';

    await sendEmail(email, subject, text, htmlTemplate);
    logger.info(`Password reset email sent to ${email}`);

  } catch (error) {
    logger.error('❌ Failed to send password reset email:', error);
    throw error;
  }
}
