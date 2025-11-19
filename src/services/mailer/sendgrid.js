// src/services/mailer/sendgrid.js
const sgMail = require('@sendgrid/mail');
const logger = require('../../config/logger');

// Enhanced initialization with validation
function initializeSendGrid() {
  try {
    if (!process.env.SENDGRID_API_KEY) {
      throw new Error('SENDGRID_API_KEY is not configured in environment variables');
    }
    
    if (!process.env.SENDGRID_FROM_EMAIL) {
      throw new Error('SENDGRID_FROM_EMAIL is not configured');
    }

    // Validate API key format
    const apiKey = process.env.SENDGRID_API_KEY.trim();
    if (!apiKey.startsWith('SG.')) {
      throw new Error(`Invalid SendGrid API key format. Key should start with "SG." but starts with "${apiKey.substring(0, 3)}"`);
    }

    if (apiKey.length < 50) {
      throw new Error('SendGrid API key appears to be too short');
    }

    sgMail.setApiKey(apiKey);
    
    logger.info('✅ SendGrid initialized successfully', {
      fromEmail: process.env.SENDGRID_FROM_EMAIL,
      keyPrefix: apiKey.substring(0, 10) + '...',
      keyLength: apiKey.length
    });

    return true;
  } catch (error) {
    logger.error('❌ SendGrid initialization failed:', {
      error: error.message,
      hasApiKey: !!process.env.SENDGRID_API_KEY,
      hasFromEmail: !!process.env.SENDGRID_FROM_EMAIL,
      apiKeyLength: process.env.SENDGRID_API_KEY?.length || 0
    });
    return false;
  }
}

// Initialize immediately
const isInitialized = initializeSendGrid();

/**
 * Test SendGrid connection by sending a simple validation request
 */
async function testConnection() {
  if (!isInitialized) {
    throw new Error('SendGrid not initialized');
  }

  try {
    // Simple test - try to get statistics (requires valid API key)
    const client = sgMail.client;
    
    // Alternative: try a simple email send with minimal content
    const testMsg = {
      to: process.env.SENDGRID_FROM_EMAIL, // Send to yourself
      from: process.env.SENDGRID_FROM_EMAIL,
      subject: 'SendGrid Connection Test',
      text: 'This is a test of your SendGrid configuration.',
      html: '<p>This is a test of your SendGrid configuration.</p>'
    };

    await sgMail.send(testMsg);
    logger.info('✅ SendGrid connection test passed');
    return true;
  } catch (error) {
    logger.error('❌ SendGrid connection test failed:', {
      error: error.message,
      code: error.code,
      statusCode: error.response?.statusCode
    });
    
    if (error.response?.body) {
      logger.error('SendGrid API response:', error.response.body);
    }
    
    throw error;
  }
}

/**
 * Send email via SendGrid
 */
async function sendEmail(to, subject, text, html) {
  if (!isInitialized) {
    throw new Error('SendGrid not properly initialized');
  }

  try {
    // Validate inputs
    if (!to || !subject) {
      throw new Error('Recipient and subject are required');
    }

    const msg = {
      to,
      from: {
        email: process.env.SENDGRID_FROM_EMAIL,
        name: 'paynow-auth-service'
      },
      subject,
      text: text || 'Please enable HTML to view this email.',
      html: html || text,
      trackingSettings: {
        clickTracking: { 
          enable: true, 
          enableText: false 
        },
        openTracking: { 
          enable: true 
        },
        subscriptionTracking: {
          enable: false
        }
      },
      categories: ['authentication', 'paynow-africa'],
      customArgs: {
        environment: process.env.NODE_ENV || 'development',
        service: 'auth-service'
      }
    };

    logger.info('📤 Attempting to send email via SendGrid', {
      to,
      subject,
      from: msg.from.email
    });

    const response = await sgMail.send(msg);

    logger.info('✅ Email sent via SendGrid', {
      to,
      subject,
      messageId: response[0]?.headers?.['x-message-id'],
      statusCode: response[0]?.statusCode
    });

    return {
      success: true,
      messageId: response[0]?.headers?.['x-message-id'],
      provider: 'sendgrid',
      statusCode: response[0]?.statusCode
    };

  } catch (error) {
    logger.error('❌ SendGrid send failed:', {
      error: error.message,
      code: error.code,
      to,
      subject,
      statusCode: error.response?.statusCode
    });

    // Enhanced error handling
    if (error.response) {
      const { body, headers, statusCode } = error.response;
      
      logger.error('SendGrid API Error Details:', {
        statusCode,
        body,
        headers: headers ? Object.keys(headers) : undefined
      });

      if (statusCode === 401) {
        throw new Error('SendGrid API key is invalid or unauthorized');
      } else if (statusCode === 403) {
        throw new Error('Sender identity not verified in SendGrid. Please verify your email in SendGrid dashboard.');
      } else if (statusCode === 429) {
        throw new Error('SendGrid rate limit exceeded. Please try again later.');
      } else if (body?.errors) {
        const errorMessage = body.errors.map(err => err.message).join(', ');
        throw new Error(`SendGrid error: ${errorMessage}`);
      }
    }

    throw new Error(`Email send failed: ${error.message}`);
  }
}

// Keep your existing sendBulkEmails function...
// /**
//  * Send multiple emails (batch sending)
//  * @param {Array} emails - Array of {to, subject, text, html}
//  * @returns {Promise<Object>} - Batch send results
//  */
async function sendBulkEmails(emails) {
  try {
    if (!Array.isArray(emails) || emails.length === 0) {
      throw new Error('emails must be a non-empty array');
    }

    const messages = emails.map(email => ({
      to: email.to,
      from: {
        email: process.env.SENDGRID_FROM_EMAIL,
        name: 'PayNow Africa'
      },
      subject: email.subject,
      text: email.text,
      html: email.html
    }));

    const response = await sgMail.send(messages);

    logger.info(`📧 Bulk emails sent via SendGrid: ${emails.length} emails`);

    return {
      success: true,
      count: emails.length,
      provider: 'sendgrid'
    };

  } catch (error) {
    logger.error('❌ SendGrid bulk send failed:', error);
    throw new Error(`Bulk email send failed: ${error.message}`);
  }
}


module.exports = { 
  sendEmail,
  sendBulkEmails,
  testConnection,
  isInitialized
};







