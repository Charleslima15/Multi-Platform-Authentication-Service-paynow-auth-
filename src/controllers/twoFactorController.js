// src/controllers/twoFactorController.js
const twoFactorService = require('../services/twoFactorService');
const logger = require("../config/logger");
/**
 * POST /auth/2fa/enable
 * Initiate 2FA setup - generates secret and backup codes
 */

exports.enable2FA = async (req, res) => {
  try {
    const userId = req.user.id;
    const userEmail = req.user.email;

    // Initiate 2FA setup
    const { qrCode, secret, backupCodes } = await twoFactorService.initiate2FA(
      userId,
      userEmail
    );

    logger.info(`User ${userId} initiated 2FA setup`);

    res.status(200).json({
      success: true,
      message: '2FA setup initiated. Scan QR code with your authenticator app and verify to complete setup.',
      data: {
        qrCode, // Data URL - can be displayed as <img src="...">
        secret, // Manual entry key (if QR doesn't work)
        backupCodes, // CRITICAL: Show these once, user must save them!
        instructions: {
          step1: 'Install Google Authenticator, Authy, or Microsoft Authenticator',
          step2: 'Scan the QR code or enter the secret manually',
          step3: 'Save your backup codes in a secure location',
          step4: 'Enter the 6-digit code from your app to verify setup'
        }
      }
    });

  } catch (error) {
    logger.error('2FA enable failed:', error);

    if (error.message === '2FA is already enabled for this account') {
      return res.status(400).json({
        success: false,
        message: error.message
      });
    }

    res.status(500).json({
      success: false,
      message: 'Failed to enable 2FA. Please try again.'
    });
  }
};

module.exports = exports;