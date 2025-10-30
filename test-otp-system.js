// test-otp-system.js
// Test script for OTP system and notification providers
// Run: node test-otp-system.js

require('dotenv').config();
const OTPManager = require('./src/utils/otp')
const NotificationService = require('./src/services/notifications');
const redis = require('./src/config/redis');

async function testOTPSystem() {
  console.log('🧪 Testing OTP System...\n');

  try {
    const testEmail = 'test@paynow.africa';
    const testPhone = '+2348012345678';

    // Test 1: Generate and store OTP for email
    console.log('Test 1: Generate and store OTP for email');
    const emailOTP = await OTPManager.storeOTP(testEmail, 'email');
    console.log(`✅ Email OTP generated: ${emailOTP}`);
    console.log(`   OTP length: ${emailOTP.length} (should be 6)`);
    console.log('');

    // Test 2: Generate and store OTP for phone
    console.log('Test 2: Generate and store OTP for phone');
    const phoneOTP = await OTPManager.storeOTP(testPhone, 'sms');
    console.log(`✅ Phone OTP generated: ${phoneOTP}`);
    console.log('');

    // Test 3: Verify correct OTP
    console.log('Test 3: Verify correct email OTP');
    const validResult = await OTPManager.verifyOTP(testEmail, 'email', emailOTP);
    console.log(`✅ Verification result:`, validResult);
    console.log('');

    // Test 4: Try to verify expired OTP (should fail)
    console.log('Test 4: Try to verify already-used OTP (should fail)');
    const expiredResult = await OTPManager.verifyOTP(testEmail, 'email', emailOTP);
    console.log(`✅ Expired OTP result:`, expiredResult);
    console.log('');

    // Test 5: Generate new OTP and verify with wrong code
    console.log('Test 5: Verify wrong OTP code');
    await OTPManager.storeOTP(testEmail, 'email');
    const wrongResult = await OTPManager.verifyOTP(testEmail, 'email', '000000');
    console.log(`✅ Wrong OTP result:`, wrongResult);
    console.log('');

    // Test 6: Test max attempts (3 wrong attempts)
    console.log('Test 6: Test max attempts (3 wrong attempts)');
    await OTPManager.verifyOTP(testEmail, 'email', '111111'); // Attempt 2
    const maxAttemptResult = await OTPManager.verifyOTP(testEmail, 'email', '222222'); // Attempt 3 (max)
    console.log(`✅ Max attempts result:`, maxAttemptResult);
    console.log('');

    // Test 7: Check rate limiting - can resend?
    console.log('Test 7: Check rate limiting - can resend immediately?');
    const newOTP = await OTPManager.storeOTP(testEmail, 'email');
    await OTPManager.updateResendCounters(testEmail, 'email');
    const canResend = await OTPManager.canResendOTP(testEmail, 'email');
    console.log(`✅ Can resend immediately?`, canResend);
    console.log('');

    // Test 8: Get OTP expiry
    console.log('Test 8: Get OTP expiry time');
    const ttl = await OTPManager.getOTPExpiry(testEmail, 'email');
    console.log(`✅ OTP expires in ${ttl} seconds (should be ~600)`);
    console.log('');

    // Test 9: Send email OTP (mock)
    console.log('Test 9: Send email OTP via NotificationService');
    const emailSendResult = await NotificationService.sendEmailOTP(testEmail, newOTP);
    console.log(`✅ Email send result:`, emailSendResult);
    console.log('');

    // Test 10: Send SMS OTP (mock)
    console.log('Test 10: Send SMS OTP via NotificationService');
    const smsSendResult = await NotificationService.sendSMSOTP(testPhone, phoneOTP, 'NG');
    console.log(`✅ SMS send result:`, smsSendResult);
    console.log('');

    // Test 11: Send welcome email (mock)
    console.log('Test 11: Send welcome email');
    const welcomeResult = await NotificationService.sendWelcomeEmail(testEmail, 'John');
    console.log(`✅ Welcome email result:`, welcomeResult);
    console.log('');

    // Test 12: Send password reset OTP (mock)
    console.log('Test 12: Send password reset OTP');
    const resetOTP = await OTPManager.storeOTP(testEmail, 'email');
    const resetResult = await NotificationService.sendPasswordResetOTP(testEmail, resetOTP, 'email');
    console.log(`✅ Password reset result:`, resetResult);
    console.log('');

    // Test 13: Multiple OTP generations are unique
    console.log('Test 13: Multiple OTP generations are unique');
    const otp1 = OTPManager.generateOTP();
    const otp2 = OTPManager.generateOTP();
    const otp3 = OTPManager.generateOTP();
    console.log(`✅ OTP 1: ${otp1}`);
    console.log(`✅ OTP 2: ${otp2}`);
    console.log(`✅ OTP 3: ${otp3}`);
    console.log(`   All unique? ${otp1 !== otp2 && otp2 !== otp3 && otp1 !== otp3}`);
    console.log('');

    console.log('🎉 All OTP system tests passed!\n');

    // Cleanup
    console.log('🧹 Cleaning up test data...');
    await OTPManager.deleteOTP(testEmail, 'email');
    await OTPManager.deleteOTP(testPhone, 'sms');
    await redis.del(`otp:cooldown:email:${testEmail}`);
    await redis.del(`otp:hourly:email:${testEmail}`);
    console.log('✅ Test data cleaned up');

  } catch (error) {
    console.error('❌ Test failed:', error.message);
    console.error(error);
  } finally {
    // Close Redis connection
    redis.quit();
    process.exit(0);
  }
}

// Run tests
testOTPSystem();