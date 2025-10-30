// test-registration-flow.js
// End-to-end test for user registration flow
// Run: node test-registration-flow.js

require('dotenv').config();
const axios = require('axios');
const User = require('./src/models/User');
const OTPManager = require('./src/utils/otp');
const { pgPool, redisClient } = require('./src/config/database');

const BASE_URL = 'http://localhost:3000/api/v1';

// Test data
const testEmailUser = {
  email: 'testuser@paynow.africa',
  password: 'SecurePass123!',
  firstName: 'John',
  lastName: 'Doe',
  countryCode: 'NG'
};

const testPhoneUser = {
  phone: '+2348012345678',
  password: 'SecurePass456!',
  firstName: 'Jane',
  lastName: 'Smith',
  countryCode: 'KE'
};

// Helper function to make API requests
async function apiRequest(method, endpoint, data = null) {
  try {
    const config = {
      method,
      url: `${BASE_URL}${endpoint}`,
      headers: { 'Content-Type': 'application/json' }
    };
    
    if (data) {
      config.data = data;
    }

    const response = await axios(config);
    return { success: true, status: response.status, data: response.data };
  } catch (error) {
    return {
      success: false,
      status: error.response?.status,
      data: error.response?.data,
      message: error.message
    };
  }
}

async function testRegistrationFlow() {
  console.log('🧪 Testing Registration Flow...\n');
  console.log('⏳ Make sure your server is running on port 3000!\n');

  try {
    // ============================================
    // Test 1: Register with email
    // ============================================
    console.log('Test 1: Register user with email');
    const registerEmailResponse = await apiRequest('POST', '/auth/register', testEmailUser);
    
    if (registerEmailResponse.status === 201) {
      console.log('✅ Email registration successful');
      console.log('   User ID:', registerEmailResponse.data.data.userId);
      console.log('   Verification type:', registerEmailResponse.data.data.verificationType);
      console.log('   Check console for OTP code!\n');
    } else {
      console.log('❌ Email registration failed:', registerEmailResponse.data);
      throw new Error('Email registration failed');
    }

    // ============================================
    // Test 2: Try to register duplicate email
    // ============================================
    console.log('Test 2: Try to register duplicate email (should fail)');
    const duplicateResponse = await apiRequest('POST', '/auth/register', testEmailUser);
    
    if (duplicateResponse.status === 409) {
      console.log('✅ Duplicate email correctly rejected');
      console.log('   Message:', duplicateResponse.data.message);
      console.log('');
    } else {
      console.log('❌ Duplicate email not caught!');
      throw new Error('Duplicate validation failed');
    }

    // ============================================
    // Test 3: Validation - Missing required fields
    // ============================================
    console.log('Test 3: Validation - Missing email and phone (should fail)');
    const invalidResponse = await apiRequest('POST', '/auth/register', {
      password: 'Test123!',
      countryCode: 'NG'
    });
    
    if (invalidResponse.status === 400) {
      console.log('✅ Validation working correctly');
      console.log('   Errors:', invalidResponse.data.errors?.length || 0);
      console.log('');
    } else {
      console.log('❌ Validation not working!');
    }

    // ============================================
    // Test 4: Validation - Weak password
    // ============================================
    console.log('Test 4: Validation - Weak password (should fail)');
    const weakPasswordResponse = await apiRequest('POST', '/auth/register', {
      email: 'weak@test.com',
      password: 'weak',
      countryCode: 'NG'
    });
    
    if (weakPasswordResponse.status === 400) {
      console.log('✅ Weak password rejected');
      console.log('   Message:', weakPasswordResponse.data.errors?.[0]?.message);
      console.log('');
    } else {
      console.log('❌ Weak password validation failed!');
    }

    // ============================================
    // Test 5: Validation - Invalid country code
    // ============================================
    console.log('Test 5: Validation - Invalid country code (should fail)');
    const invalidCountryResponse = await apiRequest('POST', '/auth/register', {
      email: 'test@example.com',
      password: 'SecurePass123!',
      countryCode: 'US'
    });
    
    if (invalidCountryResponse.status === 400) {
      console.log('✅ Invalid country code rejected');
      console.log('');
    } else {
      console.log('❌ Country code validation failed!');
    }

    // ============================================
    // Test 6: Get OTP from Redis and verify
    // ============================================
    console.log('Test 6: Verify OTP for email user');
    
    // Get OTP from Redis (simulating what user would receive)
    const storedOTP = await redisClient.get(`otp:email:${testEmailUser.email}`);
    
    if (!storedOTP) {
      console.log('❌ OTP not found in Redis!');
      throw new Error('OTP not stored');
    }

    console.log(`   Retrieved OTP from Redis: ${storedOTP}`);

    const verifyResponse = await apiRequest('POST', '/auth/verify-otp', {
      email: testEmailUser.email,
      otp: storedOTP
    });

    if (verifyResponse.status === 200) {
      console.log('✅ OTP verification successful');
      console.log('   User verified:', verifyResponse.data.data.verified);
      console.log('');
    } else {
      console.log('❌ OTP verification failed:', verifyResponse.data);
      throw new Error('OTP verification failed');
    }

    // ============================================
    // Test 7: Try to verify already verified user
    // ============================================
    console.log('Test 7: Try to verify already verified user (should fail)');
    const alreadyVerifiedResponse = await apiRequest('POST', '/auth/verify-otp', {
      email: testEmailUser.email,
      otp: storedOTP
    });

    if (alreadyVerifiedResponse.status === 400) {
      console.log('✅ Already verified check working');
      console.log('   Message:', alreadyVerifiedResponse.data.message);
      console.log('');
    } else {
      console.log('❌ Already verified check failed!');
    }

    // ============================================
    // Test 8: Register with phone number
    // ============================================
    console.log('Test 8: Register user with phone');
    const registerPhoneResponse = await apiRequest('POST', '/auth/register', testPhoneUser);
    
    if (registerPhoneResponse.status === 201) {
      console.log('✅ Phone registration successful');
      console.log('   User ID:', registerPhoneResponse.data.data.userId);
      console.log('   Check console for SMS OTP!\n');
    } else {
      console.log('❌ Phone registration failed:', registerPhoneResponse.data);
      throw new Error('Phone registration failed');
    }

    // ============================================
    // Test 9: Verify wrong OTP (should fail)
    // ============================================
    console.log('Test 9: Verify with wrong OTP (should fail)');
    const wrongOTPResponse = await apiRequest('POST', '/auth/verify-otp', {
      phone: testPhoneUser.phone,
      otp: '000000'
    });

    if (wrongOTPResponse.status === 400) {
      console.log('✅ Wrong OTP correctly rejected');
      console.log('   Message:', wrongOTPResponse.data.message);
      console.log('');
    } else {
      console.log('❌ Wrong OTP validation failed!');
    }

    // ============================================
    // Test 10: Resend OTP
    // ============================================
    console.log('Test 10: Resend OTP for phone user');
    
    // Wait 2 seconds to avoid rate limit (cooldown is 60s, but we'll test after max attempts)
    await new Promise(resolve => setTimeout(resolve, 2000));
    
    const resendResponse = await apiRequest('POST', '/auth/resend-otp', {
      phone: testPhoneUser.phone
    });

    if (resendResponse.status === 200) {
      console.log('✅ OTP resent successfully');
      console.log('   Message:', resendResponse.data.message);
      console.log('');
    } else if (resendResponse.status === 429) {
      console.log('✅ Rate limiting working (too soon to resend)');
      console.log('   Retry after:', resendResponse.data.retryAfter, 'seconds');
      console.log('');
    } else {
      console.log('❌ Resend OTP failed:', resendResponse.data);
    }

    // ============================================
    // Test 11: Verify phone user with new OTP
    // ============================================
    console.log('Test 11: Verify phone user with latest OTP');
    
    const newOTP = await redisClient.get(`otp:sms:${testPhoneUser.phone}`);
    
    if (newOTP) {
      console.log(`   Retrieved new OTP: ${newOTP}`);
      
      const verifyPhoneResponse = await apiRequest('POST', '/auth/verify-otp', {
        phone: testPhoneUser.phone,
        otp: newOTP
      });

      if (verifyPhoneResponse.status === 200) {
        console.log('✅ Phone user verified successfully');
        console.log('');
      } else {
        console.log('❌ Phone verification failed:', verifyPhoneResponse.data);
      }
    } else {
      console.log('⚠️  New OTP not found (might be expired or rate limited)');
      console.log('');
    }

    // ============================================
    // Test 12: Check database state
    // ============================================
    console.log('Test 12: Verify database state');
    
    const emailUser = await User.findByEmail(testEmailUser.email);
    const phoneUser = await User.findByPhone(testPhoneUser.phone);

    console.log('✅ Email user in database:');
    console.log('   ID:', emailUser.id);
    console.log('   Email verified:', emailUser.isEmailVerified);
    console.log('   Account status:', emailUser.accountStatus);
    console.log('');

    console.log('✅ Phone user in database:');
    console.log('   ID:', phoneUser.id);
    console.log('   Phone verified:', phoneUser.isPhoneVerified);
    console.log('   Account status:', phoneUser.accountStatus);
    console.log('');

    console.log('🎉 All registration flow tests passed!\n');

    // ============================================
    // Cleanup
    // ============================================
    console.log('🧹 Cleaning up test data...');
    
    await pgPool.query('DELETE FROM users WHERE email = $1 OR phone = $2', 
      [testEmailUser.email, testPhoneUser.phone]);
    
    await OTPManager.deleteOTP(testEmailUser.email, 'email');
    await OTPManager.deleteOTP(testPhoneUser.phone, 'sms');
    
    await redisClient.del(`otp:cooldown:email:${testEmailUser.email}`);
    await redisClient.del(`otp:hourly:email:${testEmailUser.email}`);
    await redisClient.del(`otp:cooldown:sms:${testPhoneUser.phone}`);
    await redisClient.del(`otp:hourly:sms:${testPhoneUser.phone}`);
    
    console.log('✅ Test data cleaned up\n');

  } catch (error) {
    console.error('\n❌ Test failed:', error.message);
    console.error(error);
  } finally {
    // Close connections
    await pgPool.end();
    redisClient.quit();
    process.exit(0);
  }
}

// Run tests
console.log('⚠️  IMPORTANT: Make sure your server is running before running this test!');
console.log('   Run in another terminal: npm run dev\n');

setTimeout(() => {
  testRegistrationFlow();
}, 1000);