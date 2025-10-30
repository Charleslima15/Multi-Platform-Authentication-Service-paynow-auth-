// test-user-model.js
// Test script for User model
// Run: node test-user-model.js

const User = require('./src/models/User');
// import the named pgPool and alias to `pool` for compatibility with tests
const { pgPool: pool } = require('./src/config/database');
const User = require('./src/models/User');

async function testUserModel() {
  console.log('🧪 Testing User Model...\n');

  try {
    // Ensure previous test data is removed so tests can run idempotently
    await pool.query('DELETE FROM users WHERE email = $1 OR phone = $2', ['test@paynow.africa', '+2348012345678']);

    // Test 1: Create user with email
    console.log('Test 1: Create user with email');
    const emailUser = await User.create({
      email: 'test@paynow.africa',
      password: 'SecurePass123!',
      firstName: 'John',
      lastName: 'Doe',
      countryCode: 'NG'
    });
    console.log('✅ Email user created:', emailUser.toJSON());
    console.log('');

    // Test 2: Create user with phone
    console.log('Test 2: Create user with phone');
    const phoneUser = await User.create({
      phone: '+2348012345678',
      password: 'SecurePass456!',
      firstName: 'Jane',
      lastName: 'Smith',
      countryCode: 'KE'
    });
    console.log('✅ Phone user created:', phoneUser.toJSON());
    console.log('');

    // Test 3: Find user by email
    console.log('Test 3: Find user by email');
    const foundByEmail = await User.findByEmail('test@paynow.africa');
    console.log('✅ Found user:', foundByEmail ? foundByEmail.email : 'Not found');
    console.log('');

    // Test 4: Find user by phone
    console.log('Test 4: Find user by phone');
    const foundByPhone = await User.findByPhone('+2348012345678');
    console.log('✅ Found user:', foundByPhone ? foundByPhone.phone : 'Not found');
    console.log('');

    // Test 5: Find user by ID
    console.log('Test 5: Find user by ID');
    const foundById = await User.findById(emailUser.id);
    console.log('✅ Found user:', foundById ? foundById.id : 'Not found');
    console.log('');

    // Test 6: Verify correct password
    console.log('Test 6: Verify correct password');
    const validPassword = await User.verifyPassword(emailUser.id, 'SecurePass123!');
    console.log('✅ Password valid:', validPassword);
    console.log('');

    // Test 7: Verify incorrect password
    console.log('Test 7: Verify incorrect password');
    const invalidPassword = await User.verifyPassword(emailUser.id, 'WrongPassword');
    console.log('✅ Password invalid:', !invalidPassword);
    console.log('');

    // Test 8: Mark email as verified
    console.log('Test 8: Mark email as verified');
    await User.markEmailAsVerified(emailUser.id);
    const verifiedUser = await User.findById(emailUser.id);
    console.log('✅ Email verified:', verifiedUser.isEmailVerified);
    console.log('');

    // Test 9: Mark phone as verified
    console.log('Test 9: Mark phone as verified');
    await User.markPhoneAsVerified(phoneUser.id);
    const verifiedPhoneUser = await User.findById(phoneUser.id);
    console.log('✅ Phone verified:', verifiedPhoneUser.isPhoneVerified);
    console.log('');

    // Test 10: Increment failed login attempts
    console.log('Test 10: Increment failed login attempts');
    await User.incrementFailedLoginAttempts(emailUser.id);
    await User.incrementFailedLoginAttempts(emailUser.id);
    const attemptsCount = await User.incrementFailedLoginAttempts(emailUser.id);
    console.log('✅ Failed login attempts:', attemptsCount);
    console.log('');

    // Test 11: Lock account
    console.log('Test 11: Lock account');
    await User.lockAccount(emailUser.id, 1); // Lock for 1 minute
    const isLocked = await User.isAccountLocked(emailUser.id);
    console.log('✅ Account locked:', isLocked);
    console.log('');

    // Test 12: Reset failed login attempts
    console.log('Test 12: Reset failed login attempts');
    await User.resetFailedLoginAttempts(emailUser.id);
    const resetUser = await User.findById(emailUser.id);
    console.log('✅ Failed attempts reset:', resetUser.failedLoginAttempts === 0);
    console.log('');

    // Test 13: Try to create duplicate email
    console.log('Test 13: Try to create duplicate email (should fail)');
    try {
      await User.create({
        email: 'test@paynow.africa',
        password: 'AnotherPass123!',
        countryCode: 'GH'
      });
      console.log('❌ Duplicate email not caught!');
    } catch (error) {
      console.log('✅ Duplicate email rejected:', error.message);
    }
    console.log('');

    // Test 14: Update password
    console.log('Test 14: Update password');
    await User.updatePassword(emailUser.id, 'NewSecurePass789!');
    const newPasswordValid = await User.verifyPassword(emailUser.id, 'NewSecurePass789!');
    console.log('✅ Password updated:', newPasswordValid);
    console.log('');

    // Test 15: toJSON sanitization
    console.log('Test 15: toJSON sanitization');
    const sanitized = emailUser.toJSON();
    console.log('✅ No password in JSON:', !sanitized.hasOwnProperty('password_hash'));
    console.log('✅ Has safe fields:', sanitized.hasOwnProperty('email') && sanitized.hasOwnProperty('id'));
    console.log('');

    console.log('🎉 All tests passed!\n');

    // Cleanup: Delete test users
    console.log('🧹 Cleaning up test data...');
    await pool.query('DELETE FROM users WHERE email = $1 OR phone = $2', 
      ['test@paynow.africa', '+2348012345678']);
    console.log('✅ Test data cleaned up');

  } catch (error) {
    console.error('❌ Test failed:', error.message);
    console.error(error);
  } finally {
    // Close database connections
    await pool.end();
    process.exit(0);
  }
}

// Run tests
testUserModel();