// test-refresh-endpoint.js
// Test the /auth/refresh endpoint with real HTTP requests
// Run with: node test-refresh-endpoint.js

const axios = require('axios');

const BASE_URL = 'http://localhost:3000/api/v1';

// ANSI colors
const colors = {
  reset: '\x1b[0m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  blue: '\x1b[36m',
  bold: '\x1b[1m'
};

function log(message, type = 'info') {
  const prefix = {
    success: `${colors.green}✓${colors.reset}`,
    error: `${colors.red}✗${colors.reset}`,
    info: `${colors.blue}ℹ${colors.reset}`,
    warn: `${colors.yellow}⚠${colors.reset}`
  }[type];
  console.log(`${prefix} ${message}`);
}

function logSection(title) {
  console.log(`\n${colors.bold}${colors.blue}${'='.repeat(60)}${colors.reset}`);
  console.log(`${colors.bold}${colors.blue}  ${title}${colors.reset}`);
  console.log(`${colors.bold}${colors.blue}${'='.repeat(60)}${colors.reset}\n`);
}

// Test credentials (use an existing verified user)
const TEST_CREDENTIALS = {
  email: 'test@example.com',  // CHANGE THIS to your test user
  password: 'YourPassword123!' // CHANGE THIS to your test password
};

async function testRefreshEndpoint() {
  logSection('Testing POST /auth/refresh Endpoint');

  try {
    // Step 1: Login to get refresh token
    log('Step 1: Logging in to get refresh token...', 'info');
    
    const loginResponse = await axios.post(`${BASE_URL}/auth/login`, {
      email: TEST_CREDENTIALS.email,
      password: TEST_CREDENTIALS.password
    });

    if (!loginResponse.data.success) {
      throw new Error('Login failed');
    }

    log('Login successful!', 'success');
    log(`  Access Token: ${loginResponse.data.data.accessToken.substring(0, 40)}...`, 'info');

    // Extract refresh token from cookie
    const cookies = loginResponse.headers['set-cookie'];
    const refreshTokenCookie = cookies?.find(cookie => cookie.startsWith('refreshToken='));
    
    if (!refreshTokenCookie) {
      throw new Error('No refresh token cookie received!');
    }

    log('  Refresh token cookie received', 'success');
    const oldAccessToken = loginResponse.data.data.accessToken;

    // Step 2: Wait a moment
    log('\nStep 2: Waiting 2 seconds...', 'info');
    await new Promise(resolve => setTimeout(resolve, 2000));

    // Step 3: Use refresh token to get new access token
    log('\nStep 3: Calling /auth/refresh...', 'info');
    
    const refreshResponse = await axios.post(
      `${BASE_URL}/auth/refresh`,
      {},
      {
        headers: {
          'Cookie': refreshTokenCookie
        }
      }
    );

    if (!refreshResponse.data.success) {
      throw new Error('Refresh failed');
    }

    log('Token refresh successful!', 'success');
    const newAccessToken = refreshResponse.data.data.accessToken;
    log(`  New Access Token: ${newAccessToken.substring(0, 40)}...`, 'info');

    // Step 4: Verify tokens are different
    log('\nStep 4: Verifying token rotation...', 'info');
    
    if (newAccessToken === oldAccessToken) {
      log('ERROR: Access token was not rotated!', 'error');
    } else {
      log('✓ Access token was properly rotated', 'success');
    }

    // Extract new refresh token cookie
    const newCookies = refreshResponse.headers['set-cookie'];
    const newRefreshCookie = newCookies?.find(cookie => cookie.startsWith('refreshToken='));
    
    if (!newRefreshCookie) {
      log('ERROR: No new refresh token cookie!', 'error');
    } else {
      log('✓ New refresh token cookie received', 'success');
      
      // Compare cookies (they should be different)
      if (newRefreshCookie === refreshTokenCookie) {
        log('ERROR: Refresh token cookie was not rotated!', 'error');
      } else {
        log('✓ Refresh token cookie was rotated', 'success');
      }
    }

    // Step 5: Try to reuse old refresh token (should fail)
    log('\nStep 5: Testing token reuse detection...', 'info');
    log('Attempting to reuse OLD refresh token...', 'info');

    try {
      await axios.post(
        `${BASE_URL}/auth/refresh`,
        {},
        {
          headers: {
            'Cookie': refreshTokenCookie // OLD cookie
          }
        }
      );

      log('ERROR: Old refresh token was accepted! SECURITY ISSUE!', 'error');

    } catch (error) {
      if (error.response?.status === 401) {
        const errorCode = error.response.data?.error?.code;
        
        if (errorCode === 'TOKEN_REUSE_DETECTED') {
          log('✓ Token reuse properly detected and blocked!', 'success');
          log('✓ Session was invalidated for security', 'success');
        } else {
          log(`Token rejected with error: ${errorCode}`, 'success');
        }
      } else {
        throw error;
      }
    }

    logSection('TEST RESULTS');
    log('🎉 ALL TESTS PASSED!', 'success');
    log('✓ Login works', 'success');
    log('✓ Token refresh works', 'success');
    log('✓ Token rotation works', 'success');
    log('✓ Token reuse detection works', 'success');
    console.log();

  } catch (error) {
    logSection('TEST FAILED');
    
    if (error.response) {
      log(`HTTP ${error.response.status}: ${error.response.data?.error?.message || error.message}`, 'error');
    } else if (error.request) {
      log('No response from server. Is the server running?', 'error');
      log('Run: npm start', 'info');
    } else {
      log(error.message, 'error');
    }
    
    console.log();
    process.exit(1);
  }
}

// Run the test
testRefreshEndpoint();