// Quick test script for JWT service
// Run with: node test-jwt-service.js

require('dotenv').config();
const jwtService = require('./src/services/jwt.service');

console.log('🔐 Testing JWT Service...\n');

// Mock user data
const mockUser = {
  id: '123e4567-e89b-12d3-a456-426614174000',
  email: 'test@paynow.africa',
  phone_number: '+2348012345678',
  role: 'user',
  is_verified: true
};

const mockSessionId = '987fcdeb-51a2-43e7-9876-543210fedcba';

try {
  // Test 1: Generate Access Token
  console.log('📝 Test 1: Generate Access Token');
  const accessToken = jwtService.generateAccessToken(mockUser);
  console.log('✅ Access Token Generated');
  console.log('Length:', accessToken.length, 'characters');
  
  // Decode to see contents
  const decodedAccess = jwtService.decodeToken(accessToken);
  console.log('Payload:', JSON.stringify(decodedAccess, null, 2));
  console.log('');

  // Test 2: Generate Refresh Token
  console.log('📝 Test 2: Generate Refresh Token');
  const refreshToken = jwtService.generateRefreshToken(mockSessionId);
  console.log('✅ Refresh Token Generated');
  
  const decodedRefresh = jwtService.decodeToken(refreshToken);
  console.log('Payload:', JSON.stringify(decodedRefresh, null, 2));
  console.log('');

  // Test 3: Generate Token Pair
  console.log('📝 Test 3: Generate Token Pair');
  const tokenPair = jwtService.generateTokenPair(mockUser, mockSessionId);
  console.log('✅ Token Pair Generated');
  console.log('Access Token Length:', tokenPair.accessToken.length);
  console.log('Refresh Token Length:', tokenPair.refreshToken.length);
  console.log('Token Family:', tokenPair.tokenFamily);
  console.log('Expires In:', tokenPair.expiresIn, 'seconds');
  console.log('');

  // Test 4: Verify Access Token
  console.log('📝 Test 4: Verify Access Token');
  const verifiedAccess = jwtService.verifyAccessToken(tokenPair.accessToken);
  console.log('✅ Access Token Verified');
  console.log('User ID:', verifiedAccess.sub);
  console.log('Email:', verifiedAccess.email);
  console.log('');

  // Test 5: Verify Refresh Token
  console.log('📝 Test 5: Verify Refresh Token');
  const verifiedRefresh = jwtService.verifyRefreshToken(tokenPair.refreshToken);
  console.log('✅ Refresh Token Verified');
  console.log('Session ID:', verifiedRefresh.sessionId);
  console.log('Token Family:', verifiedRefresh.tokenFamily);
  console.log('');

  // Test 6: Invalid Token Detection
  console.log('📝 Test 6: Invalid Token Detection');
  try {
    jwtService.verifyAccessToken('invalid.token.here');
    console.log('❌ Should have thrown error');
  } catch (error) {
    console.log('✅ Invalid token correctly rejected:', error.message);
  }
  console.log('');

  // Test 7: Wrong Token Type Detection
  console.log('📝 Test 7: Wrong Token Type Detection');
  try {
    // Try to verify refresh token as access token
    jwtService.verifyAccessToken(tokenPair.refreshToken);
    console.log('❌ Should have thrown error');
  } catch (error) {
    console.log('✅ Wrong token type correctly rejected:', error.message);
  }
  console.log('');

  console.log('🎉 All JWT Service Tests Passed!\n');
  
} catch (error) {
  console.error('❌ Test Failed:', error.message);
  console.error(error.stack);
  process.exit(1);
}