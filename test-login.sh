#!/bin/bash

# Test script for login endpoint
# Usage: ./test-login.sh

BASE_URL="http://localhost:3000/api/v1"

echo "🔐 Testing Login Endpoint"
echo "=========================="
echo ""

# First, let's register a test user (if not already done)
echo "📝 Step 1: Register test user (skip if already done)"
echo "---"
curl -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "testlogin@paynow.africa",
    "phone_number": "+2348012345678",
    "password": "SecurePass123!"
  }' | jq
echo ""
echo ""

# Verify OTP (you'll need to get the OTP from logs or database)
echo "📝 Step 2: Verify OTP"
echo "Check your server logs for OTP, then run:"
echo "curl -X POST \"$BASE_URL/auth/verify-otp\" \\"
echo "  -H \"Content-Type: application/json\" \\"
echo "  -d '{\"identifier\": \"testlogin@paynow.africa\", \"otp\": \"YOUR_OTP_HERE\"}' | jq"
echo ""
echo "Press ENTER after you've verified the OTP..."
read

# Test 1: Successful login with email
echo "✅ Test 1: Login with email"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -c cookies.txt \
  -d '{
    "identifier": "testlogin@paynow.africa",
    "password": "SecurePass123!"
  }' | jq
echo ""
echo ""

# Test 2: Check if refresh token cookie was set
echo "🍪 Test 2: Check refresh token cookie"
echo "---"
if [ -f cookies.txt ]; then
  echo "Cookies file content:"
  cat cookies.txt
  echo ""
  
  if grep -q "refreshToken" cookies.txt; then
    echo "✅ Refresh token cookie SET successfully"
  else
    echo "❌ Refresh token cookie NOT found"
  fi
else
  echo "❌ Cookies file not created"
fi
echo ""
echo ""

# Test 3: Login with phone number
echo "✅ Test 3: Login with phone number"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "+2348012345678",
    "password": "SecurePass123!"
  }' | jq
echo ""
echo ""

# Test 4: Invalid password
echo "❌ Test 4: Invalid password (should fail)"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "testlogin@paynow.africa",
    "password": "WrongPassword123!"
  }' | jq
echo ""
echo ""

# Test 5: Non-existent user
echo "❌ Test 5: Non-existent user (should fail)"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "nonexistent@paynow.africa",
    "password": "SomePassword123!"
  }' | jq
echo ""
echo ""

# Test 6: Invalid identifier format
echo "❌ Test 6: Invalid identifier format (should fail)"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "not-an-email-or-phone",
    "password": "SecurePass123!"
  }' | jq
echo ""
echo ""

# Test 7: Missing password
echo "❌ Test 7: Missing password (should fail)"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "testlogin@paynow.africa"
  }' | jq
echo ""
echo ""

# Cleanup
rm -f cookies.txt

echo "🎉 Login tests complete!"
echo ""
echo "📊 What to check:"
echo "  1. Successful login returns accessToken"
echo "  2. Refresh token set as httpOnly cookie"
echo "  3. User object returned (without password)"
echo "  4. Session info included in response"
echo "  5. Invalid credentials properly rejected"
echo "  6. Validation errors caught"