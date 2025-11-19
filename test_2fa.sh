#!/bin/bash
# test_2fa.sh - Test Two-Factor Authentication functionality

BASE_URL="http://localhost:3000/api/v1"

echo "=========================================="
echo "Two-Factor Authentication (2FA) Test"
echo "=========================================="
echo ""

# Step 1: Register a test user
echo "Step 1: Creating test user for 2FA testing..."
REGISTER_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "2fatest@test.com",
    "phoneNumber": "+237600002FA1",
    "password": "Test123!@#",
    "countryCode": "NG"
  }')

echo "$REGISTER_RESPONSE" | jq '.'
USER_ID=$(echo "$REGISTER_RESPONSE" | jq -r '.data.userId')
echo "User ID: $USER_ID"
echo ""

# Step 2: Verify user (you'll need to get OTP from logs)
echo "Step 2: Please verify the user manually"
echo "Check logs for OTP, then run:"
echo "curl -X POST $BASE_URL/auth/verify-otp -H 'Content-Type: application/json' -d '{\"email\":\"2fatest@test.com\",\"otp\":\"YOUR_OTP\"}'"
read -p "Press Enter when verified..."
echo ""

# Step 3: Login to get access token
echo "Step 3: Logging in to get access token..."
LOGIN_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "2fatest@test.com",
    "password": "Test123!@#"
  }')

echo "$LOGIN_RESPONSE" | jq '.'
ACCESS_TOKEN=$(echo "$LOGIN_RESPONSE" | jq -r '.data.accessToken')
echo "Access Token: ${ACCESS_TOKEN:0:50}..."
echo ""

if [ "$ACCESS_TOKEN" == "null" ] || [ -z "$ACCESS_TOKEN" ]; then
  echo "❌ Failed to get access token. Make sure user is verified!"
  exit 1
fi

# Step 4: Initiate 2FA setup
echo "Step 4: Initiating 2FA setup..."
echo "--------------------------------"
ENABLE_2FA_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/2fa/enable" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "password": "Test123!@#"
  }')

echo "$ENABLE_2FA_RESPONSE" | jq '.'

# Extract QR code and secret
QR_CODE=$(echo "$ENABLE_2FA_RESPONSE" | jq -r '.data.qrCode')
SECRET=$(echo "$ENABLE_2FA_RESPONSE" | jq -r '.data.secret')
BACKUP_CODES=$(echo "$ENABLE_2FA_RESPONSE" | jq -r '.data.backupCodes')

if [ "$SECRET" != "null" ] && [ -n "$SECRET" ]; then
  echo "✅ 2FA setup initiated successfully!"
  echo ""
  echo "📱 TOTP Secret: $SECRET"
  echo ""
  echo "🔑 Backup Codes (SAVE THESE!):"
  echo "$BACKUP_CODES" | jq -r '.[]'
  echo ""
  
  # Save QR code to file
  if [ "$QR_CODE" != "null" ] && [ -n "$QR_CODE" ]; then
    echo "$QR_CODE" > "qr-code-${USER_ID}.txt"
    echo "📄 QR Code data URL saved to: qr-code-${USER_ID}.txt"
    echo "   You can paste this into a browser or use a QR decoder"
  fi
  echo ""
else
  echo "❌ Failed to initiate 2FA setup"
  echo "Response: $ENABLE_2FA_RESPONSE"
  exit 1
fi

# Step 5: Verify 2FA setup (requires manual TOTP input)
echo "Step 5: Verify 2FA setup"
echo "------------------------"
echo "Open Google Authenticator, Authy, or Microsoft Authenticator"
echo "Scan the QR code or manually enter the secret: $SECRET"
echo ""
read -p "Enter the 6-digit TOTP code from your authenticator app: " TOTP_CODE

if [ -z "$TOTP_CODE" ]; then
  echo "❌ No TOTP code provided. Skipping verification step."
else
  VERIFY_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/2fa/verify-enable" \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
      \"token\": \"$TOTP_CODE\"
    }")
  
  echo "$VERIFY_RESPONSE" | jq '.'
  
  IS_ENABLED=$(echo "$VERIFY_RESPONSE" | jq -r '.data.enabled')
  if [ "$IS_ENABLED" == "true" ]; then
    echo "✅ 2FA successfully enabled and verified!"
    echo ""
  else
    echo "❌ 2FA verification failed. Check if the code is correct."
    echo ""
  fi
fi

# Step 6: Test 2FA-protected login
echo "Step 6: Testing 2FA-protected login flow..."
echo "--------------------------------------------"
echo "First, let's logout and login again to test 2FA prompt"
echo ""

LOGOUT_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/logout" \
  -H "Authorization: Bearer $ACCESS_TOKEN")
echo "Logged out: $(echo $LOGOUT_RESPONSE | jq -r '.message')"
echo ""

# Login again (should require 2FA if enabled)
echo "Attempting login (should trigger 2FA requirement)..."
LOGIN_2FA_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "2fatest@test.com",
    "password": "Test123!@#"
  }')

echo "$LOGIN_2FA_RESPONSE" | jq '.'

REQUIRES_2FA=$(echo "$LOGIN_2FA_RESPONSE" | jq -r '.data.requires2FA')
TEMP_TOKEN=$(echo "$LOGIN_2FA_RESPONSE" | jq -r '.data.tempToken')

if [ "$REQUIRES_2FA" == "true" ]; then
  echo "✅ Login correctly requires 2FA verification"
  echo "Temporary Token: ${TEMP_TOKEN:0:50}..."
  echo ""
  
  # Step 7: Complete 2FA verification
  echo "Step 7: Complete 2FA verification..."
  echo "------------------------------------"
  read -p "Enter the current 6-digit TOTP code: " TOTP_CODE_LOGIN
  
  if [ -n "$TOTP_CODE_LOGIN" ]; then
    VERIFY_LOGIN_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/verify-2fa" \
      -H "Content-Type: application/json" \
      -d "{
        \"tempToken\": \"$TEMP_TOKEN\",
        \"token\": \"$TOTP_CODE_LOGIN\"
      }")
    
    echo "$VERIFY_LOGIN_RESPONSE" | jq '.'
    
    NEW_ACCESS_TOKEN=$(echo "$VERIFY_LOGIN_RESPONSE" | jq -r '.data.accessToken')
    if [ "$NEW_ACCESS_TOKEN" != "null" ] && [ -n "$NEW_ACCESS_TOKEN" ]; then
      echo "✅ 2FA verification successful! Login complete."
      ACCESS_TOKEN=$NEW_ACCESS_TOKEN
      echo ""
    else
      echo "❌ 2FA verification failed during login"
      echo ""
    fi
  else
    echo "⚠️  No TOTP code provided, skipping login verification"
    echo ""
  fi
else
  echo "⚠️  2FA not required (may not be fully enabled yet)"
  echo ""
fi

# Step 8: Test backup code
echo "Step 8: Testing backup code authentication..."
echo "----------------------------------------------"
echo "Backup codes are used when you don't have access to your authenticator app"
echo ""
read -p "Do you want to test backup code login? (y/n): " TEST_BACKUP

if [ "$TEST_BACKUP" == "y" ]; then
  echo "Available backup codes:"
  echo "$BACKUP_CODES" | jq -r '.[]'
  echo ""
  read -p "Enter one of your backup codes to test: " BACKUP_CODE
  
  if [ -n "$BACKUP_CODE" ]; then
    # Logout first
    curl -s -X POST "$BASE_URL/auth/logout" \
      -H "Authorization: Bearer $ACCESS_TOKEN" > /dev/null
    
    # Login to get temp token
    LOGIN_BACKUP_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
      -H "Content-Type: application/json" \
      -d '{
        "identifier": "2fatest@test.com",
        "password": "Test123!@#"
      }')
    
    TEMP_TOKEN_BACKUP=$(echo "$LOGIN_BACKUP_RESPONSE" | jq -r '.data.tempToken')
    
    # Verify with backup code
    BACKUP_VERIFY_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/verify-2fa" \
      -H "Content-Type: application/json" \
      -d "{
        \"tempToken\": \"$TEMP_TOKEN_BACKUP\",
        \"token\": \"$BACKUP_CODE\",
        \"isBackupCode\": true
      }")
    
    echo "$BACKUP_VERIFY_RESPONSE" | jq '.'
    
    BACKUP_SUCCESS=$(echo "$BACKUP_VERIFY_RESPONSE" | jq -r '.success')
    if [ "$BACKUP_SUCCESS" == "true" ]; then
      echo "✅ Backup code authentication successful!"
      echo "⚠️  Note: This backup code is now consumed and cannot be reused"
      ACCESS_TOKEN=$(echo "$BACKUP_VERIFY_RESPONSE" | jq -r '.data.accessToken')
      echo ""
    else
      echo "❌ Backup code authentication failed"
      echo ""
    fi
  fi
fi

# Step 9: Check 2FA status
echo "Step 9: Checking 2FA status..."
echo "-------------------------------"
STATUS_RESPONSE=$(curl -s -X GET "$BASE_URL/auth/2fa/status" \
  -H "Authorization: Bearer $ACCESS_TOKEN")

echo "$STATUS_RESPONSE" | jq '.'
echo ""

# Step 10: Disable 2FA
echo "Step 10: Testing 2FA disable..."
echo "--------------------------------"
read -p "Do you want to disable 2FA? (y/n): " DISABLE_2FA

if [ "$DISABLE_2FA" == "y" ]; then
  read -p "Enter the current 6-digit TOTP code to disable: " DISABLE_CODE
  
  if [ -n "$DISABLE_CODE" ]; then
    DISABLE_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/2fa/disable" \
      -H "Authorization: Bearer $ACCESS_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{
        \"password\": \"Test123!@#\",
        \"token\": \"$DISABLE_CODE\"
      }")
    
    echo "$DISABLE_RESPONSE" | jq '.'
    
    DISABLED=$(echo "$DISABLE_RESPONSE" | jq -r '.success')
    if [ "$DISABLED" == "true" ]; then
      echo "✅ 2FA successfully disabled"
      echo ""
    else
      echo "❌ Failed to disable 2FA"
      echo ""
    fi
  fi
fi

echo "=========================================="
echo "Test Complete!"
echo "=========================================="
echo ""

# Summary
echo "📊 Test Summary"
echo "==============="
echo "User ID: $USER_ID"
echo "Email: 2fatest@test.com"
echo "TOTP Secret: $SECRET"
echo "QR Code saved to: qr-code-${USER_ID}.txt"
echo ""
echo "Backup Codes:"
echo "$BACKUP_CODES" | jq -r '.[]'
echo ""

# Check database
echo "🔍 Database Verification"
echo "========================"
echo "Run these commands to verify in database:"
echo ""
echo "# Check 2FA configuration:"
echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \"SELECT user_id, enabled, verified_at, last_used_at FROM two_factor_auth WHERE user_id='$USER_ID';\""
echo ""
echo "# Check audit logs for 2FA events:"
echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \"SELECT event_type, severity, created_at FROM security_events WHERE user_id='$USER_ID' AND event_type LIKE '%2fa%' ORDER BY created_at DESC LIMIT 10;\""
echo ""

# Additional test scenarios
echo "🧪 Additional Manual Tests"
echo "=========================="
echo "1. Test wrong TOTP code (should fail)"
echo "2. Test expired TOTP code (wait >30 seconds)"
echo "3. Test using same backup code twice (should fail)"
echo "4. Test rate limiting on 2FA endpoints"
echo "5. Test 2FA requirement after password change"
echo ""