#!/bin/bash
# test_session_management.sh - Test session management functionality

BASE_URL="http://localhost:3000/api/v1"

echo "=========================================="
echo "Session Management Test"
echo "=========================================="
echo ""

# Step 1: Register a test user for session testing
echo "Step 1: Creating test user for session management..."
REGISTER_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "sessiontest@test.com",
    "phoneNumber": "+237600000888",
    "password": "Test123!@#",
    "countryCode": "NG"
  }')

echo "$REGISTER_RESPONSE" | jq '.'
USER_ID=$(echo "$REGISTER_RESPONSE" | jq -r '.data.userId')
echo "User ID: $USER_ID"
echo ""

# Step 2: Verify user
echo "Step 2: Please verify the user manually"
echo "Check logs for OTP, then run:"
echo "curl -X POST $BASE_URL/auth/verify-otp -H 'Content-Type: application/json' -d '{\"email\":\"sessiontest@test.com\",\"otp\":\"YOUR_OTP\"}'"
read -p "Press Enter when verified..."
echo ""

# Step 3: Login to create first session (Desktop)
echo "Step 3: Creating first session (Desktop)..."
echo "--------------------------------------------"
SESSION1_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0" \
  -H "X-Device-ID: desktop-device-1" \
  -d '{
    "identifier": "sessiontest@test.com",
    "password": "Test123!@#"
  }')

echo "$SESSION1_RESPONSE" | jq '.'
TOKEN1=$(echo "$SESSION1_RESPONSE" | jq -r '.data.accessToken')
echo "Session 1 Token: ${TOKEN1:0:50}..."
echo ""

if [ "$TOKEN1" == "null" ] || [ -z "$TOKEN1" ]; then
  echo "❌ Failed to create first session. Make sure user is verified!"
  exit 1
fi

# Step 4: Login from "different device" to create second session (Mobile)
echo "Step 4: Creating second session (Mobile)..."
echo "--------------------------------------------"
sleep 2
SESSION2_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -H "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1" \
  -H "X-Device-ID: iphone-device-2" \
  -d '{
    "identifier": "sessiontest@test.com",
    "password": "Test123!@#"
  }')

echo "$SESSION2_RESPONSE" | jq '.'
TOKEN2=$(echo "$SESSION2_RESPONSE" | jq -r '.data.accessToken')
echo "Session 2 Token: ${TOKEN2:0:50}..."
echo ""

if [ "$TOKEN2" == "null" ] || [ -z "$TOKEN2" ]; then
  echo "❌ Failed to create second session"
  exit 1
fi

# Step 5: Login from "third device" (Tablet)
echo "Step 5: Creating third session (Tablet)..."
echo "-------------------------------------------"
sleep 2
SESSION3_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -H "User-Agent: Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) Safari/604.1" \
  -H "X-Device-ID: ipad-device-3" \
  -d '{
    "identifier": "sessiontest@test.com",
    "password": "Test123!@#"
  }')

echo "$SESSION3_RESPONSE" | jq '.'
TOKEN3=$(echo "$SESSION3_RESPONSE" | jq -r '.data.accessToken')
echo "Session 3 Token: ${TOKEN3:0:50}..."
echo ""

if [ "$TOKEN3" == "null" ] || [ -z "$TOKEN3" ]; then
  echo "❌ Failed to create third session"
  exit 1
fi

# Step 6: List all active sessions (using token 1)
echo "Step 6: Listing all active sessions..."
echo "---------------------------------------"
SESSIONS_RESPONSE=$(curl -s -X GET "$BASE_URL/sessions" \
  -H "Authorization: Bearer $TOKEN1")
echo "$SESSIONS_RESPONSE" | jq '.'
echo ""

# Step 7: Get session count
echo "Step 7: Counting active sessions..."
echo "------------------------------------"
SESSION_COUNT=$(echo "$SESSIONS_RESPONSE" | jq -r '.data.total // .data.sessions | length')
echo "✅ Total active sessions: $SESSION_COUNT"
echo ""

# Step 8: Get details of current session
echo "Step 8: Getting current session details..."
echo "-------------------------------------------"
CURRENT_SESSION_ID=$(echo "$SESSIONS_RESPONSE" | jq -r '.data.sessions[] | select(.isCurrent == true) | .id')

if [ "$CURRENT_SESSION_ID" != "null" ] && [ -n "$CURRENT_SESSION_ID" ]; then
  echo "Current Session ID: $CURRENT_SESSION_ID"
  curl -s -X GET "$BASE_URL/sessions/$CURRENT_SESSION_ID" \
    -H "Authorization: Bearer $TOKEN1" | jq '.'
else
  echo "⚠️  Could not determine current session ID"
  # Alternative approach: get first session
  CURRENT_SESSION_ID=$(echo "$SESSIONS_RESPONSE" | jq -r '.data.sessions[0].id')
  if [ "$CURRENT_SESSION_ID" != "null" ] && [ -n "$CURRENT_SESSION_ID" ]; then
    echo "Using first session as current: $CURRENT_SESSION_ID"
    curl -s -X GET "$BASE_URL/sessions/$CURRENT_SESSION_ID" \
      -H "Authorization: Bearer $TOKEN1" | jq '.'
  fi
fi
echo ""

# Step 9: Try to revoke a different session
echo "Step 9: Revoking session 2 from session 1..."
echo "----------------------------------------------"
SESSION2_ID=$(echo "$SESSIONS_RESPONSE" | jq -r '.data.sessions[] | select(.isCurrent == false) | .id' | head -1)

if [ "$SESSION2_ID" != "null" ] && [ -n "$SESSION2_ID" ]; then
  echo "Revoking session: $SESSION2_ID"
  curl -s -X DELETE "$BASE_URL/sessions/$SESSION2_ID" \
    -H "Authorization: Bearer $TOKEN1" | jq '.'
  echo ""
  
  # Wait a moment for revocation to process
  sleep 2
  
  # Verify session 2 can't access API anymore
  echo "Verifying revoked session can't access API..."
  curl -s -X GET "$BASE_URL/users/me" \
    -H "Authorization: Bearer $TOKEN2" | jq '.'
else
  echo "⚠️  No other session found to revoke"
fi
echo ""

# Step 10: List sessions again (should be fewer)
echo "Step 10: Listing sessions after revocation..."
echo "---------------------------------------------"
UPDATED_SESSIONS_RESPONSE=$(curl -s -X GET "$BASE_URL/sessions" \
  -H "Authorization: Bearer $TOKEN1")
echo "$UPDATED_SESSIONS_RESPONSE" | jq '.data | {total: .total, sessions_count: (.sessions | length)}'
echo ""

# Step 11: Revoke all other sessions
echo "Step 11: Revoking all other sessions..."
echo "---------------------------------------"
REVOKE_ALL_RESPONSE=$(curl -s -X POST "$BASE_URL/sessions/revoke-all" \
  -H "Authorization: Bearer $TOKEN1")
echo "$REVOKE_ALL_RESPONSE" | jq '.'
echo ""

# Step 12: Verify only current session remains
echo "Step 12: Verifying only current session remains..."
echo "---------------------------------------------------"
sleep 2
FINAL_SESSIONS_RESPONSE=$(curl -s -X GET "$BASE_URL/sessions" \
  -H "Authorization: Bearer $TOKEN1")
FINAL_COUNT=$(echo "$FINAL_SESSIONS_RESPONSE" | jq -r '.data.total // .data.sessions | length')

echo "Final session count: $FINAL_COUNT"
echo "$FINAL_SESSIONS_RESPONSE" | jq '.data.sessions[] | {id, deviceInfo, isCurrent, lastActivityAt}'

if [ "$FINAL_COUNT" == "1" ]; then
  echo "✅ SUCCESS: Only current session remains"
else
  echo "⚠️  Expected 1 session, got $FINAL_COUNT"
fi
echo ""

# Step 13: Verify revoked tokens can't access API
echo "Step 13: Testing revoked tokens..."
echo "-----------------------------------"
echo "Testing token 2 (should fail):"
curl -s -X GET "$BASE_URL/users/me" \
  -H "Authorization: Bearer $TOKEN2" | jq '.'
echo ""

echo "Testing token 3 (should fail):"
curl -s -X GET "$BASE_URL/users/me" \
  -H "Authorization: Bearer $TOKEN3" | jq '.'
echo ""

# Step 14: Test session refresh (if endpoint exists)
echo "Step 14: Testing session refresh..."
echo "------------------------------------"
curl -s -X POST "$BASE_URL/auth/refresh-token" \
  -H "Authorization: Bearer $TOKEN1" | jq '.' 2>/dev/null || echo "Refresh endpoint not available or failed"
echo ""

echo "=========================================="
echo "Session Management Test Complete!"
echo "=========================================="
echo ""

# Check database directly
echo "Checking database for sessions..."
echo "----------------------------------"
echo "Run this command to verify in database:"
echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \"SELECT id, user_id, device_info->>'userAgent' as user_agent, is_active, last_activity_at, created_at FROM sessions WHERE user_id='$USER_ID' ORDER BY created_at DESC LIMIT 10;\""

# Cleanup suggestion
echo ""
echo "To cleanup test data, run:"
echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \"DELETE FROM sessions WHERE user_id='$USER_ID'; DELETE FROM users WHERE id='$USER_ID';\""