#!/bin/bash
# test_audit_logging.sh - Test audit logging functionality

BASE_URL="http://localhost:3000/api/v1"

echo "=========================================="
echo "Audit Logging Test"
echo "=========================================="
echo ""

# Step 1: Register a test user
echo "Step 1: Creating test user for audit logging..."
REGISTER_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "audittest@test.com",
    "phoneNumber": "+237600000777",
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
echo "curl -X POST $BASE_URL/auth/verify-otp -H 'Content-Type: application/json' -d '{\"email\":\"audittest@test.com\",\"otp\":\"YOUR_OTP\"}'"
read -p "Press Enter when verified..."
echo ""

# Step 3: Login to get access token
echo "Step 3: Logging in to get access token..."
LOGIN_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "audittest@test.com",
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

# Step 4: Generate some activity (failed login attempts)
echo "Step 4: Generating audit events (failed logins)..."
for i in {1..3}; do
  echo "Failed login attempt $i..."
  curl -s -X POST "$BASE_URL/auth/login" \
    -H "Content-Type: application/json" \
    -d '{
      "identifier": "audittest@test.com",
      "password": "WrongPassword123"
    }' > /dev/null
  sleep 1
done
echo "✅ Generated 3 failed login attempts"
echo ""

# Step 5: Get user activity logs
echo "Step 5: Fetching activity logs..."
echo "-----------------------------------"
curl -s -X GET "$BASE_URL/audit-logs/me/activity?limit=20" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.'
echo ""

# Step 6: Get activity summary
echo "Step 6: Fetching activity summary..."
echo "-------------------------------------"
curl -s -X GET "$BASE_URL/audit-logs/me/activity/summary?days=1" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.'
echo ""

# Step 7: Get login history
echo "Step 7: Fetching login history..."
echo "----------------------------------"
curl -s -X GET "$BASE_URL/audit-logs/me/login-history?limit=10" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.'
echo ""

# Step 8: Get security events
echo "Step 8: Fetching security events..."
echo "------------------------------------"
curl -s -X GET "$BASE_URL/audit-logs/me/security-events?limit=10" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.'
echo ""

# Step 9: Filter events by type
echo "Step 9: Filtering events (login_failed only)..."
echo "------------------------------------------------"
curl -s -X GET "$BASE_URL/audit-logs/me/activity?eventTypes=login_failed,login_success&limit=10" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.'
echo ""

# Step 10: Export complete audit log
echo "Step 10: Exporting complete audit log..."
echo "-----------------------------------------"
curl -s -X GET "$BASE_URL/audit-logs/me/activity/export" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -o "audit-log-export-${USER_ID}.json"

if [ -f "audit-log-export-${USER_ID}.json" ]; then
  echo "✅ Audit log exported to: audit-log-export-${USER_ID}.json"
  echo "File size: $(wc -c < audit-log-export-${USER_ID}.json) bytes"
  echo "Events in export:"
  jq '.totalEvents' "audit-log-export-${USER_ID}.json"
else
  echo "❌ Export failed"
fi
echo ""

echo "=========================================="
echo "Test Complete!"
echo "=========================================="
echo ""

# Check database directly
echo "Checking database for audit events..."
echo "--------------------------------------"
echo "Run this command to verify in database:"
echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \"SELECT event_type, severity, created_at FROM security_events WHERE user_id='$USER_ID' ORDER BY created_at DESC LIMIT 10;\""