#!/bin/bash
# test_lockout.sh - Test account lockout functionality

BASE_URL="http://localhost:3000/api/v1"
TEST_EMAIL="locktest@test.com"
TEST_PHONE="+237600000099"
CORRECT_PASSWORD="Test123!@#"
WRONG_PASSWORD="WrongPassword123"

echo "=========================================="
echo "PayNow Africa - Account Lockout Test"
echo "=========================================="
echo ""

# Step 1: Register a test user
echo "Step 1: Registering test user..."
REGISTER_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d "{
    \"email\": \"$TEST_EMAIL\",
    \"phoneNumber\": \"$TEST_PHONE\",
    \"password\": \"$CORRECT_PASSWORD\",
    \"countryCode\": \"NG\"
  }")

echo "Response: $REGISTER_RESPONSE"
echo ""

# Step 2: Verify the account (you'll need to get OTP from logs/db)
echo "Step 2: Please verify the account manually if needed"
echo "Check your logs for OTP, then verify via:"
echo "curl -X POST $BASE_URL/auth/verify-otp -H 'Content-Type: application/json' -d '{\"email\":\"$TEST_EMAIL\",\"otp\":\"YOUR_OTP\"}'"
echo ""
read -p "Press Enter when account is verified..."
echo ""

# Step 3: Test failed login attempts
echo "Step 3: Testing failed login attempts (5 attempts)..."
for i in {1..5}; do
  echo "----------------------------------------"
  echo "Attempt $i: Login with WRONG password"
  
  RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
    -H "Content-Type: application/json" \
    -d "{
      \"identifier\": \"$TEST_EMAIL\",
      \"password\": \"$WRONG_PASSWORD\"
    }" \
    -w "\nHTTP_STATUS:%{http_code}")
  
  HTTP_STATUS=$(echo "$RESPONSE" | grep "HTTP_STATUS" | cut -d: -f2)
  BODY=$(echo "$RESPONSE" | grep -v "HTTP_STATUS")
  
  echo "Status Code: $HTTP_STATUS"
  echo "Response: $BODY"
  echo ""
  
  # Parse attemptsRemaining if available
  REMAINING=$(echo "$BODY" | grep -o '"attemptsRemaining":[0-9]*' | cut -d: -f2)
  if [ ! -z "$REMAINING" ]; then
    echo "⚠️  Attempts Remaining: $REMAINING"
  fi
  
  # Check if account got locked
  LOCKED=$(echo "$BODY" | grep -o '"locked":true')
  if [ ! -z "$LOCKED" ]; then
    echo "🔒 ACCOUNT LOCKED!"
  fi
  
  echo ""
  sleep 2
done

# Step 4: Try one more attempt (should still be locked)
echo "Step 4: Attempting login while locked..."
RESPONSE=$(curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d "{
    \"identifier\": \"$TEST_EMAIL\",
    \"password\": \"$CORRECT_PASSWORD\"
  }" \
  -w "\nHTTP_STATUS:%{http_code}")

HTTP_STATUS=$(echo "$RESPONSE" | grep "HTTP_STATUS" | cut -d: -f2)
BODY=$(echo "$RESPONSE" | grep -v "HTTP_STATUS")

echo "Status Code: $HTTP_STATUS"
echo "Response: $BODY"
echo ""

if [ "$HTTP_STATUS" == "423" ]; then
  echo "✅ SUCCESS: Account properly locked (HTTP 423)"
else
  echo "❌ FAIL: Expected 423 status, got $HTTP_STATUS"
fi

echo ""
echo "=========================================="
echo "Test Complete!"
echo "=========================================="
echo ""
echo "To manually unlock the account, run:"
echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \"UPDATE users SET locked_until=NULL, failed_login_attempts=0 WHERE email='$TEST_EMAIL';\""