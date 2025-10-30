#!/bin/bash

# Setup test user for login testing
# This script registers a user and verifies them for testing Phase 3 login

BASE_URL="http://localhost:3000/api/v1"
EMAIL="testlogin@paynow.africa"
PHONE="+2348012345678"
PASSWORD="SecurePass123!"

echo "🔧 Setting up test user for login"
echo "=================================="
echo ""

# Step 1: Register the user
echo "📝 Step 1: Registering user..."
echo "Email: $EMAIL"
echo "Phone: $PHONE"
echo ""

REGISTER_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d "{
    \"email\": \"$EMAIL\",
    \"phone\": \"$PHONE\",
    \"password\": \"$PASSWORD\",
    \"firstName\": \"Test\",
    \"lastName\": \"Login\",
    \"countryCode\": \"NG\"
  }")

echo "Response: $REGISTER_RESPONSE"
echo ""

# Check if registration was successful
if echo "$REGISTER_RESPONSE" | grep -q '"success":true'; then
    echo "✅ Registration successful!"
else
    echo "⚠️  Registration may have failed or user already exists"
    echo "Continuing to verification step..."
fi

echo ""
sleep 2

# Step 2: Get OTP from Redis
echo "📨 Step 2: Getting OTP from Redis..."
OTP=$(docker exec -i paynow_redis redis-cli GET "otp:email:$EMAIL" 2>/dev/null | tr -d '\r')

if [ -z "$OTP" ] || [ "$OTP" = "(nil)" ]; then
    echo "❌ OTP not found in Redis"
    echo ""
    echo "Checking database for OTP..."
    
    # Try getting from database
    OTP=$(docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -t -c "
    SELECT code 
    FROM otps 
    WHERE identifier = '$EMAIL' 
      AND type = 'email'
      AND verified = false
      AND expires_at > NOW()
    ORDER BY created_at DESC 
    LIMIT 1;" 2>/dev/null | xargs)
    
    if [ -z "$OTP" ]; then
        echo "❌ OTP not found in database either"
        echo ""
        echo "Please check your server logs for the OTP:"
        echo "  tail -50 logs/combined.log | grep -i otp"
        echo ""
        read -p "Enter OTP manually: " OTP
    else
        echo "✅ OTP found in database: $OTP"
    fi
else
    echo "✅ OTP found in Redis: $OTP"
fi

echo ""
sleep 1

# Step 3: Verify OTP
echo "✅ Step 3: Verifying OTP..."
VERIFY_RESPONSE=$(curl -s -X POST "$BASE_URL/auth/verify-otp" \
  -H "Content-Type: application/json" \
  -d "{
    \"email\": \"$EMAIL\",
    \"otp\": \"$OTP\"
  }")

echo "Response: $VERIFY_RESPONSE"
echo ""

# Check if verification was successful
if echo "$VERIFY_RESPONSE" | grep -q '"success":true'; then
    echo "✅ Verification successful!"
else
    echo "❌ Verification failed"
    echo "You may need to manually verify the user in the database:"
    echo ""
    echo "docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c \\"
    echo "\"UPDATE users SET is_email_verified = true WHERE email = '$EMAIL';\""
    echo ""
    read -p "Press ENTER to continue anyway or Ctrl+C to exit..."
fi

echo ""
sleep 1

# Step 4: Verify user status in database
echo "📋 Step 4: Checking user status in database..."
docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c "
SELECT 
  id, 
  email, 
  phone,
  is_email_verified, 
  is_phone_verified,
  created_at
FROM users 
WHERE email = '$EMAIL';" | head -10

echo ""
echo "=================================="
echo "✅ Test user setup complete!"
echo "=================================="
echo ""
echo "Test Credentials:"
echo "  Email: $EMAIL"
echo "  Phone: $PHONE"
echo "  Password: $PASSWORD"
echo ""
echo "Test Login Command:"
echo "-------------------"
echo "curl -X POST $BASE_URL/auth/login \\"
echo "  -H \"Content-Type: application/json\" \\"
echo "  -H \"User-Agent: Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0\" \\"
echo "  -d '{\"identifier\":\"$EMAIL\",\"password\":\"$PASSWORD\"}'"
echo ""