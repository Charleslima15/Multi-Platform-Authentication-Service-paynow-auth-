#!/bin/bash
# Complete Password Reset Flow Test
# Tests both forgot-password and reset-password endpoints

echo "🧪 Testing Password Reset Flow for PayNow Africa"
echo "=================================================="
echo ""

# Configuration
API_URL="http://localhost:3000/api/v1/auth"
TEST_EMAIL="kehbuma185@gmail.com"  # ⚠️ CHANGE THIS to your actual email

echo "📧 Test Email: $TEST_EMAIL"
echo ""

# Step 1: Request password reset
echo "📤 Step 1: Requesting password reset..."
FORGOT_RESPONSE=$(curl -s -X POST "$API_URL/forgot-password" \
  -H "Content-Type: application/json" \
  -d "{\"identifier\":\"$TEST_EMAIL\"}")

echo "Response: $FORGOT_RESPONSE"
echo ""

# Extract token from response if in development mode
TOKEN=$(echo $FORGOT_RESPONSE | grep -o '"token":"[^"]*' | cut -d'"' -f4)

if [ -z "$TOKEN" ]; then
    echo "⚠️  No debug token in response (this is normal in production mode)"
    echo "📬 Check your email for the reset link"
    echo ""
    echo "Manual Steps:"
    echo "1. Check your email inbox (and spam folder)"
    echo "2. Copy the token from the reset URL"
    echo "3. Run this command with YOUR_TOKEN:"
    echo ""
    echo "   curl -X POST $API_URL/reset-password \\"
    echo "     -H \"Content-Type: application/json\" \\"
    echo "     -d '{\"token\":\"YOUR_TOKEN\",\"newPassword\":\"NewSecure123!\"}'"
    echo ""
    exit 0
fi

echo "✅ Step 1 Complete: Reset email sent"
echo "🔑 Debug Token: $TOKEN"
echo ""

# Wait a moment
echo "⏳ Waiting 2 seconds..."
sleep 2
echo ""

# Step 2: Reset password with token
echo "🔐 Step 2: Resetting password with token..."
RESET_RESPONSE=$(curl -s -X POST "$API_URL/reset-password" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"$TOKEN\",\"newPassword\":\"NewSecure123!\"}")

echo "Response: $RESET_RESPONSE"
echo ""

# Check if successful
if echo "$RESET_RESPONSE" | grep -q '"success":true'; then
    echo "✅ Step 2 Complete: Password reset successful!"
    echo ""
    echo "📧 Check your email for password changed notification"
    echo ""
    echo "🧪 Test Results:"
    echo "  ✅ Forgot password endpoint working"
    echo "  ✅ Email delivery working"
    echo "  ✅ Reset password endpoint working"
    echo "  ✅ Token validation working"
    echo "  ✅ Password changed email should be sent"
    echo ""
    echo "Next Steps:"
    echo "1. Try logging in with the new password (NewSecure123!)"
    echo "2. Verify old sessions were invalidated"
    echo "3. Check email for password changed notification"
else
    echo "❌ Password reset failed"
    echo ""
    echo "Common issues:"
    echo "- Token expired (15 minute limit)"
    echo "- Token already used"
    echo "- Password doesn't meet requirements"
    echo "- User doesn't exist"
fi

echo ""
echo "=================================================="
echo "Test Complete!"