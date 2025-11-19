#!/bin/bash
# test_security_headers.sh - Test security headers and CORS configuration

BASE_URL="http://localhost:3000"
API_URL="$BASE_URL/api/v1"

echo "=========================================="
echo "Security Headers & CORS Test"
echo "=========================================="
echo ""

# Test 1: Check security headers on base route
echo "Test 1: Security Headers on Base Route"
echo "---------------------------------------"
curl -s -I "$BASE_URL/" | grep -E "X-|Content-Security-Policy|Strict-Transport-Security|Referrer-Policy|Permissions-Policy"
echo ""

# Test 2: Check if X-Powered-By is removed
echo "Test 2: X-Powered-By Header (should be absent)"
echo "-----------------------------------------------"
POWERED_BY=$(curl -s -I "$BASE_URL/" | grep -i "X-Powered-By")
if [ -z "$POWERED_BY" ]; then
  echo "✅ PASS: X-Powered-By header successfully removed"
else
  echo "❌ FAIL: X-Powered-By header still present: $POWERED_BY"
fi
echo ""

# Test 3: CORS preflight request (OPTIONS)
echo "Test 3: CORS Preflight Request"
echo "-------------------------------"
curl -s -X OPTIONS "$API_URL/auth/login" \
  -H "Origin: http://localhost:3000" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Content-Type" \
  -i | head -20
echo ""

# Test 4: CORS with allowed origin
echo "Test 4: CORS with Allowed Origin"
echo "---------------------------------"
curl -s "$API_URL/auth/login" \
  -H "Origin: http://localhost:3000" \
  -H "Content-Type: application/json" \
  -d '{"identifier":"test@test.com","password":"test"}' \
  -i | grep -E "Access-Control|HTTP"
echo ""

# Test 5: CORS with disallowed origin
echo "Test 5: CORS with Disallowed Origin"
echo "------------------------------------"
curl -s "$API_URL/auth/login" \
  -H "Origin: https://evil-site.com" \
  -H "Content-Type: application/json" \
  -d '{"identifier":"test@test.com","password":"test"}' \
  -i | head -15
echo ""

# Test 6: Check Cache-Control on auth endpoints
echo "Test 6: Cache-Control on Auth Endpoints"
echo "----------------------------------------"
curl -s -I "$API_URL/auth/login" | grep -i "cache-control"
echo ""

# Test 7: Content-Type Options
echo "Test 7: X-Content-Type-Options"
echo "-------------------------------"
curl -s -I "$BASE_URL/" | grep -i "X-Content-Type-Options"
echo ""

# Test 8: Frame Options (Clickjacking protection)
echo "Test 8: X-Frame-Options"
echo "-----------------------"
curl -s -I "$BASE_URL/" | grep -i "X-Frame-Options"
echo ""

# Test 9: XSS Protection
echo "Test 9: X-XSS-Protection"
echo "------------------------"
curl -s -I "$BASE_URL/" | grep -i "X-XSS-Protection"
echo ""

# Test 10: Referrer Policy
echo "Test 10: Referrer-Policy"
echo "------------------------"
curl -s -I "$BASE_URL/" | grep -i "Referrer-Policy"
echo ""

# Test 11: Full security headers report
echo "Test 11: Complete Security Headers Report"
echo "------------------------------------------"
echo "Checking all security-related headers..."
HEADERS=$(curl -s -I "$BASE_URL/")

echo ""
echo "Security Headers Checklist:"
echo ""

# Check each critical header
check_header() {
  local header_name=$1
  local header_value=$(echo "$HEADERS" | grep -i "^$header_name:" | head -1)
  
  if [ ! -z "$header_value" ]; then
    echo "✅ $header_value"
  else
    echo "❌ $header_name: NOT FOUND"
  fi
}

check_header "X-Content-Type-Options"
check_header "X-Frame-Options"
check_header "X-XSS-Protection"
check_header "Referrer-Policy"
check_header "Permissions-Policy"
check_header "Content-Security-Policy"

# Check X-Powered-By is absent
if echo "$HEADERS" | grep -iq "X-Powered-By"; then
  echo "❌ X-Powered-By: PRESENT (should be removed)"
else
  echo "✅ X-Powered-By: REMOVED"
fi

echo ""
echo "=========================================="
echo "Test Complete!"
echo "=========================================="
echo ""

# Provide recommendations
echo "Security Recommendations:"
echo "1. In production, enable HSTS with max-age=31536000"
echo "2. Set strict Content-Security-Policy directives"
echo "3. Configure allowed origins in ALLOWED_ORIGINS env variable"
echo "4. Enable HTTPS and set 'secure' flag on cookies"
echo "5. Consider implementing Certificate Pinning for mobile apps"
echo ""

# Test with security headers checker
echo "For comprehensive security analysis, visit:"
echo "https://securityheaders.com/?q=$BASE_URL"
echo "https://observatory.mozilla.org/analyze/$BASE_URL"