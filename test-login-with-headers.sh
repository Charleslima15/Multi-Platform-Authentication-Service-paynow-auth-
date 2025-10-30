#!/bin/bash

# Test login with proper headers to populate device info

BASE_URL="http://localhost:3000/api/v1"

echo "🔐 Testing Login with Device Headers"
echo "====================================="
echo ""

# Test with realistic browser headers
echo "📱 Test: Login with Chrome on Windows headers"
echo "---"
curl -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" \
  -H "X-Forwarded-For: 197.210.53.123" \
  -c cookies.txt \
  -d '{
    "identifier": "testlogin@paynow.africa",
    "password": "SecurePass123!"
  }' | jq

echo ""
echo ""

# Check database for device info
echo "📊 Checking database for device info..."
echo "---"

# Wait a second for write to complete
sleep 1

# Query the latest session
docker exec -i paynow_postgres psql -U paynow_user -d paynow_auth -c "
SELECT 
  id, 
  user_id, 
  device_type, 
  device_name, 
  browser, 
  os, 
  ip_address,
  created_at
FROM sessions
ORDER BY created_at DESC
LIMIT 1;
" | head -20

echo ""
echo "✅ Expected to see:"
echo "  device_type: desktop"
echo "  device_name: Windows PC"
echo "  browser: Chrome 120"
echo "  os: Windows 10/11"
echo "  ip_address: 197.210.53.123 (or 127.0.0.1)"

rm -f cookies.txt