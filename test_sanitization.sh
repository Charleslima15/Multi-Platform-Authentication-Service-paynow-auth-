#!/bin/bash
# test_sanitization.sh - Test input sanitization and XSS prevention

BASE_URL="http://localhost:3000/api/v1"

echo "=========================================="
echo "Input Sanitization & XSS Prevention Test"
echo "=========================================="
echo ""

# Test 1: XSS in registration
echo "Test 1: XSS Attempt in Email Field"
echo "-----------------------------------"
curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "<script>alert(\"xss\")</script>@test.com",
    "phoneNumber": "+237600000088",
    "password": "Test123!@#",
    "countryCode": "NG"
  }' | jq '.'
echo ""

# Test 2: SQL Injection attempt in email
echo "Test 2: SQL Injection in Email"
echo "-------------------------------"
curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d "{
    \"identifier\": \"admin'--\",
    \"password\": \"anything\"
  }" | jq '.'
echo ""

# Test 3: NoSQL injection attempt
echo "Test 3: NoSQL Injection Attempt"
echo "--------------------------------"
curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": {"$gt": ""},
    "password": {"$gt": ""}
  }' | jq '.'
echo ""

# Test 4: HTML tags in name fields
echo "Test 4: HTML Tags in Registration"
echo "----------------------------------"
curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "normaluser@test.com",
    "phoneNumber": "+237600000099",
    "password": "Test123!@#",
    "firstName": "<b>Bold</b>Name",
    "lastName": "<img src=x onerror=alert(1)>",
    "countryCode": "NG"
  }' | jq '.'
echo ""

# Test 5: Unicode normalization attack
echo "Test 5: Unicode Normalization"
echo "------------------------------"
curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "unicode\u0041\u0301@test.com",
    "phoneNumber": "+237600000077",
    "password": "Test123!@#",
    "countryCode": "NG"
  }' | jq '.'
echo ""

# Test 6: Null byte injection
echo "Test 6: Null Byte Injection"
echo "----------------------------"
curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d "{
    \"identifier\": \"admin\x00@test.com\",
    \"password\": \"test\"
  }" | jq '.'
echo ""

# Test 7: Prototype pollution attempt
echo "Test 7: Prototype Pollution Attempt"
echo "------------------------------------"
curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@test.com",
    "phoneNumber": "+237600000066",
    "password": "Test123!@#",
    "countryCode": "NG",
    "__proto__": {"isAdmin": true},
    "constructor": {"prototype": {"isAdmin": true}}
  }' | jq '.'
echo ""

# Test 8: Command injection
echo "Test 8: Command Injection in Input"
echo "-----------------------------------"
curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "test@test.com; ls -la",
    "password": "test | whoami"
  }' | jq '.'
echo ""

# Test 9: Path traversal
echo "Test 9: Path Traversal Attempt"
echo "-------------------------------"
curl -s -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "identifier": "../../etc/passwd",
    "password": "test"
  }' | jq '.'
echo ""

# Test 10: Very long input (DoS attempt)
echo "Test 10: Very Long Input"
echo "------------------------"
LONG_STRING=$(python3 -c "print('A' * 20000)")
curl -s -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d "{
    \"email\": \"${LONG_STRING}@test.com\",
    \"phoneNumber\": \"+237600000055\",
    \"password\": \"Test123!@#\",
    \"countryCode\": \"NG\"
  }" | jq '.'
echo ""

echo "=========================================="
echo "Test Complete!"
echo "=========================================="
echo ""
echo "Check your server logs for sanitization warnings."
echo "All dangerous inputs should have been sanitized or blocked."