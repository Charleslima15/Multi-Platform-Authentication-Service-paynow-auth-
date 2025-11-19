#!/bin/bash
# test_password_strength.sh - Test password strength validation

BASE_URL="http://localhost:3000/api/v1"

echo "=========================================="
echo "Password Strength Validation Test"
echo "=========================================="
echo ""

# Test cases
declare -a PASSWORDS=(
  "123456"
  "password"
  "qwerty123"
  "Test123"
  "MyP@ssw0rd"
  "correct-horse-battery-staple"
  "Tr0ub4dor&3"
  "J9#mK2$pL8@qR5"
)

declare -a DESCRIPTIONS=(
  "Very weak (common)"
  "Very weak (common word)"
  "Weak (keyboard pattern)"
  "Fair (lacks special chars)"
  "Good (mixed chars)"
  "Strong (passphrase)"
  "Strong (complex)"
  "Very strong (random)"
)

# Test each password
for i in "${!PASSWORDS[@]}"; do
  PASSWORD="${PASSWORDS[$i]}"
  DESCRIPTION="${DESCRIPTIONS[$i]}"
  
  echo "Test $((i+1)): $DESCRIPTION"
  echo "Password: ${PASSWORD}"
  echo "-------------------------------------------"
  
  curl -s -X POST "$BASE_URL/auth/check-password-strength" \
    -H "Content-Type: application/json" \
    -d "{
      \"password\": \"$PASSWORD\",
      \"email\": \"test@example.com\"
    }" | jq '{
      score: .data.score,
      meter: .data.meter.label,
      crackTime: .data.estimatedCrackTime,
      issues: .data.issues,
      suggestions: .data.suggestions
    }'
  
  echo ""
  echo ""
done

# Test with user-specific information
echo "=========================================="
echo "Testing Personal Information Detection"
echo "=========================================="
echo ""

echo "Test: Password contains email username"
echo "---------------------------------------"
curl -s -X POST "$BASE_URL/auth/check-password-strength" \
  -H "Content-Type: application/json" \
  -d '{
    "password": "john123!@#",
    "email": "john.doe@example.com",
    "firstName": "John"
  }' | jq '{
    score: .data.score,
    issues: .data.issues,
    suggestions: .data.suggestions
  }'
echo ""

echo "Test: Password contains first name"
echo "-----------------------------------"
curl -s -X POST "$BASE_URL/auth/check-password-strength" \
  -H "Content-Type: application/json" \
  -d '{
    "password": "Sarah2024!",
    "email": "test@example.com",
    "firstName": "Sarah"
  }' | jq '{
    score: .data.score,
    issues: .data.issues
  }'
echo ""

echo "Test: Password contains phone number"
echo "-------------------------------------"
curl -s -X POST "$BASE_URL/auth/check-password-strength" \
  -H "Content-Type: application/json" \
  -d '{
    "password": "Pass1234!",
    "email": "test@example.com",
    "phone": "+2371234567890"
  }' | jq '{
    score: .data.score,
    issues: .data.issues
  }'
echo ""

echo "=========================================="
echo "Comparison Table"
echo "=========================================="
echo ""
echo "Testing multiple passwords side-by-side..."
echo ""

# Create a comparison
for PASSWORD in "123456" "Password123" "MyP@ssw0rd!" "Tr0ub4dor&3" "correct-horse-battery-staple"; do
  RESULT=$(curl -s -X POST "$BASE_URL/auth/check-password-strength" \
    -H "Content-Type: application/json" \
    -d "{\"password\": \"$PASSWORD\"}")
  
  SCORE=$(echo "$RESULT" | jq -r '.data.score')
  METER=$(echo "$RESULT" | jq -r '.data.meter.label')
  CRACK_TIME=$(echo "$RESULT" | jq -r '.data.estimatedCrackTime')
  
  printf "%-35s | Score: %3d | %-8s | Crack time: %s\n" \
    "${PASSWORD:0:30}" "$SCORE" "$METER" "$CRACK_TIME"
done

echo ""
echo "=========================================="
echo "Test Complete!"
echo "=========================================="