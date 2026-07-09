#!/bin/bash
# GhostOut API Test Suite - UPDATED

BASE_URL="http://localhost:3000/api"
PASS=0
FAIL=0

test_endpoint() {
    local name=$1
    local method=$2
    local endpoint=$3
    local expected=$4
    local data=$5
    
    echo -n "Testing $name... "
    
    if [ "$method" = "GET" ]; then
        response=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL$endpoint")
    else
        response=$(curl -s -o /dev/null -w "%{http_code}" -X "$method" -H "Content-Type: application/json" -d "$data" "$BASE_URL$endpoint")
    fi
    
    if [ "$response" = "$expected" ]; then
        echo "✅ PASS ($response)"
        ((PASS++))
    else
        echo "❌ FAIL (got $response, expected $expected)"
        ((FAIL++))
    fi
}

echo "=== GHOSTOUT API TESTS ==="
echo ""

# Test 1: Health Check
test_endpoint "Health Check" "GET" "/health" "200"

# Test 2: Get Brokers (should work without auth for now)
test_endpoint "Get Brokers" "GET" "/brokers" "200"

# Test 3: Get Accounts (should require auth)
test_endpoint "Get Accounts (No Auth)" "GET" "/accounts/1" "401"

# Test 4: Create Account (registration)
test_endpoint "Create Account" "POST" "/accounts" "201" '{"email":"apitest@test.com","password":"Test123!","fullName":"API Test User"}'

# Test 5: Get Notifications (should require auth)
test_endpoint "Get Notifications (No Auth)" "GET" "/notifications" "401"

# Test 6: Get Settings (should require auth)
test_endpoint "Get Settings (No Auth)" "GET" "/settings" "401"

# Test 7: Stats endpoint
test_endpoint "Get Stats" "GET" "/stats" "200"

echo ""
echo "=== RESULTS ==="
echo "Passed: $PASS"
echo "Failed: $FAIL"

if [ $FAIL -eq 0 ]; then
    echo "🎉 All tests passed!"
    exit 0
else
    echo "⚠️  Some tests failed"
    exit 1
fi
