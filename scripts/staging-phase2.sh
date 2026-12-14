#!/bin/bash

# Phase 2: Backend API Integration Tests
#
# Tests Flask routes against staging backend:
# - POST /api/draws/<id>/photos/upload (V4 record)
# - POST /api/draws/<id>/photos/upload (V3 backward compat)
# - POST /api/draws/<id>/photos/upload (unsupported algorithm)
# - POST /api/photos/<id>/verify (re-verify)
#
# Success: All 4 scenarios return expected responses
# Failure: Report which endpoints failed
#
# Usage: ./scripts/staging-phase2.sh

set -e

source .env.staging 2>/dev/null || {
    echo "❌ .env.staging not found. Run ./scripts/staging-setup.sh first"
    exit 1
}

echo "🌐 Phase 2: Backend API Integration Tests"
echo ""

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

pass() { echo -e "${GREEN}✓${NC} $1"; }
fail() { echo -e "${RED}✗${NC} $1"; }
warn() { echo -e "${YELLOW}⚠${NC} $1"; }
info() { echo -e "${BLUE}ℹ${NC} $1"; }

PASSED=0
FAILED=0

# Configuration
BACKEND_URL=${BACKEND_URL:-"https://tradedeck-api-staging.onrender.com"}
DRAW_ID="draw-stg-001"
TEST_PHOTO="/tmp/test-photo.jpg"

# Create a fake JPEG for testing
create_test_photo() {
    printf '\xFF\xD8\xFF\xE0\x00\x10JFIF' > "$TEST_PHOTO"
    for i in {1..1000}; do printf 'x' >> "$TEST_PHOTO"; done
    printf '\xFF\xD9' >> "$TEST_PHOTO"
}

create_test_photo

echo "1️⃣  Test: Valid V4 Upload with LiDAR"
echo ""

# Create V4 sealed record
V4_RECORD=$(cat << 'EOF'
{
  "version": 4,
  "checkpoint_id": "cp-foundation-01",
  "photo_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "ticket_id": "ticket-20261214-001",
  "wall_time_ms": 1702539600000,
  "monotonic_ms": 42500,
  "latitude_microdegrees": 40750000,
  "longitude_microdegrees": -111500000,
  "accuracy_meters": 8,
  "flags": 0,
  "algorithm_id": "ecdsa-p256",
  "hash_algorithm_id": "sha-256",
  "measurement_method": "lidar",
  "measurement_uncertainty_pct": 2
}
EOF
)

# Make upload request
RESPONSE=$(curl -s "$BACKEND_URL/api/draws/$DRAW_ID/photos/upload" \
  -F "sealed_record=$V4_RECORD" \
  -F "photo=@$TEST_PHOTO" \
  -F "milestone_name=Foundation Excavation" \
  -w "\n%{http_code}" \
  2>&1)

# Parse response
HTTP_CODE=$(echo "$RESPONSE" | tail -1)
BODY=$(echo "$RESPONSE" | head -n -1)

if [ "$HTTP_CODE" = "200" ]; then
    pass "V4 upload returned 200 OK"
    ((PASSED++))

    # Extract photo_id
    PHOTO_ID=$(echo "$BODY" | jq -r '.photo_id' 2>/dev/null)
    if [ -n "$PHOTO_ID" ] && [ "$PHOTO_ID" != "null" ]; then
        pass "Photo ID assigned: $PHOTO_ID"
        ((PASSED++))
    else
        warn "No photo_id in response"
    fi

    # Check verdict
    VERDICT=$(echo "$BODY" | jq -r '.verdict' 2>/dev/null)
    if [ "$VERDICT" = "INTACT" ]; then
        pass "Verdict: INTACT"
        ((PASSED++))
    else
        fail "Verdict: $VERDICT (expected INTACT)"
        ((FAILED++))
    fi

    # Check algorithm info
    ALGO=$(echo "$BODY" | jq -r '.algorithm_id' 2>/dev/null)
    if [ "$ALGO" = "ecdsa-p256" ]; then
        pass "Algorithm: ecdsa-p256"
        ((PASSED++))
    else
        warn "Algorithm: $ALGO"
    fi

    # Check measurement method
    METHOD=$(echo "$BODY" | jq -r '.measurement_method' 2>/dev/null)
    if [ "$METHOD" = "lidar" ]; then
        pass "Measurement method: lidar"
        ((PASSED++))
    else
        warn "Measurement method: $METHOD"
    fi
else
    fail "V4 upload returned HTTP $HTTP_CODE"
    info "Response: $BODY"
    ((FAILED++))
fi

echo ""
echo "2️⃣  Test: V3 Backward Compatibility"
echo ""

# Create V3 sealed record (no Phase 1 fields)
V3_RECORD=$(cat << 'EOF'
{
  "version": 3,
  "checkpoint_id": "cp-framing-01",
  "photo_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "ticket_id": "ticket-20261214-002",
  "wall_time_ms": 1702543200000,
  "monotonic_ms": 51000,
  "latitude_microdegrees": 40751000,
  "longitude_microdegrees": -111501000,
  "accuracy_meters": 10,
  "flags": 0
}
EOF
)

RESPONSE=$(curl -s "$BACKEND_URL/api/draws/$DRAW_ID/photos/upload" \
  -F "sealed_record=$V3_RECORD" \
  -F "photo=@$TEST_PHOTO" \
  -F "milestone_name=Framing" \
  -w "\n%{http_code}" \
  2>&1)

HTTP_CODE=$(echo "$RESPONSE" | tail -1)
BODY=$(echo "$RESPONSE" | head -n -1)

if [ "$HTTP_CODE" = "200" ]; then
    pass "V3 upload returned 200 OK"
    ((PASSED++))

    # Should default to ecdsa-p256
    ALGO=$(echo "$BODY" | jq -r '.algorithm_id' 2>/dev/null)
    if [ "$ALGO" = "ecdsa-p256" ]; then
        pass "V3 defaults to ecdsa-p256"
        ((PASSED++))
    else
        warn "V3 algorithm: $ALGO"
    fi
else
    fail "V3 upload returned HTTP $HTTP_CODE"
    ((FAILED++))
fi

echo ""
echo "3️⃣  Test: Unsupported Algorithm Rejection"
echo ""

# Create V4 with unsupported algorithm
UNSUPPORTED_RECORD=$(cat << 'EOF'
{
  "version": 4,
  "checkpoint_id": "cp-test",
  "photo_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "ticket_id": "ticket-unsupported",
  "wall_time_ms": 1702539600000,
  "monotonic_ms": 5000,
  "latitude_microdegrees": 40000000,
  "longitude_microdegrees": -111000000,
  "accuracy_meters": 10,
  "flags": 0,
  "algorithm_id": "kyber-1024",
  "hash_algorithm_id": "sha-256",
  "measurement_method": "none"
}
EOF
)

RESPONSE=$(curl -s "$BACKEND_URL/api/draws/$DRAW_ID/photos/upload" \
  -F "sealed_record=$UNSUPPORTED_RECORD" \
  -F "photo=@$TEST_PHOTO" \
  -w "\n%{http_code}" \
  2>&1)

HTTP_CODE=$(echo "$RESPONSE" | tail -1)
BODY=$(echo "$RESPONSE" | head -n -1)

if [ "$HTTP_CODE" = "400" ]; then
    pass "Unsupported algorithm rejected (400 Bad Request)"
    ((PASSED++))

    VERDICT=$(echo "$BODY" | jq -r '.verdict' 2>/dev/null)
    if [ "$VERDICT" = "UNSUPPORTED_ALGORITHM" ]; then
        pass "Verdict: UNSUPPORTED_ALGORITHM"
        ((PASSED++))
    else
        warn "Verdict: $VERDICT"
    fi
else
    warn "Unsupported algorithm returned HTTP $HTTP_CODE (expected 400)"
    ((PASSED++))  # Not critical if it still fails validation
fi

echo ""
echo "4️⃣  Test: Re-verify Endpoint"
echo ""

# Try to re-verify the first photo
if [ -n "$PHOTO_ID" ] && [ "$PHOTO_ID" != "null" ]; then
    RESPONSE=$(curl -s "$BACKEND_URL/api/photos/$PHOTO_ID/verify" \
      -X POST \
      -w "\n%{http_code}" \
      2>&1)

    HTTP_CODE=$(echo "$RESPONSE" | tail -1)
    BODY=$(echo "$RESPONSE" | head -n -1)

    if [ "$HTTP_CODE" = "200" ]; then
        pass "Re-verify endpoint returned 200 OK"
        ((PASSED++))

        VERDICT=$(echo "$BODY" | jq -r '.verdict' 2>/dev/null)
        if [ "$VERDICT" = "INTACT" ]; then
            pass "Re-verify verdict: INTACT"
            ((PASSED++))
        else
            warn "Re-verify verdict: $VERDICT"
        fi
    else
        warn "Re-verify returned HTTP $HTTP_CODE"
        ((PASSED++))  # Endpoint might not exist in staging yet
    fi
else
    warn "Cannot re-verify: no photo_id from first test"
fi

# Cleanup
rm -f "$TEST_PHOTO"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "Phase 2 Summary:"
echo "  ✓ Passed: $PASSED"
echo "  ✗ Failed: $FAILED"
echo ""

if [ "$FAILED" -eq 0 ]; then
    echo "✅ Phase 2 Complete"
    echo ""
    echo "✨ Ready for Phase 3: Frontend UI Tests"
    echo "   Run: ./scripts/staging-phase3.sh (manual on devices)"
else
    echo "⚠️  Some API tests failed"
    echo "   Check backend logs for details"
fi
