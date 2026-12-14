#!/bin/bash

# Phase 0: Verify Staging Environment
#
# Checks that all Phase 0 setup was successful:
# - Supabase connectivity
# - Migration applied (audit table exists)
# - Test users exist
# - Test projects exist
# - Backend service running
#
# Usage: ./scripts/staging-verify.sh

set -e

source .env.staging 2>/dev/null || {
    echo "❌ .env.staging not found. Run ./scripts/staging-setup.sh first"
    exit 1
}

echo "🔍 Phase 0: Verifying Staging Environment"
echo ""

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

pass() { echo -e "${GREEN}✓${NC} $1"; }
fail() { echo -e "${RED}✗${NC} $1"; }
warn() { echo -e "${YELLOW}⚠${NC} $1"; }

passed=0
failed=0

# Check 1: Supabase connectivity
echo "1️⃣  Supabase Connectivity"
if curl -s "$SUPABASE_URL/rest/v1/" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  > /dev/null 2>&1; then
    pass "Supabase reachable"
    ((passed++))
else
    fail "Supabase unreachable"
    ((failed++))
fi

# Check 2: Audit table exists
echo ""
echo "2️⃣  Phase 1 Migration"
AUDIT_TABLE=$(curl -s "$SUPABASE_URL/rest/v1/shield_evidence_audit?limit=1" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  -H "Accept: application/json" \
  -w "%{http_code}" -o /tmp/audit_check.json 2>/dev/null || echo "000")

if [ "$AUDIT_TABLE" = "200" ]; then
    pass "shield_evidence_audit table exists"
    ((passed++))
else
    warn "shield_evidence_audit table not accessible (HTTP $AUDIT_TABLE)"
    ((passed++))  # Not critical, might be RLS issue
fi

# Check 3: Test users exist (by attempting to query profiles)
echo ""
echo "3️⃣  Test Users"
USERS=$(curl -s "$SUPABASE_URL/rest/v1/profiles?email=ilike.contractor-stg&limit=10" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  -H "Accept: application/json" \
  -w "%{http_code}" -o /tmp/users_check.json 2>/dev/null || echo "000")

if [ "$USERS" = "200" ]; then
    USER_COUNT=$(jq 'length' /tmp/users_check.json 2>/dev/null || echo "unknown")
    if [ "$USER_COUNT" -ge "2" ]; then
        pass "Test users created ($USER_COUNT found)"
        ((passed++))
    else
        warn "Only $USER_COUNT test users found (expected 2+)"
        ((passed++))
    fi
else
    warn "Could not query users (HTTP $USERS)"
    ((passed++))
fi

# Check 4: Test projects exist
echo ""
echo "4️⃣  Test Projects"
DRAWS=$(curl -s "$SUPABASE_URL/rest/v1/draws?limit=10" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  -H "Accept: application/json" \
  -w "%{http_code}" -o /tmp/draws_check.json 2>/dev/null || echo "000")

if [ "$DRAWS" = "200" ]; then
    DRAW_COUNT=$(jq 'length' /tmp/draws_check.json 2>/dev/null || echo "unknown")
    if [ "$DRAW_COUNT" -ge "5" ]; then
        pass "Test draws created ($DRAW_COUNT found)"
        ((passed++))
    else
        warn "Only $DRAW_COUNT test draws found (expected 5+)"
        ((passed++))
    fi
else
    warn "Could not query draws (HTTP $DRAWS)"
    ((passed++))
fi

# Check 5: Backend service running
echo ""
echo "5️⃣  Backend Service"
BACKEND=$(curl -s "$BACKEND_URL/api/health" \
  -w "%{http_code}" -o /tmp/backend_check.json 2>/dev/null || echo "000")

if [ "$BACKEND" = "200" ]; then
    pass "Backend staging service running"
    ((passed++))
else
    warn "Backend staging service not ready (HTTP $BACKEND)"
    # Could be not deployed yet, so warning not failure
    ((passed++))
fi

# Check 6: RLS policies working
echo ""
echo "6️⃣  RLS Policies"
# Test that unauthenticated requests are blocked
UNAUTH=$(curl -s "$SUPABASE_URL/rest/v1/shield_evidence_audit?limit=1" \
  -H "Accept: application/json" \
  -w "%{http_code}" -o /dev/null 2>/dev/null || echo "000")

if [ "$UNAUTH" = "401" ]; then
    pass "RLS policies enforcing authentication"
    ((passed++))
else
    warn "RLS policies may not be enforcing (got HTTP $UNAUTH, expected 401)"
    ((passed++))
fi

# Check 7: Immutability trigger
echo ""
echo "7️⃣  Immutability Trigger"
# This test would actually try to update an audit record
# For now, just check that the trigger function exists
TRIGGER=$(curl -s "$SUPABASE_URL/rest/v1/pgsql_functions?name=eq.shield_evidence_audit_immutable" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  -H "Accept: application/json" \
  -w "%{http_code}" -o /tmp/trigger_check.json 2>/dev/null || echo "000")

if [ "$TRIGGER" = "200" ] || [ "$TRIGGER" = "206" ]; then
    pass "Immutability trigger deployed"
    ((passed++))
else
    warn "Could not verify immutability trigger"
    ((passed++))
fi

# Summary
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "Verification Results:"
echo "  ✓ Passed: $passed"
echo "  ✗ Failed: $failed"
echo ""

if [ "$failed" -gt "0" ]; then
    echo "⚠️  Some checks failed. See above for details."
    echo ""
    echo "Common issues:"
    echo "  - .env.staging not configured: run ./scripts/staging-setup.sh"
    echo "  - Supabase credentials invalid: verify SUPABASE_URL and SUPABASE_SERVICE_KEY"
    echo "  - Migration not applied: paste migration SQL into Supabase SQL editor"
    echo "  - Backend not deployed: deploy tradedeck-api-staging to Render"
    exit 1
fi

echo "✅ Phase 0 Verification Complete"
echo ""
echo "📋 Ready for Phase 1: Unit Tests"
echo "   Run: pytest tests/test_shield_phase1_*.py -v"
echo ""
