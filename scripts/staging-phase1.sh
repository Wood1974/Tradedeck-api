#!/bin/bash

# Phase 1: Staging Unit Verification
#
# Runs all Phase 1 unit tests and generates report:
# - Verifier logic tests (20+)
# - Audit chain tests (15+)
# - Upload handler tests (10+)
#
# Success: All 85+ tests pass
# Failure: Report which tests failed
#
# Usage: ./scripts/staging-phase1.sh [--verbose] [--stop-on-fail]

set -e

VERBOSE=false
STOP_ON_FAIL=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --verbose) VERBOSE=true; shift ;;
        --stop-on-fail) STOP_ON_FAIL=true; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

echo "🧪 Phase 1: Unit Test Verification"
echo ""

# Check pytest is installed
if ! command -v pytest &> /dev/null; then
    echo "❌ pytest not found. Install with: pip install pytest pytest-asyncio"
    exit 1
fi

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

pass() { echo -e "${GREEN}✓${NC} $1"; }
fail() { echo -e "${RED}✗${NC} $1"; }
info() { echo -e "${BLUE}ℹ${NC} $1"; }

# Create report file
REPORT_FILE="/tmp/phase1-test-report.txt"
> "$REPORT_FILE"

echo "Test Results Report" >> "$REPORT_FILE"
echo "==================" >> "$REPORT_FILE"
echo "" >> "$REPORT_FILE"
echo "Generated: $(date)" >> "$REPORT_FILE"
echo "" >> "$REPORT_FILE"

# Phase 1a: Verifier Logic Tests
echo "1️⃣  Verifier Logic (Phase 4)"
echo "" >> "$REPORT_FILE"
echo "1. Verifier Logic Tests" >> "$REPORT_FILE"
echo "------------------------" >> "$REPORT_FILE"

if [ "$VERBOSE" = true ]; then
    pytest tests/test_shield_phase1_verify.py -v 2>&1 | tee -a "$REPORT_FILE"
else
    pytest tests/test_shield_phase1_verify.py -v --tb=short 2>&1 | tee -a "$REPORT_FILE"
fi

VERIFY_EXIT=$?
if [ $VERIFY_EXIT -eq 0 ]; then
    pass "Verifier logic tests passed"
    echo "   Status: PASSED" >> "$REPORT_FILE"
else
    fail "Verifier logic tests failed"
    echo "   Status: FAILED" >> "$REPORT_FILE"
    if [ "$STOP_ON_FAIL" = true ]; then
        exit 1
    fi
fi

echo ""
echo ""

# Phase 1b: Audit Chain Tests
echo "2️⃣  Audit Chain (Phase 5)"
echo "" >> "$REPORT_FILE"
echo "2. Audit Chain Tests" >> "$REPORT_FILE"
echo "--------------------" >> "$REPORT_FILE"

if [ "$VERBOSE" = true ]; then
    pytest tests/test_shield_phase1_audit.py -v 2>&1 | tee -a "$REPORT_FILE"
else
    pytest tests/test_shield_phase1_audit.py -v --tb=short 2>&1 | tee -a "$REPORT_FILE"
fi

AUDIT_EXIT=$?
if [ $AUDIT_EXIT -eq 0 ]; then
    pass "Audit chain tests passed"
    echo "   Status: PASSED" >> "$REPORT_FILE"
else
    fail "Audit chain tests failed"
    echo "   Status: FAILED" >> "$REPORT_FILE"
    if [ "$STOP_ON_FAIL" = true ]; then
        exit 1
    fi
fi

echo ""
echo ""

# Phase 1c: Upload Handler Tests
echo "3️⃣  Upload Handler (Phase 6)"
echo "" >> "$REPORT_FILE"
echo "3. Upload Handler Tests" >> "$REPORT_FILE"
echo "-----------------------" >> "$REPORT_FILE"

if [ "$VERBOSE" = true ]; then
    pytest tests/test_shield_phase1_upload.py -v 2>&1 | tee -a "$REPORT_FILE"
else
    pytest tests/test_shield_phase1_upload.py -v --tb=short 2>&1 | tee -a "$REPORT_FILE"
fi

UPLOAD_EXIT=$?
if [ $UPLOAD_EXIT -eq 0 ]; then
    pass "Upload handler tests passed"
    echo "   Status: PASSED" >> "$REPORT_FILE"
else
    fail "Upload handler tests failed"
    echo "   Status: FAILED" >> "$REPORT_FILE"
    if [ "$STOP_ON_FAIL" = true ]; then
        exit 1
    fi
fi

echo ""
echo ""

# Phase 1d: Integration Tests
echo "4️⃣  Integration Tests (Phase 8)"
echo "" >> "$REPORT_FILE"
echo "4. Integration Tests" >> "$REPORT_FILE"
echo "--------------------" >> "$REPORT_FILE"

if [ "$VERBOSE" = true ]; then
    pytest tests/test_shield_phase1_integration.py -v 2>&1 | tee -a "$REPORT_FILE"
else
    pytest tests/test_shield_phase1_integration.py -v --tb=short 2>&1 | tee -a "$REPORT_FILE"
fi

INTEGRATION_EXIT=$?
if [ $INTEGRATION_EXIT -eq 0 ]; then
    pass "Integration tests passed"
    echo "   Status: PASSED" >> "$REPORT_FILE"
else
    fail "Integration tests failed"
    echo "   Status: FAILED" >> "$REPORT_FILE"
    if [ "$STOP_ON_FAIL" = true ]; then
        exit 1
    fi
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Summary
echo "Phase 1 Test Summary:" >> "$REPORT_FILE"
echo "====================" >> "$REPORT_FILE"

TOTAL_EXIT=$((VERIFY_EXIT + AUDIT_EXIT + UPLOAD_EXIT + INTEGRATION_EXIT))

if [ $TOTAL_EXIT -eq 0 ]; then
    echo "   ✓ All test suites passed" >> "$REPORT_FILE"
    echo ""
    pass "All test suites passed (85+ tests)"
    echo ""
    echo "✅ Phase 1 Complete"
else
    echo "   ✗ Some test suites failed" >> "$REPORT_FILE"
    echo ""
    fail "Some test suites failed"
    echo ""
    echo "❌ Phase 1 Failed"
fi

echo ""
echo "📄 Full report: $REPORT_FILE"
cat "$REPORT_FILE"

echo ""
echo ""

if [ $TOTAL_EXIT -eq 0 ]; then
    echo "✨ Ready for Phase 2: Backend API Tests"
    echo "   Run: ./scripts/staging-phase2.sh"
    exit 0
else
    echo "⚠️  Fix failing tests before proceeding"
    exit 1
fi
