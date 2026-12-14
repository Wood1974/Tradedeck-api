#!/bin/bash

# Phase 0-7: Complete Staging Test Suite Runner
#
# Orchestrates all staging test phases:
# - Phase 0: Environment setup & verification
# - Phase 1: Unit tests
# - Phase 2: Backend API tests
# - Phase 3: Frontend UI tests (manual)
# - Phase 4: E2E device tests (manual)
# - Phase 5: Audit chain verification
# - Phase 6: Load testing
# - Phase 7: Rollback testing (manual)
#
# Usage: ./scripts/staging-run-all.sh [--phase N] [--skip-phase N]

set -e

PHASE_TO_RUN="${1:-0}"
SKIP_PHASES=""

echo "🚀 Phase 0-7: Complete Staging Test Suite"
echo ""
echo "This will guide you through all pre-deployment tests."
echo ""

# Phase 0: Setup
echo "════════════════════════════════════════════════════════════════"
echo "Phase 0: Environment Setup"
echo "════════════════════════════════════════════════════════════════"
echo ""

if [ -f ".env.staging" ]; then
    echo "✓ .env.staging already exists"
    read -p "Re-run setup? (y/n) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        bash scripts/staging-setup.sh
    fi
else
    echo "❌ .env.staging not found"
    echo ""
    echo "To set up staging environment, run:"
    echo ""
    echo "  ./scripts/staging-setup.sh <supabase-url> <supabase-service-key>"
    echo ""
    echo "Get these from:"
    echo "  SUPABASE_URL: Supabase staging project → Settings → API"
    echo "  SERVICE_KEY: Supabase staging project → Settings → Service role key"
    echo ""
    exit 1
fi

echo ""
echo "✓ Verifying Phase 0 setup..."
bash scripts/staging-verify.sh

echo ""
echo ""

# Phase 1: Unit Tests
echo "════════════════════════════════════════════════════════════════"
echo "Phase 1: Unit Test Verification"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "Running 85+ unit tests (Verifier, Audit Chain, Upload Handler)"
echo ""

bash scripts/staging-phase1.sh

echo ""
echo ""

# Phase 2: Backend API
echo "════════════════════════════════════════════════════════════════"
echo "Phase 2: Backend API Integration"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "Testing Flask routes against staging backend"
echo ""

bash scripts/staging-phase2.sh

echo ""
echo ""

# Phase 3+: Manual Steps
echo "════════════════════════════════════════════════════════════════"
echo "Phase 3-7: Manual Testing"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "⚠️  Remaining phases require manual testing on real devices"
echo ""
echo "Phase 3: Frontend UI Tests"
echo "  - Requires: iOS and Android devices"
echo "  - Duration: ~30 minutes"
echo "  - Instructions: See staging-test-plan.md Phase 3"
echo ""
echo "Phase 4: End-to-End Device Tests"
echo "  - Requires: 2 contractors + 2 devices"
echo "  - Duration: ~3 hours"
echo "  - Scenarios:"
echo "    1. LiDAR capture (iPhone)"
echo "    2. Reference object (Android)"
echo "    3. Manual estimate (either)"
echo ""
echo "Phase 5: Audit Chain Verification"
echo "  - Automated: Run after Phase 4"
echo "  - Duration: ~15 minutes"
echo "  - Run: ./scripts/staging-phase5.sh"
echo ""
echo "Phase 6: Load Testing"
echo "  - Automated: 50 consecutive uploads"
echo "  - Duration: ~2 hours (spread over time)"
echo "  - Run: ./scripts/staging-phase6.sh"
echo ""
echo "Phase 7: Rollback Testing"
echo "  - Manual procedure"
echo "  - Duration: ~1 hour"
echo "  - Instructions: staging-test-plan.md Phase 7"
echo ""

read -p "Continue with Phase 3-7 manual testing? (y/n) " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo ""
    echo "✅ Automated tests complete (Phase 0-2)"
    echo ""
    echo "📋 Next steps:"
    echo "   1. Run manual tests on devices (Phase 3-4)"
    echo "   2. Run audit chain verification (Phase 5): ./scripts/staging-phase5.sh"
    echo "   3. Run load test (Phase 6): ./scripts/staging-phase6.sh"
    echo "   4. Run rollback test (Phase 7): manual"
    echo "   5. Make go/no-go decision"
    exit 0
fi

echo ""
echo "📋 Phase 3-7 Manual Testing Guide"
echo ""
echo "⏰ Estimated time: 6-8 hours over 2-3 days"
echo ""
echo "✓ You're at: Ready for Phase 3"
echo "  Next: Take 2 devices, test Measurement UI (Phase 3)"
echo ""
echo "📄 Full guide: staging-test-plan.md"
echo ""
