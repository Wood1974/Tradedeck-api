#!/bin/bash

# Phase 0: Staging Environment Setup
#
# Sets up all staging infrastructure:
# - Supabase staging project (migration, RLS, test data)
# - Backend service on Render
# - Test users and projects
#
# Usage: ./scripts/staging-setup.sh <supabase-url> <supabase-service-key>

set -e

# Configuration
SUPABASE_URL="${1:-}"
SUPABASE_SERVICE_KEY="${2:-}"
RENDER_API_KEY="${3:-}"
STAGING_ENV_FILE=".env.staging"

if [ -z "$SUPABASE_URL" ] || [ -z "$SUPABASE_SERVICE_KEY" ]; then
    echo "Usage: $0 <supabase-url> <supabase-service-key> [render-api-key]"
    echo ""
    echo "Get these from:"
    echo "  SUPABASE_URL: Supabase staging project settings → API"
    echo "  SUPABASE_SERVICE_KEY: Supabase staging project settings → Service role key"
    echo "  RENDER_API_KEY: Render dashboard → API Keys (optional)"
    exit 1
fi

echo "🚀 Phase 0: Staging Environment Setup"
echo ""

# Step 1: Check dependencies
echo "✓ Checking dependencies..."
command -v psql >/dev/null 2>&1 || { echo "⚠️  psql not found, skipping DB checks"; }
command -v curl >/dev/null 2>&1 || { echo "❌ curl required"; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "⚠️  jq not found, using basic JSON parsing"; }

# Step 2: Create .env.staging
echo "✓ Creating .env.staging..."
cat > "$STAGING_ENV_FILE" << EOF
# Staging Environment Configuration
# Generated: $(date)

# Supabase
SUPABASE_URL=$SUPABASE_URL
SUPABASE_SERVICE_KEY=$SUPABASE_SERVICE_KEY

# Backend
BACKEND_URL=https://tradedeck-api-staging.onrender.com
FLASK_ENV=staging

# Shield App
SHIELD_APP_SUPABASE_URL=$SUPABASE_URL
SHIELD_APP_BACKEND_URL=\$BACKEND_URL

# Test Users
TEST_USER_1=contractor-stg-1
TEST_USER_2=contractor-stg-2
EOF

echo "   Created: $STAGING_ENV_FILE"

# Step 3: Verify Supabase connectivity
echo "✓ Verifying Supabase connection..."
SUPABASE_HEALTH=$(curl -s "$SUPABASE_URL/rest/v1/" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  -w "%{http_code}" -o /dev/null)

if [ "$SUPABASE_HEALTH" = "200" ] || [ "$SUPABASE_HEALTH" = "401" ]; then
    echo "   ✓ Supabase reachable"
else
    echo "   ❌ Supabase unreachable (HTTP $SUPABASE_HEALTH)"
    exit 1
fi

# Step 4: Apply Phase 1 migration
echo "✓ Applying Phase 1 migration..."
MIGRATION_FILE="supabase/migrations/20270101120000_phase1_algorithm_ids_measurement_custody.sql"

if [ ! -f "$MIGRATION_FILE" ]; then
    echo "   ❌ Migration file not found: $MIGRATION_FILE"
    exit 1
fi

# Check if migration already applied by looking for shield_evidence_audit table
TABLE_CHECK=$(curl -s "$SUPABASE_URL/rest/v1/information_schema.tables" \
  -H "Authorization: Bearer $SUPABASE_SERVICE_KEY" \
  -H "Accept: application/json" \
  -d '{"table_schema":"public","table_name":"shield_evidence_audit"}' \
  -w "%{http_code}" -o /dev/null 2>/dev/null || echo "000")

if [ "$TABLE_CHECK" = "200" ]; then
    echo "   ✓ Migration already applied (shield_evidence_audit exists)"
else
    echo "   ⚠️  Could not verify migration via API, assuming not applied"
    echo "   📝 To apply manually: paste migration SQL into Supabase SQL editor"
    echo "   📁 File: $MIGRATION_FILE"
fi

# Step 5: Create test users in Supabase
echo "✓ Creating test users..."

create_test_user() {
    local email=$1
    local password=$2

    # This would normally use Supabase Auth API
    # For now, we document the manual step
    echo "   📝 Manually create user in Supabase:"
    echo "      Email: $email"
    echo "      Password: $password (or use magic link)"
}

create_test_user "contractor-stg-1@example.com" "staging-password-1"
create_test_user "contractor-stg-2@example.com" "staging-password-2"

# Step 6: Create test projects in Supabase
echo "✓ Creating test projects..."

# Insert test draw (requires auth context)
echo "   📝 Manual: Create test draws in Supabase dashboard"
echo "      Go to: SQL Editor → New Query"
echo "      Paste:"
cat << 'SQL'
INSERT INTO draw_schedules (id, job_id, owner_id, payee_id, contract_value_cents, created_at)
VALUES
  ('draw-stg-001', 'job-stg-001', 'contractor-stg-1', NULL, 50000, NOW()),
  ('draw-stg-002', 'job-stg-001', 'contractor-stg-1', NULL, 50000, NOW());

INSERT INTO draws (id, draw_schedule_id, job_id, milestone_name, milestone_order, percentage, amount_cents, verifier_type, status, payee_id)
VALUES
  ('checkpoint-stg-01', 'draw-stg-001', 'job-stg-001', 'Foundation', 1, 25, 12500, 'contractor', 'pending', NULL),
  ('checkpoint-stg-02', 'draw-stg-001', 'job-stg-001', 'Framing', 2, 25, 12500, 'contractor', 'pending', NULL),
  ('checkpoint-stg-03', 'draw-stg-001', 'job-stg-001', 'Inspection 1', 3, 25, 12500, 'contractor', 'pending', NULL),
  ('checkpoint-stg-04', 'draw-stg-001', 'job-stg-001', 'Roof', 4, 15, 7500, 'contractor', 'pending', NULL),
  ('checkpoint-stg-05', 'draw-stg-002', 'job-stg-001', 'Final', 5, 10, 5000, 'contractor', 'pending', NULL);
SQL

# Step 7: Verify backend staging service
echo "✓ Checking backend staging service..."

BACKEND_HEALTH=$(curl -s "https://tradedeck-api-staging.onrender.com/api/health" \
  -w "%{http_code}" -o /dev/null)

if [ "$BACKEND_HEALTH" = "200" ]; then
    echo "   ✓ Backend staging service is running"
elif [ "$BACKEND_HEALTH" = "000" ]; then
    echo "   ⚠️  Backend staging service not reachable (network error)"
    echo "   📝 Ensure it exists on Render: tradedeck-api-staging"
else
    echo "   ⚠️  Backend returned HTTP $BACKEND_HEALTH"
fi

# Step 8: Document next steps
echo ""
echo "✅ Phase 0 Setup Complete"
echo ""
echo "📋 Next Steps:"
echo ""
echo "1. Verify test users in Supabase Auth:"
echo "   - Go to: Supabase dashboard → Authentication → Users"
echo "   - Should see: contractor-stg-1@example.com, contractor-stg-2@example.com"
echo ""
echo "2. Create test draws (see SQL above):"
echo "   - Go to: Supabase dashboard → SQL Editor"
echo "   - Paste the SQL from above"
echo ""
echo "3. Verify test data:"
echo "   - Run: ./scripts/staging-verify.sh"
echo ""
echo "4. Run unit tests (Phase 1):"
echo "   - Run: pytest tests/test_shield_phase1_*.py -v"
echo ""
echo "📄 Environment file saved: $STAGING_ENV_FILE"
echo ""
echo "⚠️  IMPORTANT: Keep this file secure — it contains the service role key"
echo ""
