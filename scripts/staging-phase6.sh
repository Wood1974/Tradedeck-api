#!/bin/bash

# Phase 6: Load Testing
#
# Simulates realistic load: 50 consecutive photo uploads over 2 hours
# Measures:
# - Upload success rate (target: > 99%)
# - Response latency (target: < 2 seconds)
# - No timeouts or 500 errors
# - Storage doesn't get rate-limited
# - Database doesn't degrade
#
# Usage: ./scripts/staging-phase6.sh [--count N] [--interval M]
#
# Examples:
#   ./scripts/staging-phase6.sh                # 50 uploads, 2.5 min apart
#   ./scripts/staging-phase6.sh --count 10     # 10 uploads, 2.5 min apart
#   ./scripts/staging-phase6.sh --interval 60  # 50 uploads, 1 min apart

set -e

source .env.staging 2>/dev/null || {
    echo "❌ .env.staging not found. Run ./scripts/staging-setup.sh first"
    exit 1
}

# Parse arguments
UPLOAD_COUNT=50
INTERVAL_SECONDS=150  # 2.5 minutes between uploads

while [[ $# -gt 0 ]]; do
    case $1 in
        --count)
            UPLOAD_COUNT="$2"
            shift 2
            ;;
        --interval)
            INTERVAL_SECONDS="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

echo "📊 Phase 6: Load Testing"
echo "📈 Configuration: $UPLOAD_COUNT uploads, $INTERVAL_SECONDS seconds between each"
echo "⏱️  Estimated duration: $(( (UPLOAD_COUNT - 1) * INTERVAL_SECONDS / 60 )) minutes"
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

# Configuration
BACKEND_URL=${BACKEND_URL:-"https://tradedeck-api-staging.onrender.com"}
DRAW_ID="draw-stg-001"
TEST_PHOTO="/tmp/test-photo-load.jpg"
RESULTS_FILE="/tmp/phase6-load-results.txt"
METRICS_FILE="/tmp/phase6-load-metrics.csv"

# Create test photo
create_test_photo() {
    printf '\xFF\xD8\xFF\xE0\x00\x10JFIF' > "$TEST_PHOTO"
    for i in {1..5000}; do printf 'x' >> "$TEST_PHOTO"; done
    printf '\xFF\xD9' >> "$TEST_PHOTO"
}

create_test_photo

# Initialize results
> "$RESULTS_FILE"
> "$METRICS_FILE"

echo "Load Test Results" >> "$RESULTS_FILE"
echo "=================" >> "$RESULTS_FILE"
echo "" >> "$RESULTS_FILE"
echo "Generated: $(date)" >> "$RESULTS_FILE"
echo "Total uploads: $UPLOAD_COUNT" >> "$RESULTS_FILE"
echo "Interval between uploads: $INTERVAL_SECONDS seconds" >> "$RESULTS_FILE"
echo "Backend URL: $BACKEND_URL" >> "$RESULTS_FILE"
echo "" >> "$RESULTS_FILE"

# CSV headers
echo "upload_num,timestamp,http_code,response_time_ms,success,photo_id,verdict,error" > "$METRICS_FILE"

# Tracking metrics
TOTAL_SUCCESS=0
TOTAL_FAILED=0
TOTAL_TIMEOUT=0
TOTAL_ERROR=0
MIN_LATENCY=99999
MAX_LATENCY=0
SUM_LATENCY=0

echo ""
echo "Starting load test..."
echo ""

for i in $(seq 1 $UPLOAD_COUNT); do
    # Create V4 record for this iteration
    V4_RECORD=$(cat << EOF
{
  "version": 4,
  "checkpoint_id": "cp-load-$i",
  "photo_sha256": "$(printf '%064d' $i | tr '0' 'a')",
  "ticket_id": "ticket-load-$i",
  "wall_time_ms": $((1702539600000 + i * 1000)),
  "monotonic_ms": $((5000 + i * 100)),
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

    # Make request and measure latency
    UPLOAD_START=$(date +%s%3N)

    RESPONSE=$(curl -s "$BACKEND_URL/api/draws/$DRAW_ID/photos/upload" \
      -F "sealed_record=$V4_RECORD" \
      -F "photo=@$TEST_PHOTO" \
      -F "milestone_name=Load-Test-$i" \
      --max-time 10 \
      -w "\n%{http_code}" \
      2>&1)

    UPLOAD_END=$(date +%s%3N)
    LATENCY=$(( UPLOAD_END - UPLOAD_START ))

    HTTP_CODE=$(echo "$RESPONSE" | tail -1)
    BODY=$(echo "$RESPONSE" | head -n -1)

    TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # Parse response
    if [ "$HTTP_CODE" = "200" ]; then
        SUCCESS="yes"
        PHOTO_ID=$(echo "$BODY" | jq -r '.photo_id' 2>/dev/null || echo "unknown")
        VERDICT=$(echo "$BODY" | jq -r '.verdict' 2>/dev/null || echo "unknown")
        ERROR=""
        ((TOTAL_SUCCESS++))

        # Update latency stats
        if [ "$LATENCY" -lt "$MIN_LATENCY" ]; then
            MIN_LATENCY=$LATENCY
        fi
        if [ "$LATENCY" -gt "$MAX_LATENCY" ]; then
            MAX_LATENCY=$LATENCY
        fi
        SUM_LATENCY=$((SUM_LATENCY + LATENCY))

        pass "Upload $i: 200 OK ($LATENCY ms)"
    elif [ "$HTTP_CODE" = "000" ]; then
        SUCCESS="no"
        PHOTO_ID=""
        VERDICT=""
        ERROR="Connection timeout or error"
        ((TOTAL_TIMEOUT++))

        fail "Upload $i: Timeout/Connection Error"
    elif [ "$HTTP_CODE" -ge "500" ]; then
        SUCCESS="no"
        PHOTO_ID=""
        VERDICT=""
        ERROR="Server error ($HTTP_CODE)"
        ((TOTAL_ERROR++))

        fail "Upload $i: HTTP $HTTP_CODE (Server Error)"
    else
        SUCCESS="no"
        PHOTO_ID=""
        VERDICT=$(echo "$BODY" | jq -r '.verdict' 2>/dev/null || echo "")
        ERROR="HTTP $HTTP_CODE"
        ((TOTAL_FAILED++))

        warn "Upload $i: HTTP $HTTP_CODE"
    fi

    # Record metrics
    echo "$i,$TIMESTAMP,$HTTP_CODE,$LATENCY,$SUCCESS,$PHOTO_ID,$VERDICT,$ERROR" >> "$METRICS_FILE"

    # Sleep between uploads (except on last one)
    if [ "$i" -lt "$UPLOAD_COUNT" ]; then
        echo "   Waiting $INTERVAL_SECONDS seconds until next upload..."
        sleep "$INTERVAL_SECONDS"
    fi
done

# Calculate statistics
AVG_LATENCY=$(( SUM_LATENCY / TOTAL_SUCCESS ))
SUCCESS_RATE=$(( TOTAL_SUCCESS * 100 / UPLOAD_COUNT ))

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "Phase 6: Load Test Results"
echo ""
echo "Overall:"
echo "  Total uploads: $UPLOAD_COUNT"
echo "  Successful: $TOTAL_SUCCESS (${SUCCESS_RATE}%)"
echo "  Failed: $TOTAL_FAILED"
echo "  Timeout/Error: $TOTAL_TIMEOUT"
echo ""
echo "Performance:"
echo "  Min latency: ${MIN_LATENCY}ms"
echo "  Max latency: ${MAX_LATENCY}ms"
echo "  Avg latency: ${AVG_LATENCY}ms"
echo ""

# Write report
echo "" >> "$RESULTS_FILE"
echo "Results:" >> "$RESULTS_FILE"
echo "--------" >> "$RESULTS_FILE"
echo "Total uploads: $UPLOAD_COUNT" >> "$RESULTS_FILE"
echo "Successful: $TOTAL_SUCCESS (${SUCCESS_RATE}%)" >> "$RESULTS_FILE"
echo "Failed: $TOTAL_FAILED" >> "$RESULTS_FILE"
echo "Timeout/Error: $TOTAL_TIMEOUT" >> "$RESULTS_FILE"
echo "" >> "$RESULTS_FILE"
echo "Latency Statistics:" >> "$RESULTS_FILE"
echo "  Min: ${MIN_LATENCY}ms" >> "$RESULTS_FILE"
echo "  Max: ${MAX_LATENCY}ms" >> "$RESULTS_FILE"
echo "  Avg: ${AVG_LATENCY}ms" >> "$RESULTS_FILE"
echo "" >> "$RESULTS_FILE"

# Check pass criteria
PASS_CRITERIA=true

if [ "$SUCCESS_RATE" -lt "99" ]; then
    warn "Success rate ${SUCCESS_RATE}% (target: >99%)"
    PASS_CRITERIA=false
else
    pass "Success rate ${SUCCESS_RATE}% meets target"
fi

if [ "$AVG_LATENCY" -gt "2000" ]; then
    warn "Average latency ${AVG_LATENCY}ms exceeds target (2000ms)"
    PASS_CRITERIA=false
else
    pass "Average latency ${AVG_LATENCY}ms meets target"
fi

if [ "$MAX_LATENCY" -gt "5000" ]; then
    warn "Max latency ${MAX_LATENCY}ms is high (should be <5000ms)"
    PASS_CRITERIA=false
else
    pass "Max latency ${MAX_LATENCY}ms is acceptable"
fi

if [ "$TOTAL_TIMEOUT" -gt "0" ]; then
    warn "$TOTAL_TIMEOUT timeout/connection errors (should be 0)"
    PASS_CRITERIA=false
else
    pass "No timeout or connection errors"
fi

if [ "$TOTAL_ERROR" -gt "0" ]; then
    warn "$TOTAL_ERROR server errors (should be 0)"
    PASS_CRITERIA=false
else
    pass "No server errors (5xx)"
fi

echo ""
echo "Pass Criteria:"
echo "  Success rate >99%: $([ "$SUCCESS_RATE" -ge "99" ] && echo "✓" || echo "✗")"
echo "  Avg latency <2s: $([ "$AVG_LATENCY" -lt "2000" ] && echo "✓" || echo "✗")"
echo "  Max latency <5s: $([ "$MAX_LATENCY" -lt "5000" ] && echo "✓" || echo "✗")"
echo "  No timeouts: $([ "$TOTAL_TIMEOUT" -eq "0" ] && echo "✓" || echo "✗")"
echo "  No server errors: $([ "$TOTAL_ERROR" -eq "0" ] && echo "✓" || echo "✗")"
echo ""

# Cleanup
rm -f "$TEST_PHOTO"

# Report files
echo "📄 Full report: $RESULTS_FILE"
echo "📊 Metrics CSV: $METRICS_FILE"
echo ""

cat "$RESULTS_FILE"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

if [ "$PASS_CRITERIA" = true ]; then
    echo "✅ Phase 6: Load Test Passed"
    exit 0
else
    echo "⚠️  Phase 6: Load Test Issues Found"
    exit 1
fi
