#!/usr/bin/env bash
# Throwaway-Postgres test for the bid contract migrations.
# Needs a reachable Postgres superuser (PGHOST/PGPORT/PGUSER). Creates and drops its own database.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mig="$here/../../migrations"
psqlq() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }
db=bidcontract_test

psql -X -q -c "drop database if exists $db"
psql -X -q -c "drop role if exists anon" -c "drop role if exists authenticated" 2>/dev/null || true
psql -X -q -c "create database $db"
psqlq -d "$db" -f "$here/00_prestate.sql"
for f in 20261113110000_storage_close_cross_bucket_read.sql 20261113120000_bid_contracts.sql; do
  psqlq -d "$db" -f "$mig/$f"
  psqlq -d "$db" -f "$mig/$f"       # must be safe to run twice
done
out=$(psqlq -d "$db" -f "$here/01_assertions.sql" 2>&1) || true
echo "$out" | grep -E "ok |FAIL|ERROR|PASSED"
echo "$out" | grep -q PASSED || { echo "FAILED"; exit 1; }
psql -X -q -c "drop database if exists $db"
echo "ALL BID CONTRACT TESTS PASSED"
