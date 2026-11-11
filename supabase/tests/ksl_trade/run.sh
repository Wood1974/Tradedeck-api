#!/usr/bin/env bash
# Throwaway-Postgres test for the KSL trade classifier migration.
# Needs a reachable Postgres superuser (PGHOST/PGPORT/PGUSER). Creates and drops its own database.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
new="$here/../../migrations/20261109120000_classify_ksl_trade_v2.sql"
psqlq() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }
db=ksltrade_test

psql -X -q -c "drop database if exists $db"
psql -X -q -c "create database $db"
psqlq -d "$db" -f "$here/00_prestate.sql"
# Rows from before the migration: an untagged trade job, a v1 mis-tag, a stray value.
psqlq -d "$db" -c "insert into jobs(title, source, trade) values
  ('PAINTER','ksl',null),
  ('Adjunct Instructor - Electrical & Computer Engineering','ksl','Electrical'),
  ('Masons, Hod Tenders and Construction Labor','ksl','General Laborer')"
psqlq -d "$db" -f "$new"
psqlq -d "$db" -f "$new"            # must be safe to run twice
psqlq -d "$db" -f "$here/01_assertions.sql" 2>&1 | grep -E "FAIL|ERROR|PASSED" || { echo "assertions did not finish"; exit 1; }
psql -X -q -c "drop database if exists $db"
echo "ALL KSL TRADE TESTS PASSED"
