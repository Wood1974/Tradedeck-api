-- Phase 2 Audit Trail Immutability: Prevent backdated verification entries
--
-- Ensures that verification log entries cannot be backdated, protecting audit trail integrity
-- against tampering. This trigger works alongside RLS policies to enforce append-only semantics.
--
-- Migration: 20270122120000_phase2_audit_trail_immutability
-- Author: Security Remediation (RFC 6979 Documentation + Audit Trail Protection)
-- Date: Jan 22, 2027

-- Drop existing trigger if it exists (safe to re-apply)
DROP TRIGGER IF EXISTS trg_prevent_backdated_verification_log ON shield_verification_log;
DROP FUNCTION IF EXISTS prevent_backdated_verification_log();

-- Create trigger function to prevent backdated entries
CREATE OR REPLACE FUNCTION prevent_backdated_verification_log()
RETURNS TRIGGER AS $$
BEGIN
  -- Reject entries with created_at > 5 minutes in the past
  -- This prevents an attacker from backdating verification entries
  -- while allowing legitimate clock skew (network delays, server drift)
  IF NEW.created_at < NOW() - INTERVAL '5 minutes' THEN
    RAISE EXCEPTION 'Cannot insert verification events with timestamps > 5 minutes in the past. '
                    'Provided: %, Current: %', NEW.created_at, NOW();
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply trigger on every INSERT
CREATE TRIGGER trg_prevent_backdated_verification_log
BEFORE INSERT ON shield_verification_log
FOR EACH ROW
EXECUTE FUNCTION prevent_backdated_verification_log();

-- Audit trail log
COMMENT ON FUNCTION prevent_backdated_verification_log() IS
  'Prevents backdated entries in audit trail. Rejects entries with created_at > 5 min in past. '
  'Works with RLS policies to enforce append-only audit log semantics.';
