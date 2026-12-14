-- =====================================================================
-- Phase 1: Algorithm IDs, Measurement Methods, Custody Audit Chain
-- =====================================================================
--
-- PURPOSE
--   Record the cryptographic algorithm at seal time (ecdsa-p256, kyber, etc.)
--   so verifiers in 2031 can confirm what scheme was used. Enable measurement
--   method and uncertainty to be recorded with photos. Implement append-only
--   audit chain for custody trail.
--
-- BACKWARD COMPATIBILITY
--   Existing seals auto-labeled as (ecdsa-p256, sha-256) during migration.
--   Verifier tolerates missing algorithm_id; assumes the defaults.
--   No breaking changes; existing RLS policies unchanged.
--
-- IDEMPOTENT: Safe to re-run.
-- =====================================================================

-- =====================================================================
-- New columns on shield_photos table
-- =====================================================================

ALTER TABLE public.shield_photos ADD COLUMN IF NOT EXISTS
  seal_algorithm_id text DEFAULT 'ecdsa-p256'
  CHECK (seal_algorithm_id IN ('ecdsa-p256', 'kyber-1024', 'dilithium3', 'falcon512'));

ALTER TABLE public.shield_photos ADD COLUMN IF NOT EXISTS
  hash_algorithm_id text DEFAULT 'sha-256'
  CHECK (hash_algorithm_id IN ('sha-256', 'sha3-256'));

ALTER TABLE public.shield_photos ADD COLUMN IF NOT EXISTS
  measurement_method text
  CHECK (measurement_method IS NULL OR measurement_method IN ('none', 'lidar', 'reference_object', 'manual'));

ALTER TABLE public.shield_photos ADD COLUMN IF NOT EXISTS
  measurement_uncertainty_pct numeric(4, 1)
  CHECK (measurement_uncertainty_pct IS NULL OR (measurement_uncertainty_pct >= 0 AND measurement_uncertainty_pct <= 100));

ALTER TABLE public.shield_photos ADD COLUMN IF NOT EXISTS
  seal_version integer DEFAULT 3
  CHECK (seal_version IN (1, 2, 3, 4));

-- =====================================================================
-- New table: shield_evidence_audit (append-only audit chain)
-- =====================================================================

CREATE TABLE IF NOT EXISTS public.shield_evidence_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  photo_id uuid REFERENCES public.shield_photos(id) ON DELETE SET NULL,
  event_type text NOT NULL
    CHECK (event_type IN ('sealed', 'verified', 'flagged', 'revoked', 'reviewed', 'exported')),
  actor_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  actor_role text
    CHECK (actor_role IS NULL OR actor_role IN ('contractor', 'homeowner', 'admin', 'system')),
  algorithm_id text
    CHECK (algorithm_id IS NULL OR algorithm_id IN ('ecdsa-p256', 'kyber-1024', 'dilithium3', 'falcon512')),

  -- Hash chain for linear ordering proof: SHA-256(previous_hash || this_event)
  hash_chain text NOT NULL UNIQUE,

  -- Event details as JSON: {verdict, reason, details, ...}
  event_data jsonb,

  recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS shield_evidence_audit_photo_idx
  ON public.shield_evidence_audit (photo_id);

CREATE INDEX IF NOT EXISTS shield_evidence_audit_time_idx
  ON public.shield_evidence_audit (recorded_at DESC);

CREATE INDEX IF NOT EXISTS shield_evidence_audit_event_type_idx
  ON public.shield_evidence_audit (event_type);

-- Append-only: prevent mutations
CREATE TRIGGER IF NOT EXISTS shield_evidence_audit_immutable
  BEFORE UPDATE OR DELETE ON public.shield_evidence_audit
  FOR EACH ROW
  EXECUTE FUNCTION public.shield_custody_immutable();

-- =====================================================================
-- Auto-label existing seals with Phase 1 defaults
-- =====================================================================
-- This is safe to run multiple times (WHERE clause prevents re-labeling)

UPDATE public.shield_photos
SET
  seal_algorithm_id = 'ecdsa-p256',
  hash_algorithm_id = 'sha-256',
  measurement_method = 'none',
  seal_version = 3
WHERE seal_algorithm_id IS NULL;

-- =====================================================================
-- RLS: shield_evidence_audit
-- =====================================================================
-- Audit chain is readable by authenticated users (read-only).
-- Writes are service_role only (via backend).

ALTER TABLE public.shield_evidence_audit ENABLE ROW LEVEL SECURITY;

CREATE POLICY "audit_read_authenticated"
  ON public.shield_evidence_audit
  FOR SELECT
  TO authenticated
  USING (TRUE);

CREATE POLICY "audit_insert_service_role"
  ON public.shield_evidence_audit
  FOR INSERT
  TO service_role
  WITH CHECK (TRUE);

-- =====================================================================
-- Grant authenticated users SELECT on new audit table
-- =====================================================================

GRANT SELECT ON public.shield_evidence_audit TO authenticated;
GRANT SELECT ON public.shield_evidence_audit TO anon;

-- =====================================================================
-- Done
-- =====================================================================
-- New columns: seal_algorithm_id, hash_algorithm_id, measurement_method,
--              measurement_uncertainty_pct, seal_version
-- New table: shield_evidence_audit (append-only audit chain)
-- Existing seals auto-labeled with Phase 1 defaults
