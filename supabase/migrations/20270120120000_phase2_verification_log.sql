-- Phase 2c: Verification Log Schema Migration
-- Adds shield_verification_log table for tracking cryptographic verification events
-- Logs which phase verified a seal (Phase 1 recognition vs Phase 2 crypto)

-- Create shield_verification_log table (append-only audit trail)
CREATE TABLE IF NOT EXISTS public.shield_verification_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    photo_id UUID NOT NULL REFERENCES shield_photos(id) ON DELETE CASCADE,
    algorithm_id TEXT NOT NULL,
    hash_algorithm_id TEXT NOT NULL,
    verification_phase TEXT NOT NULL CHECK (verification_phase IN ('phase1_recognition', 'phase2_crypto')),
    verdict TEXT NOT NULL CHECK (verdict IN ('INTACT', 'TAMPERED', 'UNSUPPORTED_ALGORITHM', 'UNSUPPORTED_HASH', 'INVALID', 'ERROR')),
    signature_valid BOOLEAN,
    public_key_fingerprint TEXT,  -- SHA-256(public_key) for key rotation tracking
    verified_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by UUID DEFAULT auth.uid(),  -- User who triggered verification
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enable RLS on shield_verification_log
ALTER TABLE public.shield_verification_log ENABLE ROW LEVEL SECURITY;

-- Create indexes for fast queries
CREATE INDEX idx_shield_verification_log_photo_id ON public.shield_verification_log(photo_id);
CREATE INDEX idx_shield_verification_log_verified_at ON public.shield_verification_log(verified_at DESC);
CREATE INDEX idx_shield_verification_log_verdict ON public.shield_verification_log(verdict);
CREATE INDEX idx_shield_verification_log_verification_phase ON public.shield_verification_log(verification_phase);

-- RLS: Authenticated users can read verification events for photos they own
-- (through their access to shield_photos via its own RLS)
CREATE POLICY "verification_log_read_own_photos"
  ON public.shield_verification_log
  FOR SELECT
  TO authenticated
  USING (
    photo_id IN (
      SELECT id FROM shield_photos
      WHERE contractor_id = auth.uid()
    )
  );

-- RLS: Service role (backend) can insert verification events
CREATE POLICY "verification_log_insert_service_role"
  ON public.shield_verification_log
  FOR INSERT
  TO service_role
  WITH CHECK (TRUE);

-- RLS: Admins can read all verification events
CREATE POLICY "verification_log_read_admins"
  ON public.shield_verification_log
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.profiles
      WHERE id = auth.uid() AND is_admin = TRUE
    )
  );

-- Grant permissions
GRANT SELECT ON public.shield_verification_log TO authenticated;
GRANT INSERT ON public.shield_verification_log TO service_role;
GRANT SELECT ON public.shield_verification_log TO service_role;

-- Create trigger to enforce immutability (prevent updates)
CREATE OR REPLACE FUNCTION shield_verification_log_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'shield_verification_log is immutable: no updates or deletes allowed';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_shield_verification_log_immutable
BEFORE UPDATE OR DELETE ON public.shield_verification_log
FOR EACH ROW
EXECUTE FUNCTION shield_verification_log_immutable();

-- Comment on table and columns
COMMENT ON TABLE public.shield_verification_log IS
  'Append-only audit trail of cryptographic verification events. Tracks which phase of verification succeeded for each photo seal.';

COMMENT ON COLUMN public.shield_verification_log.photo_id IS
  'Reference to shield_photos(id).';

COMMENT ON COLUMN public.shield_verification_log.algorithm_id IS
  'Algorithm used to sign the seal (ecdsa-p256, kyber-1024, dilithium3, falcon512).';

COMMENT ON COLUMN public.shield_verification_log.hash_algorithm_id IS
  'Hash algorithm used (sha-256, sha3-256).';

COMMENT ON COLUMN public.shield_verification_log.verification_phase IS
  'Which phase of verification succeeded: phase1_recognition (algorithm ID recognized) or phase2_crypto (signature verified).';

COMMENT ON COLUMN public.shield_verification_log.verdict IS
  'Verification result: INTACT (seal verified), TAMPERED (signature invalid), UNSUPPORTED_ALGORITHM, UNSUPPORTED_HASH, INVALID, or ERROR.';

COMMENT ON COLUMN public.shield_verification_log.signature_valid IS
  'True if cryptographic signature verification succeeded (Phase 2). Null for Phase 1 recognition.';

COMMENT ON COLUMN public.shield_verification_log.public_key_fingerprint IS
  'SHA-256 fingerprint of the public key used. Enables tracking of which key was used for verification, useful for key rotation audits.';

COMMENT ON COLUMN public.shield_verification_log.created_by IS
  'User ID (from auth.uid()) who triggered this verification. Useful for understanding who verified a seal.';
