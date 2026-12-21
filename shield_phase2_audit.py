"""Phase 2 Audit Logger — Verification Event Tracking

Logs cryptographic verification events to the append-only audit chain.
Tracks which phase of verification succeeded (Phase 1 recognition vs Phase 2 crypto).

Phase 2c (Apr 2027) adds:
- verify_seal_phase2() events logged to shield_verification_log
- Public key fingerprint (SHA-256) for key rotation tracking
- Signature validity (True/False) recorded
- Verification phase (phase1_recognition | phase2_crypto)
"""

import hashlib
import json
from datetime import datetime
from dataclasses import dataclass
from typing import Optional, Literal

from shield_phase2_verify import VerifyResult


@dataclass
class VerificationEvent:
    """An event logged to the verification audit chain."""

    photo_id: str
    algorithm_id: str
    hash_algorithm_id: str
    verification_phase: Literal["phase1_recognition", "phase2_crypto"]
    verdict: Literal["INTACT", "TAMPERED", "UNSUPPORTED_ALGORITHM", "UNSUPPORTED_HASH", "INVALID", "ERROR"]
    signature_valid: Optional[bool] = None
    public_key_fingerprint: Optional[str] = None  # SHA-256(public_key)
    reason: Optional[str] = None
    verified_at: Optional[str] = None
    created_by: Optional[str] = None  # User ID from auth.uid()


class VerificationAuditLogger:
    """Logs verification events to the append-only shield_verification_log table."""

    def __init__(self, supabase_client):
        """
        Initialize the logger.

        Args:
            supabase_client: Supabase admin client (service role)
        """
        self.supabase = supabase_client
        self.table_name = "shield_verification_log"

    def compute_key_fingerprint(self, public_key: Optional[str]) -> Optional[str]:
        """
        Compute SHA-256 fingerprint of public key for audit trail.

        Args:
            public_key: Public key in PEM or hex format

        Returns:
            SHA-256 fingerprint as hex string, or None if key is None
        """
        if public_key is None:
            return None

        try:
            key_bytes = public_key.encode('utf-8') if isinstance(public_key, str) else public_key
            return hashlib.sha256(key_bytes).hexdigest()
        except Exception:
            return None

    def log_verification(
        self,
        photo_id: str,
        verify_result: VerifyResult,
        public_key: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> dict:
        """
        Log a verification event to the audit chain.

        Args:
            photo_id: ID of the photo being verified
            verify_result: VerifyResult from verify_seal_phase2()
            public_key: Public key used for verification (if any)
            user_id: User ID from auth.uid() (optional)

        Returns:
            The inserted row from Supabase
        """
        key_fingerprint = self.compute_key_fingerprint(public_key)

        event = VerificationEvent(
            photo_id=photo_id,
            algorithm_id=verify_result.algorithm_id or "unknown",
            hash_algorithm_id=verify_result.hash_algorithm_id or "unknown",
            verification_phase=verify_result.verification_phase,
            verdict=verify_result.verdict,
            signature_valid=verify_result.signature_valid,
            public_key_fingerprint=key_fingerprint,
            reason=verify_result.reason,
            verified_at=datetime.utcnow().isoformat() + "Z",
            created_by=user_id,
        )

        # Convert to dict for Supabase insert
        event_dict = {
            "photo_id": event.photo_id,
            "algorithm_id": event.algorithm_id,
            "hash_algorithm_id": event.hash_algorithm_id,
            "verification_phase": event.verification_phase,
            "verdict": event.verdict,
            "signature_valid": event.signature_valid,
            "public_key_fingerprint": event.public_key_fingerprint,
            "verified_at": event.verified_at,
            "created_by": event.created_by,
        }

        # Insert to Supabase
        try:
            result = self.supabase.table(self.table_name).insert(event_dict).execute()
            return result.data[0] if result.data else event_dict
        except Exception as e:
            raise RuntimeError(f"Failed to log verification event: {str(e)}")

    def get_photo_verification_history(self, photo_id: str) -> list[dict]:
        """
        Get all verification events for a photo (audit trail).

        Args:
            photo_id: ID of the photo

        Returns:
            List of verification events (most recent first)
        """
        try:
            result = self.supabase.table(self.table_name).select(
                "*"
            ).eq("photo_id", photo_id).order(
                "verified_at", desc=True
            ).execute()
            return result.data
        except Exception as e:
            raise RuntimeError(f"Failed to retrieve verification history: {str(e)}")

    def get_verification_summary(self, photo_id: str) -> dict:
        """
        Get summary of verification status for a photo.

        Args:
            photo_id: ID of the photo

        Returns:
            Dict with latest verification verdict, phase, and history count
        """
        history = self.get_photo_verification_history(photo_id)

        if not history:
            return {
                "photo_id": photo_id,
                "verdict": None,
                "verification_phase": None,
                "latest_verified_at": None,
                "total_verifications": 0,
            }

        latest = history[0]

        return {
            "photo_id": photo_id,
            "verdict": latest["verdict"],
            "verification_phase": latest["verification_phase"],
            "signature_valid": latest["signature_valid"],
            "latest_verified_at": latest["verified_at"],
            "total_verifications": len(history),
            "key_fingerprints_used": list(set(
                e["public_key_fingerprint"]
                for e in history
                if e["public_key_fingerprint"]
            )),
        }

    def count_verifications_by_phase(self, photo_id: str) -> dict:
        """
        Count verification events by phase (Phase 1 vs Phase 2).

        Args:
            photo_id: ID of the photo

        Returns:
            Dict with counts per phase
        """
        history = self.get_photo_verification_history(photo_id)

        counts = {
            "phase1_recognition": 0,
            "phase2_crypto": 0,
            "total": len(history),
        }

        for event in history:
            phase = event["verification_phase"]
            if phase == "phase1_recognition":
                counts["phase1_recognition"] += 1
            elif phase == "phase2_crypto":
                counts["phase2_crypto"] += 1

        return counts

    def count_verdicts(self, photo_id: str) -> dict:
        """
        Count verification verdicts (INTACT, TAMPERED, etc).

        Args:
            photo_id: ID of the photo

        Returns:
            Dict with verdict counts
        """
        history = self.get_photo_verification_history(photo_id)

        verdicts = {}
        for event in history:
            verdict = event["verdict"]
            verdicts[verdict] = verdicts.get(verdict, 0) + 1

        return verdicts
