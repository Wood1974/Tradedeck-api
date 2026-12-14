"""Phase 1 Verifier — Algorithm IDs, Measurement Methods, Custody Chain

Verifies Shield evidence records and enforces algorithm support.
Logs verification events to the append-only audit chain.

Phase 1 (Jan 2027) adds:
- algorithm_id: signature algorithm used (ecdsa-p256, kyber-1024, etc.)
- hash_algorithm_id: hash algorithm (sha-256, sha3-256, etc.)
- measurement_method: how measurement was obtained (none, lidar, reference_object, manual)
- measurement_uncertainty_pct: measurement uncertainty (0-100%)

The verifier:
1. Checks algorithm_id is a known, supported identifier
2. Rejects unsupported algorithms with a clear error
3. Logs verification events to the audit chain with the algorithm used
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal, Optional
from datetime import datetime

# Supported algorithms in each phase
SUPPORTED_ALGORITHMS = {
    "ecdsa-p256": {"phase": 1, "supported_since": "2027-01"},
    "kyber-1024": {"phase": 2, "supported_since": "2027-04"},
    "dilithium3": {"phase": 2, "supported_since": "2027-04"},
    "falcon512": {"phase": 2, "supported_since": "2027-04"},
}

SUPPORTED_HASH_ALGORITHMS = {
    "sha-256": {"phase": 1, "supported_since": "2027-01"},
    "sha3-256": {"phase": 2, "supported_since": "2027-04"},
}

SUPPORTED_MEASUREMENT_METHODS = {
    "none": {"meaning": "No measurement taken"},
    "lidar": {"meaning": "LiDAR depth measurement"},
    "reference_object": {"meaning": "Measurement using reference object for scale"},
    "manual": {"meaning": "Manual measurement (ruler, tape, etc.)"},
}


@dataclass
class VerifyResult:
    """Result of verifying a seal record."""

    verdict: Literal["INTACT", "TAMPERED", "UNSUPPORTED_ALGORITHM", "UNSUPPORTED_HASH", "INVALID"]
    intact: bool  # True if verdict is INTACT
    reason: Optional[str] = None  # Explanation if not intact
    algorithm_id: Optional[str] = None  # Algorithm used (for audit chain)
    hash_algorithm_id: Optional[str] = None  # Hash algorithm used


def verify_algorithm_id(algorithm_id: Optional[str]) -> tuple[bool, Optional[str]]:
    """
    Verify that algorithm_id is known and supported.

    Returns:
        (is_valid, error_message)
    """
    # Phase 1: Default to ecdsa-p256 for old records without algorithm_id
    if algorithm_id is None:
        return True, None

    if algorithm_id not in SUPPORTED_ALGORITHMS:
        known = ", ".join(sorted(SUPPORTED_ALGORITHMS.keys()))
        return False, f"Algorithm '{algorithm_id}' not supported. Known algorithms: {known}"

    return True, None


def verify_hash_algorithm_id(hash_algorithm_id: Optional[str]) -> tuple[bool, Optional[str]]:
    """
    Verify that hash_algorithm_id is known and supported.

    Returns:
        (is_valid, error_message)
    """
    # Phase 1: Default to sha-256 for old records without hash_algorithm_id
    if hash_algorithm_id is None:
        return True, None

    if hash_algorithm_id not in SUPPORTED_HASH_ALGORITHMS:
        known = ", ".join(sorted(SUPPORTED_HASH_ALGORITHMS.keys()))
        return False, f"Hash algorithm '{hash_algorithm_id}' not supported. Known algorithms: {known}"

    return True, None


def verify_measurement_method(measurement_method: Optional[str]) -> tuple[bool, Optional[str]]:
    """
    Verify that measurement_method is a known value.

    Returns:
        (is_valid, error_message)
    """
    # Phase 1: Default to "none" for records without measurement_method
    if measurement_method is None:
        return True, None

    if measurement_method not in SUPPORTED_MEASUREMENT_METHODS:
        known = ", ".join(sorted(SUPPORTED_MEASUREMENT_METHODS.keys()))
        return False, f"Measurement method '{measurement_method}' not recognized. Known methods: {known}"

    return True, None


def verify_measurement_uncertainty(uncertainty_pct: Optional[float]) -> tuple[bool, Optional[str]]:
    """
    Verify that measurement_uncertainty_pct is in valid range.

    Returns:
        (is_valid, error_message)
    """
    # Phase 1: Null/absent uncertainty is valid
    if uncertainty_pct is None:
        return True, None

    if not isinstance(uncertainty_pct, (int, float)):
        return False, f"Measurement uncertainty must be a number, got {type(uncertainty_pct).__name__}"

    if uncertainty_pct < 0 or uncertainty_pct > 100:
        return False, f"Measurement uncertainty must be 0-100%, got {uncertainty_pct}%"

    return True, None


def verify_seal_record(sealed_record: dict, device_public_key: Optional[str] = None) -> VerifyResult:
    """
    Verify a sealed record and return the verdict.

    Phase 1 verification checks:
    1. algorithm_id is known and supported
    2. hash_algorithm_id is known and supported
    3. measurement_method is a valid value
    4. measurement_uncertainty_pct is in range 0-100%

    Args:
        sealed_record: The record to verify (from client upload)
        device_public_key: Optional public key for signature verification (not checked in Phase 1)

    Returns:
        VerifyResult with verdict and details
    """
    try:
        # Extract Phase 1 fields (with defaults for backward compatibility)
        algorithm_id = sealed_record.get("algorithm_id", "ecdsa-p256")
        hash_algorithm_id = sealed_record.get("hash_algorithm_id", "sha-256")
        measurement_method = sealed_record.get("measurement_method", "none")
        measurement_uncertainty_pct = sealed_record.get("measurement_uncertainty_pct")

        # Verify algorithm_id
        algo_valid, algo_error = verify_algorithm_id(algorithm_id)
        if not algo_valid:
            return VerifyResult(
                verdict="UNSUPPORTED_ALGORITHM",
                intact=False,
                reason=algo_error,
                algorithm_id=algorithm_id,
            )

        # Verify hash_algorithm_id
        hash_valid, hash_error = verify_hash_algorithm_id(hash_algorithm_id)
        if not hash_valid:
            return VerifyResult(
                verdict="UNSUPPORTED_HASH",
                intact=False,
                reason=hash_error,
                algorithm_id=algorithm_id,
                hash_algorithm_id=hash_algorithm_id,
            )

        # Verify measurement_method
        method_valid, method_error = verify_measurement_method(measurement_method)
        if not method_valid:
            return VerifyResult(
                verdict="INVALID",
                intact=False,
                reason=method_error,
                algorithm_id=algorithm_id,
                hash_algorithm_id=hash_algorithm_id,
            )

        # Verify measurement_uncertainty_pct
        uncert_valid, uncert_error = verify_measurement_uncertainty(measurement_uncertainty_pct)
        if not uncert_valid:
            return VerifyResult(
                verdict="INVALID",
                intact=False,
                reason=uncert_error,
                algorithm_id=algorithm_id,
                hash_algorithm_id=hash_algorithm_id,
            )

        # Phase 1: If we got here, record is valid
        # (Signature verification deferred to Phase 2)
        return VerifyResult(
            verdict="INTACT",
            intact=True,
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
        )

    except Exception as e:
        return VerifyResult(
            verdict="INVALID",
            intact=False,
            reason=f"Verification error: {str(e)}",
        )


def compute_audit_hash(previous_hash: Optional[str], event_data: dict) -> str:
    """
    Compute hash for audit chain: SHA-256(previous_hash || event_data).

    For the first event, previous_hash is None (uses "genesis" as prefix).
    """
    combined = f"{previous_hash or 'genesis'}||{json.dumps(event_data, sort_keys=True, separators=(',', ':'))}".encode()
    return hashlib.sha256(combined).hexdigest()


@dataclass
class AuditEvent:
    """An event in the custody audit chain."""

    photo_id: str
    event_type: Literal["sealed", "verified", "flagged", "revoked", "reviewed", "exported"]
    actor_id: Optional[str]
    actor_role: Optional[str]
    algorithm_id: Optional[str]
    hash_chain: str
    event_data: dict
    recorded_at: str


def create_audit_event(
    photo_id: str,
    event_type: Literal["sealed", "verified", "flagged", "revoked", "reviewed", "exported"],
    verify_result: VerifyResult,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = "system",
    previous_hash: Optional[str] = None,
) -> AuditEvent:
    """
    Create an audit event from a verification result.

    This event will be logged to shield_evidence_audit table in Supabase.
    """
    event_data = {
        "verdict": verify_result.verdict,
        "reason": verify_result.reason,
    }

    new_hash = compute_audit_hash(previous_hash, event_data)

    return AuditEvent(
        photo_id=photo_id,
        event_type=event_type,
        actor_id=actor_id,
        actor_role=actor_role,
        algorithm_id=verify_result.algorithm_id,
        hash_chain=new_hash,
        event_data=event_data,
        recorded_at=datetime.utcnow().isoformat() + "Z",
    )


if __name__ == "__main__":
    # Basic CLI for testing
    import sys

    if len(sys.argv) < 2:
        print("Usage: python shield_phase1_verify.py <record.json>")
        sys.exit(1)

    with open(sys.argv[1]) as f:
        record = json.load(f)

    result = verify_seal_record(record)
    print(f"Verdict: {result.verdict}")
    print(f"Intact: {result.intact}")
    if result.reason:
        print(f"Reason: {result.reason}")
    if result.algorithm_id:
        print(f"Algorithm: {result.algorithm_id}")
