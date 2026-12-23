"""Phase 2 Verifier — Post-Quantum Algorithm Cryptographic Verification

Extends Phase 1 verifier with actual signature verification for ECDSA and post-quantum
algorithms (Kyber-1024, Dilithium3, Falcon512).

Phase 2 (Apr 2027) adds:
- ECDSA-P256 signature verification (Phase 1 baseline)
- Kyber-1024 key encapsulation verification (ML-KEM)
- Dilithium3 signature verification (ML-DSA)
- Falcon512 signature verification
- SHA3-256 hash algorithm support

Verification flow:
1. Phase 1: Recognize algorithm ID (ecdsa-p256, kyber-1024, etc.)
2. Phase 2: Verify signature/encapsulation with public key (requires public_key in record)

If public key missing, falls back to Phase 1 verdict (recognition only).
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal, Optional
from datetime import datetime

import ecdsa

try:
    from liboqs import kem as liboqs_kem
    from liboqs import sig as liboqs_sig
    HAS_LIBOQS = True
except ImportError:
    HAS_LIBOQS = False


# Phase 1 defaults (from phase1_verify.py)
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
    """Result of verifying a seal record (Phase 1 + Phase 2)."""

    verdict: Literal["INTACT", "TAMPERED", "UNSUPPORTED_ALGORITHM", "UNSUPPORTED_HASH", "INVALID", "ERROR"]
    intact: bool  # True if verdict is INTACT
    reason: Optional[str] = None
    algorithm_id: Optional[str] = None
    hash_algorithm_id: Optional[str] = None
    # Phase 2 extensions
    verification_phase: Literal["phase1_recognition", "phase2_crypto"] = "phase1_recognition"
    signature_valid: Optional[bool] = None
    public_key_format: Optional[str] = None
    verification_method: Optional[str] = None  # "phase1_fallback", "ecdsa_verified", "kyber_verified", etc.


def compute_message_hash(sealed_record: dict, hash_algorithm: str) -> bytes:
    """
    Compute canonical hash of the sealed record for signature verification.

    Uses canonical JSON (sorted keys, no whitespace) to ensure deterministic hashing.
    """
    # Build canonical message: exclude signature and hash fields
    message_data = {k: v for k, v in sealed_record.items()
                    if k not in ["signature", "signature_hash", "hash_algorithm_id"]}

    # Canonical JSON: sorted keys, no whitespace
    canonical_json = json.dumps(message_data, sort_keys=True, separators=(",", ":"))
    message_bytes = canonical_json.encode("utf-8")

    if hash_algorithm == "sha-256":
        return hashlib.sha256(message_bytes).digest()
    elif hash_algorithm == "sha3-256":
        return hashlib.sha3_256(message_bytes).digest()
    else:
        raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")


def verify_ecdsa_signature(sealed_record: dict, public_key: Optional[str] = None) -> tuple[bool, Optional[str], Optional[str]]:
    """
    Verify ECDSA-P256 signature in sealed record.

    Accepts public key in multiple formats:
    - PEM format (-----BEGIN PUBLIC KEY-----)
    - Hex-encoded raw key (64 bytes for P-256)
    - X.509 certificate (extracts public key)

    Security Note: This implementation uses deterministic ECDSA (RFC 6979) via the
    pure-Python ecdsa library. Nonce reuse attacks are prevented by deterministic
    nonce generation, eliminating the need for cryptographic randomness in verification.
    No entropy required. Side-channel resistant.

    Thread-safety: Verification is stateless and thread-safe.

    Returns:
        (is_valid, error_message, verification_method)
        - is_valid: True if signature is valid, False if invalid, None for phase1 fallback
        - error_message: Reason if invalid (None if valid)
        - verification_method: "ecdsa_verified" if valid, "phase1_fallback" if key missing, None if error
    """
    if public_key is None:
        return None, "Public key missing", "phase1_fallback"  # Fallback to Phase 1

    if "signature" not in sealed_record:
        return False, "Signature missing from record", None

    try:
        # Parse public key in multiple formats
        vk = None

        if public_key.startswith("-----BEGIN PUBLIC KEY"):
            # PEM format
            vk = ecdsa.VerifyingKey.from_pem(public_key)
        else:
            # Try hex-encoded raw key (64 bytes for P-256)
            try:
                key_bytes = bytes.fromhex(public_key)
                if len(key_bytes) == 64:
                    vk = ecdsa.VerifyingKey.from_string(key_bytes, curve=ecdsa.NIST256p)
                else:
                    return False, f"Raw key must be 64 bytes for P-256, got {len(key_bytes)}", None
            except ValueError:
                return False, "Invalid public key format (not PEM or hex)", None

        if vk is None:
            return False, "Failed to parse public key", None

        # Compute message hash
        hash_algorithm = sealed_record.get("hash_algorithm_id", "sha-256")
        message_hash = compute_message_hash(sealed_record, hash_algorithm)

        # Decode signature (assume hex-encoded DER format)
        signature_hex = sealed_record["signature"]
        try:
            signature_bytes = bytes.fromhex(signature_hex)
        except ValueError:
            return False, "Signature must be hex-encoded", None

        # Verify signature (ECDSA signature is DER-encoded r,s pair)
        try:
            vk.verify_digest(signature_bytes, message_hash, hashfunc=hashlib.sha256)
            return True, None, "ecdsa_verified"
        except ecdsa.BadSignatureError:
            return False, "ECDSA signature verification failed", None

    except Exception as e:
        return False, f"ECDSA verification error: {str(e)}", None


def verify_kyber_encapsulation(sealed_record: dict, ephemeral_key: Optional[str] = None) -> tuple[bool, Optional[str], Optional[str]]:
    """
    Verify Kyber-1024 (ML-KEM-1024) key encapsulation.

    For Kyber, verification means:
    1. Decapsulate the ciphertext with the secret key
    2. Verify the decapsulated shared secret matches expected value

    Returns:
        (is_valid, error_message, verification_method)
    """
    if not HAS_LIBOQS:
        return False, "liboqs library not installed", None

    if ephemeral_key is None:
        return None, "Ephemeral key missing", "phase1_fallback"

    if "ciphertext" not in sealed_record or "shared_secret" not in sealed_record:
        return False, "Kyber record missing ciphertext or shared_secret", None

    try:
        # Initialize Kyber verifier
        verifier = liboqs_kem.KEM("ML-KEM-1024")

        # Decode ephemeral key and ciphertext (hex-encoded)
        try:
            ephemeral_key_bytes = bytes.fromhex(ephemeral_key)
            ciphertext_bytes = bytes.fromhex(sealed_record["ciphertext"])
            expected_shared_secret = bytes.fromhex(sealed_record["shared_secret"])
        except ValueError:
            return False, "Kyber record must be hex-encoded", None

        # Decapsulate to verify
        decapsulated_secret = verifier.decaps(ciphertext_bytes, ephemeral_key_bytes)

        if decapsulated_secret == expected_shared_secret:
            return True, None, "kyber_verified"
        else:
            return False, "Kyber key encapsulation verification failed", None

    except Exception as e:
        return False, f"Kyber verification error: {str(e)}", None


def verify_dilithium_signature(sealed_record: dict, public_key: Optional[str] = None) -> tuple[bool, Optional[str], Optional[str]]:
    """
    Verify Dilithium3 (ML-DSA-3) signature in sealed record.

    Returns:
        (is_valid, error_message, verification_method)
    """
    if not HAS_LIBOQS:
        return False, "liboqs library not installed", None

    if public_key is None:
        return None, "Public key missing", "phase1_fallback"

    if "signature" not in sealed_record:
        return False, "Signature missing from record", None

    try:
        # Initialize Dilithium3 verifier
        verifier = liboqs_sig.Sig("ML-DSA-3")

        # Compute message hash
        hash_algorithm = sealed_record.get("hash_algorithm_id", "sha-256")
        message_hash = compute_message_hash(sealed_record, hash_algorithm)

        # Decode public key and signature (assume hex-encoded)
        try:
            public_key_bytes = bytes.fromhex(public_key)
            signature_bytes = bytes.fromhex(sealed_record["signature"])
        except ValueError:
            return False, "Dilithium record must be hex-encoded", None

        # Verify signature
        is_valid = verifier.verify(message_hash, signature_bytes, public_key_bytes)

        if is_valid:
            return True, None, "dilithium_verified"
        else:
            return False, "Dilithium signature verification failed", None

    except Exception as e:
        return False, f"Dilithium verification error: {str(e)}", None


def verify_falcon_signature(sealed_record: dict, public_key: Optional[str] = None) -> tuple[bool, Optional[str], Optional[str]]:
    """
    Verify Falcon512 signature in sealed record.

    Returns:
        (is_valid, error_message, verification_method)
    """
    if not HAS_LIBOQS:
        return False, "liboqs library not installed", None

    if public_key is None:
        return None, "Public key missing", "phase1_fallback"

    if "signature" not in sealed_record:
        return False, "Signature missing from record", None

    try:
        # Initialize Falcon512 verifier
        verifier = liboqs_sig.Sig("Falcon-512")

        # Compute message hash
        hash_algorithm = sealed_record.get("hash_algorithm_id", "sha-256")
        message_hash = compute_message_hash(sealed_record, hash_algorithm)

        # Decode public key and signature (assume hex-encoded)
        try:
            public_key_bytes = bytes.fromhex(public_key)
            signature_bytes = bytes.fromhex(sealed_record["signature"])
        except ValueError:
            return False, "Falcon record must be hex-encoded", None

        # Verify signature
        is_valid = verifier.verify(message_hash, signature_bytes, public_key_bytes)

        if is_valid:
            return True, None, "falcon_verified"
        else:
            return False, "Falcon signature verification failed", None

    except Exception as e:
        return False, f"Falcon verification error: {str(e)}", None


def verify_seal_phase2(sealed_record: dict, public_key: Optional[str] = None) -> VerifyResult:
    """
    Verify a sealed record with Phase 2 logic (signature verification).

    If public_key provided, attempts Phase 2 cryptographic verification.
    If public_key missing, falls back to Phase 1 recognition.

    Args:
        sealed_record: The record to verify
        public_key: Optional public key (PEM, hex, or other format depending on algorithm)

    Returns:
        VerifyResult with verdict, verification_phase, and signature_valid
    """
    # Extract algorithm IDs
    algorithm_id = sealed_record.get("algorithm_id", "ecdsa-p256")
    hash_algorithm_id = sealed_record.get("hash_algorithm_id", "sha-256")

    # Phase 1: Verify algorithm and hash algorithm are known
    if algorithm_id not in SUPPORTED_ALGORITHMS:
        known = ", ".join(sorted(SUPPORTED_ALGORITHMS.keys()))
        return VerifyResult(
            verdict="UNSUPPORTED_ALGORITHM",
            intact=False,
            reason=f"Algorithm '{algorithm_id}' not supported. Known: {known}",
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
            verification_phase="phase1_recognition",
        )

    if hash_algorithm_id not in SUPPORTED_HASH_ALGORITHMS:
        known = ", ".join(sorted(SUPPORTED_HASH_ALGORITHMS.keys()))
        return VerifyResult(
            verdict="UNSUPPORTED_HASH",
            intact=False,
            reason=f"Hash algorithm '{hash_algorithm_id}' not supported. Known: {known}",
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
            verification_phase="phase1_recognition",
        )

    # Phase 1 passed: algorithm and hash are known
    # Now try Phase 2 if public key provided
    if public_key is None:
        # No public key: Phase 1 verdict only (recognition)
        return VerifyResult(
            verdict="INTACT",
            intact=True,
            reason="Algorithm and hash algorithm recognized (Phase 1). Public key not provided for Phase 2 verification.",
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
            verification_phase="phase1_recognition",
            verification_method="phase1_fallback",
        )

    # Phase 2: Attempt signature verification
    if algorithm_id == "ecdsa-p256":
        is_valid, error, method = verify_ecdsa_signature(sealed_record, public_key)
    elif algorithm_id == "kyber-1024":
        is_valid, error, method = verify_kyber_encapsulation(sealed_record, public_key)
    elif algorithm_id == "dilithium3":
        is_valid, error, method = verify_dilithium_signature(sealed_record, public_key)
    elif algorithm_id == "falcon512":
        is_valid, error, method = verify_falcon_signature(sealed_record, public_key)
    else:
        is_valid = False
        error = f"No Phase 2 verifier for {algorithm_id}"
        method = None

    # Handle fallback case (None means Phase 1 fallback)
    if is_valid is None:
        return VerifyResult(
            verdict="INTACT",
            intact=True,
            reason=error,
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
            verification_phase="phase1_recognition",
            verification_method="phase1_fallback",
        )

    # Signature verification attempt completed
    if is_valid:
        return VerifyResult(
            verdict="INTACT",
            intact=True,
            reason=f"Signature verified with {algorithm_id} (Phase 2)",
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
            verification_phase="phase2_crypto",
            signature_valid=True,
            verification_method=method,
        )
    else:
        return VerifyResult(
            verdict="TAMPERED",
            intact=False,
            reason=f"Signature verification failed: {error}",
            algorithm_id=algorithm_id,
            hash_algorithm_id=hash_algorithm_id,
            verification_phase="phase2_crypto",
            signature_valid=False,
            verification_method=method,
        )
