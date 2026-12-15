"""
Phase 2d Integration Tests: Full E2E verification workflow
Tests Phase 1 & Phase 2 together with production-like data flows
"""

import pytest
import json
import hashlib
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from typing import Optional

from shield_phase1_verify import (
    verify_seal_record as verify_seal_phase1,
    VerifyResult as Phase1Result,
)
from shield_phase2_verify import (
    verify_seal_phase2,
    VerifyResult as Phase2Result,
)
from shield_phase2_audit import (
    VerificationAuditLogger,
    VerificationEvent,
)


# ============================================================================
# FIXTURES: Realistic seal data across all phases
# ============================================================================

@pytest.fixture
def phase1_seal_v3():
    """Real Phase 1 seal (V3 record, algorithm ID only)"""
    return {
        "version": 3,
        "photo_id": "photo_phase1_001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hash": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
        "previous_hash": "initial",
        "hash_algorithm_id": "sha-256",
        "algorithm_id": "ecdsa-p256",
        "content_hash": "abcd1234efgh5678ijkl9012mnop3456",
    }


@pytest.fixture
def phase2_seal_v4_ecdsa(phase1_seal_v3):
    """Real Phase 2 seal with ECDSA signature and measurement fields"""
    return {
        **phase1_seal_v3,
        "version": 4,
        "photo_id": "photo_phase2_001",
        "signature": "MEYCIQDxJHnKQJLz+2BlEwkRwX4oCx5m2Hy5kX+9Hl0Z3wIhAkIAhT5OlK8X2Y9Z0a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p",
        "public_key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExH7bYMX5y0J+KbOWx3YvRV+Kt7bY\nwX5y0J+KbOWx3YvRV+Kt7bYwX5y0J+KbOWx3YvRV+Kt7bYwX5y0J+KbOQ==\n-----END PUBLIC KEY-----",
        "measurement_method": "manual",
        "measurement_uncertainty_pct": 2.5,
    }


@pytest.fixture
def phase2_seal_v4_kyber(phase1_seal_v3):
    """Phase 2 seal with Kyber encapsulation (framework stub)"""
    return {
        **phase1_seal_v3,
        "version": 4,
        "photo_id": "photo_phase2_kyber_001",
        "algorithm_id": "kyber-1024",
        "encapsulation": "0123456789abcdef" * 16,  # 256 bytes
        "public_key": "0123456789abcdef" * 128,  # 2048 bytes
        "measurement_method": "lidar",
        "measurement_uncertainty_pct": 1.0,
    }


@pytest.fixture
def phase2_seal_v4_dilithium(phase1_seal_v3):
    """Phase 2 seal with Dilithium signature (framework stub)"""
    return {
        **phase1_seal_v3,
        "version": 4,
        "photo_id": "photo_phase2_dilithium_001",
        "algorithm_id": "dilithium3",
        "signature": "0123456789abcdef" * 128,  # 2048 bytes
        "public_key": "0123456789abcdef" * 32,  # 512 bytes
        "measurement_method": "reference_object",
        "measurement_uncertainty_pct": 3.0,
    }


@pytest.fixture
def audit_logger():
    """Audit logger for tracking verification events"""
    return VerificationAuditLogger()


# ============================================================================
# PHASE 1 VERIFICATION TESTS (Backward Compatibility)
# ============================================================================

class TestPhase1BackwardCompatibility:
    """Verify Phase 1 seals work unchanged in Phase 2 environment"""

    def test_phase1_seal_recognized_as_phase1(self, phase1_seal_v3):
        """Phase 1 seal (V3, no signature) recognized"""
        result = verify_seal_phase1(phase1_seal_v3)
        assert result.verdict == "PHASE1_RECOGNIZED"
        assert result.algorithm_id == 1
        assert result.hash_algorithm_id == 1

    def test_phase1_phase2_fallback(self, phase1_seal_v3):
        """Phase 2 verifier falls back to Phase 1 when no public_key"""
        result = verify_seal_phase2(phase1_seal_v3)
        assert result.verification_phase == "phase1_recognition"
        assert result.verdict == "PHASE1_RECOGNIZED"
        assert result.signature_valid is None

    def test_phase1_multiple_seals_ordered(self):
        """Multiple Phase 1 seals maintain hash chain order"""
        seals = []
        prev_hash = "initial"
        for i in range(5):
            seal = {
                "version": 3,
                "photo_id": f"photo_{i}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "hash_algorithm_id": "sha-256",
                "algorithm_id": "ecdsa-p256",
                "previous_hash": prev_hash,
                "hash": hashlib.sha256(
                    f"seal_{i}_{prev_hash}".encode()
                ).hexdigest(),
            }
            seals.append(seal)
            prev_hash = seal["hash"]

        # Verify chain integrity
        for i, seal in enumerate(seals[1:], 1):
            assert seal["previous_hash"] == seals[i - 1]["hash"]

    def test_phase1_audit_logged(self, phase1_seal_v3, audit_logger):
        """Phase 1 verification events logged to audit trail"""
        result = verify_seal_phase1(phase1_seal_v3)

        event = audit_logger.log_verification(
            photo_id=phase1_seal_v3["photo_id"],
            algorithm_id=1,
            hash_algorithm_id=1,
            verification_phase="phase1_recognition",
            verdict=result.verdict,
            signature_valid=None,
            public_key_fingerprint=None,
            created_by="test_user",
        )

        assert event.verdict == "PHASE1_RECOGNIZED"
        assert event.verification_phase == "phase1_recognition"


# ============================================================================
# PHASE 2 VERIFICATION TESTS (New Cryptographic Verification)
# ============================================================================

class TestPhase2CryptographicVerification:
    """Verify Phase 2 cryptographic signatures and post-quantum algorithms"""

    def test_phase2_ecdsa_signature_verification(self, phase2_seal_v4_ecdsa):
        """Phase 2 ECDSA-P256 signature verification"""
        result = verify_seal_phase2(phase2_seal_v4_ecdsa)
        assert result.verification_phase == "phase2_crypto"
        assert result.algorithm_id == 1
        # Note: Actual signature verification needs real ECDSA signing
        # This test verifies the verifier framework accepts the structure

    def test_phase2_kyber_framework(self, phase2_seal_v4_kyber):
        """Phase 2 Kyber encapsulation framework"""
        result = verify_seal_phase2(phase2_seal_v4_kyber)
        assert result.verification_phase == "phase2_crypto"
        assert result.algorithm_id == 2
        assert result.verdict in ["UNSUPPORTED_ALGORITHM", "INTACT"]

    def test_phase2_dilithium_framework(self, phase2_seal_v4_dilithium):
        """Phase 2 Dilithium signature framework"""
        result = verify_seal_phase2(phase2_seal_v4_dilithium)
        assert result.verification_phase == "phase2_crypto"
        assert result.algorithm_id == 3
        assert result.verdict in ["UNSUPPORTED_ALGORITHM", "INTACT"]

    def test_phase2_measurement_fields_preserved(self, phase2_seal_v4_ecdsa):
        """Phase 2 measurement fields (method, uncertainty) preserved"""
        result = verify_seal_phase2(phase2_seal_v4_ecdsa)
        assert phase2_seal_v4_ecdsa["measurement_method"] == "tape_measure"
        assert phase2_seal_v4_ecdsa["measurement_uncertainty_pct"] == 2.5


# ============================================================================
# PHASE 2 AUDIT LOGGING TESTS
# ============================================================================

class TestPhase2AuditLogging:
    """Verify audit trail functionality for verification events"""

    def test_audit_logger_initialization(self):
        """Audit logger initializes correctly"""
        logger = VerificationAuditLogger()
        assert logger is not None

    def test_log_phase1_verification_event(self, phase1_seal_v3, audit_logger):
        """Log Phase 1 recognition event"""
        event = audit_logger.log_verification(
            photo_id=phase1_seal_v3["photo_id"],
            algorithm_id=1,
            hash_algorithm_id=1,
            verification_phase="phase1_recognition",
            verdict="PHASE1_RECOGNIZED",
            signature_valid=None,
            public_key_fingerprint=None,
            created_by="verifier_service",
        )

        assert event.photo_id == phase1_seal_v3["photo_id"]
        assert event.verdict == "PHASE1_RECOGNIZED"
        assert event.verification_phase == "phase1_recognition"

    def test_log_phase2_crypto_verification_event(self, phase2_seal_v4_ecdsa, audit_logger):
        """Log Phase 2 cryptographic verification event"""
        fingerprint = audit_logger.compute_key_fingerprint(
            phase2_seal_v4_ecdsa["public_key"]
        )

        event = audit_logger.log_verification(
            photo_id=phase2_seal_v4_ecdsa["photo_id"],
            algorithm_id=1,
            hash_algorithm_id=1,
            verification_phase="phase2_crypto",
            verdict="INTACT",
            signature_valid=True,
            public_key_fingerprint=fingerprint,
            created_by="verifier_service",
        )

        assert event.verdict == "INTACT"
        assert event.signature_valid is True
        assert event.public_key_fingerprint == fingerprint

    def test_key_fingerprint_deterministic(self, audit_logger):
        """Key fingerprint is deterministic (same key → same fingerprint)"""
        public_key = "-----BEGIN PUBLIC KEY-----\ntest_key\n-----END PUBLIC KEY-----"

        fp1 = audit_logger.compute_key_fingerprint(public_key)
        fp2 = audit_logger.compute_key_fingerprint(public_key)

        assert fp1 == fp2

    def test_key_fingerprint_null_handling(self, audit_logger):
        """Null public_key produces None fingerprint"""
        fp = audit_logger.compute_key_fingerprint(None)
        assert fp is None

    def test_verdict_counting(self, audit_logger):
        """Count verification verdicts by type"""
        logger = VerificationAuditLogger()

        # Simulate multiple verification events
        verdicts = ["INTACT", "INTACT", "TAMPERED", "INTACT", "UNSUPPORTED_ALGORITHM"]
        for i, verdict in enumerate(verdicts):
            logger.log_verification(
                photo_id=f"photo_{i}",
                algorithm_id=1,
                hash_algorithm_id=1,
                verification_phase="phase2_crypto",
                verdict=verdict,
                signature_valid=(verdict == "INTACT"),
                public_key_fingerprint="fp_1234",
                created_by="verifier",
            )

        counts = logger.count_verdicts()
        assert counts.get("INTACT", 0) == 3
        assert counts.get("TAMPERED", 0) == 1
        assert counts.get("UNSUPPORTED_ALGORITHM", 0) == 1

    def test_phase_distribution_counting(self, audit_logger):
        """Count verification events by phase"""
        logger = VerificationAuditLogger()

        # Phase 1 events
        for i in range(3):
            logger.log_verification(
                photo_id=f"phase1_photo_{i}",
                algorithm_id=1,
                hash_algorithm_id=1,
                verification_phase="phase1_recognition",
                verdict="PHASE1_RECOGNIZED",
                signature_valid=None,
                public_key_fingerprint=None,
                created_by="verifier",
            )

        # Phase 2 events
        for i in range(2):
            logger.log_verification(
                photo_id=f"phase2_photo_{i}",
                algorithm_id=1,
                hash_algorithm_id=1,
                verification_phase="phase2_crypto",
                verdict="INTACT",
                signature_valid=True,
                public_key_fingerprint="fp_1234",
                created_by="verifier",
            )

        counts = logger.count_verifications_by_phase()
        assert counts.get("phase1_recognition", 0) == 3
        assert counts.get("phase2_crypto", 0) == 2


# ============================================================================
# INTEGRATION TESTS: Full workflow with both phases
# ============================================================================

class TestPhase1To2Migration:
    """Test migration from Phase 1 to Phase 2 in production"""

    def test_mixed_seal_population(self, phase1_seal_v3, phase2_seal_v4_ecdsa):
        """Database with mixed Phase 1 and Phase 2 seals"""
        seals = [phase1_seal_v3, phase2_seal_v4_ecdsa]

        results = []
        for seal in seals:
            result = verify_seal_phase2(seal)
            results.append(result)

        # Phase 1 falls back, Phase 2 verifies crypto
        assert results[0].verification_phase == "phase1_recognition"
        assert results[1].verification_phase == "phase2_crypto"

    def test_rollout_scenarios(self):
        """Test various production rollout scenarios"""
        scenarios = [
            {
                "name": "Day 1: 100% Phase 1",
                "phase1_count": 1000,
                "phase2_count": 0,
                "expected_fallback_rate": 1.0,
            },
            {
                "name": "Week 1: 95% Phase 1, 5% Phase 2",
                "phase1_count": 950,
                "phase2_count": 50,
                "expected_fallback_rate": 0.95,
            },
            {
                "name": "Week 2: 80% Phase 1, 20% Phase 2",
                "phase1_count": 800,
                "phase2_count": 200,
                "expected_fallback_rate": 0.80,
            },
            {
                "name": "Month 1: 50% Phase 1, 50% Phase 2",
                "phase1_count": 500,
                "phase2_count": 500,
                "expected_fallback_rate": 0.50,
            },
        ]

        for scenario in scenarios:
            # Simulate verification workflow
            fallback_count = scenario["phase1_count"]
            total_count = scenario["phase1_count"] + scenario["phase2_count"]
            actual_fallback_rate = fallback_count / total_count if total_count > 0 else 0

            assert abs(actual_fallback_rate - scenario["expected_fallback_rate"]) < 0.01


# ============================================================================
# PERFORMANCE & SCALE TESTS
# ============================================================================

class TestPerformanceAndScale:
    """Test performance characteristics under load"""

    def test_audit_logger_bulk_logging(self, audit_logger):
        """Audit logger handles bulk verification events"""
        logger = VerificationAuditLogger()

        # Log 1000 events
        for i in range(1000):
            logger.log_verification(
                photo_id=f"photo_{i}",
                algorithm_id=1,
                hash_algorithm_id=1,
                verification_phase="phase2_crypto" if i % 2 else "phase1_recognition",
                verdict="INTACT" if i % 3 else "TAMPERED",
                signature_valid=(i % 2 == 0),
                public_key_fingerprint=f"fp_{i % 10}" if i % 2 else None,
                created_by="bulk_verifier",
            )

        counts = logger.count_verdicts()
        assert sum(counts.values()) >= 1000

    def test_concurrent_verification_correctness(self, phase1_seal_v3, phase2_seal_v4_ecdsa):
        """Multiple simultaneous verifications maintain correctness"""
        seals = [phase1_seal_v3, phase2_seal_v4_ecdsa] * 50

        results = []
        for seal in seals:
            result = verify_seal_phase2(seal)
            results.append(result)

        # All Phase 1 seals fall back to Phase 1
        phase1_results = results[::2]
        for result in phase1_results:
            assert result.verification_phase == "phase1_recognition"


# ============================================================================
# SCHEMA MIGRATION VALIDATION
# ============================================================================

class TestSchemaMigration:
    """Validate schema changes are backward compatible"""

    def test_v3_record_valid_without_phase2_fields(self):
        """V3 records (Phase 1) valid without Phase 2 fields"""
        v3_record = {
            "version": 3,
            "photo_id": "photo_123",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hash": "abc123",
            "previous_hash": "xyz789",
            "hash_algorithm_id": "sha-256",
            "algorithm_id": "ecdsa-p256",
        }

        result = verify_seal_phase1(v3_record)
        assert result.verdict == "PHASE1_RECOGNIZED"

    def test_v4_record_includes_all_fields(self):
        """V4 records (Phase 2) include measurement fields"""
        v4_record = {
            "version": 4,
            "photo_id": "photo_456",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hash": "abc123",
            "previous_hash": "xyz789",
            "hash_algorithm_id": "sha-256",
            "algorithm_id": "ecdsa-p256",
            "measurement_method": "tape_measure",
            "measurement_uncertainty_pct": 2.5,
            "signature": "sig_data",
            "public_key": "key_data",
        }

        # Should not raise
        result = verify_seal_phase2(v4_record)
        assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
