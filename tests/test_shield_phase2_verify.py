"""Phase 2 Verifier Tests — ECDSA and Post-Quantum Algorithm Support

Tests for Phase 2a: ECDSA signature verification and framework validation
"""

import pytest
import hashlib
import json
from unittest.mock import patch, MagicMock

# Import Phase 2 verifier
import sys
sys.path.insert(0, '/home/user/tradedeck-api')

from shield_phase2_verify import (
    verify_seal_phase2,
    verify_ecdsa_signature,
    compute_message_hash,
    VerifyResult,
)


class TestECDSASignatureVerification:
    """ECDSA-P256 signature verification tests"""

    def test_valid_ecdsa_signature(self):
        """Test that valid ECDSA signature verifies as INTACT"""
        # For this test, we mock the ECDSA verification since we don't have actual keys
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "signature": "abcd1234",  # Placeholder
            "photo_id": "test-photo",
            "timestamp": "2027-01-01T00:00:00Z",
        }

        with patch('shield_phase2_verify.HAS_ECDSA', True):
            with patch('shield_phase2_verify.verify_ecdsa_signature') as mock_verify:
                mock_verify.return_value = (True, None, "ecdsa_verified")

                result = verify_seal_phase2(sealed_record, public_key="fake-pubkey")

                assert result.verdict == "INTACT"
                assert result.intact is True
                assert result.verification_phase == "phase2_crypto"
                assert result.signature_valid is True

    def test_tampered_ecdsa_signature(self):
        """Test that invalid ECDSA signature is detected as TAMPERED"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "signature": "abcd1234",
            "photo_id": "test-photo",
        }

        with patch('shield_phase2_verify.HAS_ECDSA', True):
            with patch('shield_phase2_verify.verify_ecdsa_signature') as mock_verify:
                mock_verify.return_value = (False, "Signature verification failed", None)

                result = verify_seal_phase2(sealed_record, public_key="fake-pubkey")

                assert result.verdict == "TAMPERED"
                assert result.intact is False
                assert result.verification_phase == "phase2_crypto"
                assert result.signature_valid is False

    def test_missing_public_key_fallback_to_phase1(self):
        """Test that missing public key falls back to Phase 1 recognition"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "photo_id": "test-photo",
        }

        result = verify_seal_phase2(sealed_record, public_key=None)

        assert result.verdict == "INTACT"
        assert result.intact is True
        assert result.verification_phase == "phase1_recognition"
        assert result.verification_method == "phase1_fallback"

    def test_unsupported_algorithm(self):
        """Test that unsupported algorithm is rejected"""
        sealed_record = {
            "algorithm_id": "unknown-algo",
            "hash_algorithm_id": "sha-256",
            "photo_id": "test-photo",
        }

        result = verify_seal_phase2(sealed_record, public_key="fake-pubkey")

        assert result.verdict == "UNSUPPORTED_ALGORITHM"
        assert result.intact is False

    def test_unsupported_hash_algorithm(self):
        """Test that unsupported hash algorithm is rejected"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "unknown-hash",
            "photo_id": "test-photo",
        }

        result = verify_seal_phase2(sealed_record, public_key="fake-pubkey")

        assert result.verdict == "UNSUPPORTED_HASH"
        assert result.intact is False

    def test_missing_signature_field(self):
        """Test that missing signature field is detected"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "photo_id": "test-photo",
            # No "signature" field
        }

        with patch('shield_phase2_verify.HAS_ECDSA', True):
            with patch('shield_phase2_verify.verify_ecdsa_signature') as mock_verify:
                mock_verify.return_value = (False, "Signature missing from record", None)

                result = verify_seal_phase2(sealed_record, public_key="fake-pubkey")

                assert result.verdict == "TAMPERED"
                assert result.intact is False


class TestAlgorithmIDRecognition:
    """Test that Phase 2 recognizes all Phase 1 and Phase 2 algorithm IDs"""

    @pytest.mark.parametrize("algorithm_id", [
        "ecdsa-p256",
        "kyber-1024",
        "dilithium3",
        "falcon512",
    ])
    def test_phase1_and_phase2_algorithms_recognized(self, algorithm_id):
        """Test that all Phase 1 and Phase 2 algorithms are recognized"""
        sealed_record = {
            "algorithm_id": algorithm_id,
            "hash_algorithm_id": "sha-256",
            "photo_id": "test-photo",
        }

        result = verify_seal_phase2(sealed_record, public_key=None)

        # Should be recognized (Phase 1) even without public key
        assert result.verdict == "INTACT"
        assert result.intact is True
        assert result.verification_phase == "phase1_recognition"


class TestHashAlgorithmRecognition:
    """Test that Phase 2 recognizes hash algorithms"""

    @pytest.mark.parametrize("hash_algo", [
        "sha-256",
        "sha3-256",
    ])
    def test_phase1_and_phase2_hash_algorithms_recognized(self, hash_algo):
        """Test that SHA-256 and SHA3-256 are recognized"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": hash_algo,
            "photo_id": "test-photo",
        }

        result = verify_seal_phase2(sealed_record, public_key=None)

        # Should be recognized
        assert result.verdict == "INTACT"
        assert result.intact is True


class TestCanonicalHashComputation:
    """Test canonical message hash computation"""

    def test_canonical_hash_deterministic(self):
        """Test that canonical hash is deterministic"""
        sealed_record = {
            "photo_id": "test",
            "timestamp": "2027-01-01T00:00:00Z",
            "algorithm_id": "ecdsa-p256",
        }

        hash1 = compute_message_hash(sealed_record, "sha-256")
        hash2 = compute_message_hash(sealed_record, "sha-256")

        assert hash1 == hash2

    def test_canonical_hash_ignores_field_order(self):
        """Test that hash is same regardless of field order"""
        record1 = {
            "a": 1,
            "b": 2,
            "c": 3,
        }

        record2 = {
            "c": 3,
            "a": 1,
            "b": 2,
        }

        hash1 = compute_message_hash(record1, "sha-256")
        hash2 = compute_message_hash(record2, "sha-256")

        assert hash1 == hash2

    def test_canonical_hash_excludes_signature(self):
        """Test that signature field is excluded from hash"""
        record_unsigned = {
            "photo_id": "test",
            "algorithm_id": "ecdsa-p256",
        }

        record_signed = {
            "photo_id": "test",
            "algorithm_id": "ecdsa-p256",
            "signature": "abcd1234",
        }

        hash1 = compute_message_hash(record_unsigned, "sha-256")
        hash2 = compute_message_hash(record_signed, "sha-256")

        # Hash should be the same (signature excluded)
        assert hash1 == hash2


class TestVerificationPhaseTracking:
    """Test that verification phase is correctly tracked"""

    def test_phase1_recognition_recorded(self):
        """Test that Phase 1 recognition is recorded in result"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
        }

        result = verify_seal_phase2(sealed_record, public_key=None)

        assert result.verification_phase == "phase1_recognition"

    def test_phase2_crypto_recorded_on_success(self):
        """Test that Phase 2 crypto verification is recorded on success"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "signature": "abcd1234",
        }

        with patch('shield_phase2_verify.HAS_ECDSA', True):
            with patch('shield_phase2_verify.verify_ecdsa_signature') as mock_verify:
                mock_verify.return_value = (True, None, "ecdsa_verified")

                result = verify_seal_phase2(sealed_record, public_key="fake-pubkey")

                assert result.verification_phase == "phase2_crypto"
                assert result.verification_method == "ecdsa_verified"


class TestBackwardCompatibility:
    """Test backward compatibility with Phase 1 records"""

    def test_phase1_record_without_algorithm_id(self):
        """Test that records without algorithm_id default to ecdsa-p256"""
        sealed_record = {
            "photo_id": "test-photo",
            "hash_algorithm_id": "sha-256",
        }

        result = verify_seal_phase2(sealed_record, public_key=None)

        # Should use default algorithm_id
        assert result.verdict == "INTACT"
        assert result.intact is True

    def test_phase1_record_without_hash_algorithm_id(self):
        """Test that records without hash_algorithm_id default to sha-256"""
        sealed_record = {
            "algorithm_id": "ecdsa-p256",
            "photo_id": "test-photo",
        }

        result = verify_seal_phase2(sealed_record, public_key=None)

        # Should use default hash_algorithm_id
        assert result.verdict == "INTACT"
        assert result.intact is True


class TestVerifyResultDataclass:
    """Test VerifyResult dataclass"""

    def test_verify_result_intact(self):
        """Test VerifyResult for intact seal"""
        result = VerifyResult(
            verdict="INTACT",
            intact=True,
            algorithm_id="ecdsa-p256",
            verification_phase="phase2_crypto",
            signature_valid=True,
            verification_method="ecdsa_verified",
        )

        assert result.intact is True
        assert result.verdict == "INTACT"
        assert result.verification_phase == "phase2_crypto"

    def test_verify_result_tampered(self):
        """Test VerifyResult for tampered seal"""
        result = VerifyResult(
            verdict="TAMPERED",
            intact=False,
            reason="Signature verification failed",
            algorithm_id="ecdsa-p256",
            verification_phase="phase2_crypto",
            signature_valid=False,
        )

        assert result.intact is False
        assert result.verdict == "TAMPERED"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
