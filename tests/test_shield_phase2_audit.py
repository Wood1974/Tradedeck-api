"""Phase 2c Audit Logger Tests — Verification Event Tracking

Tests for audit logging of cryptographic verification events.
"""

import pytest
import hashlib
from unittest.mock import MagicMock, patch
from datetime import datetime

import sys
sys.path.insert(0, '/home/user/tradedeck-api')

from shield_phase2_audit import (
    VerificationAuditLogger,
    VerificationEvent,
)
from shield_phase2_verify import VerifyResult


class TestVerificationAuditLogger:
    """VerificationAuditLogger initialization and configuration tests"""

    def test_logger_initialization(self):
        """Test that logger initializes with Supabase client"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        assert logger.supabase == mock_supabase
        assert logger.table_name == "shield_verification_log"

    def test_logger_has_required_methods(self):
        """Test that logger has all required methods"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        assert hasattr(logger, 'log_verification')
        assert hasattr(logger, 'get_photo_verification_history')
        assert hasattr(logger, 'get_verification_summary')
        assert hasattr(logger, 'count_verifications_by_phase')
        assert hasattr(logger, 'count_verdicts')


class TestKeyFingerprinting:
    """Test public key fingerprinting for audit trail"""

    def test_key_fingerprint_computation(self):
        """Test that key fingerprint is computed as SHA-256"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        public_key = "test-key-12345"
        fingerprint = logger.compute_key_fingerprint(public_key)

        expected = hashlib.sha256(public_key.encode('utf-8')).hexdigest()
        assert fingerprint == expected

    def test_key_fingerprint_none_for_missing_key(self):
        """Test that fingerprint is None when key is missing"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        fingerprint = logger.compute_key_fingerprint(None)
        assert fingerprint is None

    def test_key_fingerprint_deterministic(self):
        """Test that same key produces same fingerprint"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        public_key = "test-key"
        fp1 = logger.compute_key_fingerprint(public_key)
        fp2 = logger.compute_key_fingerprint(public_key)

        assert fp1 == fp2


class TestVerificationEventLogging:
    """Test verification event logging to audit chain"""

    def test_log_verification_intact_seal(self):
        """Test logging a successful verification (INTACT seal)"""
        mock_supabase = MagicMock()
        mock_table = MagicMock()
        mock_supabase.table.return_value = mock_table
        mock_insert = MagicMock()
        mock_table.insert.return_value = mock_insert
        mock_execute = MagicMock()
        mock_insert.execute.return_value = mock_execute
        mock_execute.data = [{"id": "event-1", "verdict": "INTACT"}]

        logger = VerificationAuditLogger(mock_supabase)

        verify_result = VerifyResult(
            verdict="INTACT",
            intact=True,
            algorithm_id="ecdsa-p256",
            hash_algorithm_id="sha-256",
            verification_phase="phase2_crypto",
            signature_valid=True,
            verification_method="ecdsa_verified",
        )

        result = logger.log_verification(
            photo_id="photo-123",
            verify_result=verify_result,
            public_key="test-key",
            user_id="user-456",
        )

        # Verify table was accessed
        mock_supabase.table.assert_called_with("shield_verification_log")
        # Verify insert was called
        mock_table.insert.assert_called()

    def test_log_verification_tampered_seal(self):
        """Test logging a failed verification (TAMPERED seal)"""
        mock_supabase = MagicMock()
        mock_table = MagicMock()
        mock_supabase.table.return_value = mock_table
        mock_insert = MagicMock()
        mock_table.insert.return_value = mock_insert
        mock_execute = MagicMock()
        mock_insert.execute.return_value = mock_execute
        mock_execute.data = [{"id": "event-2", "verdict": "TAMPERED"}]

        logger = VerificationAuditLogger(mock_supabase)

        verify_result = VerifyResult(
            verdict="TAMPERED",
            intact=False,
            algorithm_id="ecdsa-p256",
            hash_algorithm_id="sha-256",
            verification_phase="phase2_crypto",
            signature_valid=False,
            reason="Signature verification failed",
        )

        result = logger.log_verification(
            photo_id="photo-123",
            verify_result=verify_result,
            public_key="test-key",
            user_id="user-456",
        )

        mock_table.insert.assert_called()

    def test_log_verification_phase1_recognition(self):
        """Test logging a Phase 1 recognition (no public key)"""
        mock_supabase = MagicMock()
        mock_table = MagicMock()
        mock_supabase.table.return_value = mock_table
        mock_insert = MagicMock()
        mock_table.insert.return_value = mock_insert
        mock_execute = MagicMock()
        mock_insert.execute.return_value = mock_execute
        mock_execute.data = [{"id": "event-3", "verification_phase": "phase1_recognition"}]

        logger = VerificationAuditLogger(mock_supabase)

        verify_result = VerifyResult(
            verdict="INTACT",
            intact=True,
            algorithm_id="ecdsa-p256",
            hash_algorithm_id="sha-256",
            verification_phase="phase1_recognition",
            verification_method="phase1_fallback",
        )

        result = logger.log_verification(
            photo_id="photo-123",
            verify_result=verify_result,
            public_key=None,  # No key for Phase 1
            user_id="user-456",
        )

        mock_table.insert.assert_called()


class TestVerificationHistory:
    """Test retrieving verification history"""

    def test_get_verification_history(self):
        """Test retrieving all verification events for a photo"""
        mock_supabase = MagicMock()
        mock_table = MagicMock()
        mock_supabase.table.return_value = mock_table

        # Mock the query chain
        mock_select = MagicMock()
        mock_table.select.return_value = mock_select
        mock_eq = MagicMock()
        mock_select.eq.return_value = mock_eq
        mock_order = MagicMock()
        mock_eq.order.return_value = mock_order
        mock_execute = MagicMock()
        mock_order.execute.return_value = mock_execute
        mock_execute.data = [
            {"id": "1", "verdict": "INTACT", "verified_at": "2027-01-20T00:00:00Z"},
            {"id": "2", "verdict": "TAMPERED", "verified_at": "2027-01-19T00:00:00Z"},
        ]

        logger = VerificationAuditLogger(mock_supabase)
        history = logger.get_photo_verification_history("photo-123")

        assert len(history) == 2
        assert history[0]["verdict"] == "INTACT"
        assert history[1]["verdict"] == "TAMPERED"


class TestVerificationSummary:
    """Test verification summary generation"""

    def test_get_verification_summary_intact(self):
        """Test summary for an INTACT seal"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        # Mock the history
        with patch.object(logger, 'get_photo_verification_history') as mock_history:
            mock_history.return_value = [
                {
                    "photo_id": "photo-123",
                    "verdict": "INTACT",
                    "verification_phase": "phase2_crypto",
                    "signature_valid": True,
                    "verified_at": "2027-01-20T00:00:00Z",
                    "public_key_fingerprint": "abc123",
                }
            ]

            summary = logger.get_verification_summary("photo-123")

            assert summary["verdict"] == "INTACT"
            assert summary["verification_phase"] == "phase2_crypto"
            assert summary["signature_valid"] is True
            assert summary["total_verifications"] == 1

    def test_get_verification_summary_no_history(self):
        """Test summary when no verification events exist"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        with patch.object(logger, 'get_photo_verification_history') as mock_history:
            mock_history.return_value = []

            summary = logger.get_verification_summary("photo-456")

            assert summary["verdict"] is None
            assert summary["total_verifications"] == 0


class TestVerdictCounting:
    """Test verdict counting and analysis"""

    def test_count_verifications_by_phase(self):
        """Test counting verifications by phase"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        with patch.object(logger, 'get_photo_verification_history') as mock_history:
            mock_history.return_value = [
                {"verification_phase": "phase2_crypto", "verdict": "INTACT"},
                {"verification_phase": "phase1_recognition", "verdict": "INTACT"},
                {"verification_phase": "phase2_crypto", "verdict": "TAMPERED"},
            ]

            counts = logger.count_verifications_by_phase("photo-123")

            assert counts["phase2_crypto"] == 2
            assert counts["phase1_recognition"] == 1
            assert counts["total"] == 3

    def test_count_verdicts(self):
        """Test counting verdicts by type"""
        mock_supabase = MagicMock()
        logger = VerificationAuditLogger(mock_supabase)

        with patch.object(logger, 'get_photo_verification_history') as mock_history:
            mock_history.return_value = [
                {"verdict": "INTACT"},
                {"verdict": "INTACT"},
                {"verdict": "TAMPERED"},
            ]

            verdicts = logger.count_verdicts("photo-123")

            assert verdicts["INTACT"] == 2
            assert verdicts["TAMPERED"] == 1


class TestVerificationEvent:
    """Test VerificationEvent dataclass"""

    def test_verification_event_creation(self):
        """Test creating a verification event"""
        event = VerificationEvent(
            photo_id="photo-123",
            algorithm_id="ecdsa-p256",
            hash_algorithm_id="sha-256",
            verification_phase="phase2_crypto",
            verdict="INTACT",
            signature_valid=True,
            public_key_fingerprint="abc123",
        )

        assert event.photo_id == "photo-123"
        assert event.verdict == "INTACT"
        assert event.signature_valid is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
