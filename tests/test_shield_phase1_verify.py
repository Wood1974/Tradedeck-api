"""Tests for Phase 1 verifier — algorithm checking, audit chain, custody logging."""

import pytest
from shield_phase1_verify import (
    VerifyResult,
    verify_algorithm_id,
    verify_hash_algorithm_id,
    verify_measurement_method,
    verify_measurement_uncertainty,
    verify_seal_record,
    compute_audit_hash,
    create_audit_event,
    SUPPORTED_ALGORITHMS,
    SUPPORTED_HASH_ALGORITHMS,
    SUPPORTED_MEASUREMENT_METHODS,
)


class TestAlgorithmIdVerification:
    """Tests for algorithm_id validation."""

    def test_known_algorithm_valid(self):
        """Known algorithm identifiers should be valid."""
        for algo_id in SUPPORTED_ALGORITHMS.keys():
            valid, error = verify_algorithm_id(algo_id)
            assert valid, f"{algo_id} should be valid but got error: {error}"
            assert error is None

    def test_unknown_algorithm_invalid(self):
        """Unknown algorithm identifiers should be rejected."""
        valid, error = verify_algorithm_id("rsa-2048")
        assert not valid
        assert "not supported" in error.lower()
        assert "rsa-2048" in error

    def test_null_algorithm_defaults_to_valid(self):
        """Null algorithm_id should be valid (defaults to ecdsa-p256)."""
        valid, error = verify_algorithm_id(None)
        assert valid
        assert error is None

    def test_algorithm_case_sensitive(self):
        """Algorithm identifiers should be case-sensitive."""
        valid, error = verify_algorithm_id("ECDSA-P256")  # uppercase
        assert not valid, "Algorithm IDs should be case-sensitive"

    def test_phase1_algorithm_supported(self):
        """Phase 1 algorithms should be marked as such."""
        assert SUPPORTED_ALGORITHMS["ecdsa-p256"]["phase"] == 1

    def test_phase2_algorithms_supported(self):
        """Phase 2 algorithms should exist."""
        for algo_id in ["kyber-1024", "dilithium3", "falcon512"]:
            assert algo_id in SUPPORTED_ALGORITHMS
            assert SUPPORTED_ALGORITHMS[algo_id]["phase"] == 2


class TestHashAlgorithmIdVerification:
    """Tests for hash_algorithm_id validation."""

    def test_known_hash_algorithm_valid(self):
        """Known hash algorithm identifiers should be valid."""
        for algo_id in SUPPORTED_HASH_ALGORITHMS.keys():
            valid, error = verify_hash_algorithm_id(algo_id)
            assert valid, f"{algo_id} should be valid but got error: {error}"
            assert error is None

    def test_unknown_hash_algorithm_invalid(self):
        """Unknown hash algorithm identifiers should be rejected."""
        valid, error = verify_hash_algorithm_id("md5")
        assert not valid
        assert "not supported" in error.lower()

    def test_null_hash_algorithm_defaults_to_valid(self):
        """Null hash_algorithm_id should be valid (defaults to sha-256)."""
        valid, error = verify_hash_algorithm_id(None)
        assert valid
        assert error is None


class TestMeasurementMethodVerification:
    """Tests for measurement_method validation."""

    def test_known_methods_valid(self):
        """Known measurement methods should be valid."""
        for method in SUPPORTED_MEASUREMENT_METHODS.keys():
            valid, error = verify_measurement_method(method)
            assert valid, f"{method} should be valid but got error: {error}"
            assert error is None

    def test_unknown_method_invalid(self):
        """Unknown measurement methods should be rejected."""
        valid, error = verify_measurement_method("photogrammetry")
        assert not valid
        assert "not recognized" in error.lower()

    def test_null_method_defaults_to_valid(self):
        """Null measurement_method should be valid (defaults to 'none')."""
        valid, error = verify_measurement_method(None)
        assert valid
        assert error is None


class TestMeasurementUncertaintyVerification:
    """Tests for measurement_uncertainty_pct validation."""

    def test_valid_uncertainty_ranges(self):
        """Valid uncertainty values in range 0-100."""
        for pct in [0, 1, 2, 5, 10, 50, 100]:
            valid, error = verify_measurement_uncertainty(pct)
            assert valid, f"{pct}% should be valid but got error: {error}"
            assert error is None

    def test_uncertainty_out_of_range_negative(self):
        """Negative uncertainty should be invalid."""
        valid, error = verify_measurement_uncertainty(-1)
        assert not valid
        assert "0-100%" in error

    def test_uncertainty_out_of_range_positive(self):
        """Uncertainty > 100% should be invalid."""
        valid, error = verify_measurement_uncertainty(101)
        assert not valid
        assert "0-100%" in error

    def test_null_uncertainty_valid(self):
        """Null uncertainty should be valid (optional)."""
        valid, error = verify_measurement_uncertainty(None)
        assert valid
        assert error is None

    def test_non_numeric_uncertainty_invalid(self):
        """Non-numeric uncertainty should be invalid."""
        valid, error = verify_measurement_uncertainty("2%")
        assert not valid
        assert "must be a number" in error.lower()


class TestSealRecordVerification:
    """Tests for full seal record verification."""

    def test_valid_v4_record(self):
        """A valid V4 record with all Phase 1 fields should verify as INTACT."""
        record = {
            "version": 4,
            "checkpoint_id": "cp-1",
            "photo_sha256": "a" * 64,
            "ticket_id": "ticket-1",
            "wall_time_ms": 1700000000000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "lidar",
            "measurement_uncertainty_pct": 2,
        }

        result = verify_seal_record(record)
        assert result.verdict == "INTACT"
        assert result.intact is True
        assert result.algorithm_id == "ecdsa-p256"

    def test_v3_record_backward_compatible(self):
        """A V3 record (pre-Phase-1) should still verify as INTACT."""
        record = {
            "version": 3,
            "checkpoint_id": "cp-1",
            "photo_sha256": "b" * 64,
            "ticket_id": "ticket-1",
            "wall_time_ms": 1700000000000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
        }

        result = verify_seal_record(record)
        assert result.verdict == "INTACT"
        assert result.intact is True
        # V3 records should default to ecdsa-p256
        assert result.algorithm_id == "ecdsa-p256"

    def test_unsupported_algorithm_rejected(self):
        """Record with unsupported algorithm_id should be rejected."""
        record = {
            "version": 4,
            "checkpoint_id": "cp-1",
            "photo_sha256": "c" * 64,
            "ticket_id": "ticket-1",
            "wall_time_ms": 1700000000000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
            "algorithm_id": "unknown-algo",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "none",
        }

        result = verify_seal_record(record)
        assert result.verdict == "UNSUPPORTED_ALGORITHM"
        assert result.intact is False
        assert "unknown-algo" in result.reason

    def test_unsupported_hash_algorithm_rejected(self):
        """Record with unsupported hash_algorithm_id should be rejected."""
        record = {
            "version": 4,
            "checkpoint_id": "cp-1",
            "photo_sha256": "d" * 64,
            "ticket_id": "ticket-1",
            "wall_time_ms": 1700000000000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "md5",
            "measurement_method": "none",
        }

        result = verify_seal_record(record)
        assert result.verdict == "UNSUPPORTED_HASH"
        assert result.intact is False

    def test_invalid_measurement_method_rejected(self):
        """Record with invalid measurement_method should be rejected."""
        record = {
            "version": 4,
            "checkpoint_id": "cp-1",
            "photo_sha256": "e" * 64,
            "ticket_id": "ticket-1",
            "wall_time_ms": 1700000000000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "photogrammetry",
        }

        result = verify_seal_record(record)
        assert result.verdict == "INVALID"
        assert result.intact is False

    def test_invalid_measurement_uncertainty_rejected(self):
        """Record with invalid measurement_uncertainty_pct should be rejected."""
        record = {
            "version": 4,
            "checkpoint_id": "cp-1",
            "photo_sha256": "f" * 64,
            "ticket_id": "ticket-1",
            "wall_time_ms": 1700000000000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "lidar",
            "measurement_uncertainty_pct": 150,  # out of range
        }

        result = verify_seal_record(record)
        assert result.verdict == "INVALID"
        assert result.intact is False


class TestAuditChainHashing:
    """Tests for audit chain hash computation."""

    def test_genesis_hash_computation(self):
        """First audit event should use 'genesis' as prefix."""
        event_data = {"event": "sealed", "photo_id": "photo-1"}
        hash_val = compute_audit_hash(None, event_data)

        # Should produce a valid hex hash
        assert len(hash_val) == 64
        assert all(c in "0123456789abcdef" for c in hash_val)

    def test_chain_linking(self):
        """Consecutive audit events should form a chain."""
        event1_data = {"event": "sealed", "photo_id": "photo-1"}
        event1_hash = compute_audit_hash(None, event1_data)

        event2_data = {"event": "verified", "verdict": "INTACT"}
        event2_hash = compute_audit_hash(event1_hash, event2_data)

        # Event 2 hash should depend on Event 1 hash
        event2_hash_different = compute_audit_hash(None, event2_data)
        assert event2_hash != event2_hash_different

    def test_hash_deterministic(self):
        """Same event should produce same hash."""
        event_data = {"event": "sealed", "photo_id": "photo-1"}
        hash1 = compute_audit_hash(None, event_data)
        hash2 = compute_audit_hash(None, event_data)

        assert hash1 == hash2


class TestAuditEventCreation:
    """Tests for audit event creation."""

    def test_create_sealed_event(self):
        """Create a 'sealed' audit event."""
        result = VerifyResult(
            verdict="INTACT",
            intact=True,
            algorithm_id="ecdsa-p256",
            hash_algorithm_id="sha-256",
        )

        event = create_audit_event(
            photo_id="photo-1",
            event_type="sealed",
            verify_result=result,
            actor_id="user-123",
        )

        assert event.photo_id == "photo-1"
        assert event.event_type == "sealed"
        assert event.actor_id == "user-123"
        assert event.actor_role == "system"
        assert event.algorithm_id == "ecdsa-p256"
        assert event.event_data["verdict"] == "INTACT"

    def test_audit_event_chain(self):
        """Create chained audit events."""
        result1 = VerifyResult(verdict="INTACT", intact=True, algorithm_id="ecdsa-p256")
        event1 = create_audit_event(
            photo_id="photo-1",
            event_type="sealed",
            verify_result=result1,
        )

        result2 = VerifyResult(verdict="INTACT", intact=True, algorithm_id="ecdsa-p256")
        event2 = create_audit_event(
            photo_id="photo-1",
            event_type="verified",
            verify_result=result2,
            previous_hash=event1.hash_chain,
        )

        # Events should be linked
        assert event1.hash_chain != event2.hash_chain
        assert len(event2.hash_chain) == 64  # valid hex hash
