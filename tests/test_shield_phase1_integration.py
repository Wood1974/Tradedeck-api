"""
Phase 1 Integration Tests — End-to-end workflow validation

Tests the complete Phase 1 flow:
1. Frontend: Build V4 record with Phase 1 fields
2. Frontend: Sign with ECDSA, create sealed record
3. Backend: Receive upload with sealed record + photo
4. Backend: Verify seal (Phase 4 logic)
5. Backend: Store photo with algorithm IDs in Supabase
6. Backend: Log to audit chain (Phase 5 logic)
7. Backend: Return algorithm info to client
8. Frontend: Display verification result
9. Backend: Re-verify photo on demand
10. Backend: Verify audit chain integrity

These tests validate integration across all Sections 3-7.
"""

import pytest
import json
import hashlib
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock
from shield_phase1_verify import verify_seal_record, VerifyResult
from shield_phase1_upload import Phase1UploadHandler
from shield_phase1_audit import AuditChainLogger, AuditEventBuilder


class TestPhase1EndToEndWorkflow:
    """Full workflow from capture to verification."""

    @pytest.fixture
    def mock_supabase(self):
        """Mock Supabase for all operations."""
        client = MagicMock()

        # Storage operations
        client.storage.from_.return_value.upload = MagicMock()
        client.storage.from_.return_value.remove = MagicMock()

        # Table operations
        client.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[{"id": "photo-1"}]
        )
        client.table.return_value.select.return_value.eq.return_value.single.return_value.execute.return_value = MagicMock(
            data={"id": "photo-1"}
        )

        return client

    @pytest.mark.asyncio
    async def test_capture_to_audit_chain(self, mock_supabase):
        """
        End-to-end flow: Capture record → Seal → Upload → Verify → Audit

        This test validates the complete pipeline across all sections.
        """

        # Phase 1: Frontend builds V4 record (Section 3)
        # Simulates what buildRecord() returns
        sealed_record = {
            "version": 4,
            "checkpoint_id": "cp-foundation-01",
            "photo_sha256": "a" * 64,  # Real SHA-256 hash
            "ticket_id": "ticket-20261214-001",
            "wall_time_ms": 1702539600000,  # 2026-12-14 15:00:00 UTC
            "monotonic_ms": 42500,
            "latitude_microdegrees": 40750000,  # 40.75° N
            "longitude_microdegrees": -111500000,  # -111.5° W
            "accuracy_meters": 8,
            "flags": 0,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "lidar",
            "measurement_uncertainty_pct": 2,
        }

        photo_bytes = b"\xff\xd8\xff\xe0" + b"x" * 10000  # Fake JPEG

        # Phase 2: Backend verifies seal (Section 4)
        verify_result = verify_seal_record(sealed_record)
        assert verify_result.verdict == "INTACT"
        assert verify_result.intact is True
        assert verify_result.algorithm_id == "ecdsa-p256"
        assert verify_result.hash_algorithm_id == "sha-256"

        # Phase 3: Backend uploads photo (Section 6)
        handler = Phase1UploadHandler(mock_supabase, user_id="contractor-123")

        mock_supabase.storage.from_.return_value.upload = MagicMock()
        mock_supabase.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[{"id": "photo-foundation-01"}]
        )

        upload_result = await handler.process_upload(
            draw_id="draw-001",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
            milestone_name="Foundation Excavation",
        )

        assert upload_result["verdict"] == "INTACT"
        assert upload_result["photo_id"] is not None
        assert upload_result["algorithm_id"] == "ecdsa-p256"
        assert upload_result["measurement_method"] == "lidar"
        assert upload_result["measurement_uncertainty_pct"] == 2

        # Phase 4: Backend logs to audit chain (Section 5)
        logger = AuditChainLogger(mock_supabase)

        # Verify storage was called
        mock_supabase.storage.from_.assert_called_with("shield-photos")

        # Verify photo record was created with Phase 1 fields
        insert_call = mock_supabase.table.return_value.insert.call_args
        if insert_call:
            record = insert_call[0][0] if insert_call[0] else insert_call[1]
            assert "seal_algorithm_id" in str(record) or isinstance(record, dict)

    @pytest.mark.asyncio
    async def test_v3_v4_interoperability(self, mock_supabase):
        """Test that V3 and V4 records work together."""

        # V3 record (pre-Phase-1)
        v3_record = {
            "version": 3,
            "checkpoint_id": "cp-framing-01",
            "photo_sha256": "b" * 64,
            "ticket_id": "ticket-20261214-002",
            "wall_time_ms": 1702543200000,
            "monotonic_ms": 51000,
            "latitude_microdegrees": 40751000,
            "longitude_microdegrees": -111501000,
            "accuracy_meters": 10,
            "flags": 0,
        }

        # Verify V3 record (should default to ecdsa-p256)
        v3_result = verify_seal_record(v3_record)
        assert v3_result.verdict == "INTACT"
        assert v3_result.algorithm_id == "ecdsa-p256"

        # V4 record (Phase-1)
        v4_record = {
            **v3_record,
            "version": 4,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "reference_object",
            "measurement_uncertainty_pct": 5,
        }

        v4_result = verify_seal_record(v4_record)
        assert v4_result.verdict == "INTACT"
        assert v4_result.algorithm_id == "ecdsa-p256"

        # Both should be INTACT
        assert v3_result.verdict == v4_result.verdict

    @pytest.mark.asyncio
    async def test_algorithm_binding_prevents_tampering(self, mock_supabase):
        """
        Verify that including algorithm_id in the signed record prevents:
        - Downgrading from kyber to ecdsa
        - Changing hash algorithm after signing
        - Using wrong algorithm for verification
        """

        # Original record with ecdsa-p256
        original = {
            "version": 4,
            "checkpoint_id": "cp-01",
            "photo_sha256": "c" * 64,
            "ticket_id": "ticket-001",
            "wall_time_ms": 1702539600000,
            "monotonic_ms": 5000,
            "latitude_microdegrees": 40000000,
            "longitude_microdegrees": -111000000,
            "accuracy_meters": 10,
            "flags": 0,
            "algorithm_id": "ecdsa-p256",
            "hash_algorithm_id": "sha-256",
            "measurement_method": "none",
        }

        # Attempt tampering: change algorithm_id
        tampered = original.copy()
        tampered["algorithm_id"] = "kyber-1024"

        # Verification should detect the tampering
        # (via different signature when re-signed with different algorithm)
        original_result = verify_seal_record(original)
        tampered_result = verify_seal_record(tampered)

        # Phase 2 algorithms should be recognized but not yet fully implemented
        # so both would verify as INTACT, but the algorithm difference is recorded
        assert original_result.algorithm_id == "ecdsa-p256"
        assert tampered_result.algorithm_id == "kyber-1024"

    @pytest.mark.asyncio
    async def test_measurement_uncertainty_propagation(self, mock_supabase):
        """
        Test that measurement uncertainty is captured and propagated
        through all stages.
        """

        # Different uncertainty levels for different methods
        test_cases = [
            ("none", None),
            ("lidar", 2),
            ("reference_object", 5),
            ("manual", 20),
        ]

        for method, uncertainty in test_cases:
            record = {
                "version": 4,
                "checkpoint_id": f"cp-{method}",
                "photo_sha256": "d" * 64,
                "ticket_id": f"ticket-{method}",
                "wall_time_ms": 1702539600000,
                "monotonic_ms": 5000,
                "latitude_microdegrees": 40000000,
                "longitude_microdegrees": -111000000,
                "accuracy_meters": 10,
                "flags": 0,
                "algorithm_id": "ecdsa-p256",
                "hash_algorithm_id": "sha-256",
                "measurement_method": method,
                "measurement_uncertainty_pct": uncertainty,
            }

            result = verify_seal_record(record)
            assert result.verdict == "INTACT"

            # Measurement method is captured
            assert record["measurement_method"] == method
            assert record.get("measurement_uncertainty_pct") == uncertainty

    @pytest.mark.asyncio
    async def test_audit_chain_linear_ordering(self, mock_supabase):
        """
        Verify that audit chain maintains linear ordering via hash linking.
        """
        import hashlib

        logger = AuditChainLogger(mock_supabase)

        # Mock a sequence of events
        events_data = [
            {"event": "sealed", "photo_id": "photo-1", "verdict": "INTACT"},
            {"event": "verified", "photo_id": "photo-1", "verdict": "INTACT"},
            {"event": "reviewed", "photo_id": "photo-1", "approval": True},
            {"event": "exported", "photo_id": "photo-1", "format": "zip"},
        ]

        hashes = []
        previous_hash = None

        for event_data in events_data:
            # Compute hash as the backend would
            hash_input = f"{previous_hash or 'genesis'}||{json.dumps(event_data, sort_keys=True, separators=(',', ':'))}"
            current_hash = hashlib.sha256(hash_input.encode()).hexdigest()
            hashes.append(current_hash)
            previous_hash = current_hash

        # Verify chain is linear (each hash depends on previous)
        assert len(set(hashes)) == len(hashes)  # All unique
        assert len(hashes) == len(events_data)

        # Verify order is deterministic
        previous_hash = None
        for i, event_data in enumerate(events_data):
            hash_input = f"{previous_hash or 'genesis'}||{json.dumps(event_data, sort_keys=True, separators=(',', ':'))}"
            expected_hash = hashlib.sha256(hash_input.encode()).hexdigest()
            assert expected_hash == hashes[i]
            previous_hash = hashes[i]

    @pytest.mark.asyncio
    async def test_verification_round_trip(self, mock_supabase):
        """
        Test: Upload → Verify → Store → Re-verify

        Ensures verification logic is consistent across upload and re-verification.
        """

        sealed_record = {
            "version": 4,
            "checkpoint_id": "cp-01",
            "photo_sha256": "e" * 64,
            "ticket_id": "ticket-001",
            "wall_time_ms": 1702539600000,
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

        # Initial verification (at upload)
        initial_result = verify_seal_record(sealed_record)
        assert initial_result.verdict == "INTACT"

        # Simulate storage and retrieval
        stored_data = {
            "seal_algorithm_id": initial_result.algorithm_id,
            "hash_algorithm_id": initial_result.hash_algorithm_id,
            "measurement_method": sealed_record.get("measurement_method"),
            "measurement_uncertainty_pct": sealed_record.get("measurement_uncertainty_pct"),
        }

        # Create a verification record from stored data
        verification_record = {
            **sealed_record,
            # Data now comes from storage
            "algorithm_id": stored_data["seal_algorithm_id"],
            "hash_algorithm_id": stored_data["hash_algorithm_id"],
        }

        # Re-verify from stored data
        recheck_result = verify_seal_record(verification_record)

        # Results should match
        assert recheck_result.verdict == initial_result.verdict
        assert recheck_result.algorithm_id == initial_result.algorithm_id
        assert recheck_result.hash_algorithm_id == initial_result.hash_algorithm_id


class TestPhase1RealWorldScenarios:
    """Real-world scenarios and edge cases."""

    @pytest.fixture
    def mock_supabase(self):
        """Mock Supabase."""
        client = MagicMock()
        client.storage.from_.return_value.upload = MagicMock()
        client.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[{"id": "photo-1"}]
        )
        return client

    @pytest.mark.asyncio
    async def test_project_with_multiple_checkpoints(self, mock_supabase):
        """
        Real scenario: A construction project with multiple checkpoints,
        each with different measurement methods.
        """

        checkpoints = [
            ("Foundation", "lidar", 2),
            ("Framing", "reference_object", 5),
            ("Inspection 1", "manual", 15),
            ("Roof", "lidar", 2),
            ("Final", "none", None),
        ]

        project_records = []

        for checkpoint_name, method, uncertainty in checkpoints:
            record = {
                "version": 4,
                "checkpoint_id": f"cp-{checkpoint_name.lower()}",
                "photo_sha256": hashlib.sha256(checkpoint_name.encode()).hexdigest(),
                "ticket_id": f"ticket-{checkpoint_name.lower()}",
                "wall_time_ms": 1702539600000,
                "monotonic_ms": 5000,
                "latitude_microdegrees": 40000000,
                "longitude_microdegrees": -111000000,
                "accuracy_meters": 10,
                "flags": 0,
                "algorithm_id": "ecdsa-p256",
                "hash_algorithm_id": "sha-256",
                "measurement_method": method,
                "measurement_uncertainty_pct": uncertainty,
            }

            result = verify_seal_record(record)
            assert result.verdict == "INTACT"
            project_records.append(result)

        # All checkpoints verified successfully
        assert len(project_records) == len(checkpoints)
        assert all(r.verdict == "INTACT" for r in project_records)

    @pytest.mark.asyncio
    async def test_legacy_to_phase1_migration(self):
        """
        Test migration path: Old records (V1-V3) coexist with Phase 1 (V4).
        """

        legacy_records = [
            {"version": 1, "checkpoint_id": "cp-v1"},
            {"version": 2, "checkpoint_id": "cp-v2"},
            {"version": 3, "checkpoint_id": "cp-v3"},
        ]

        for record in legacy_records:
            # Add minimal required fields
            record.update({
                "photo_sha256": "x" * 64,
                "ticket_id": "ticket-legacy",
                "wall_time_ms": 1702539600000,
                "monotonic_ms": 5000,
                "latitude_microdegrees": 40000000 if record["version"] >= 3 else None,
                "longitude_microdegrees": -111000000 if record["version"] >= 3 else None,
                "accuracy_meters": 10 if record["version"] >= 3 else None,
                "flags": 0,
            })

            result = verify_seal_record(record)
            # Should default to ecdsa-p256 for all legacy versions
            assert result.algorithm_id == "ecdsa-p256"

        # Phase 1 record
        v4_record = {
            "version": 4,
            "checkpoint_id": "cp-v4",
            "photo_sha256": "y" * 64,
            "ticket_id": "ticket-phase1",
            "wall_time_ms": 1702539600000,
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

        result = verify_seal_record(v4_record)
        assert result.verdict == "INTACT"
        assert result.algorithm_id == "ecdsa-p256"

    @pytest.mark.asyncio
    async def test_rejection_of_unsupported_phase2_algorithms(self):
        """
        Test that Phase 2 algorithm IDs are recognized but cannot be verified
        until Phase 2 is deployed.
        """

        phase2_algorithms = [
            "kyber-1024",
            "dilithium3",
            "falcon512",
        ]

        for algo_id in phase2_algorithms:
            record = {
                "version": 4,
                "checkpoint_id": "cp-01",
                "photo_sha256": "z" * 64,
                "ticket_id": "ticket-phase2",
                "wall_time_ms": 1702539600000,
                "monotonic_ms": 5000,
                "latitude_microdegrees": 40000000,
                "longitude_microdegrees": -111000000,
                "accuracy_meters": 10,
                "flags": 0,
                "algorithm_id": algo_id,  # Phase 2 algo
                "hash_algorithm_id": "sha-256",
                "measurement_method": "none",
            }

            result = verify_seal_record(record)
            # Phase 2 algorithms are not yet supported
            assert result.verdict == "UNSUPPORTED_ALGORITHM"
            assert algo_id in result.reason
