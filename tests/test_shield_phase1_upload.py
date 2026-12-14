"""Tests for Phase 1 Upload Handler — seal verification and photo storage."""

import pytest
import uuid
import json
from unittest.mock import AsyncMock, MagicMock, patch
from shield_phase1_upload import Phase1UploadHandler
from shield_phase1_verify import VerifyResult


class TestPhase1UploadHandler:
    """Tests for upload handler integration."""

    @pytest.fixture
    def mock_supabase(self):
        """Mock Supabase client."""
        client = MagicMock()
        # Mock storage
        client.storage.from_.return_value.upload = MagicMock()
        client.storage.from_.return_value.remove = MagicMock()
        # Mock table operations
        client.table.return_value.insert.return_value.execute.return_value = MagicMock(data=[{"id": "photo-1"}])
        return client

    @pytest.fixture
    def handler(self, mock_supabase):
        """Create upload handler."""
        return Phase1UploadHandler(mock_supabase, user_id="user-123")

    @pytest.mark.asyncio
    async def test_process_upload_valid_v4_record(self, handler, mock_supabase):
        """Successfully upload and verify a V4 record with Phase 1 fields."""
        sealed_record = {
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

        photo_bytes = b"fake photo data"

        # Mock storage upload
        mock_supabase.storage.from_.return_value.upload = MagicMock()

        # Mock photo record insertion
        mock_supabase.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[{"id": "photo-1"}]
        )

        result = await handler.process_upload(
            draw_id="draw-1",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
            milestone_name="Foundation",
        )

        assert result["verdict"] == "INTACT"
        assert result["photo_id"] is not None
        assert result["algorithm_id"] == "ecdsa-p256"
        assert result["hash_algorithm_id"] == "sha-256"
        assert result["measurement_method"] == "lidar"
        assert result["measurement_uncertainty_pct"] == 2

    @pytest.mark.asyncio
    async def test_process_upload_v3_backward_compatible(self, handler, mock_supabase):
        """Backward compatible upload of V3 record (pre-Phase-1)."""
        sealed_record = {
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

        photo_bytes = b"fake photo data"

        # Mock storage upload
        mock_supabase.storage.from_.return_value.upload = MagicMock()

        # Mock photo record insertion
        mock_supabase.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[{"id": "photo-1"}]
        )

        result = await handler.process_upload(
            draw_id="draw-1",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
        )

        assert result["verdict"] == "INTACT"
        # V3 records should default to ecdsa-p256
        assert result["algorithm_id"] == "ecdsa-p256"
        assert result["hash_algorithm_id"] == "sha-256"

    @pytest.mark.asyncio
    async def test_process_upload_unsupported_algorithm(self, handler, mock_supabase):
        """Reject upload with unsupported algorithm."""
        sealed_record = {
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
            "algorithm_id": "unknown-algo",  # Unsupported
            "hash_algorithm_id": "sha-256",
            "measurement_method": "none",
        }

        photo_bytes = b"fake photo data"

        result = await handler.process_upload(
            draw_id="draw-1",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
        )

        # Should be rejected before storage
        assert result["verdict"] == "UNSUPPORTED_ALGORITHM"
        assert result["photo_id"] is None
        # Storage should NOT be called
        mock_supabase.storage.from_.assert_not_called()

    @pytest.mark.asyncio
    async def test_process_upload_invalid_measurement_uncertainty(self, handler, mock_supabase):
        """Reject upload with invalid measurement uncertainty."""
        sealed_record = {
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
            "hash_algorithm_id": "sha-256",
            "measurement_method": "lidar",
            "measurement_uncertainty_pct": 150,  # Out of range
        }

        photo_bytes = b"fake photo data"

        result = await handler.process_upload(
            draw_id="draw-1",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
        )

        assert result["verdict"] == "INVALID"
        assert result["photo_id"] is None

    @pytest.mark.asyncio
    async def test_process_upload_storage_failure(self, handler, mock_supabase):
        """Handle storage upload failure gracefully."""
        sealed_record = {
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
            "measurement_method": "none",
        }

        photo_bytes = b"fake photo data"

        # Mock storage failure
        mock_supabase.storage.from_.return_value.upload = MagicMock(
            side_effect=Exception("Storage service down")
        )

        with pytest.raises(ValueError, match="Failed to upload photo"):
            await handler.process_upload(
                draw_id="draw-1",
                sealed_record=sealed_record,
                photo_file_bytes=photo_bytes,
            )

    @pytest.mark.asyncio
    async def test_process_upload_db_failure_cleans_up_storage(self, handler, mock_supabase):
        """Clean up storage if database insertion fails."""
        sealed_record = {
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
            "measurement_method": "none",
        }

        photo_bytes = b"fake photo data"

        # Mock storage success
        mock_supabase.storage.from_.return_value.upload = MagicMock()

        # Mock DB failure
        mock_supabase.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[]  # Empty result = failure
        )

        # Mock storage cleanup
        mock_supabase.storage.from_.return_value.remove = MagicMock()

        with pytest.raises(ValueError, match="Failed to create photo record"):
            await handler.process_upload(
                draw_id="draw-1",
                sealed_record=sealed_record,
                photo_file_bytes=photo_bytes,
            )

        # Verify cleanup was attempted
        mock_supabase.storage.from_.return_value.remove.assert_called_once()

    @pytest.mark.asyncio
    async def test_verify_existing_photo_success(self, handler, mock_supabase):
        """Successfully re-verify an existing photo."""
        # Mock photo record lookup
        mock_supabase.table.return_value.select.return_value.eq.return_value.single.return_value.execute.return_value = MagicMock(
            data={
                "id": "photo-1",
                "seal_algorithm_id": "ecdsa-p256",
                "hash_algorithm_id": "sha-256",
                "measurement_method": "lidar",
                "measurement_uncertainty_pct": 2,
            }
        )

        result = await handler.verify_existing_photo("photo-1")

        assert result["photo_id"] == "photo-1"
        assert result["verdict"] == "INTACT"
        assert result["algorithm_id"] == "ecdsa-p256"
        assert result["intact"] is True

    @pytest.mark.asyncio
    async def test_verify_existing_photo_not_found(self, handler, mock_supabase):
        """Handle photo not found."""
        # Mock empty query result
        mock_supabase.table.return_value.select.return_value.eq.return_value.single.return_value.execute.return_value = MagicMock(
            data=None
        )

        result = await handler.verify_existing_photo("photo-1")

        assert result["photo_id"] == "photo-1"
        assert result["verdict"] == "NOT_FOUND"
        assert result["intact"] is False


class TestPhase1UploadIntegration:
    """Integration tests for full upload workflow."""

    @pytest.fixture
    def mock_supabase(self):
        """Mock Supabase client."""
        client = MagicMock()
        client.storage.from_.return_value.upload = MagicMock()
        client.storage.from_.return_value.remove = MagicMock()
        client.table.return_value.insert.return_value.execute.return_value = MagicMock(
            data=[{"id": "photo-1"}]
        )
        return client

    @pytest.mark.asyncio
    async def test_upload_with_all_phase1_fields(self, mock_supabase):
        """Upload photo with all Phase 1 fields populated."""
        handler = Phase1UploadHandler(mock_supabase, user_id="user-123")

        sealed_record = {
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
            "measurement_method": "reference_object",
            "measurement_uncertainty_pct": 5,
        }

        photo_bytes = b"test photo"

        result = await handler.process_upload(
            draw_id="draw-1",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
            milestone_name="Framing",
        )

        assert result["verdict"] == "INTACT"
        assert result["measurement_method"] == "reference_object"
        assert result["measurement_uncertainty_pct"] == 5

        # Verify photo record was created with all Phase 1 fields
        mock_supabase.table.assert_called()

    @pytest.mark.asyncio
    async def test_upload_lifecycle_seal_then_reverify(self, mock_supabase):
        """Test full lifecycle: upload seal, then re-verify."""
        handler = Phase1UploadHandler(mock_supabase, user_id="user-123")

        sealed_record = {
            "version": 4,
            "checkpoint_id": "cp-1",
            "photo_sha256": "b" * 64,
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

        photo_bytes = b"test photo"

        # Step 1: Upload
        upload_result = await handler.process_upload(
            draw_id="draw-1",
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
        )

        assert upload_result["verdict"] == "INTACT"
        photo_id = upload_result["photo_id"]

        # Step 2: Re-verify
        mock_supabase.table.return_value.select.return_value.eq.return_value.single.return_value.execute.return_value = MagicMock(
            data={
                "id": photo_id,
                "seal_algorithm_id": "ecdsa-p256",
                "hash_algorithm_id": "sha-256",
                "measurement_method": "lidar",
                "measurement_uncertainty_pct": 2,
            }
        )

        verify_result = await handler.verify_existing_photo(photo_id)

        assert verify_result["verdict"] == "INTACT"
        assert verify_result["algorithm_id"] == "ecdsa-p256"
