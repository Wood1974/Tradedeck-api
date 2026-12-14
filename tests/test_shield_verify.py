"""Tests for shield_verify.py - V3 record verification (video and document support)."""

import base64
import hashlib
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

# Add vendor directory to path
sys.path.insert(0, str(Path(__file__).parent.parent / "vendor" / "shield-verify" / "python"))

from shield_verify import Invalid, check_item, canonical, is_hex64, signing_message
import shield_verify


# Fixture to mock signature_state function to avoid cryptography issues
@pytest.fixture
def mock_signature_state(monkeypatch):
    """Mock signature_state to return 'unavailable' instead of trying to load cryptography."""
    def fake_signature_state(public_key_b64, message, signature_b64):
        return "unavailable"  # Pretend cryptography is not available
    monkeypatch.setattr(shield_verify, "signature_state", fake_signature_state)


# Test data generators
def make_photo_record(version=1, media_type=None, **overrides):
    """Generate a valid V1-V3 photo record."""
    record = {
        "version": version,
        "checkpoint_id": "test_checkpoint",
        "photo_sha256": "a" * 64,
        "ticket_id": "test_ticket",
        "wall_time_ms": 1000000,
        "monotonic_ms": 5000,
        "boot_id": "boot_1",
        "boot_count": 1,
        "flags": 0,
        "prev_hash": "b" * 64,
        "record_hash": "c" * 64,
    }
    if version == 2:
        record["reason"] = "Test photo. This is valid."
        record["photo_number"] = 1
    if version == 3 and media_type:
        record["media_type"] = media_type
    record.update(overrides)
    return record


def make_video_record(**overrides):
    """Generate a valid V3 video record."""
    defaults = {
        "version": 3,
        "media_type": "video",
        "video_sha256": "d" * 64,
    }
    defaults.update(overrides)
    return make_photo_record(**defaults)


def make_document_record(doc_type="pdf", **overrides):
    """Generate a valid V3 document record."""
    defaults = {
        "version": 3,
        "media_type": "document",
        "document_sha256": "e" * 64,
        "document_type": doc_type,
    }
    defaults.update(overrides)
    return make_photo_record(**defaults)


def make_item(record, media_b64=None, media_key="photo_b64"):
    """Create an item dict with record and optional media."""
    item = {
        "record": record,
        "signature_der_b64": "MEUCIQD0VAFvQfBhq5WVWSmz" + "A" * 70,  # Fake signature
        "public_key_uncompressed_b64": "BH3B" + "A" * 86,  # Fake key
    }
    if media_b64:
        item[media_key] = media_b64
    return item


class TestVideoRecords:
    """Test V3 video record validation."""

    def test_video_record_validation_in_canonical(self):
        """Video records must have video_sha256 field."""
        record = make_video_record()
        # Should not raise - valid video record
        try:
            canonical(record)
        except Invalid as e:
            pytest.fail(f"Valid video record raised: {e}")

    def test_video_record_missing_video_sha256(self):
        """Video record without video_sha256 should fail."""
        record = make_video_record(video_sha256=None)
        with pytest.raises(Invalid, match="video_sha256 is required"):
            canonical(record)

    def test_video_sha256_only_valid_for_video(self):
        """video_sha256 should only be valid for video media_type."""
        # Photo with video_sha256 should fail
        record = make_photo_record(version=3, media_type="photo", video_sha256="d" * 64)
        with pytest.raises(Invalid, match="video_sha256 is only valid when media_type is 'video'"):
            canonical(record)

    def test_video_sha256_format_validation(self):
        """video_sha256 must be 64 hex characters."""
        # Invalid hex format
        record = make_video_record(video_sha256="invalid_sha256")
        with pytest.raises(Invalid, match="bad value for video_sha256"):
            canonical(record)

        # Too short
        record = make_video_record(video_sha256="a" * 63)
        with pytest.raises(Invalid, match="bad value for video_sha256"):
            canonical(record)

    def test_video_record_check_item_with_media(self, mock_signature_state):
        """check_item should validate video hash when media is provided."""
        video_data = b"test_video_content"
        video_sha = hashlib.sha256(video_data).hexdigest()
        record = make_video_record(video_sha256=video_sha)
        item = make_item(record, media_b64=base64.b64encode(video_data).decode(), media_key="video_b64")

        # Compute record_hash and signing details
        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        # Should have a row for "video is the one that was signed" with pass status
        video_check = [r for r in rows if "video is the one that was signed" in r[0]]
        assert any("pass" in r[1] for r in video_check), "Video hash should pass validation"

    def test_video_record_check_item_hash_mismatch(self, mock_signature_state):
        """check_item should fail when video hash doesn't match."""
        video_data = b"test_video_content"
        wrong_sha = hashlib.sha256(b"different_content").hexdigest()
        record = make_video_record(video_sha256=wrong_sha)
        item = make_item(record, media_b64=base64.b64encode(video_data).decode(), media_key="video_b64")

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        video_check = [r for r in rows if "video is the one that was signed" in r[0]]
        assert any("FAIL" in r[1] for r in video_check), "Video hash mismatch should fail"

    def test_video_record_check_item_no_media(self, mock_signature_state):
        """check_item should report NOT CHECKED when video media is not provided."""
        record = make_video_record()
        item = make_item(record)  # No media

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        video_check = [r for r in rows if "video is the one that was signed" in r[0]]
        assert any("NOT CHECKED" in r[1] for r in video_check), "Missing video should be NOT CHECKED"

    def test_video_record_check_item_invalid_base64(self, mock_signature_state):
        """check_item should fail when video_b64 is invalid base64."""
        record = make_video_record()
        item = make_item(record, media_b64="not_valid_base64!!!", media_key="video_b64")

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        video_check = [r for r in rows if "video is the one that was signed" in r[0]]
        assert any("FAIL" in r[1] for r in video_check), "Invalid base64 should fail"


class TestDocumentRecords:
    """Test V3 document record validation."""

    def test_document_record_validation_in_canonical(self):
        """Document records must have document_sha256 and document_type fields."""
        record = make_document_record()
        # Should not raise - valid document record
        try:
            canonical(record)
        except Invalid as e:
            pytest.fail(f"Valid document record raised: {e}")

    def test_document_record_missing_document_sha256(self):
        """Document record without document_sha256 should fail."""
        record = make_document_record(document_sha256=None)
        with pytest.raises(Invalid, match="document_sha256 is required"):
            canonical(record)

    def test_document_record_missing_document_type(self):
        """Document record without document_type should fail."""
        record = make_document_record(document_type=None)
        with pytest.raises(Invalid, match="document_type is required"):
            canonical(record)

    def test_document_fields_only_valid_for_document(self):
        """Document fields should only be valid for document media_type."""
        # Photo with document_sha256 should fail
        record = make_photo_record(
            version=3,
            media_type="photo",
            document_sha256="e" * 64,
            document_type="pdf"
        )
        with pytest.raises(Invalid, match="document fields are only valid when media_type is 'document'"):
            canonical(record)

    def test_document_sha256_format_validation(self):
        """document_sha256 must be 64 hex characters."""
        # Invalid hex format
        record = make_document_record(document_sha256="invalid_sha256")
        with pytest.raises(Invalid, match="bad value for document_sha256"):
            canonical(record)

        # Too short
        record = make_document_record(document_sha256="a" * 63)
        with pytest.raises(Invalid, match="bad value for document_sha256"):
            canonical(record)

    def test_document_type_enum_validation(self):
        """document_type must be a valid document type."""
        # Valid types should pass
        for doc_type in ["pdf", "docx", "png", "tiff", "jpg", "txt"]:
            record = make_document_record(document_type=doc_type)
            try:
                canonical(record)
            except Invalid as e:
                pytest.fail(f"Valid document type '{doc_type}' raised: {e}")

        # Invalid type should fail
        record = make_document_record(document_type="invalid_type")
        with pytest.raises(Invalid, match="bad value for document_type"):
            canonical(record)

    def test_document_record_check_item_with_media(self, mock_signature_state):
        """check_item should validate document hash when media is provided."""
        doc_data = b"test_document_content"
        doc_sha = hashlib.sha256(doc_data).hexdigest()
        record = make_document_record(document_sha256=doc_sha)
        item = make_item(record, media_b64=base64.b64encode(doc_data).decode(), media_key="document_b64")

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        doc_check = [r for r in rows if "document is the one that was signed" in r[0]]
        assert any("pass" in r[1] for r in doc_check), "Document hash should pass validation"

    def test_document_record_check_item_hash_mismatch(self, mock_signature_state):
        """check_item should fail when document hash doesn't match."""
        doc_data = b"test_document_content"
        wrong_sha = hashlib.sha256(b"different_content").hexdigest()
        record = make_document_record(document_sha256=wrong_sha)
        item = make_item(record, media_b64=base64.b64encode(doc_data).decode(), media_key="document_b64")

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        doc_check = [r for r in rows if "document is the one that was signed" in r[0]]
        assert any("FAIL" in r[1] for r in doc_check), "Document hash mismatch should fail"

    def test_document_record_check_item_no_media(self, mock_signature_state):
        """check_item should report NOT CHECKED when document media is not provided."""
        record = make_document_record()
        item = make_item(record)  # No media

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        doc_check = [r for r in rows if "document is the one that was signed" in r[0]]
        assert any("NOT CHECKED" in r[1] for r in doc_check), "Missing document should be NOT CHECKED"

    def test_document_record_check_item_invalid_base64(self, mock_signature_state):
        """check_item should fail when document_b64 is invalid base64."""
        record = make_document_record()
        item = make_item(record, media_b64="not_valid_base64!!!", media_key="document_b64")

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        doc_check = [r for r in rows if "document is the one that was signed" in r[0]]
        assert any("FAIL" in r[1] for r in doc_check), "Invalid base64 should fail"

    @pytest.mark.parametrize("doc_type", ["pdf", "docx", "png", "tiff", "jpg", "txt"])
    def test_document_types_comprehensive(self, doc_type, mock_signature_state):
        """Test all valid document types."""
        doc_data = b"test_document"
        doc_sha = hashlib.sha256(doc_data).hexdigest()
        record = make_document_record(document_type=doc_type, document_sha256=doc_sha)
        item = make_item(record, media_b64=base64.b64encode(doc_data).decode(), media_key="document_b64")

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        doc_check = [r for r in rows if "document is the one that was signed" in r[0]]
        assert any("pass" in r[1] for r in doc_check), f"Document type '{doc_type}' should validate"


class TestBackwardCompatibility:
    """Test that V1 and V2 photo records still work."""

    def test_v1_photo_record_still_works(self, mock_signature_state):
        """V1 photo records should continue to validate."""
        photo_data = b"test_photo"
        photo_sha = hashlib.sha256(photo_data).hexdigest()
        record = make_photo_record(version=1, photo_sha256=photo_sha)
        item = make_item(record, media_b64=base64.b64encode(photo_data).decode())

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        photo_check = [r for r in rows if "photo is the one that was signed" in r[0]]
        assert any("pass" in r[1] for r in photo_check), "V1 photo record should validate"

    def test_v2_photo_record_still_works(self, mock_signature_state):
        """V2 photo records should continue to validate."""
        photo_data = b"test_photo"
        photo_sha = hashlib.sha256(photo_data).hexdigest()
        record = make_photo_record(
            version=2,
            photo_sha256=photo_sha,
            reason="Test photo. This is valid.",
            photo_number=1
        )
        item = make_item(record, media_b64=base64.b64encode(photo_data).decode())

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        photo_check = [r for r in rows if "photo is the one that was signed" in r[0]]
        assert any("pass" in r[1] for r in photo_check), "V2 photo record should validate"

    def test_v3_photo_record_still_works(self, mock_signature_state):
        """V3 photo records (without media_type) should use photo_sha256."""
        photo_data = b"test_photo"
        photo_sha = hashlib.sha256(photo_data).hexdigest()
        record = make_photo_record(version=3, photo_sha256=photo_sha)
        item = make_item(record, media_b64=base64.b64encode(photo_data).decode())

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        photo_check = [r for r in rows if "photo is the one that was signed" in r[0]]
        assert any("pass" in r[1] for r in photo_check), "V3 photo record (no media_type) should validate"


class TestMediaTypeDetection:
    """Test media type detection in check_item()."""

    def test_media_type_detection_explicit(self, mock_signature_state):
        """check_item should detect explicit media_type."""
        record = make_video_record()
        item = make_item(record)
        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        # Should have video check, not photo check
        has_video_check = any("video" in r[0] for r in rows)
        has_photo_check = any(r[0] == "photo is the one that was signed" for r in rows)
        assert has_video_check, "Should detect video media type"
        assert not has_photo_check, "Should not check photo when media_type is video"

    def test_media_type_detection_fallback(self, mock_signature_state):
        """check_item should fall back to photo for V1/V2 records."""
        photo_data = b"test_photo"
        photo_sha = hashlib.sha256(photo_data).hexdigest()
        record = make_photo_record(version=1, photo_sha256=photo_sha)
        item = make_item(record, media_b64=base64.b64encode(photo_data).decode())

        record["prev_hash"] = "b" * 64
        record["record_hash"] = hashlib.sha256(signing_message(record)).hexdigest()

        rows = check_item(item, photo=None)
        photo_check = [r for r in rows if "photo is the one that was signed" in r[0]]
        assert photo_check, "Should fall back to photo check"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
