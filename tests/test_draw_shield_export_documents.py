"""Document records in Shield export packages - creation and verification."""
import json
from pathlib import Path

import pytest

import draw_export_verify as dev
from app import app
from tests.fake_draw_db import FakeDB

FIX = Path(__file__).parent / "fixtures" / "shield"
load = lambda name: json.loads((FIX / name).read_text())


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("ESCROW_ENABLED", "true")
    db = FakeDB()
    monkeypatch.setattr("app.supabase_admin", db)
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c, db


def post(c, draw, body, who="worker"):
    return c.post(f"/draws/{draw}/photos/upload", json=body, headers={"Authorization": f"Bearer {who}"})


def create_document_record(version=3, media_type="document", doc_type="pdf"):
    """Create a minimal valid V3 document record for testing."""
    import hashlib
    import base64
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes

    # Dummy document content (simple PDF-like bytes)
    doc_content = b"%PDF-1.4\n%dummy document content for testing"
    doc_sha256 = hashlib.sha256(doc_content).hexdigest()

    record = {
        "version": version,
        "checkpoint_id": "cp-doc-1",
        "document_sha256": doc_sha256,
        "document_type": doc_type,
        "media_type": media_type,
        "ticket_id": "job-demo-1",
        "wall_time_ms": 1795205190000,
        "monotonic_ms": 95000,
        "boot_count": 7,
        "location_simulated": False,
        "sensor_hash": "82e63a33c330ba74b2e31260f18fcfa137eef01576c291760ec9fc61104bf469",
        "flags": 0,
        "photo_sha256": "0" * 64,  # Required field for backward compatibility
        "prev_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }

    # Hash only a record the checker accepts. An intentionally illegal record
    # (document fields on a photo, for example) is returned unsigned so the
    # test can assert the checker rejects it.
    import shield_verify
    try:
        msg = shield_verify.signing_message(record)
    except shield_verify.Invalid:
        return record, doc_content, doc_sha256
    record["record_hash"] = hashlib.sha256(msg).hexdigest()

    return record, doc_content, doc_sha256


def test_document_record_format_validation():
    """Test that document records with V3 format are properly validated."""
    record, _, _ = create_document_record()

    # Should validate without errors
    import shield_verify
    try:
        canonical = shield_verify.canonical(record)
        assert canonical is not None
    except shield_verify.Invalid as e:
        pytest.fail(f"Valid document record failed validation: {e}")


def test_document_record_missing_document_sha256():
    """Test that document records require document_sha256."""
    record, _, _ = create_document_record()
    del record["document_sha256"]

    import shield_verify
    with pytest.raises(shield_verify.Invalid, match="document_sha256 is required"):
        shield_verify.canonical(record)


def test_document_record_missing_document_type():
    """Test that document records require document_type."""
    record, _, _ = create_document_record()
    del record["document_type"]

    import shield_verify
    with pytest.raises(shield_verify.Invalid, match="document_type is required"):
        shield_verify.canonical(record)


def test_document_record_invalid_media_type():
    """Test that invalid media_type values are rejected."""
    record, _, _ = create_document_record()
    record["media_type"] = "invalid_type"

    import shield_verify
    with pytest.raises(shield_verify.Invalid, match="bad value for media_type"):
        shield_verify.canonical(record)


def test_document_record_invalid_document_type():
    """Test that invalid document_type values are rejected."""
    record, _, _ = create_document_record()
    record["document_type"] = "invalid_ext"

    import shield_verify
    with pytest.raises(shield_verify.Invalid, match="bad value for document_type"):
        shield_verify.canonical(record)


def test_document_sha256_is_signed():
    """Test that document_sha256 is part of signed fields."""
    import shield_verify

    record1, _, doc_sha1 = create_document_record()
    canon1 = shield_verify.canonical(record1)

    # Modify document_sha256 and verify it changes the canonical form
    record2 = record1.copy()
    record2["document_sha256"] = "1" * 64
    canon2 = shield_verify.canonical(record2)

    # Canonicals should differ when document_sha256 differs
    assert canon1 != canon2, "document_sha256 should affect the canonical form (be signed)"


def test_document_type_valid_values():
    """Test that valid document types are accepted."""
    valid_types = ["pdf", "docx", "png", "tiff", "jpg", "txt"]

    for doc_type in valid_types:
        record, _, _ = create_document_record(doc_type=doc_type)
        import shield_verify
        try:
            shield_verify.canonical(record)
        except shield_verify.Invalid as e:
            pytest.fail(f"Valid document_type '{doc_type}' failed: {e}")


def test_media_type_valid_values():
    """Each media type is accepted when it carries that type's own fields."""
    import hashlib
    import shield_verify

    document, _, _ = create_document_record(media_type="document")
    shield_verify.canonical(document)

    photo, _, _ = create_document_record(media_type="document")
    photo.pop("document_sha256")
    photo.pop("document_type")
    photo["media_type"] = "photo"
    shield_verify.canonical(photo)

    video = dict(photo)
    video["media_type"] = "video"
    video["video_sha256"] = hashlib.sha256(b"video").hexdigest()
    shield_verify.canonical(video)


def test_document_fields_only_with_document_media_type():
    """Test that document fields are only valid when media_type is 'document'."""
    record, _, _ = create_document_record(media_type="photo")

    # Photo record should not have document fields
    import shield_verify
    with pytest.raises(shield_verify.Invalid, match="document fields are only valid"):
        shield_verify.canonical(record)


def test_backward_compatible_photo_records():
    """Test that photo records (V1/V2) still work without media_type."""
    import hashlib

    # Create a V2 photo record without media_type (old format)
    record = {
        "version": 2,
        "checkpoint_id": "cp-1",
        "photo_sha256": "9a63b9a25ef4e99bf179490ac80bbcb5ced0f8d9eb969583a7482aa0c5e86288",
        "ticket_id": "job-demo-1",
        "wall_time_ms": 1795205190000,
        "monotonic_ms": 95000,
        "boot_count": 7,
        "location_simulated": False,
        "sensor_hash": "82e63a33c330ba74b2e31260f18fcfa137eef01576c291760ec9fc61104bf469",
        "flags": 0,
        "reason": "Photo check passed.",
        "photo_number": 1,
        "prev_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }

    import shield_verify
    try:
        canonical = shield_verify.canonical(record)
        assert canonical is not None
    except shield_verify.Invalid as e:
        pytest.fail(f"Backward-compatible photo record failed: {e}")


def test_v3_record_version_recognized():
    """Test that V3 records are recognized and processed."""
    import shield_verify

    record, _, _ = create_document_record()
    assert record["version"] == 3

    try:
        shield_verify.canonical(record)
    except shield_verify.Invalid as e:
        pytest.fail(f"V3 record not properly recognized: {e}")
