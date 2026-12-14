# Shield Export Package - Document Record Format (V3)

## Overview

Phase 3 Task 4 extends the Shield export package record format to support documents alongside photos and videos. This specification defines the document record format and integration with existing photo/video records.

## Record Versions

- **V1**: Original photo record format (deprecated)
- **V2**: Enhanced photo records with measurement support
- **V3**: Extended format supporting multiple media types (photos, videos, documents)

## V3 Record Format

### New Fields Added (V3-specific)

| Field | Type | Required | Signed | Description |
|-------|------|----------|--------|-------------|
| `media_type` | string | Yes* | Yes | Identifies media type: "photo", "video", or "document" |
| `document_sha256` | hex string (64 chars) | Conditional | Yes | SHA-256 hash of document bytes (required when media_type="document") |
| `document_type` | string | Conditional | Yes | Document file type (required when media_type="document") |

*Required for V3 records

### Valid Document Types

The following document types are supported:
- `pdf` - PDF documents
- `docx` - Microsoft Word documents
- `png` - PNG images
- `tiff` - TIFF images
- `jpg` - JPEG images
- `txt` - Plain text documents

### Valid Media Types

- `photo` - Photograph (traditional Shield photo record)
- `video` - Video file
- `document` - Document file (PDF, DOCX, etc.)

## Signed Fields (Cryptographic Coverage)

All V3 records include these signed fields (unchanged from V2, plus new document fields):

```
version, checkpoint_id, photo_sha256, ticket_id, wall_time_ms, monotonic_ms,
boot_id, boot_count, gnss_time_ms, location_simulated, sensor_hash, depth_hash,
depth_present, flags, media_type, document_sha256, document_type
```

**Key point**: Both `document_sha256` and `document_type` are included in the signed message, providing cryptographic proof that the document details haven't been tampered with.

## Backward Compatibility

- **V1/V2 Records**: Unchanged - continue to work without modification
- **Photo Records**: V2 photo records without `media_type` are still valid (implicit media_type="photo")
- **Existing Code**: Shield verification code handles all versions transparently

## Document Validation Rules

1. When `media_type="document"`:
   - `document_sha256` MUST be present and valid (64 hex characters)
   - `document_type` MUST be present and in VALID_DOCUMENT_TYPES
   - `photo_sha256` MUST still be present (for record structure compatibility)

2. When `media_type="photo"` or `"video"`:
   - `document_sha256` and `document_type` MUST NOT be present
   - `photo_sha256` contains the actual media hash

3. Document bytes in export:
   - Included as `document_b64` (base64-encoded) in the export item
   - Or referenced via hash only (checksum only, no bytes)
   - Verified against `document_sha256` in the signed record

## Export Package Structure

```json
{
  "schema": "tradedeck.shield.capture-export.v1",
  "records": [
    {
      "record": {
        "version": 3,
        "checkpoint_id": "cp-doc-1",
        "media_type": "document",
        "document_sha256": "a1b2c3d4...",
        "document_type": "pdf",
        "photo_sha256": "0000000...",
        "ticket_id": "job-123",
        "wall_time_ms": 1795205190000,
        "monotonic_ms": 95000,
        "boot_count": 7,
        "location_simulated": false,
        "sensor_hash": "82e63a33...",
        "flags": 0,
        "prev_hash": "aaaa...",
        "record_hash": "dddd..."
      },
      "document_b64": "JVBERi0xLjQKJWR...",
      "signature_der_b64": "MEUC...",
      "public_key_uncompressed_b64": "BL0Id3ba...",
      "key_id_sha256": "4ff6e177..."
    }
  ]
}
```

## Implementation Details

### Python Backend (shield_verify.py)

```python
# V3 version constant
RECORD_VERSION_V3 = 3

# V3-specific fields
V3_FIELDS = ("media_type", "document_sha256", "document_type")
REQUIRED_V3 = {"media_type"}

# Valid values
VALID_MEDIA_TYPES = {"photo", "video", "document"}
VALID_DOCUMENT_TYPES = {"pdf", "docx", "png", "tiff", "jpg", "txt"}

# Signed field includes
SIGNED = (..., "media_type", "document_sha256", "document_type")
HEX = {..., "document_sha256"}
```

### Verification Process

1. **Record validation**: All fields including `document_sha256` are validated per their type constraints
2. **Canonical form**: Document fields are included in the signed bytes
3. **Signature check**: Verifies the signature covers the document SHA and type
4. **Document verification**: If `document_b64` is present, SHA-256 is computed and compared to `document_sha256`

## Migration Path

1. **Existing photo records**: Automatically recognized as V1 or V2, work unchanged
2. **New document records**: Created as V3 with appropriate media_type
3. **Verifiers**: Updated to recognize V3 records and validate document fields
4. **Draw photos table**: Document support added alongside existing photo support

## Testing

Document record support is tested via:
- Field presence/absence validation
- Document type enumeration validation
- SHA-256 format validation (must be 64 hex characters)
- Backward compatibility with V1/V2 records
- Media type enumeration validation
- Signed field inclusion verification
- Verification of document bytes against hash

## Example: Creating a Document Record

```python
import hashlib

# Create record
record = {
    "version": 3,
    "checkpoint_id": "cp-doc-1",
    "media_type": "document",
    "document_sha256": hashlib.sha256(doc_bytes).hexdigest(),
    "document_type": "pdf",
    "photo_sha256": "0" * 64,  # Required for compatibility
    "ticket_id": "job-123",
    "wall_time_ms": int(time.time() * 1000),
    "monotonic_ms": monotonic_time,
    "boot_count": boot_count,
    "location_simulated": False,
    "sensor_hash": "...",
    "flags": 0,
    "prev_hash": previous_record_hash,
}

# Compute record_hash using shield_verify.signing_message()
message = shield_verify.signing_message(record)
record["record_hash"] = hashlib.sha256(message).hexdigest()

# Sign with device key (ECDSA P-256)
signature = device_key.sign(message)
```

## Interop with Draw Export Verifier

The `draw_export_verify.py` module handles both photo and document records:

```python
# Returns Accepted object with:
result = Accepted(
    record_hash=...,
    photo_sha256=...,      # Still populated for compatibility
    photo_bytes=...,       # Actually media_bytes (photo, video, or document)
    media_type="document", # New field
    document_sha256=...,   # New field
    document_type="pdf",   # New field
    documents_checked=1,   # Count of document records verified
    ...
)
```
