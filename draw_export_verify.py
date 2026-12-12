"""Accept a milestone photo only as a Shield phone EXPORT (tradedeck.shield.capture-export.v1) that checks out.

This file is marketplace-owned. The checking itself is Shield's own independent checker, copied verbatim into
vendor/shield-verify/python/shield_verify.py (see SHIELD_COPY.md there). Nothing here changes Shield.

What a pass shows (same words as Shield's docs): no signed field changed since the phone signed it, the records link to each
other, each hardware signature verifies with the key in the file, and the included photo is the one that was signed.
It does NOT show the scene is true, who holds the signing key, Apple's device check, or the time beyond the phone's clock.
"""
from __future__ import annotations

import base64
import binascii
import importlib.util
import json
from dataclasses import dataclass, field
from pathlib import Path

import gps_validator

SCHEMA = "tradedeck.shield.capture-export.v1"
MAX_RECORDS = 200
JPEG_MAGIC = b"\xff\xd8\xff"
FLAG_NAMES = ((1, "screen_captured"), (2, "debugger"), (4, "mock_location"), (8, "root_traces"))

_spec = importlib.util.spec_from_file_location(
    "shield_verify_vendored", Path(__file__).parent / "vendor" / "shield-verify" / "python" / "shield_verify.py")
shield_verify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shield_verify)


class ExportRejected(ValueError):
    """The package is not acceptable. The message is safe to show to the person who submitted it."""


@dataclass
class Accepted:
    record_hash: str
    photo_sha256: str
    photo_bytes: bytes
    ticket_id: str
    wall_time_ms: int
    flags: list = field(default_factory=list)
    key_id: str = ""
    records_checked: int = 0
    photos_checked: int = 0
    documents_checked: int = 0
    media_type: str = "photo"
    document_sha256: str = ""
    document_type: str = ""
    checks: list = field(default_factory=list)
    # GPS coordinates (Phase 3: Utah Code § 19-5-108.3 compliance)
    record_version: int = 0  # Shield export record version
    latitude_microdegrees: int = None  # None if not provided
    longitude_microdegrees: int = None  # None if not provided
    accuracy_meters: int = None  # None if not provided
    location_simulated: bool = False  # Flag from Shield export


def _flag_names(flags: int) -> list:
    return [name for bit, name in FLAG_NAMES if flags & bit]


def accept(pkg) -> Accepted:
    if not isinstance(pkg, dict) or pkg.get("schema") != SCHEMA:
        raise ExportRejected("This is not a Shield export from the phone app (EXPORT). Vault and close-out files are not accepted.")
    records = pkg.get("records")
    if not isinstance(records, list) or not records:
        raise ExportRejected("The Shield export has no records.")
    if len(records) > MAX_RECORDS:
        raise ExportRejected("The Shield export has too many records.")

    previous = None
    chosen = None
    checks = []
    photos_checked = 0
    documents_checked = 0
    for n, item in enumerate(records, 1):
        rows = shield_verify.check_item(item if isinstance(item, dict) else {}, None)
        for name, state, detail in rows:
            checks.append({"record": n, "check": name, "state": state})
            if state == "FAIL":
                raise ExportRejected(f"Record {n} failed a Shield check: {name}" + (f" ({detail})" if detail else "") + ".")
            # A signature the checker could not run is never a pass.
            if name == "device signature" and state != "pass":
                raise ExportRejected(f"Record {n}: the device signature could not be checked.")
            if name == "photo is the one that was signed" and state == "pass":
                photos_checked += 1
            if name == "document is the one that was signed" and state == "pass":
                documents_checked += 1
        record = item["record"]
        if previous is not None and record.get("prev_hash") != previous:
            raise ExportRejected(f"Record {n} does not link to the record before it.")
        previous = record.get("record_hash")
        if chosen is None and isinstance(item.get("photo_b64"), str):
            chosen = item
        if chosen is None and isinstance(item.get("document_b64"), str):
            chosen = item

    if chosen is None or (photos_checked == 0 and documents_checked == 0):
        raise ExportRejected("The Shield export carries no media (photo or document) to check. Export again from the Shield app.")
    # Determine media type and extract bytes
    media_type = "photo"
    media_bytes = None
    rec = chosen["record"]

    if isinstance(chosen.get("photo_b64"), str):
        try:
            media_bytes = base64.b64decode(chosen["photo_b64"], validate=True)
        except (binascii.Error, ValueError):
            raise ExportRejected("The photo in the Shield export is not valid base64.")
        if not media_bytes.startswith(JPEG_MAGIC):
            raise ExportRejected("The photo in the Shield export is not a JPEG.")
        media_type = rec.get("media_type", "photo")
    elif isinstance(chosen.get("document_b64"), str):
        try:
            media_bytes = base64.b64decode(chosen["document_b64"], validate=True)
        except (binascii.Error, ValueError):
            raise ExportRejected("The document in the Shield export is not valid base64.")
        media_type = rec.get("media_type", "document")
    else:
        raise ExportRejected("No media (photo or document) bytes found in the export.")

    # Phase 3: Extract and validate GPS coordinates (Utah Code § 19-5-108.3)
    record_version = int(rec.get("version", 1))
    lat_microdegrees = rec.get("latitude_microdegrees")
    lng_microdegrees = rec.get("longitude_microdegrees")
    accuracy_meters = rec.get("accuracy_meters")
    location_simulated = bool(rec.get("location_simulated", False))

    # Validate coordinates if present
    if lat_microdegrees is not None or lng_microdegrees is not None:
        try:
            gps_result = gps_validator.validate_coordinates(
                lat_microdegrees, lng_microdegrees, accuracy_meters, location_simulated
            )
            lat_microdegrees = gps_result["latitude_microdegrees"]
            lng_microdegrees = gps_result["longitude_microdegrees"]
            accuracy_meters = gps_result["accuracy_meters"]
        except gps_validator.GpsValidationError as e:
            raise ExportRejected(e.message)

    return Accepted(
        record_hash=rec["record_hash"], photo_sha256=rec.get("photo_sha256", ""), photo_bytes=media_bytes,
        ticket_id=str(rec.get("ticket_id", "")), wall_time_ms=int(rec.get("wall_time_ms", 0)),
        flags=_flag_names(int(rec.get("flags", 0))),
        key_id=str(chosen.get("key_id_sha256", "")), records_checked=len(records),
        photos_checked=photos_checked, documents_checked=documents_checked,
        media_type=media_type, document_sha256=rec.get("document_sha256", ""),
        document_type=rec.get("document_type", ""), checks=checks,
        record_version=record_version, latitude_microdegrees=lat_microdegrees,
        longitude_microdegrees=lng_microdegrees, accuracy_meters=accuracy_meters,
        location_simulated=location_simulated)


def summary(a: Accepted) -> dict:
    """What is stored beside the package. Facts the check produced, nothing the submitter claims."""
    result = {
        "schema": SCHEMA, "result": "INTACT", "records_checked": a.records_checked, "photos_checked": a.photos_checked,
        "ticket_id": a.ticket_id, "wall_time_ms": a.wall_time_ms, "flags": a.flags, "key_id_sha256": a.key_id,
        "not_checked": ["apple_device_check", "scene_is_true", "who_holds_the_key"],
    }
    # Add document info if documents were checked
    if a.documents_checked > 0:
        result["documents_checked"] = a.documents_checked
        result["media_type"] = a.media_type
        if a.document_type:
            result["document_type"] = a.document_type
    # Phase 3: Include GPS info in summary (coordinates stored separately in columns)
    if a.latitude_microdegrees is not None and a.longitude_microdegrees is not None:
        result["record_version"] = a.record_version
        result["gps_validated"] = True
        result["accuracy_meters"] = a.accuracy_meters
    return result


def dumps(pkg) -> bytes:
    return json.dumps(pkg, separators=(",", ":")).encode("utf-8")
