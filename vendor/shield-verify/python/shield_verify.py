#!/usr/bin/env python3
"""Independent checker for Shield photo, video, and document records.

Standard library only for the hash and chain checks. The signature check also needs the `cryptography` package; without it
that check is reported as NOT CHECKED, never as passed. No network. No Shield code is imported: this file was written from
docs/RECORD_SPEC.md, so when it agrees with the server, two separate implementations of the same written rules agree.

Supports V1, V2, and V3 record formats:
- V1: photo records (photo_sha256)
- V2: photo records with optional reason, photo_number, measurement_mm
- V3: photo, video (video_sha256), or document (document_sha256, document_type) records

    python shield_verify.py upload.json
    python shield_verify.py upload.json --photo original.jpg
    python shield_verify.py chain.json --photos ./originals     (files named <record_hash>.jpg)

Input is the JSON a phone sends to the server: one object, a list, {"records": [...]}, or the phone's {"packages": [{"records": [...]}]}.
Each item has `record`, `signature_der_b64`, `public_key_uncompressed_b64` and, optionally, media content (photo_b64, video_b64, or document_b64).

Exit code: 0 every check ran and passed; 2 a check failed; 3 nothing failed but the signature check could not run.

What passing shows: no signed field changed since it was signed, the file is the one that was signed, and the records link.
What it does not show: who holds the signing key, that the scene is true, or the time beyond what the phone's clock said.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
from pathlib import Path

RECORD_VERSION = 1
RECORD_VERSION_V2 = 2
RECORD_VERSION_V3 = 3
V2_FIELDS = ("reason", "photo_number", "measurement_mm")
REQUIRED_V2 = {"reason", "photo_number"}
V3_FIELDS = ("media_type", "video_sha256", "document_sha256", "document_type")
REQUIRED_V3 = set()  # No fields are strictly required for V3; media_type is optional and defaults to "photo"
VALID_MEDIA_TYPES = {"photo", "video", "document"}
VALID_DOCUMENT_TYPES = {"pdf", "docx", "png", "tiff", "jpg", "txt"}
MAX_PHOTO_NUMBER = 9999
MAX_MEASUREMENT_MM = 100_000
JS_SAFE_INT = 2 ** 53 - 1
MAX_TEXT = 512
SIGNED = (
    "version", "checkpoint_id", "photo_sha256", "ticket_id", "wall_time_ms", "monotonic_ms", "boot_id", "boot_count",
    "gnss_time_ms", "location_simulated", "sensor_hash", "depth_hash", "depth_present", "flags",
    "media_type", "video_sha256", "document_sha256", "document_type",
)
LINKS = {"prev_hash", "record_hash"}
REQUIRED = {"version", "checkpoint_id", "photo_sha256", "ticket_id", "wall_time_ms", "monotonic_ms", "flags"}
INTS = {"version", "wall_time_ms", "monotonic_ms", "boot_count", "gnss_time_ms", "flags", "photo_number", "measurement_mm"}
NON_NEGATIVE = {"version", "monotonic_ms", "boot_count", "flags"}
BOOLS = {"location_simulated", "depth_present"}
HEX = {"photo_sha256", "sensor_hash", "depth_hash", "video_sha256", "document_sha256"}
TEXT = {"checkpoint_id", "ticket_id", "boot_id", "reason", "media_type", "document_type"}


class Invalid(ValueError):
    pass


def is_hex64(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def is_sentence(v) -> bool:
    """One plain ASCII sentence: 10 to 280 characters, printable only, at least 3 words, ending in . ! or ?."""
    if not isinstance(v, str) or not 10 <= len(v) <= 280:
        return False
    if any(ord(c) < 32 or ord(c) > 126 for c in v):
        return False
    return len(v.split()) >= 3 and v[-1] in ".!?"


def canonical(record: dict) -> bytes:
    """The signed bytes: signed fields only, nulls dropped, keys sorted, ASCII, no spaces."""
    if not isinstance(record, dict):
        raise Invalid("record is not an object")
    version = record.get("version")
    if type(version) is not int or version not in (RECORD_VERSION, RECORD_VERSION_V2, RECORD_VERSION_V3):
        raise Invalid("version is not 1, 2, or 3")
    signed = tuple(SIGNED) + (V2_FIELDS if version == RECORD_VERSION_V2 else ()) + (V3_FIELDS if version == RECORD_VERSION_V3 else ())
    extra = set(record) - set(signed) - LINKS
    if extra:
        raise Invalid(f"field the signature would not cover: {sorted(extra)[0]}")
    required_set = REQUIRED | (REQUIRED_V2 if version == RECORD_VERSION_V2 else set()) | (REQUIRED_V3 if version == RECORD_VERSION_V3 else set())
    for key in required_set:
        if record.get(key) is None:
            raise Invalid(f"missing {key}")
    out = {}
    for key in signed:
        v = record.get(key)
        if v is None:
            continue
        if key in BOOLS:
            ok = type(v) is bool
        elif key in HEX:
            ok = is_hex64(v)
        elif key in INTS:
            ok = type(v) is int and abs(v) <= JS_SAFE_INT and not (key in NON_NEGATIVE and v < 0)
        elif key == "reason":
            if not is_sentence(v):
                raise Invalid("reason is not one plain sentence")
            ok = True
        elif key == "media_type":
            ok = isinstance(v, str) and v in VALID_MEDIA_TYPES
        elif key == "document_type":
            ok = isinstance(v, str) and v in VALID_DOCUMENT_TYPES
        else:
            ok = isinstance(v, str) and 0 < len(v) <= MAX_TEXT
        if key == "photo_number" and ok:
            ok = 1 <= v <= MAX_PHOTO_NUMBER
        if key == "measurement_mm" and ok:
            ok = 1 <= v <= MAX_MEASUREMENT_MM
        if not ok:
            raise Invalid(f"bad value for {key}")
        out[key] = v
    present, digest = record.get("depth_present"), record.get("depth_hash")
    if (present is True and digest is None) or (digest is not None and present is not True):
        raise Invalid("depth_present and depth_hash disagree")
    if record.get("measurement_mm") is not None and present is not True:
        raise Invalid("a measurement needs a depth object")

    # Media type specific validation
    media_type = record.get("media_type")
    video_sha = record.get("video_sha256")
    doc_sha = record.get("document_sha256")
    doc_type = record.get("document_type")

    # Validate video records
    if media_type == "video" and video_sha is None:
        raise Invalid("video_sha256 is required when media_type is 'video'")
    if media_type != "video" and video_sha is not None:
        raise Invalid("video_sha256 is only valid when media_type is 'video'")

    # Validate document records
    if media_type == "document" and doc_sha is None:
        raise Invalid("document_sha256 is required when media_type is 'document'")
    if media_type == "document" and doc_type is None:
        raise Invalid("document_type is required when media_type is 'document'")
    if media_type != "document" and (doc_sha is not None or doc_type is not None):
        raise Invalid("document fields are only valid when media_type is 'document'")
    return json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def signing_message(record: dict) -> bytes:
    prev = record.get("prev_hash")
    if not is_hex64(prev):
        raise Invalid("prev_hash is not 64 hex characters")
    return canonical(record) + b"|" + prev.encode("utf-8")


def signature_state(public_key_b64: str, message: bytes, signature_b64: str) -> str:
    """'ok', 'bad', or 'unavailable' when the cryptography package is not installed."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        return "unavailable"
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(public_key_b64, validate=True))
        key.verify(base64.b64decode(signature_b64, validate=True), message, ec.ECDSA(hashes.SHA256()))
        return "ok"
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return "bad"


def items_of(doc) -> list[dict]:
    if isinstance(doc, dict) and "packages" in doc:
        return [i for p in doc["packages"] for i in p.get("records", [])]
    if isinstance(doc, dict) and "records" in doc:
        return list(doc["records"])
    if isinstance(doc, dict):
        return [doc]
    if isinstance(doc, list):
        return list(doc)
    raise Invalid("input is not a record, a list of records, or a package")


def check_item(item: dict, photo: bytes | None) -> list[tuple[str, str, str]]:
    """Returns (name, 'pass'|'FAIL'|'NOT CHECKED', detail) rows for one record."""
    rows: list[tuple[str, str, str]] = []
    record = item.get("record") if isinstance(item, dict) else None
    try:
        message = signing_message(record)
    except Invalid as exc:
        return [("fields and canonical form", "FAIL", str(exc))]
    rows.append(("fields and canonical form", "pass", ""))
    expected = hashlib.sha256(message).hexdigest()
    got = record.get("record_hash")
    rows.append(("record hash matches the signed fields", "pass" if got == expected else "FAIL", "" if got == expected else "a signed field or the link changed"))

    # Determine media type and check accordingly
    media_type = record.get("media_type", "photo")

    if media_type == "photo" or (media_type is None and record.get("photo_sha256")):
        # Photo record check
        raw = photo
        if raw is None and isinstance(item.get("photo_b64"), str):
            try:
                raw = base64.b64decode(item["photo_b64"], validate=True)
            except (binascii.Error, ValueError):
                rows.append(("photo is the one that was signed", "FAIL", "photo_b64 is not valid base64"))
                raw = None
                photo_done = True
            else:
                photo_done = False
        else:
            photo_done = False
        if raw is not None:
            same = hashlib.sha256(raw).hexdigest() == record["photo_sha256"]
            rows.append(("photo is the one that was signed", "pass" if same else "FAIL", "" if same else "file bytes differ from the signed photo_sha256 (a recompressed copy never matches)"))
        elif not photo_done:
            rows.append(("photo is the one that was signed", "NOT CHECKED", "no photo supplied"))
    elif media_type == "video":
        # Video record check
        video = photo
        if video is None and isinstance(item.get("video_b64"), str):
            try:
                video = base64.b64decode(item["video_b64"], validate=True)
            except (binascii.Error, ValueError):
                rows.append(("video is the one that was signed", "FAIL", "video_b64 is not valid base64"))
                video = None
                video_done = True
            else:
                video_done = False
        else:
            video_done = False
        if video is not None:
            video_sha = record.get("video_sha256")
            if video_sha:
                same = hashlib.sha256(video).hexdigest() == video_sha
                rows.append(("video is the one that was signed", "pass" if same else "FAIL", "" if same else "file bytes differ from the signed video_sha256"))
            else:
                rows.append(("video is the one that was signed", "FAIL", "video_sha256 missing from record"))
        elif not video_done:
            rows.append(("video is the one that was signed", "NOT CHECKED", "no video supplied"))
    elif media_type == "document":
        # Document record check
        doc = photo
        if doc is None and isinstance(item.get("document_b64"), str):
            try:
                doc = base64.b64decode(item["document_b64"], validate=True)
            except (binascii.Error, ValueError):
                rows.append(("document is the one that was signed", "FAIL", "document_b64 is not valid base64"))
                doc = None
                doc_done = True
            else:
                doc_done = False
        else:
            doc_done = False
        if doc is not None:
            doc_sha = record.get("document_sha256")
            if doc_sha:
                same = hashlib.sha256(doc).hexdigest() == doc_sha
                rows.append(("document is the one that was signed", "pass" if same else "FAIL", "" if same else "file bytes differ from the signed document_sha256"))
            else:
                rows.append(("document is the one that was signed", "FAIL", "document_sha256 missing from record"))
        elif not doc_done:
            rows.append(("document is the one that was signed", "NOT CHECKED", "no document supplied"))
    # Note: photo_sha256 is still required at the record level for backward compatibility

    sig, key = item.get("signature_der_b64"), item.get("public_key_uncompressed_b64")
    if not isinstance(sig, str) or not isinstance(key, str):
        rows.append(("device signature", "FAIL", "signature or public key missing"))
    else:
        state = signature_state(key, message, sig)
        rows.append(("device signature", {"ok": "pass", "bad": "FAIL", "unavailable": "NOT CHECKED"}[state],
                     {"ok": "", "bad": "does not verify with the key supplied", "unavailable": "install the cryptography package to check it"}[state]))
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check Shield photo records without trusting Shield.")
    ap.add_argument("file")
    ap.add_argument("--photo", help="the original file, for a single record")
    ap.add_argument("--photos", help="folder of originals named <record_hash>.jpg")
    args = ap.parse_args(argv)
    try:
        items = items_of(json.loads(Path(args.file).read_text()))
    except (OSError, ValueError, Invalid) as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return 2
    if args.photo and len(items) != 1:
        print("--photo needs exactly one record; use --photos for several", file=sys.stderr)
        return 2
    failed = unchecked_signature = False
    previous = None
    for n, item in enumerate(items, 1):
        record = item.get("record") if isinstance(item, dict) else None
        rh = record.get("record_hash") if isinstance(record, dict) else None
        photo = None
        if args.photo:
            photo = Path(args.photo).read_bytes()
        elif args.photos and is_hex64(rh) and (Path(args.photos) / f"{rh}.jpg").is_file():
            photo = (Path(args.photos) / f"{rh}.jpg").read_bytes()
        print(f"record {n}: {rh or 'no record_hash'}")
        rows = check_item(item, photo)
        if previous is not None and isinstance(record, dict):
            linked = record.get("prev_hash") == previous
            rows.append(("links to the record before it", "pass" if linked else "FAIL", "" if linked else "prev_hash is not the previous record_hash"))
        for name, state, detail in rows:
            print(f"  {state:<11} {name}{(' — ' + detail) if detail else ''}")
            failed |= state == "FAIL"
            unchecked_signature |= name == "device signature" and state == "NOT CHECKED"
        previous = rh
    if items and isinstance(items[0].get("record"), dict):
        first = items[0]["record"]
        print(f"first record starts at its ticket: {'yes' if first.get('prev_hash') == first.get('ticket_id') else 'no (informational)'}")
    print("RESULT:", "FAILED" if failed else ("PASSED, SIGNATURE NOT CHECKED" if unchecked_signature else "PASSED"))
    print("This shows nothing changed since signing. It does not show who holds the key, that the scene is true, or the time beyond the phone's clock.")
    return 2 if failed else (3 if unchecked_signature else 0)


if __name__ == "__main__":
    sys.exit(main())
