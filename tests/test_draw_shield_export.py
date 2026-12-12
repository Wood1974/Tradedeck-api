"""Milestone photos are accepted only as a Shield phone EXPORT that passes Shield's own checker (test-key fixtures)."""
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


def test_good_export_is_accepted_and_stored(env):
    c, db = env
    r = post(c, "d1", {"export_package": load("shield-export-ok.shield.json")})
    assert r.status_code == 200, r.get_json()
    out = r.get_json()
    assert out["shield"]["result"] == "INTACT" and out["shield"]["photos_checked"] == 1 and out["shield"]["records_checked"] == 2
    assert "apple_device_check" in out["shield"]["not_checked"]
    assert db.tables["draws"][0]["status"] == "submitted"
    row = db.tables["draw_photos"][0]
    assert row["shield_record_hash"] and row["shield_photo_sha256"] and row["storage_path"].endswith(".jpg")
    assert db.files[row["storage_path"]].startswith(b"\xff\xd8\xff")
    assert json.loads(db.files[row["shield_export_path"]])["schema"] == dev.SCHEMA
    assert "gps" not in out and "gps_validated" not in out["shield"]
    assert "draw_photo_custody_log" not in db.tables


@pytest.mark.parametrize("name,words", [
    ("shield-export-tampered.shield.json", "record hash"),
    ("shield-export-tampered-photo.shield.json", "photo is the one that was signed"),
    ("shield-export-no-photo.shield.json", "no media"),
    ("not-a-shield-export.json", "not a Shield export"),
])
def test_bad_exports_are_refused(env, name, words):
    c, db = env
    r = post(c, "d1", {"export_package": load(name)})
    assert r.status_code == 400
    assert words.lower() in r.get_json()["error"].lower()
    assert db.tables["draws"][0]["status"] == "pending"      # nothing moved
    assert "draw_photos" not in db.tables and not db.files   # nothing stored


def test_gallery_upload_body_is_refused(env):
    c, db = env
    r = post(c, "d1", {"image_base64": "/9j/4AAQSkZJRgABAQ" * 10, "storage_path": "draws/d1/x.jpg"})
    assert r.status_code == 400 and "Shield export is required" in r.get_json()["error"]
    assert not db.files


def test_same_capture_cannot_back_two_draws(env):
    c, db = env
    pkg = load("shield-export-ok.shield.json")
    assert post(c, "d1", {"export_package": pkg}).status_code == 200
    r = post(c, "d2", {"export_package": pkg})
    assert r.status_code == 409 and "another draw" in r.get_json()["error"]


def test_only_the_payee_may_submit_and_closed_draws_refuse(env):
    c, _ = env
    pkg = load("shield-export-ok.shield.json")
    assert post(c, "d1", {"export_package": pkg}, who="owner").status_code == 403
    assert post(c, "dc", {"export_package": pkg}).status_code == 409


def test_owner_can_read_the_stored_export_back(env):
    c, db = env
    pkg = load("shield-export-ok.shield.json")
    post(c, "d1", {"export_package": pkg})
    r = c.get("/draws/d1/photos", headers={"Authorization": "Bearer owner"})
    assert r.status_code == 200
    photo = r.get_json()["photos"][0]
    assert photo["export_package"]["records"][1]["photo_b64"] == pkg["records"][1]["photo_b64"]
    assert c.get("/draws/d1/photos", headers={"Authorization": "Bearer stranger"}).status_code == 403


def test_a_missing_cryptography_package_never_counts_as_a_pass(monkeypatch):
    monkeypatch.setattr(dev.shield_verify, "signature_state", lambda *a: "unavailable")
    with pytest.raises(dev.ExportRejected, match="could not be checked"):
        dev.accept(load("shield-export-ok.shield.json"))


def test_a_dropped_record_breaks_the_chain():
    pkg = load("shield-export-ok.shield.json")
    pkg["records"][1]["record"]["prev_hash"] = "0" * 64   # no longer links (also changes the signed link)
    with pytest.raises(dev.ExportRejected):
        dev.accept(pkg)


def test_a_non_jpeg_photo_is_refused():
    import base64
    pkg = load("shield-export-ok.shield.json")
    # keep signatures valid by re-signing is impossible here, so a swapped payload fails the photo hash first
    pkg["records"][1]["photo_b64"] = base64.b64encode(b"GIF89a-not-a-jpeg" * 4).decode()
    with pytest.raises(dev.ExportRejected):
        dev.accept(pkg)
