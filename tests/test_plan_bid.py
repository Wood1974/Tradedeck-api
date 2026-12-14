"""Plan takeoff, walkaround sync, Skyline unit matching, estimates, and Shield handoff."""
import importlib
from pathlib import Path

import pytest
from flask import Flask, g

import plan_bid
from skyline_catalog import ITEMS, QUOTE
from tests.fake_db import FakeDb

AUTH = {"Authorization": "Bearer t"}
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def env():
    db = FakeDb()
    db.tables["jobs"] = [{
        "id": "job-1", "owner_id": "user-1", "source": "tradedeck", "title": "Garage",
    }]
    app = Flask(__name__)
    app.register_blueprint(plan_bid.plan_bp)

    @app.before_request
    def _attach():
        g.supabase = db

    return type("Env", (), {"client": app.test_client(), "db": db})()


def test_routes_are_on_the_app():
    from app import app as real
    rules = {rule.rule for rule in real.url_map.iter_rules()}
    for path in (
        "/jobs/<job_id>/plan/takeoff",
        "/jobs/<job_id>/walkaround/sync",
        "/jobs/<job_id>/plan/cost",
        "/jobs/<job_id>/estimates",
        "/jobs/<job_id>/estimates/<estimate_id>/shield-handoff",
        "/skyline/catalog",
        "/skyline/skus/<code>",
    ):
        assert path in rules


def test_catalog_matches_the_ephraim_quote(env):
    denied = env.client.get("/skyline/catalog")
    assert denied.status_code == 401
    body = env.client.get("/skyline/catalog", headers=AUTH).get_json()
    assert body["name"] == "Skyline Builders Supply"
    assert body["place"] == "Ephraim, UT"
    assert body["quote"] == "21512"
    assert body["sales_tax_included"] is False
    assert body["rows"] == 52
    sku = env.client.get("/skyline/skus/2610d", headers=AUTH).get_json()
    assert sku["code"] == "2610D" and sku["unit"] == "ea" and sku["unit_cents"] == 879
    other = env.client.get("/skyline/skus/2410D", headers=AUTH).get_json()
    assert other["unit_cents"] == 579
    assert env.client.get("/skyline/skus/NO-SUCH", headers=AUTH).status_code == 404
    assert ITEMS["2610D"]["name"] == "2X6X10 FIR"
    assert QUOTE["address"].endswith("Ephraim, UT 84627")


def test_takeoff_keeps_measured_quantities_and_blanks_the_rest(env):
    assert env.client.post("/jobs/job-1/plan/takeoff", json={"items": []}).status_code == 401
    body = {
        "items": [
            {"client_id": "traced", "source": "traced", "trade": "Framing", "name": "North wall", "qty": 24, "unit": "lf"},
            {"client_id": "imported", "source": "imported", "trade": "Framing", "name": "Studs", "qty": "7", "unit": "ea", "sku": "2610D"},
            {"client_id": "typed", "source": "typed", "trade": "Framing", "name": "Plates", "qty": 4, "unit": "each"},
            {"client_id": "blank-spec", "source": "traced", "trade": "Framing", "name": "Header", "spec": "", "qty": 2, "unit": "ea"},
            {"client_id": "open", "source": "open_rfi", "trade": "Framing", "name": "Beam", "question": "Species not on the plan", "qty": 12, "unit": "ea"},
            {"client_id": "partial-dim", "source": "traced", "trade": "Concrete", "name": "Slab", "qty": 10, "unit": "sf",
             "dimensions": {"length_ft": 20, "width_ft": None}},
            {"client_id": "dims-only", "source": "traced", "trade": "Concrete", "name": "Pad", "unit": "sf",
             "dimensions": {"length_ft": 20, "width_ft": 10}},
            {"client_id": "no-qty", "source": "typed", "trade": "Roofing", "name": "Underlayment", "unit": "roll"},
        ]
    }
    saved = env.client.post("/jobs/job-1/plan/takeoff", headers=AUTH, json=body)
    assert saved.status_code == 200, saved.get_json()
    out = saved.get_json()
    by_id = {row["client_id"]: row for row in out["takeoff_items"]}
    assert by_id["traced"]["qty"] == 24 and by_id["traced"]["source"] == "traced"
    assert by_id["imported"]["qty"] == 7 and by_id["imported"]["source"] == "imported"
    assert by_id["typed"]["qty"] == 4 and by_id["typed"]["unit"] == "ea"
    rfis = {row["client_id"]: row for row in out["open_rfis"]}
    for key in ("blank-spec", "open", "partial-dim", "dims-only", "no-qty"):
        assert rfis[key]["qty"] is None
        assert rfis[key]["kind"] == "open_rfi"
    assert rfis["open"]["question"] == "Species not on the plan"
    assert rfis["blank-spec"]["question"] == "Spec not on the plan"
    assert rfis["partial-dim"]["question"] == "Dimension not measured"
    assert rfis["dims-only"]["question"] == "Quantity not measured"
    dumped = saved.get_data(as_text=True)
    assert '"qty": 2' not in dumped and '"qty": 12' not in dumped and '"qty": 10' not in dumped
    assert "200" not in dumped
    again = env.client.get("/jobs/job-1/plan/takeoff", headers=AUTH).get_json()
    assert again["takeoff_items"] == out["takeoff_items"]
    assert again["open_rfis"] == out["open_rfis"]


def test_stranger_does_not_see_the_project(env):
    env.db.user_id = "other"
    assert env.client.get("/jobs/job-1/plan/takeoff", headers=AUTH).status_code == 404
    env.db.tables["job_invites"] = [{"id": "i1", "job_id": "job-1", "contractor_id": "other", "status": "invited"}]
    assert env.client.post("/jobs/job-1/plan/takeoff", headers=AUTH, json={"items": []}).status_code == 200


def test_walkaround_splits_measurements_from_questions_and_keeps_retries(env):
    first = {
        "draft_id": "walk-1",
        "updated_at": "2026-12-12T12:00:00Z",
        "voice_transcripts": [{"id": "v1", "text": "I count 40 studs of 2610D"}],
        "photos": [{"id": "p1", "name": "north.jpg", "taken_at": "2026-12-12T12:00:01Z", "content_type": "image/jpeg",
                    "image_base64": "NOT-A-REAL-IMAGE", "latitude": 40.7, "longitude": -111.8}],
        "lidar": {"points": [[12.345, 6.789, 1.0]], "dimensions": [
            {"id": "north", "label": "North wall", "length_ft": 24.5, "trade": "Framing"},
            {"id": "header", "label": "Header", "length_ft": None, "unit": "ft", "trade": "Framing"},
        ]},
        "manual": [
            {"id": "m1", "trade": "Framing", "name": "2x6x10", "sku": "2610D", "qty": 12, "unit": "ea"},
            {"id": "m2", "trade": "Framing", "name": "Blocking", "unit": "ea"},
        ],
    }
    saved = env.client.post("/jobs/job-1/walkaround/sync", headers=AUTH, json=first)
    assert saved.status_code == 200, saved.get_json()
    body = saved.get_json()
    assert body["stale"] is False
    qtys = {row["client_id"]: row for row in body["takeoff_items"]}
    assert qtys["north"]["qty"] == 24.5 and qtys["north"]["unit"] == "ft" and qtys["north"]["source"] == "lidar"
    assert qtys["north"]["qty"] != round(24.5 * 1.02, 2)
    assert qtys["m1"]["qty"] == 12 and qtys["m1"]["source"] == "manual"
    questions = {row["client_id"]: row for row in body["open_questions"]}
    assert questions["v1"]["qty"] is None and questions["v1"]["source"] == "voice"
    assert questions["v1"]["question"] == "I count 40 studs of 2610D"
    assert questions["header"]["qty"] is None
    assert questions["m2"]["qty"] is None
    assert all(row["qty"] != 40 for row in body["takeoff_items"])
    assert body["photos"] == [{"id": "p1", "name": "north.jpg", "taken_at": "2026-12-12T12:00:01Z", "content_type": "image/jpeg"}]
    stored = env.db.tables["walkaround_drafts"][0]["payload"]
    dumped = str(stored)
    assert "NOT-A-REAL-IMAGE" not in dumped and "12.345" not in dumped and "latitude" not in dumped
    assert stored["lidar_point_count"] == 1

    older = dict(first, updated_at="2026-12-12T11:00:00Z", lidar={"dimensions": [
        {"id": "north", "label": "North wall", "length_ft": 99, "unit": "ft"}]})
    stale = env.client.post("/jobs/job-1/walkaround/sync", headers=AUTH, json=older).get_json()
    assert stale["stale"] is True
    assert {row["client_id"]: row["qty"] for row in stale["takeoff_items"]}["north"] == 24.5

    replay = env.client.post("/jobs/job-1/walkaround/sync", headers=AUTH, json=first).get_json()
    assert replay["takeoff_items"] == body["takeoff_items"]
    assert replay["open_questions"] == body["open_questions"]
    fetched = env.client.get("/jobs/job-1/walkaround/walk-1", headers=AUTH).get_json()
    assert fetched["takeoff_items"] == replay["takeoff_items"]


def test_skyline_prices_only_a_matching_unit_and_does_not_assume_overhead(env):
    cost = env.client.post("/jobs/job-1/plan/cost", headers=AUTH, json={
        "lines": [
            {"trade": "Framing", "sku": "2610D", "qty": 10, "unit": "ea"},
            {"trade": "Framing", "sku": "2610D", "qty": 4, "unit": "sheet"},
            {"trade": "Framing", "sku": "2410D", "qty": 1, "unit": "each"},
            {"trade": "Framing", "sku": "NOPE", "qty": 3, "unit": "ea"},
            {"trade": "Framing", "sku": "2610D", "unit": "ea"},
        ],
        "allowances": [{"trade": "Framing", "name": "Blocking allowance", "amount_cents": 5000}],
        "exclusions": ["Permits", "Sales tax"],
    }).get_json()
    by_reason = {(row["sku"], row["reason"]): row for row in cost["lines"]}
    assert by_reason[("2610D", None)]["extension_cents"] == 8790
    assert by_reason[("2610D", "unit_mismatch")]["extension_cents"] is None
    assert by_reason[("2610D", "unit_mismatch")]["catalog_unit"] == "ea"
    assert by_reason[("2410D", None)]["extension_cents"] == 579
    assert by_reason[("NOPE", "unknown_sku")]["priced"] is False
    assert by_reason[("2610D", "quantity_missing")]["qty"] is None
    assert cost["totals"]["materials_cents"] == 8790 + 579
    assert cost["totals"]["allowances_cents"] == 5000
    assert cost["totals"]["overhead_cents"] == 0
    assert cost["totals"]["profit_cents"] == 0
    assert cost["overhead_percent"] == 0 and cost["profit_percent"] == 0
    assert cost["totals"]["sales_tax_included"] is False
    assert cost["exclusions"] == ["Permits", "Sales tax"]
    assert cost["trades"][0]["trade"] == "Framing"
    assert cost["trades"][0]["unpriced"] == 3
    # 6.75% tax is not folded into the total.
    assert cost["totals"]["total_cents"] == 8790 + 579 + 5000


def test_estimate_draws_are_computed_and_shield_handoff_is_idempotent(env):
    payload = {
        "client_id": "est-1",
        "title": "Garage framing",
        "lines": [{"trade": "Framing", "sku": "2610D", "qty": 10, "unit": "ea"}],
        "allowances": [{"trade": "Framing", "name": "Blocking allowance", "amount_cents": 5000}],
        "exclusions": ["Permits"],
        "overhead_percent": 10,
        "profit_percent": 10,
        "draws": [
            {"name": "Materials", "percent": 40, "amount_cents": 1},
            {"name": "Frame", "percent": 60, "amount_cents": 999999},
        ],
        "open_rfis": [{"client_id": "beam", "trade": "Framing", "name": "Beam", "qty": 9, "unit": "ea",
                       "question": "Size not on the plan"}],
    }
    created = env.client.post("/jobs/job-1/estimates", headers=AUTH, json=payload)
    assert created.status_code == 201, created.get_json()
    estimate = created.get_json()
    totals = estimate["snapshot"]["totals"]
    assert totals["materials_cents"] == 8790
    assert totals["overhead_cents"] == 1379
    assert totals["profit_cents"] == 1517
    assert totals["total_cents"] == 16686
    assert [draw["amount_cents"] for draw in estimate["snapshot"]["draws"]] == [6674, 10012]
    assert sum(draw["amount_cents"] for draw in estimate["snapshot"]["draws"]) == 16686
    assert estimate["snapshot"]["open_rfis"][0]["qty"] is None
    assert estimate["shield_share_code"] is None

    replay = env.client.post("/jobs/job-1/estimates", headers=AUTH, json=payload)
    assert replay.status_code == 200
    assert replay.get_json()["estimate_id"] == estimate["estimate_id"]
    assert len(env.db.tables["estimate_snapshots"]) == 1

    changed = dict(payload, title="Different title")
    conflict = env.client.post("/jobs/job-1/estimates", headers=AUTH, json=changed)
    assert conflict.status_code == 409
    assert env.db.tables["estimate_snapshots"][0]["title"] == "Garage framing"

    url = f"/jobs/job-1/estimates/{estimate['estimate_id']}/shield-handoff"
    first = env.client.post(url, headers=AUTH)
    second = env.client.post(url, headers=AUTH)
    assert first.status_code == 200 and first.get_json() == second.get_json()
    locked = first.get_json()
    code = locked["shield_share_code"]
    assert code == plan_bid.shield_share_code(estimate["estimate_id"], estimate["fingerprint"])
    assert locked["shield_handoff_url"] == "https://shield.tradedeckapp.com/handoff?code=" + code
    assert set(code) <= set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
    assert len(code) == 10
    preview = locked["preview"]
    assert preview["total_cents"] == 16686
    assert preview["open_rfi_count"] == 1
    assert preview["supplier"] == "Skyline Builders Supply"
    assert preview["place"] == "Ephraim, UT"
    assert "latitude" not in preview and "photo" not in preview
    listed = env.client.get("/jobs/job-1/estimates", headers=AUTH).get_json()["estimates"]
    assert listed[0]["shield_share_code"] == code
    assert listed[0]["locked_at"] == locked["locked_at"]


def test_draw_percents_must_sum_to_100(env):
    response = env.client.post("/jobs/job-1/estimates", headers=AUTH, json={
        "client_id": "est-bad", "title": "Bad draws",
        "lines": [{"sku": "2410D", "qty": 1, "unit": "ea"}],
        "draws": [{"name": "Only", "percent": 40}],
    })
    assert response.status_code == 400
    assert "100" in response.get_json()["error"]


def test_share_code_depends_on_the_snapshot():
    one = plan_bid.shield_share_code("est-a", "abc")
    assert one == plan_bid.shield_share_code("est-a", "abc")
    assert one != plan_bid.shield_share_code("est-b", "abc")


def test_no_firebase_and_no_local_gps_validator():
    requirements = (ROOT / "requirements.txt").read_text().lower()
    assert "firebase" not in requirements
    source = (ROOT / "plan_bid.py").read_text().lower() + (ROOT / "skyline_catalog.py").read_text().lower()
    assert "firebase" not in source
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("gps_validator")


def test_the_wrong_statute_citation_is_gone():
    """The water-quality section number must not remain in this repo."""
    needle = "19-5-" + "108"
    skip = {".git", "__pycache__", ".venv", "node_modules"}
    found = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in skip for part in path.parts):
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".pdf", ".pyc"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if needle in text:
            found.append(str(path.relative_to(ROOT)))
    assert found == []
