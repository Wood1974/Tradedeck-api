"""AI takeoff route, with the model, storage and database faked."""
from types import SimpleNamespace

import pytest
from flask import Flask, g

import takeoff_api
from tests.fake_db import FakeDb

AUTH = {"Authorization": "Bearer t"}
GOOD = {
    "summary": "Replace a 14x20 deck.",
    "work_items": [{"trade": "Framing", "description": "Frame new deck", "notes": "",
                    "materials": [{"name": "Pressure-treated 2x10", "spec": "16 ft", "qty_low": 24, "qty_high": 30,
                                   "unit": "ea", "confidence": "medium", "basis": "14x20 at 16 in on center"}]}],
    "assumptions": ["Joists 16 in on center"], "missing_info": ["Footing depth?"],
    "cost_range": {"low_usd": 9000, "high_usd": 15000, "basis": "materials + labour, Wasatch", "confidence": "low"},
}


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("TAKEOFF_ENABLED", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    db = FakeDb()
    db.tables["jobs"] = [{"id": "job-1", "owner_id": "user-1", "title": "Deck", "trade": "Carpentry", "location": "Heber",
                          "county": "Wasatch", "description": "New deck", "source": "tradedeck", "status": "open"}]
    db.tables["job_invites"] = []
    calls = SimpleNamespace(model=[], fail=False, payload=None)

    def fake_model(blocks, text):
        calls.model.append((blocks, text))
        if calls.fail:
            raise RuntimeError("model down")
        return dict(calls.payload if calls.payload is not None else GOOD), "test-model"

    monkeypatch.setattr(takeoff_api, "_call_model", fake_model)
    monkeypatch.setattr(takeoff_api, "_download", lambda p: b"\xff\xd8fake")
    app = Flask(__name__)
    app.register_blueprint(takeoff_api.takeoff_bp)

    @app.before_request
    def _attach():
        g.supabase = db

    return SimpleNamespace(client=app.test_client(), db=db, calls=calls, monkeypatch=monkeypatch)


def run(env, **over):
    body = {"job_id": "job-1", "files": ["user-1/job-1/a.jpg"], "description": "Rotted deck", "measurements": {"deck": "14x20 ft"}}
    body.update(over)
    return env.client.post("/takeoff/run", headers=AUTH, json=body)


def test_requires_auth(env):
    assert env.client.post("/takeoff/run", json={}).status_code == 401


def test_off_unless_enabled_so_no_model_cost(env):
    env.monkeypatch.delenv("TAKEOFF_ENABLED")
    assert run(env).status_code == 503
    assert env.calls.model == []


def test_homeowner_gets_a_cleaned_draft_with_the_disclaimer_and_it_is_stored(env):
    r = run(env)
    assert r.status_code == 200
    res = r.get_json()["result"]
    assert res["work_items"][0]["materials"][0]["qty_low"] == 24 and "Not a bid" in res["disclaimer"]
    row = env.db.tables["takeoff_runs"][0]
    assert row["role"] == "homeowner" and row["status"] == "done" and row["measurements"] == {"deck": "14x20 ft"}
    blocks, text = env.calls.model[0]
    assert blocks[0]["type"] == "image" and "14x20 ft" in text and "treat only these as known" in text


def test_one_takeoff_per_user_per_project(env):
    assert run(env).status_code == 200
    r = run(env)
    assert r.status_code == 409 and r.get_json()["error"] == "allowance_used"
    assert len(env.calls.model) == 1


def test_failed_model_does_not_use_the_allowance(env):
    env.calls.fail = True
    assert run(env).status_code == 502
    env.calls.fail = False
    assert run(env).status_code == 200


def test_empty_result_is_422_and_does_not_use_the_allowance(env):
    env.calls.payload = {"summary": "x", "work_items": [], "assumptions": [], "missing_info": []}
    assert run(env).status_code == 422
    env.calls.payload = None
    assert run(env).status_code == 200


def test_invited_contractor_gets_one_too_uninvited_gets_none(env):
    env.db.tables["jobs"][0]["owner_id"] = "someone-else"
    assert run(env, files=["user-1/job-1/a.jpg"]).status_code == 404          # not invited
    env.db.tables["job_invites"].append({"id": "i1", "job_id": "job-1", "contractor_id": "user-1", "status": "invited"})
    assert run(env).status_code == 200
    assert env.db.tables["takeoff_runs"][0]["role"] == "contractor"
    assert run(env).status_code == 409


def test_declined_contractor_cannot_run(env):
    env.db.tables["jobs"][0]["owner_id"] = "someone-else"
    env.db.tables["job_invites"].append({"id": "i1", "job_id": "job-1", "contractor_id": "user-1", "status": "declined"})
    assert run(env).status_code == 404


def test_files_must_be_in_the_callers_own_folder_for_this_project(env):
    for bad in (["user-2/job-1/a.jpg"], ["user-1/job-2/a.jpg"], ["user-1/job-1/../x/a.jpg"], ["user-1/job-1/a.exe"], [123]):
        assert run(env, files=bad).status_code == 400
    assert env.calls.model == []


def test_file_count_is_bounded(env):
    assert run(env, files=[]).status_code == 400
    assert run(env, files=[f"user-1/job-1/{i}.jpg" for i in range(9)]).status_code == 400


def test_pdf_plans_are_sent_as_documents(env):
    run(env, files=["user-1/job-1/plans.pdf"])
    assert env.calls.model[0][0][0]["type"] == "document"


def test_oversize_file_refused(env):
    env.monkeypatch.setattr(takeoff_api, "_download", lambda p: b"x" * (takeoff_api.MAX_FILE_BYTES + 1))
    assert run(env).status_code == 400 and env.calls.model == []


def test_daily_cap_is_a_cost_ceiling(env):
    env.monkeypatch.setenv("TAKEOFF_DAILY_CAP", "1")
    env.db.tables["takeoff_runs"] = [{"id": "x", "job_id": "other", "user_id": "u9", "status": "done",
                                      "created_at": takeoff_api.datetime.now(takeoff_api.timezone.utc).isoformat()}]
    assert run(env).status_code == 429 and env.calls.model == []


def test_model_output_is_sanitised(env):
    env.calls.payload = {"summary": "s", "assumptions": ["a"] * 40, "missing_info": [],
                         "work_items": [{"trade": "", "description": "ok", "materials": [
                             {"name": "reversed", "qty_low": 10, "qty_high": 2, "unit": "ea", "confidence": "bogus"},
                             {"name": "negative", "qty_low": -1, "qty_high": 2, "unit": "ea", "confidence": "high"},
                             {"name": "", "qty_low": 1, "qty_high": 2, "unit": "ea", "confidence": "high"},
                             "not a dict"]}, {"description": ""}, "junk"],
                         "cost_range": {"low_usd": 5000, "high_usd": 100, "basis": "b", "confidence": "high"}}
    res = run(env).get_json()["result"]
    mats = res["work_items"][0]["materials"]
    assert len(res["work_items"]) == 1 and res["work_items"][0]["trade"] == "General"
    assert len(mats) == 1 and (mats[0]["qty_low"], mats[0]["qty_high"], mats[0]["confidence"]) == (2, 10, "low")
    assert len(res["assumptions"]) == 25
    assert res["cost_range"]["low_usd"] == 100 and res["cost_range"]["high_usd"] == 5000


def test_mine_returns_only_the_callers_saved_run(env):
    assert env.client.get("/takeoff/mine?job_id=job-1", headers=AUTH).get_json()["run"] is None
    run(env)
    assert env.client.get("/takeoff/mine?job_id=job-1", headers=AUTH).get_json()["run"]["role"] == "homeowner"
    env.db.tables["takeoff_runs"][0]["user_id"] = "someone-else"
    assert env.client.get("/takeoff/mine?job_id=job-1", headers=AUTH).get_json()["run"] is None


def test_mine_says_whether_takeoffs_are_on_so_the_app_can_skip_uploading(env):
    assert env.client.get("/takeoff/mine?job_id=job-1", headers=AUTH).get_json()["enabled"] is True
    env.monkeypatch.delenv("TAKEOFF_ENABLED")
    assert env.client.get("/takeoff/mine?job_id=job-1", headers=AUTH).get_json()["enabled"] is False
