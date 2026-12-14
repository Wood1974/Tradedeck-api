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


# ── read-only drafts, fingerprint, contractor view ────────────────────────────────────────────────────
def test_run_stores_and_returns_a_fingerprint_of_the_exact_result(env):
    r = run(env).get_json()
    row = env.db.tables["takeoff_runs"][0]
    assert r["fingerprint"] == row["result_sha256"] == takeoff_api.fingerprint(r["result"])
    changed = dict(r["result"], summary="edited")
    assert takeoff_api.fingerprint(changed) != r["fingerprint"]


def test_fingerprint_ignores_key_order(env):
    assert takeoff_api.fingerprint({"a": 1, "b": [1, 2]}) == takeoff_api.fingerprint({"b": [1, 2], "a": 1})


def invited(env, status="invited"):
    env.db.tables["takeoff_runs"] = [{"id": "r1", "job_id": "job-1", "user_id": "owner-9", "role": "homeowner", "status": "done",
                                      "result": {"summary": "S"}, "result_sha256": "abc", "created_at": "t", "files": ["owner-9/job-1/secret.jpg"]}]
    env.db.tables["jobs"][0]["owner_id"] = "owner-9"
    env.db.tables["job_invites"].append({"id": "i1", "job_id": "job-1", "contractor_id": "user-1", "status": status})


def test_invited_contractor_reads_the_homeowners_draft_unverified_and_without_files(env):
    invited(env)
    body = env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"]
    assert body["result"] == {"summary": "S"} and body["verified"] is False and body["source"] == "homeowner"
    assert body["fingerprint"] == "abc" and "You decide the real materials" in body["notice"]
    assert "files" not in body and "secret" not in str(body)


def test_uninvited_or_declined_contractor_cannot_read_it(env):
    invited(env, status="declined")
    assert env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).status_code == 404
    env.db.tables["job_invites"].clear()
    assert env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).status_code == 404


def test_owner_reads_their_own_and_a_contractors_own_run_is_never_shown_as_the_homeowners(env):
    run(env)                                                    # user-1 is the owner here
    assert env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"]["source"] == "homeowner"
    env.db.tables["takeoff_runs"][0]["role"] = "contractor"
    assert env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"] is None


def test_project_without_a_homeowner_draft_returns_null(env):
    assert env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"] is None


# ── Utah code table ────────────────────────────────────────────────────────────────────────────────────────────
import utah_code


def test_code_table_rows_are_sourced_dated_and_from_the_adopted_codes():
    allowed_hosts = ("https://le.utah.gov/", "https://codes.iccsafe.org/")
    for r in utah_code.TABLE:
        assert r["source_url"].startswith(allowed_hosts), r["id"]
        assert r["verified_on"] == utah_code.VERIFIED_ON and r["summary"] and r["section"] and r["title"], r["id"]
        assert r["code"] in ("IRC", "IBC", "Other codes"), r["id"]
        assert r["edition"] in ("2021", "2024", "various"), r["id"]
    assert len({r["id"] for r in utah_code.TABLE}) == len(utah_code.TABLE)
    irc = [r for r in utah_code.TABLE if r["code"] == "IRC"]
    assert irc and all(r["edition"] == "2021" for r in irc)           # the IRC edition Utah adopted
    assert any(r["id"] == "adopt-ibc" and r["edition"] == "2024" for r in utah_code.TABLE)


def test_snow_load_table_has_the_29_listed_towns():
    assert len(utah_code.UTAH_GROUND_SNOW_LOAD) == 29
    assert utah_code.snow_load_for_county("Wasatch County")[0]["ground_snow_load_psf"] == 60
    assert utah_code.snow_load_for_county("Nowhere") == []


def test_result_gets_verified_references_for_the_topics_the_model_chose(env):
    env.calls.payload = dict(GOOD, code_topics=["stairs", "guards", "bogus_topic", "stairs"])
    res = run(env).get_json()["result"]
    assert res["code_topics"] == ["stairs", "guards"]
    ids = {r["id"] for r in res["code_references"]}
    assert {"irc-r311-7-5", "irc-r312-1", "adopt-irc", "adopt-ibc"} <= ids and "irc-r105-2-decks" not in ids
    assert "building department" in res["code_disclaimer"]


def test_snow_load_reference_attached_for_decks_in_a_listed_county(env):
    env.calls.payload = dict(GOOD, code_topics=["deck_design"])
    res = run(env).get_json()["result"]
    assert res["snow_load_reference"][0]["town"] == "Heber City"      # job county is Wasatch


def test_model_is_told_to_choose_topics_not_write_section_numbers(env):
    run(env)
    assert "code_topics" in takeoff_api.SYSTEM and "Do NOT write code section numbers" in takeoff_api.SYSTEM
    assert "stairs" in env.calls.model[0][1]


# ── sharing with invited contractors: measurements always (labelled), photos only if the homeowner chose ─────
def seed_shared(env, share):
    invited(env)
    row = env.db.tables["takeoff_runs"][0]
    row.update(description="Rotted deck, 3 steps", measurements={"Deck length": "20 ft"}, share_files=share,
               files=["owner-9/job-1/a.jpg", "owner-9/job-1/plans.pdf"])
    env.monkeypatch.setattr(takeoff_api, "_signed_url", lambda p: "https://signed.example/" + p.split("/")[-1])


def test_contractor_gets_the_homeowners_notes_and_measurements_labelled_theirs(env):
    seed_shared(env, False)
    run = env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"]
    assert run["homeowner_notes"] == "Rotted deck, 3 steps" and run["homeowner_measurements"] == {"Deck length": "20 ft"}
    assert run["verified"] is False


def test_photos_only_if_the_homeowner_shared_them(env):
    seed_shared(env, False)
    run = env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"]
    assert run["photos_shared"] is False and run["photos"] == []
    seed_shared(env, True)
    run = env.client.get("/takeoff/for-project?job_id=job-1", headers=AUTH).get_json()["run"]
    assert run["photos_shared"] is True
    assert run["photos"] == [{"url": "https://signed.example/a.jpg", "kind": "image"}, {"url": "https://signed.example/plans.pdf", "kind": "pdf"}]
    assert "owner-9/job-1" not in str(run)                                # signed links only, never storage paths


def test_share_choice_is_stored_with_the_run_and_defaults_to_not_sharing(env):
    run(env)
    assert env.db.tables["takeoff_runs"][0]["share_files"] is False
    env.db.tables["takeoff_runs"].clear()
    run(env, share_files=True)
    assert env.db.tables["takeoff_runs"][0]["share_files"] is True
    env.db.tables["takeoff_runs"].clear()
    run(env, share_files="yes")                                            # only a real true counts
    assert env.db.tables["takeoff_runs"][0]["share_files"] is False


def test_more_measurements_are_kept_and_bounded(env):
    run(env, measurements={f"m{i}": "1 ft" for i in range(40)})
    assert len(env.db.tables["takeoff_runs"][0]["measurements"]) == 30
