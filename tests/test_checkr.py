"""Checkr start + webhook routes, with Checkr and the database faked."""
import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest
from flask import Flask, g

import checkr_api
import stripe
from tests.fake_db import FakeDb

AUTH = {"Authorization": "Bearer t"}
KEY = "checkr_test_key"


class FakeCheckr:
    def __init__(self):
        self.calls = []

    def __call__(self, path, payload):
        self.calls.append((path, payload))
        if path == "candidates":
            return {"id": "cand_1"}
        return {"id": "inv_1", "invitation_url": "https://apply.checkr.com/invite/inv_1"}


class FakeRefunds:
    def __init__(self):
        self.created = []

    def create(self, **kw):
        self.created.append(kw)
        return SimpleNamespace(id="re_1")


class FakeStripe:
    """Stands in for stripe.checkout.Session: records creates, serves retrievals."""
    def __init__(self):
        self.created, self.sessions = [], {}

    def create(self, **kw):
        self.created.append(kw)
        return SimpleNamespace(url="https://checkout.stripe.com/c/pay/cs_test_1")

    def retrieve(self, sid):
        if sid not in self.sessions:
            raise RuntimeError("no such session")
        return self.sessions[sid]


def paid_session(user="user-1", status="paid", purpose="checkr_fee", amount=2500):
    class S(dict):
        pass
    return S(payment_status=status, metadata={"user_id": user, "purpose": purpose}, amount_total=amount, payment_intent="pi_1")


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("CHECKR_FEE_CENTS", "1500")
    monkeypatch.setenv("CHECKR_ENABLED", "1")
    monkeypatch.setenv("CHECKR_API_KEY", KEY)
    monkeypatch.setenv("CHECKR_PACKAGE", "tasker_standard")
    db, ck = FakeDb(), FakeCheckr()
    db.tables["profiles"] = [{"id": "user-1", "email": "a@b.com", "full_name": "Josh Woodall",
                              "checkr_candidate_id": None, "checkr_status": None}]
    monkeypatch.setattr(checkr_api, "_checkr_post", ck)
    fs = FakeStripe()
    fs.sessions["cs_ok"] = paid_session()
    monkeypatch.setattr(stripe.checkout, "Session", fs)
    fr = FakeRefunds()
    monkeypatch.setattr(stripe, "Refund", fr)
    fs.refunds = fr
    db.tables["profiles"][0]["role"] = "contractor"
    app = Flask(__name__)
    app.register_blueprint(checkr_api.checkr_bp)

    @app.before_request
    def _attach():
        g.supabase = db

    return SimpleNamespace(client=app.test_client(), db=db, checkr=ck, stripe=fs, monkeypatch=monkeypatch)


def profile(env):
    return env.db.tables["profiles"][0]


def signed(event, key=KEY):
    raw = json.dumps(event).encode()
    return raw, {"X-Checkr-Signature": hmac.new(key.encode(), raw, hashlib.sha256).hexdigest(),
                 "Content-Type": "application/json"}


def test_start_requires_auth(env):
    assert env.client.post("/checkr/start").status_code == 401


def test_not_configured_is_503(env):
    env.monkeypatch.delenv("CHECKR_API_KEY")
    r = env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 503 and r.get_json()["error"] == "not_configured"
    assert env.checkr.calls == []


def test_on_hold_without_enable_flag_even_with_keys(env):
    env.monkeypatch.delenv("CHECKR_ENABLED")
    r = env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 503 and r.get_json()["error"] == "not_configured"
    assert env.checkr.calls == []


def test_start_creates_candidate_and_invitation(env):
    r = env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 201
    assert r.get_json()["invitation_url"].startswith("https://apply.checkr.com/")
    (p1, cand), (p2, inv) = env.checkr.calls
    assert p1 == "candidates" and cand["first_name"] == "Josh" and cand["last_name"] == "Woodall"
    assert p2 == "invitations" and inv["package"] == "tasker_standard" and inv["candidate_id"] == "cand_1"
    assert profile(env)["checkr_status"] == "pending" and profile(env)["checkr_candidate_id"] == "cand_1"


def test_start_reuses_existing_candidate(env):
    profile(env)["checkr_candidate_id"] = "cand_9"
    env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"})
    assert [c[0] for c in env.checkr.calls] == ["invitations"]


def test_start_refuses_when_already_cleared(env):
    profile(env)["checkr_status"] = "cleared"
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 409


def test_checkr_failure_is_502_and_leaves_profile(env):
    def boom(path, payload):
        raise RuntimeError("down")
    env.monkeypatch.setattr(checkr_api, "_checkr_post", boom)
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 502
    assert profile(env)["checkr_status"] is None


def test_webhook_rejects_bad_signature(env):
    raw, h = signed({"type": "report.completed"}, key="wrong")
    assert env.client.post("/checkr/webhook", data=raw, headers=h).status_code == 400


def test_webhook_clear_sets_cleared(env):
    profile(env).update(checkr_candidate_id="cand_1", checkr_status="pending")
    raw, h = signed({"type": "report.completed", "data": {"object": {"candidate_id": "cand_1", "result": "clear"}}})
    assert env.client.post("/checkr/webhook", data=raw, headers=h).status_code == 200
    assert profile(env)["checkr_status"] == "cleared" and profile(env)["checkr_cleared_at"]


def test_webhook_consider(env):
    profile(env).update(checkr_candidate_id="cand_1", checkr_status="pending")
    raw, h = signed({"type": "report.completed", "data": {"object": {"candidate_id": "cand_1", "result": "consider"}}})
    env.client.post("/checkr/webhook", data=raw, headers=h)
    assert profile(env)["checkr_status"] == "consider" and "checkr_cleared_at" not in profile(env)


def test_expired_invitation_resets_only_pending(env):
    profile(env).update(checkr_candidate_id="cand_1", checkr_status="pending")
    raw, h = signed({"type": "invitation.expired", "data": {"object": {"candidate_id": "cand_1"}}})
    env.client.post("/checkr/webhook", data=raw, headers=h)
    assert profile(env)["checkr_status"] is None
    profile(env)["checkr_status"] = "cleared"
    env.client.post("/checkr/webhook", data=raw, headers=h)
    assert profile(env)["checkr_status"] == "cleared"


# ── fee: contractor pays Checkr's price + the app fee, before the check runs ──────────────────────────────
def test_fee_is_checkr_price_plus_default_ten_dollars(env):
    r = env.client.get("/checkr/fee", headers=AUTH)
    assert r.status_code == 200
    assert r.get_json() == {"check_cents": 1500, "app_cents": 1000, "total_cents": 2500, "currency": "usd"}


def test_app_fee_is_configurable(env):
    env.monkeypatch.setenv("CHECKR_APP_FEE_CENTS", "1200")
    assert env.client.get("/checkr/fee", headers=AUTH).get_json()["total_cents"] == 2700


def test_no_price_is_never_guessed(env):
    env.monkeypatch.delenv("CHECKR_FEE_CENTS")
    assert env.client.get("/checkr/fee", headers=AUTH).status_code == 503
    assert env.client.post("/checkr/pay", headers=AUTH).status_code == 503
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 503
    assert env.checkr.calls == []


def test_pay_creates_checkout_for_total_and_binds_user(env):
    r = env.client.post("/checkr/pay", headers=AUTH)
    assert r.status_code == 201 and r.get_json()["url"].startswith("https://checkout.stripe.com/")
    kw = env.stripe.created[0]
    assert kw["mode"] == "payment" and kw["line_items"][0]["price_data"]["unit_amount"] == 2500
    assert kw["metadata"] == {"user_id": "user-1", "purpose": "checkr_fee"}
    assert "{CHECKOUT_SESSION_ID}" in kw["success_url"]


def test_pay_is_for_contractors_only(env):
    profile(env)["role"] = "sub"
    assert env.client.post("/checkr/pay", headers=AUTH).status_code == 403
    assert env.stripe.created == []


def test_pay_refuses_when_check_already_started_or_cleared(env):
    for status in ("pending", "cleared"):
        profile(env)["checkr_status"] = status
        assert env.client.post("/checkr/pay", headers=AUTH).status_code == 409
    assert env.stripe.created == []


def test_start_without_payment_is_402_and_runs_nothing(env):
    assert env.client.post("/checkr/start", headers=AUTH).status_code == 402
    assert env.checkr.calls == []


def test_start_with_unpaid_or_foreign_or_wrong_purpose_session_is_402(env):
    env.stripe.sessions["cs_unpaid"] = paid_session(status="unpaid")
    env.stripe.sessions["cs_other"] = paid_session(user="someone-else")
    env.stripe.sessions["cs_wrong"] = paid_session(purpose="escrow")
    for sid in ("cs_unpaid", "cs_other", "cs_wrong", "cs_missing"):
        assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": sid}).status_code == 402
    assert env.checkr.calls == [] and profile(env)["checkr_status"] is None


def test_paid_session_is_consumed_once(env):
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 201
    fee = env.db.tables["checkr_fees"][0]
    assert fee["session_id"] == "cs_ok" and fee["used_at"] and fee["amount_cents"] == 2500
    profile(env)["checkr_status"] = None   # even if the status were reset, the same payment cannot run a second check
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 409


def test_failed_start_keeps_the_payment_usable_for_a_retry(env):
    good = env.checkr
    def boom(path, payload):
        raise RuntimeError("down")
    env.monkeypatch.setattr(checkr_api, "_checkr_post", boom)
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 502
    assert env.db.tables["checkr_fees"][0].get("used_at") is None
    env.monkeypatch.setattr(checkr_api, "_checkr_post", good)
    assert env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 201


# ── refunds: only while the check has not started ────────────────────────────────────────────────────
def test_refund_returns_the_fee_when_check_never_started(env):
    r = env.client.post("/checkr/refund", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 200 and r.get_json()["refunded"] is True
    assert env.stripe.refunds.created == [{"payment_intent": "pi_1", "idempotency_key": "checkr-refund-cs_ok"}]
    assert env.db.tables["checkr_fees"][0]["refunded_at"]


def test_refund_is_idempotent(env):
    env.client.post("/checkr/refund", headers=AUTH, json={"session_id": "cs_ok"})
    r = env.client.post("/checkr/refund", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 200 and r.get_json()["already"] is True
    assert len(env.stripe.refunds.created) == 1


def test_no_refund_once_the_check_started(env):
    env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"})
    r = env.client.post("/checkr/refund", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 409 and r.get_json()["error"] == "check_started"
    assert env.stripe.refunds.created == []


def test_refunded_payment_cannot_start_a_check(env):
    env.client.post("/checkr/refund", headers=AUTH, json={"session_id": "cs_ok"})
    r = env.client.post("/checkr/start", headers=AUTH, json={"session_id": "cs_ok"})
    assert r.status_code == 409 and r.get_json()["error"] == "payment_refunded"
    assert env.checkr.calls == []


def test_refund_needs_a_paid_session_of_this_user(env):
    env.stripe.sessions["cs_other"] = paid_session(user="someone-else")
    env.stripe.sessions["cs_unpaid"] = paid_session(status="unpaid")
    for sid in ("cs_other", "cs_unpaid", "cs_missing", None):
        assert env.client.post("/checkr/refund", headers=AUTH, json={"session_id": sid}).status_code == 402
    assert env.stripe.refunds.created == []


def test_stripe_refund_failure_is_502_and_not_marked_refunded(env):
    def boom(**kw):
        raise RuntimeError("stripe down")
    env.monkeypatch.setattr(env.stripe.refunds, "create", boom)
    assert env.client.post("/checkr/refund", headers=AUTH, json={"session_id": "cs_ok"}).status_code == 502
    assert not env.db.tables["checkr_fees"][0].get("refunded_at")
