"""Invite-email route, with Resend and the database faked."""
from types import SimpleNamespace

import pytest
from flask import Flask, g

import invites_api
from tests.fake_db import FakeDb

AUTH = {"Authorization": "Bearer t"}


class FakeResend:
    def __init__(self):
        self.calls, self.fail = [], False

    def post(self, url, json=None, timeout=None, headers=None):
        self.calls.append((url, json, headers))
        if self.fail:
            raise RuntimeError("resend down")
        return SimpleNamespace(raise_for_status=lambda: None)


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_test")
    monkeypatch.setenv("INVITE_FROM", "TradeDeck <invites@tradedeckapp.com>")
    monkeypatch.setenv("INVITE_EMAILS_ENABLED", "1")
    db, rs = FakeDb(), FakeResend()
    db.tables["jobs"] = [{"id": "job-1", "owner_id": "user-1", "title": "Kitchen remodel", "location": "Park City",
                          "county": "Summit", "rate": "$80k", "status": "open", "source": "tradedeck"}]
    db.tables["gc_invites"] = [{"id": "inv-1", "job_id": "job-1", "invited_by": "user-1", "email": "gc@x.com", "name": "Sam"}]
    db.tables["profiles"] = [{"id": "user-1", "full_name": "Hannah Home", "email": "hannah@x.com"}]
    monkeypatch.setattr(invites_api, "requests", rs)
    app = Flask(__name__)
    app.register_blueprint(invites_api.invites_bp)

    @app.before_request
    def _attach():
        g.supabase = db

    return SimpleNamespace(client=app.test_client(), db=db, resend=rs, monkeypatch=monkeypatch)


def send(env, **body):
    return env.client.post("/invites/email", headers=AUTH, json={"job_id": "job-1", "email": "gc@x.com", **body})


def test_requires_auth(env):
    assert env.client.post("/invites/email", json={}).status_code == 401


def test_off_unless_enabled_and_configured(env):
    for var in ("INVITE_EMAILS_ENABLED", "RESEND_API_KEY", "INVITE_FROM"):
        env.monkeypatch.delenv(var)
        r = send(env)
        assert r.status_code == 503 and r.get_json()["error"] == "not_configured"
        env.monkeypatch.setenv("INVITE_EMAILS_ENABLED", "1"); env.monkeypatch.setenv("RESEND_API_KEY", "re_test")
        env.monkeypatch.setenv("INVITE_FROM", "TradeDeck <invites@tradedeckapp.com>")
    assert env.resend.calls == []


def test_sends_one_plain_text_email_with_reply_to_the_homeowner(env):
    r = send(env)
    assert r.status_code == 200 and r.get_json()["sent"] is True
    url, payload, headers = env.resend.calls[0]
    assert url == "https://api.resend.com/emails"
    assert payload["to"] == ["gc@x.com"] and payload["reply_to"] == "hannah@x.com"
    assert payload["from"].endswith("<invites@tradedeckapp.com>")
    assert "Hannah Home invited you to bid" in payload["subject"]
    assert "Kitchen remodel" in payload["text"] and "Hi Sam," in payload["text"] and "gc@x.com" in payload["text"]
    assert headers["Idempotency-Key"] == "gc-invite-inv-1" and headers["Authorization"] == "Bearer re_test"
    assert env.db.tables["gc_invites"][0]["emailed_at"]


def test_each_invitation_is_emailed_once(env):
    send(env)
    assert send(env).status_code == 409
    assert len(env.resend.calls) == 1


def test_only_the_project_owner_can_send(env):
    env.db.tables["jobs"][0]["owner_id"] = "someone-else"
    assert send(env).status_code == 404
    assert env.resend.calls == []


def test_must_be_an_existing_invitation_of_this_user(env):
    assert send(env, email="stranger@x.com").status_code == 404          # never saved: cannot use this to email anyone
    env.db.tables["gc_invites"][0]["invited_by"] = "someone-else"
    assert send(env).status_code == 404
    assert env.resend.calls == []


def test_closed_project_is_refused(env):
    env.db.tables["jobs"][0]["status"] = "filled"
    assert send(env).status_code == 409 and env.resend.calls == []


def test_resend_failure_is_502_and_not_marked_sent(env):
    env.resend.fail = True
    assert send(env).status_code == 502
    assert not env.db.tables["gc_invites"][0].get("emailed_at")
