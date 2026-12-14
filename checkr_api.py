"""Checkr background checks for TradeDeck profiles.

Flow: Profile "Start Background Check" -> POST /checkr/start (auth) -> we create a Checkr candidate (once) and a
hosted invitation -> the browser is sent to Checkr's invitation_url, where Checkr collects the FCRA disclosure,
consent, SSN/DOB and runs the report -> Checkr calls POST /checkr/webhook -> we set profiles.checkr_status.

Configuration (Render env):
  CHECKR_API_KEY  - Checkr secret API key. Also the key Checkr signs webhooks with.
  CHECKR_PACKAGE  - package slug from the Checkr dashboard (Account Settings -> Packages).
  CHECKR_ENABLED  - must be "1" to start checks. Unset = ON HOLD (holding message), even with keys present.
  CHECKR_BASE_URL - optional; https://api.checkr-staging.com for staging keys. Default production.
Fee (contractor pays, charged BEFORE the check runs):
  CHECKR_FEE_CENTS      - what Checkr charges TradeDeck for the chosen package, in cents. Unset = not_configured:
                          no price is ever guessed.
  CHECKR_APP_FEE_CENTS  - flat amount added on top for app costs. Default 1000 ($10).
  Total charged = CHECKR_FEE_CENTS + CHECKR_APP_FEE_CENTS, as one Stripe Checkout payment (card details never touch
  this service). GET /checkr/fee shows the breakdown, POST /checkr/pay returns the Checkout URL, and POST
  /checkr/start must carry the paid session_id: it is verified with Stripe (paid, this user, this purpose) and
  consumed once in the service-only table checkr_fees. If starting the check fails after payment, the same
  session_id can be retried, or POST /checkr/refund returns the whole fee (card refund via Stripe) as long as
  the check was never started. Once a check has started the fee is not refundable here (Checkr has run it).
While CHECKR_API_KEY or CHECKR_PACKAGE is unset, /checkr/start answers 503 {"error": "not_configured"} and the
frontend shows its holding message, so the feature turns on by adding the env vars, with no code change.

Privacy: SSN, DOB and report contents never reach this service. We keep only the candidate id and a status.
Status values written to profiles.checkr_status: pending | cleared | consider | suspended | canceled | dispute.
'cleared' is the only value profiles_public.background_verified treats as verified.
"""
import hashlib
import hmac
import json
import logging
import os

import requests
import stripe
from flask import Blueprint, g, jsonify, request

from auth import require_auth, utc_now_iso
from config import get_env

log = logging.getLogger(__name__)
checkr_bp = Blueprint("checkr", __name__, url_prefix="/checkr")

DEFAULT_BASE_URL = "https://api.checkr.com"
TIMEOUT = 20
# Checkr report.result -> our checkr_status
RESULT_STATUS = {"clear": "cleared", "consider": "consider"}
# Report lifecycle events that end a check without a clear/consider result
REPORT_EVENT_STATUS = {
    "report.suspended": "suspended",
    "report.canceled": "canceled",
    "report.disputed": "dispute",
}


def _enabled():
    """Master switch. Checkr is ON HOLD unless CHECKR_ENABLED=1, even with keys set."""
    return os.environ.get("CHECKR_ENABLED", "").strip() == "1"


def _config():
    key = os.environ.get("CHECKR_API_KEY", "").strip()
    package = os.environ.get("CHECKR_PACKAGE", "").strip()
    base = (os.environ.get("CHECKR_BASE_URL", "").strip() or DEFAULT_BASE_URL).rstrip("/")
    return key, package, base


def _checkr_post(path, payload):
    key, _package, base = _config()
    resp = requests.post(f"{base}/v1/{path}", json=payload, auth=(key, ""), timeout=TIMEOUT)
    if resp.status_code >= 400:
        log.error("Checkr %s failed: %s %s", path, resp.status_code, resp.text[:500])
        resp.raise_for_status()
    return resp.json()


def _split_name(full_name):
    parts = (full_name or "").strip().split()
    if not parts:
        return None, None
    if len(parts) == 1:
        return parts[0], None
    return parts[0], " ".join(parts[1:])


DEFAULT_APP_FEE_CENTS = 1000
FEE_PURPOSE = "checkr_fee"


def _int_env(name):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value >= 0 else None


def _fee():
    """(check_cents, app_cents) or None when the owner has not set Checkr's price. Never guessed."""
    check = _int_env("CHECKR_FEE_CENTS")
    if check is None or check <= 0:
        return None
    app_fee = _int_env("CHECKR_APP_FEE_CENTS")
    return check, (DEFAULT_APP_FEE_CENTS if app_fee is None else app_fee)


def _ready():
    key, package, _base = _config()
    return _enabled() and bool(key) and bool(package) and _fee() is not None


@checkr_bp.route("/fee", methods=["GET"])
@require_auth
def fee():
    if not _ready():
        return jsonify({"error": "not_configured"}), 503
    check, app_fee = _fee()
    return jsonify({"check_cents": check, "app_cents": app_fee, "total_cents": check + app_fee, "currency": "usd"})


@checkr_bp.route("/pay", methods=["POST"])
@require_auth
def pay():
    """Create the Stripe Checkout payment for the check. Nothing is charged until the contractor pays on Stripe."""
    if not _ready():
        return jsonify({"error": "not_configured"}), 503
    rows = g.supabase.table("profiles").select("id,role,checkr_status").eq("id", g.user_id).limit(1).execute().data
    if not rows:
        return jsonify({"error": "Profile not found"}), 404
    if rows[0].get("role") != "contractor":
        return jsonify({"error": "Background checks are offered to contractors"}), 403
    if rows[0].get("checkr_status") in ("cleared", "pending"):
        return jsonify({"error": "already_started"}), 409
    check, app_fee = _fee()
    base_url = get_env("APP_URL", "https://tradedeckapp.com")
    try:
        session = stripe.checkout.Session.create(
            mode="payment",
            line_items=[{
                "quantity": 1,
                "price_data": {
                    "currency": "usd",
                    "unit_amount": check + app_fee,
                    "product_data": {"name": "TradeDeck background check",
                                     "description": "Checkr background check plus TradeDeck app fee"},
                },
            }],
            metadata={"user_id": str(g.user_id), "purpose": FEE_PURPOSE},
            success_url=f"{base_url}/contractor/profile?checkr_session={{CHECKOUT_SESSION_ID}}",
            cancel_url=f"{base_url}/contractor/profile?checkr_fee=cancelled",
        )
    except Exception:
        log.exception("Could not create Checkr fee session for %s", g.user_id)
        return jsonify({"error": "Could not start payment. Try again later."}), 502
    return jsonify({"url": session.url}), 201


def _verify_paid_session(session_id):
    """Return (ok, error_response). The session must be paid, ours, and not already used for a started check."""
    if not session_id or not isinstance(session_id, str):
        return False, (jsonify({"error": "payment_required"}), 402)
    try:
        session = stripe.checkout.Session.retrieve(session_id)
    except Exception:
        log.exception("Could not retrieve Checkout session %s", session_id)
        return False, (jsonify({"error": "payment_required"}), 402)
    meta = session.get("metadata") or {}
    if (session.get("payment_status") != "paid" or meta.get("purpose") != FEE_PURPOSE
            or meta.get("user_id") != str(g.user_id)):
        return False, (jsonify({"error": "payment_required"}), 402)
    existing = g.supabase.table("checkr_fees").select("session_id,used_at,refunded_at").eq("session_id", session_id).limit(1).execute().data
    if existing and existing[0].get("refunded_at"):
        return False, (jsonify({"error": "payment_refunded"}), 409)
    if existing and existing[0].get("used_at"):
        return False, (jsonify({"error": "payment_already_used"}), 409)
    if not existing:
        g.supabase.table("checkr_fees").insert({
            "session_id": session_id, "user_id": str(g.user_id),
            "amount_cents": session.get("amount_total"), "paid_at": utc_now_iso(),
        }).execute()
    return True, None


@checkr_bp.route("/refund", methods=["POST"])
@require_auth
def refund():
    """Give the fee back (full amount, to the card) when the check was never started. Idempotent per session."""
    session_id = (request.get_json(silent=True) or {}).get("session_id")
    if not session_id or not isinstance(session_id, str):
        return jsonify({"error": "payment_required"}), 402
    try:
        session = stripe.checkout.Session.retrieve(session_id)
    except Exception:
        log.exception("Could not retrieve Checkout session %s", session_id)
        return jsonify({"error": "payment_required"}), 402
    meta = session.get("metadata") or {}
    if (session.get("payment_status") != "paid" or meta.get("purpose") != FEE_PURPOSE
            or meta.get("user_id") != str(g.user_id)):
        return jsonify({"error": "payment_required"}), 402
    rows = g.supabase.table("checkr_fees").select("session_id,used_at,refunded_at").eq("session_id", session_id).limit(1).execute().data
    if rows and rows[0].get("refunded_at"):
        return jsonify({"refunded": True, "already": True}), 200
    if rows and rows[0].get("used_at"):
        return jsonify({"error": "check_started"}), 409
    if not rows:
        g.supabase.table("checkr_fees").insert({
            "session_id": session_id, "user_id": str(g.user_id),
            "amount_cents": session.get("amount_total"), "paid_at": utc_now_iso(),
        }).execute()
    try:
        stripe.Refund.create(payment_intent=session.get("payment_intent"), idempotency_key=f"checkr-refund-{session_id}")
    except Exception:
        log.exception("Could not refund Checkr fee %s", session_id)
        return jsonify({"error": "Could not refund right now. Try again later."}), 502
    g.supabase.table("checkr_fees").update({"refunded_at": utc_now_iso()}).eq("session_id", session_id).execute()
    return jsonify({"refunded": True}), 200


@checkr_bp.route("/start", methods=["POST"])
@require_auth
def start():
    if not _ready():
        return jsonify({"error": "not_configured"}), 503
    _key, package, _base = _config()

    db = g.supabase
    rows = db.table("profiles").select("id,email,full_name,checkr_candidate_id,checkr_status") \
        .eq("id", g.user_id).limit(1).execute().data
    if not rows:
        return jsonify({"error": "Profile not found"}), 404
    profile = rows[0]

    if profile.get("checkr_status") == "cleared":
        return jsonify({"error": "already_cleared"}), 409

    session_id = (request.get_json(silent=True) or {}).get("session_id")
    paid, err = _verify_paid_session(session_id)
    if not paid:
        return err

    email = profile.get("email") or getattr(g.user, "email", None)
    if not email:
        return jsonify({"error": "An email address is required to start a background check"}), 400

    try:
        candidate_id = profile.get("checkr_candidate_id")
        if not candidate_id:
            first, last = _split_name(profile.get("full_name"))
            body = {"email": email, "custom_id": str(g.user_id)}
            if first:
                body["first_name"] = first
            if last:
                body["last_name"] = last
            candidate_id = _checkr_post("candidates", body)["id"]

        invitation = _checkr_post("invitations", {
            "candidate_id": candidate_id,
            "package": package,
            "work_locations": [{"country": "US", "state": "UT"}],
        })
    except Exception:
        log.exception("Could not start Checkr check for %s", g.user_id)
        return jsonify({"error": "Could not start background check. Try again later."}), 502

    db.table("profiles").update({"checkr_candidate_id": candidate_id, "checkr_status": "pending"}) \
        .eq("id", g.user_id).execute()
    db.table("checkr_fees").update({"used_at": utc_now_iso()}).eq("session_id", session_id).execute()
    return jsonify({"candidate_id": candidate_id, "invitation_url": invitation.get("invitation_url")}), 201


def _valid_signature(raw, signature, key):
    if not key or not signature:
        return False
    expected = hmac.new(key.encode(), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


@checkr_bp.route("/webhook", methods=["POST"])
def webhook():
    key, _package, _base = _config()
    raw = request.get_data()
    if not _valid_signature(raw, request.headers.get("X-Checkr-Signature", ""), key):
        log.warning("Rejected Checkr webhook with bad signature")
        return jsonify({"error": "Invalid signature"}), 400

    try:
        event = json.loads(raw)
    except ValueError:
        return jsonify({"error": "Invalid JSON"}), 400

    event_type = event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    candidate_id = obj.get("candidate_id")
    patch = None

    if event_type == "report.completed":
        status = RESULT_STATUS.get(obj.get("result") or obj.get("status"))
        if status:
            patch = {"checkr_status": status}
            if status == "cleared":
                patch["checkr_cleared_at"] = utc_now_iso()
    elif event_type in REPORT_EVENT_STATUS:
        patch = {"checkr_status": REPORT_EVENT_STATUS[event_type]}
    elif event_type in ("invitation.expired", "invitation.deleted"):
        # Candidate never finished the hosted form: let them start again.
        patch = {"checkr_status": None}

    if patch and candidate_id:
        q = g.supabase.table("profiles").update(patch).eq("checkr_candidate_id", candidate_id)
        if patch.get("checkr_status") is None:
            q = q.eq("checkr_status", "pending")  # never wipe a finished result on a late invitation event
        q.execute()
        log.info("Checkr %s for candidate %s -> %s", event_type, candidate_id, patch)

    return jsonify({"received": True})
