"""Send a homeowner's "invite a contractor" email through Resend.

The app saves the invitation first (public.gc_invites, owner-only RLS, 20 per homeowner per day), then calls
POST /invites/email {job_id, email}. We re-check on the server that the caller owns that open TradeDeck
project and that this exact invitation exists and has not been emailed yet, then send ONE plain-text email
with the homeowner's address as Reply-To. Each invitation can be emailed once.

Configuration (Render env):
  RESEND_API_KEY        - Resend API key.
  INVITE_FROM           - verified sender, e.g. "TradeDeck <invites@tradedeckapp.com>". The domain must show as
                          verified in Resend (DNS at GoDaddy) or Resend rejects the send.
  INVITE_EMAILS_ENABLED - must be "1". Unset = off: the route answers 503 not_configured and the app falls back
                          to the homeowner sending it from their own email app, so the label stays true.
"""
import logging
import os

import requests
from flask import Blueprint, g, jsonify, request

from auth import require_auth, utc_now_iso
from config import get_env

log = logging.getLogger(__name__)
invites_bp = Blueprint("invites", __name__, url_prefix="/invites")
RESEND_URL = "https://api.resend.com/emails"
TIMEOUT = 15


def _config():
    return (os.environ.get("RESEND_API_KEY", "").strip(), os.environ.get("INVITE_FROM", "").strip(),
            os.environ.get("INVITE_EMAILS_ENABLED", "").strip() == "1")


def build_invite_email(job, from_name, to_name, to_email, join_url):
    """Same message the app shows for the mailto fallback (assets/two-sided.js tsInviteEmail); keep in step."""
    where = ", ".join(x for x in [job.get("location") or "", (job.get("county") + " County") if job.get("county") else ""] if x)
    subject = f"{from_name} invited you to bid on a project on TradeDeck"
    budget = f", budget {job['rate']}" if job.get("rate") else ""
    body = "\n".join([
        f"Hi{' ' + to_name if to_name else ''},",
        "",
        f"{from_name} would like you to bid on a project through TradeDeck:",
        f'  "{job.get("title", "")}"{" (" + where + ")" if where else ""}{budget}',
        "",
        f"The project is private: only {from_name} and the contractors they invite can see it, and you only ever see your own bid.",
        "",
        "HOW TO JOIN (about 5 minutes)",
        f"1. Go to {join_url}",
        f'2. Choose "Sign up", pick "General contractor", and use THIS email address ({to_email}) so the invitation finds you.',
        "3. Open the confirmation email TradeDeck sends you and confirm your address. The invitation attaches once it is confirmed.",
        "4. Sign in and fill in your Profile: company, trade, licence number and the counties you work in.",
        '5. Open "Invitations". The project is there. Send your price, how many days the work will take, and a note.',
        f"6. If {from_name} accepts your bid, you both sign the contract inside TradeDeck.",
        "",
        "WHAT TRADEDECK OFFERS YOU",
        "- Private invitations: no public job board, no bidding against strangers. You compete only with contractors the homeowner picked.",
        "- Nobody else sees your price, and you see no one else's.",
        "- Direct messaging with the homeowner. TradeDeck does not sell leads.",
        "- Contracts signed on your phone, with the bid document and price kept together.",
        "- A profile that shows your tier, rating and completed jobs as you build a track record on the platform.",
        "- A directory of subs you can message directly.",
        "- Milestone escrow is planned but not live yet.",
        "",
        "If you were not expecting this, you can ignore it; nothing happens unless you sign up.",
    ])
    return subject, body


@invites_bp.route("/email", methods=["POST"])
@require_auth
def send_invite_email():
    key, sender, enabled = _config()
    if not enabled or not key or not sender:
        return jsonify({"error": "not_configured"}), 503
    data = request.get_json(silent=True) or {}
    job_id, email = data.get("job_id"), str(data.get("email") or "").strip().lower()
    if not job_id or not email:
        return jsonify({"error": "job_id and email are required"}), 400

    db = g.supabase
    jobs = db.table("jobs").select("id,owner_id,title,location,county,rate,status,source").eq("id", job_id).limit(1).execute().data
    if not jobs or str(jobs[0].get("owner_id")) != str(g.user_id) or jobs[0].get("source") != "tradedeck":
        return jsonify({"error": "Project not found"}), 404
    if jobs[0].get("status") != "open":
        return jsonify({"error": "Project is not open"}), 409
    rows = db.table("gc_invites").select("id,name,email,invited_by,emailed_at").eq("job_id", job_id).eq("email", email).limit(1).execute().data
    if not rows or str(rows[0].get("invited_by")) != str(g.user_id):
        return jsonify({"error": "Invitation not found"}), 404
    invite = rows[0]
    if invite.get("emailed_at"):
        return jsonify({"error": "already_sent"}), 409

    me = db.table("profiles").select("full_name,email").eq("id", g.user_id).limit(1).execute().data
    from_name = (me[0].get("full_name") if me else None) or "A homeowner"
    reply_to = me[0].get("email") if me else None
    subject, body = build_invite_email(jobs[0], from_name, invite.get("name"), email,
                                       get_env("APP_URL", "https://tradedeckapp.com").rstrip("/") + "/contractor")
    payload = {"from": sender, "to": [email], "subject": subject, "text": body}
    if reply_to:
        payload["reply_to"] = reply_to
    try:
        resp = requests.post(RESEND_URL, json=payload, timeout=TIMEOUT,
                             headers={"Authorization": f"Bearer {key}", "Idempotency-Key": f"gc-invite-{invite['id']}"})
        resp.raise_for_status()
    except Exception:
        log.exception("Could not send invite email for %s", invite.get("id"))
        return jsonify({"error": "Could not send the email right now."}), 502
    db.table("gc_invites").update({"emailed_at": utc_now_iso()}).eq("id", invite["id"]).execute()
    return jsonify({"sent": True, "to": email}), 200
