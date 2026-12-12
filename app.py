import base64
import binascii
import hashlib
import json
import logging
import os
import re
import time
import uuid
import anthropic
import requests
import stripe
from flask import Flask, g, jsonify, request, send_file, make_response
from flask_cors import CORS
from supabase import create_client
import config
from auth import (
    draw_payee_id, get_draw, get_draw_schedule, get_escrow_for_draw,
    get_job, is_job_owner, is_schedule_owner, require_auth,
    require_draw_access, require_draw_owner, require_draw_payee, utc_now_iso,
)
from config import escrow_enabled, get_env, jobs_page_size, max_image_bytes
import draw_export_verify
import gps_validator
from checkr_api import checkr_bp
from escrow import EscrowError, create_escrow_payment, mark_escrow_held, refund_escrow, release_escrow

config.validate_env()
config.configure_logging()
log = logging.getLogger(__name__)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = max_image_bytes() * 2
CORS(app, origins=config.allowed_origins(), supports_credentials=True,
     allow_headers=["Authorization", "Content-Type"], methods=["GET", "POST", "OPTIONS"])
app.register_blueprint(checkr_bp)

stripe.api_key           = os.environ["STRIPE_SECRET_KEY"]
STRIPE_WEBHOOK_SECRET     = os.environ["STRIPE_WEBHOOK_SECRET"]
SUPABASE_URL              = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY      = os.environ["SUPABASE_SERVICE_KEY"]
DRAW_PHOTOS_BUCKET        = get_env("DRAW_PHOTOS_BUCKET", "draw-photos")
ANTHROPIC_MODEL           = get_env("ANTHROPIC_MODEL", "claude-sonnet-4-6")


supabase_admin    = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)
anthropic_client  = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])

MIME_BY_EXT = {".jpg":"image/jpeg",".jpeg":"image/jpeg",".png":"image/png",".webp":"image/webp"}

@app.before_request
def attach_clients():
    g.supabase = supabase_admin

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response

def _error(message, status_code=400, details=None):
    response = {"error": message}
    if details:
        response["details"] = details
    return jsonify(response), status_code


def _extract_jwt_claims(token: str) -> dict:
    """
    Extract account_id and role from Supabase JWT token.

    Args:
        token: JWT token string

    Returns:
        dict with 'account_id' and 'role' keys, or empty dict if invalid
    """
    try:
        user = supabase_admin.auth.get_user(token)
        if not user or not user.user:
            return {}

        user_obj = user.user
        account_id = getattr(user_obj, "id", None)
        role = getattr(user_obj, "role", "user")

        if not account_id:
            return {}

        return {
            "account_id": account_id,
            "role": role
        }
    except Exception:
        return {}

def _require_admin(f):
    """Decorator to check admin role."""
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_metadata = getattr(g.user, "user_metadata", {})
        is_admin = getattr(g.user, "admin", False) or user_metadata.get("role") == "admin"
        if not is_admin:
            return _error("Admin role required", 403)
        return f(*args, **kwargs)
    return decorated_function

def _require_escrow_enabled(f):
    """404 every escrow, draw and Stripe Connect route while escrow is off."""
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not escrow_enabled():
            return _error("Not found", 404)
        return f(*args, **kwargs)
    return decorated_function

def _escrow_error_response(exc):
    return jsonify({"error": exc.message}), exc.status_code

def _webhook_already_processed(event_id):
    result = supabase_admin.table("stripe_webhook_events").select("event_id").eq("event_id", event_id).limit(1).execute()
    return bool(result.data)

def _record_webhook_event(event_id, event_type):
    supabase_admin.table("stripe_webhook_events").insert({"event_id": event_id, "event_type": event_type, "processed_at": utc_now_iso()}).execute()

def _decode_image(image_b64):
    if not isinstance(image_b64, str): raise ValueError("image_base64 must be a string")
    payload = image_b64.strip()
    if payload.startswith("data:"):
        _, _, payload = payload.partition(",")
        if not payload: raise ValueError("Invalid data URL")
    try:
        image_bytes = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 image data") from exc
    if len(image_bytes) > max_image_bytes(): raise ValueError(f"Image exceeds max size")
    if len(image_bytes) < 32: raise ValueError("Image data too small")
    return image_bytes

def _media_type_for_path(storage_path):
    return MIME_BY_EXT.get(os.path.splitext(storage_path)[1].lower(), "image/jpeg")

def _safe_storage_path(draw_id, requested_path=None):
    draw_id = str(draw_id)
    if requested_path:
        cleaned = re.sub(r"[^a-zA-Z0-9/_\-.]", "", str(requested_path))
        if cleaned.startswith("draws/") and draw_id in cleaned: return cleaned
    return f"draws/{draw_id}/{utc_now_iso().replace(':','-')}.jpg"

def _parse_ai_json(raw_text):
    raw = raw_text.strip()
    if raw.startswith("```"):
        raw = raw.split("```", 2)[1]
        if raw.startswith("json"): raw = raw[4:]
    return json.loads(raw.strip())

def _analyze_photo(image_bytes, media_type):
    image_b64 = base64.b64encode(image_bytes).decode("ascii")
    prompt = ('You are a construction quality inspector reviewing a milestone photo for payment release. '
              'Respond ONLY with valid JSON: {"score":<0-100>,"passed":<true|false>,'
              '"summary":"<one sentence>","flags":[],"recommendations":[]} '
              'Score 80+ = passed. Be strict.')
    msg = anthropic_client.messages.create(
        model=ANTHROPIC_MODEL, max_tokens=1024,
        messages=[{"role":"user","content":[
            {"type":"image","source":{"type":"base64","media_type":media_type,"data":image_b64}},
            {"type":"text","text":prompt}
        ]}]
    )
    return _parse_ai_json(msg.content[0].text)

# ── ROUTES ─────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return jsonify({"status": "TradeDeck API running", "version": "2.2-shield"})

@app.route("/health")
def health():
    try:
        supabase_admin.table("jobs").select("id").limit(1).execute()
        return jsonify({"status": "ok"})
    except Exception:
        log.exception("Health check failed")
        return jsonify({"status": "degraded"}), 503


@app.route("/api/health")
def api_health():
    """API health check endpoint."""
    try:
        supabase_admin.table("jobs").select("id").limit(1).execute()
        return jsonify({"status": "ok", "version": "1.0", "database": "ok"})
    except Exception:
        log.exception("API health check failed")
        return jsonify({"status": "degraded", "version": "1.0", "database": "error"}), 503

@app.route("/api/jobs", methods=["GET"])
def get_jobs() -> dict:
    """List jobs with optional trade, location, and status filters."""
    trade = request.args.get("trade",""); location = request.args.get("location",""); status = request.args.get("status","open")
    try:
        limit = min(int(request.args.get("limit", jobs_page_size())), 100)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return _error("limit and offset must be integers")
    try:
        query = supabase_admin.table("jobs").select("*", count="exact").eq("status", status).order("created_at", desc=True).range(offset, offset+limit-1)
        if trade: query = query.eq("trade", trade)
        if location:
            location_str = str(location).strip()[:80]
            if location_str:
                query = query.ilike("location", f"%{location_str}%")
        result = query.execute()
        return jsonify({"jobs":result.data,"count":len(result.data),"total":result.count,"limit":limit,"offset":offset})
    except Exception:
        log.exception("Failed to fetch jobs")
        return _error("Could not fetch jobs", 503)

@app.route("/api/jobs", methods=["POST"])
@require_auth
def post_job() -> tuple:
    """Create a new job posting."""
    data = request.get_json(silent=True) or {}
    missing = [f for f in ["title","trade","location"] if not data.get(f)]
    if missing: return _error("Missing: " + ", ".join(missing))
    try:
        result = supabase_admin.table("jobs").insert({"owner_id":g.user_id,"title":str(data["title"])[:200],"trade":str(data["trade"])[:80],"location":str(data["location"])[:200],"description":str(data.get("description",""))[:5000],"budget":data.get("budget"),"status":"open"}).execute()
        return jsonify({"success":True,"job":result.data[0]}), 201
    except Exception:
        log.exception("Failed to create job")
        return _error("Could not create job", 500)

@app.route("/stripe/connect/onboard", methods=["POST"])
@_require_escrow_enabled
@require_auth
def stripe_connect_onboard() -> tuple:
    """Start Stripe Connect onboarding for the user."""
    data = request.get_json(silent=True) or {}
    user_id = g.user_id
    try:
        profile = supabase_admin.table("profiles").select("stripe_account_id,email").eq("id",user_id).limit(1).execute()
        existing_account_id = profile.data[0].get("stripe_account_id") if profile.data else None
        email = data.get("email") or (profile.data[0].get("email") if profile.data else None)
        if existing_account_id:
            account_id = existing_account_id
        else:
            account = stripe.Account.create(type="express",email=email,capabilities={"transfers":{"requested":True}},metadata={"user_id":user_id},idempotency_key=f"connect-account-{user_id}")
            account_id = account.id
            supabase_admin.table("profiles").update({"stripe_account_id":account_id}).eq("id",user_id).execute()
        base_url = get_env("APP_URL","https://tradedeckapp.com")
        link = stripe.AccountLink.create(account=account_id,refresh_url=f"{base_url}/profile",return_url=f"{base_url}/profile?stripe=success",type="account_onboarding")
        return jsonify({"url":link.url,"account_id":account_id}), 201
    except Exception:
        log.exception("Stripe Connect onboarding failed for %s", user_id)
        return _error("Could not start Stripe onboarding", 500)

@app.route("/stripe/escrow/create", methods=["POST"])
@_require_escrow_enabled
@require_auth
def escrow_create():
    data = request.get_json(silent=True) or {}
    if not data.get("draw_id"): return _error("draw_id required")
    try:
        result = create_escrow_payment(supabase_admin, dict(data), g.user_id)
        return jsonify(result)
    except EscrowError as exc: return _escrow_error_response(exc)
    except Exception:
        log.exception("Escrow create failed")
        return _error("Could not create escrow payment", 500)

@app.route("/stripe/escrow/release", methods=["POST"])
@_require_escrow_enabled
@require_auth
def escrow_release():
    data = request.get_json(silent=True) or {}
    draw_id = data.get("draw_id")
    if not draw_id: return _error("draw_id required")
    draw = get_draw(supabase_admin, draw_id)
    if not draw: return _error("Draw not found", 404)
    schedule = get_draw_schedule(supabase_admin, draw.get("job_id"))
    if not is_schedule_owner(schedule, g.user_id): return _error("Only the job owner can release escrow", 403)
    try:
        transfer_id = release_escrow(supabase_admin, draw_id)
        return jsonify({"success":True,"transfer_id":transfer_id})
    except EscrowError as exc: return _escrow_error_response(exc)
    except Exception:
        log.exception("Escrow release failed for draw %s", draw_id)
        return _error("Could not release escrow", 500)

@app.route("/stripe/escrow/refund", methods=["POST"])
@_require_escrow_enabled
@require_auth
def escrow_refund():
    data = request.get_json(silent=True) or {}
    draw_id = data.get("draw_id")
    if not draw_id: return _error("draw_id required")
    draw = get_draw(supabase_admin, draw_id)
    if not draw: return _error("Draw not found", 404)
    schedule = get_draw_schedule(supabase_admin, draw.get("job_id"))
    escrow = get_escrow_for_draw(supabase_admin, draw_id)
    if not is_schedule_owner(schedule, g.user_id) and not (escrow and escrow.get("payer_id") == g.user_id):
        return _error("Only the job owner or payer can refund escrow", 403)
    try:
        refund_escrow(supabase_admin, draw_id)
        return jsonify({"success":True})
    except EscrowError as exc: return _escrow_error_response(exc)
    except Exception:
        log.exception("Escrow refund failed for draw %s", draw_id)
        return _error("Could not refund escrow", 500)

@app.route("/draws/<draw_id>", methods=["GET"])
@_require_escrow_enabled
@require_auth
@require_draw_access()
def get_draw_detail(draw_id):
    try:
        photos = supabase_admin.table("draw_photos").select("*").eq("draw_id",draw_id).execute()
        return jsonify({"draw":g.draw,"escrow":g.escrow,"photos":photos.data})
    except Exception:
        log.exception("Failed to fetch draw %s", draw_id)
        return _error("Could not fetch draw", 500)

@app.route("/draws/<draw_id>/approve", methods=["POST"])
@_require_escrow_enabled
@require_auth
@require_draw_owner()
def approve_draw(draw_id):
    draw = g.draw; escrow = g.escrow
    if draw.get("status") != "submitted": return _error("Draw must be submitted before approval", 409)
    if not escrow: return _error("No escrow record for this draw", 404)
    if escrow.get("status") != "held": return _error("Escrow must be funded and held", 409)
    try:
        supabase_admin.table("draws").update({"status":"approved","approved_at":utc_now_iso()}).eq("id",draw_id).execute()
        transfer_id = release_escrow(supabase_admin, draw_id)
        return jsonify({"success":True,"transfer_id":transfer_id})
    except EscrowError as exc: return _escrow_error_response(exc)
    except Exception:
        log.exception("Draw approval failed for %s", draw_id)
        return _error("Could not approve draw", 500)

@app.route("/draws/<draw_id>/photos/upload", methods=["POST"])
@_require_escrow_enabled
@require_auth
@require_draw_payee()
def upload_photo(draw_id):
    """A milestone photo is accepted only as a Shield phone EXPORT that passes Shield's own checker.

    The old body ({image_base64, storage_path}: any gallery picture) is refused. The browser checks the same file first,
    but this is the check that counts. Nothing here calls an AI model: a signature check is not a guess."""
    data = request.get_json(silent=True) or {}
    if g.draw.get("status") in ("approved","released"): return _error("Cannot upload photos for a closed draw", 409)
    pkg = data.get("export_package")
    if not isinstance(pkg, dict):
        return _error("A Shield export is required. Export the photo from the Shield phone app and attach that file.", 400)
    try:
        accepted = draw_export_verify.accept(pkg)
        existing = supabase_admin.table("draw_photos").select("id,draw_id").eq("shield_record_hash", accepted.record_hash).limit(1).execute()
        if existing.data:
            return _error("This Shield photo was already submitted" + (" for this draw." if existing.data[0].get("draw_id") == draw_id else " for another draw."), 409)
        stem = f"draws/{draw_id}/shield-{accepted.record_hash[:16]}"
        photo_path, export_path = f"{stem}.jpg", f"{stem}.shield.json"
        bucket = supabase_admin.storage.from_(DRAW_PHOTOS_BUCKET)
        bucket.upload(export_path, draw_export_verify.dumps(pkg), {"content-type":"application/json","upsert":"false"})
        bucket.upload(photo_path, accepted.photo_bytes, {"content-type":"image/jpeg","upsert":"false"})
        summary = draw_export_verify.summary(accepted)

        # Phase 3: Prepare GPS data for storage
        gps_data = {
            "shield_record_version": accepted.record_version,
            "latitude_microdegrees": accepted.latitude_microdegrees,
            "longitude_microdegrees": accepted.longitude_microdegrees,
            "accuracy_meters": accepted.accuracy_meters,
        }

        # Insert photo record with GPS coordinates
        photo_result = supabase_admin.table("draw_photos").insert({"draw_id":draw_id,"uploaded_by":g.user_id,"storage_path":photo_path,
            "shield_export_path":export_path,"shield_record_hash":accepted.record_hash,"shield_photo_sha256":accepted.photo_sha256,
            "shield_summary":summary,"shield_record_version":gps_data["shield_record_version"],
            "latitude_microdegrees":gps_data["latitude_microdegrees"],"longitude_microdegrees":gps_data["longitude_microdegrees"],
            "accuracy_meters":gps_data["accuracy_meters"]}).execute()

        photo_id = photo_result.data[0]["id"]

        # Phase 3: Log GPS access to custody chain
        if accepted.latitude_microdegrees is not None:
            supabase_admin.table("draw_photo_custody_log").insert({
                "draw_photo_id": photo_id,
                "draw_id": draw_id,
                "event_type": "gps_verified",
                "actor_id": g.user_id,
                "actor_role": "payee",
                "latitude_microdegrees": accepted.latitude_microdegrees,
                "longitude_microdegrees": accepted.longitude_microdegrees,
                "accuracy_meters": accepted.accuracy_meters,
                "gps_valid": True,
                "validation_detail": gps_validator.format_coordinates(
                    accepted.latitude_microdegrees, accepted.longitude_microdegrees, accepted.accuracy_meters
                ),
            }).execute()

        if g.draw.get("status") not in ("approved","released"):
            supabase_admin.table("draws").update({"status":"submitted","submitted_at":utc_now_iso()}).eq("id",draw_id).execute()

        return jsonify({"success":True,"photo_id":photo_id,"storage_path":photo_path,"shield":summary,
            "gps":{"latitude_microdegrees":gps_data["latitude_microdegrees"],
                   "longitude_microdegrees":gps_data["longitude_microdegrees"],
                   "accuracy_meters":gps_data["accuracy_meters"],
                   "formatted":gps_validator.format_coordinates(accepted.latitude_microdegrees,
                                                                  accepted.longitude_microdegrees,
                                                                  accepted.accuracy_meters)} if accepted.latitude_microdegrees else None})
    except draw_export_verify.ExportRejected as exc: return _error(str(exc), 400)
    except Exception:
        log.exception("Photo upload failed for draw %s", draw_id)
        return _error("Could not upload photo", 500)

@app.route("/draws/<draw_id>/photos", methods=["GET"])
@_require_escrow_enabled
@require_auth
@require_draw_access()
def get_photos(draw_id):
    """Rows for the draw, each with its Shield export so the owner's browser can check it again itself."""
    try:
        photos = supabase_admin.table("draw_photos").select("*").eq("draw_id",draw_id).execute()
        rows = photos.data or []
        bucket = supabase_admin.storage.from_(DRAW_PHOTOS_BUCKET)
        for row in rows:
            # Phase 3: Include formatted GPS display
            if row.get("latitude_microdegrees") and row.get("longitude_microdegrees"):
                row["gps_display"] = gps_validator.format_coordinates(
                    row["latitude_microdegrees"],
                    row["longitude_microdegrees"],
                    row.get("accuracy_meters")
                )
            if row.get("shield_export_path"):
                try: row["export_package"] = json.loads(bucket.download(row["shield_export_path"]))
                except Exception:
                    log.exception("Could not read the Shield export for photo %s", row.get("id"))
                    row["export_package"] = None
        return jsonify({"photos":rows})
    except Exception:
        log.exception("Failed to fetch photos for draw %s", draw_id)
        return _error("Could not fetch photos", 500)

@app.route("/stripe/webhook", methods=["POST"])
def stripe_webhook() -> tuple:
    """Handle Stripe webhook events."""
    signature = request.headers.get("Stripe-Signature","")
    try:
        event = stripe.Webhook.construct_event(request.data, signature, STRIPE_WEBHOOK_SECRET)
    except Exception:
        log.warning("Invalid Stripe webhook signature", exc_info=True)
        return _error("Invalid webhook signature", 400)
    event_id = event.get("id"); event_type = event.get("type")
    if not event_id: return _error("Missing event id", 400)
    if _webhook_already_processed(event_id): return jsonify({"received":True,"duplicate":True})
    obj = event.get("data",{}).get("object",{}); metadata = obj.get("metadata") or {}; draw_id = metadata.get("draw_id")
    if not escrow_enabled(): draw_id = None
    try:
        if event_type == "payment_intent.amount_capturable_updated" and draw_id: mark_escrow_held(supabase_admin, draw_id)
        elif event_type == "payment_intent.payment_failed" and draw_id: supabase_admin.table("stripe_escrow").update({"status":"failed"}).eq("draw_id",draw_id).eq("status","pending").execute()
        elif event_type == "payment_intent.canceled" and draw_id: supabase_admin.table("stripe_escrow").update({"status":"refunded"}).eq("draw_id",draw_id).in_("status",["pending","held"]).execute()
        _record_webhook_event(event_id, event_type)
    except Exception:
        log.exception("Webhook processing failed for event %s", event_id)
        return _error("Webhook processing failed", 500)
    return jsonify({"received":True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
