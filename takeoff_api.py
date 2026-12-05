"""AI takeoff: a homeowner (or an invited contractor) sends plans or photos plus a description and a few
measurements, and gets back a DRAFT materials list with quantity ranges, assumptions and a broad cost range.

What it is and is not (the response says so, and the app repeats it): an AI draft from the files and notes it was
given. Not a bid, not a measurement, not a code review. It cannot measure from photos; quantities are ranges tied to
the measurements supplied, every assumption is listed, and anything it could not tell is returned as a question.

Flow: the browser uploads files to the private bucket `takeoff-media` under <user_id>/<job_id>/..., then calls
POST /takeoff/run {job_id, files, description, measurements}. We check the caller may use that project, that their
one run per project is unused, that every file lives in their own folder, then ask Claude (vision) for a structured
answer, sanitise it, store it in takeoff_runs (service-role only) and return it.

Read-only by design (owner, Dec 2026): a stored takeoff is never edited. A homeowner may keep a copy but cannot change
materials, quantities or costs, because a contractor who trusts an edited draft would be misled. The database refuses
every UPDATE of takeoff_runs, and each result carries a SHA-256 fingerprint so a copy can be checked against the
original. Invited contractors can READ the homeowner's draft (GET /takeoff/for-project), always marked unverified:
the contractor decides the real materials and costs. They also get the homeowner's own notes and measurements (labelled
the homeowner's, unverified) so there is no back-and-forth, and the photos too IF the homeowner ticked 'share' when
uploading (one-hour signed links; never the bucket).

Limits (owner, Dec 2026): ONE takeoff per homeowner per project and ONE per invited contractor per project. More for
contractors would need a subscription, which does not exist; not built.

Configuration (Render env):
  TAKEOFF_ENABLED    - must be "1". Unset = off (503 not_configured), so no model cost can happen by accident.
  ANTHROPIC_API_KEY  - already set for the draw-photo review.
  TAKEOFF_MODEL      - optional; defaults to ANTHROPIC_MODEL, else claude-sonnet-4-6.
  TAKEOFF_DAILY_CAP  - optional; total successful runs per UTC day across all users. Default 40: a cost ceiling.
"""
import base64
import hashlib
import json
import logging
import os
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request

from auth import require_auth, utc_now_iso
from config import get_env
import utah_code

log = logging.getLogger(__name__)
takeoff_bp = Blueprint("takeoff", __name__, url_prefix="/takeoff")

BUCKET = "takeoff-media"
MAX_FILES = 8
MAX_FILE_BYTES = 10 * 1024 * 1024
DEFAULT_DAILY_CAP = 40
MEDIA = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp"}
DISCLAIMER = ("AI draft from your photos, plans and notes. Not a bid, not a measurement and not a code review. "
              "Quantities are ranges; check them on site before ordering or signing anything.")

SYSTEM = (
    "You are a careful residential construction estimator in Utah. A homeowner or contractor sends photos or plans "
    "of a project plus notes and a few measurements. Produce a DRAFT takeoff: the work, the materials each piece of "
    "work needs, quantity RANGES, and a broad cost range.\n"
    "Rules you must follow:\n"
    "- You cannot measure from photos. Only treat a dimension as known if the user gave it or a plan states it. "
    "Otherwise give a range and say what it depends on.\n"
    "- Never invent a measurement, a product brand, a permit number or a building-code section number. Do NOT write code "
    "section numbers anywhere. Instead choose code_topics from the allowed list for the work you see; TradeDeck attaches the "
    "verified Utah references (2024 IBC, 2021 IRC) itself. If a rule might apply that is not in the list, say so as a question.\n"
    "- List EVERY assumption you made. List what you could not tell as questions in missing_info.\n"
    "- Give each material a confidence (low, medium, high) and a one-line basis (what in the input supports it).\n"
    "- The cost range is broad and labelled as such: materials plus typical labour for the Wasatch/Utah market. If "
    "you cannot support one, leave it out.\n"
    "- Be specific about materials (type, size, grade) where the input supports it, and say 'depends on' where not."
)

TOOL = {
    "name": "record_takeoff",
    "description": "Record the draft takeoff.",
    "input_schema": {
        "type": "object",
        "properties": {
            "summary": {"type": "string"},
            "work_items": {"type": "array", "items": {"type": "object", "properties": {
                "trade": {"type": "string"},
                "description": {"type": "string"},
                "materials": {"type": "array", "items": {"type": "object", "properties": {
                    "name": {"type": "string"}, "spec": {"type": "string"},
                    "qty_low": {"type": "number"}, "qty_high": {"type": "number"}, "unit": {"type": "string"},
                    "confidence": {"type": "string", "enum": ["low", "medium", "high"]}, "basis": {"type": "string"}},
                    "required": ["name", "qty_low", "qty_high", "unit", "confidence"]}},
                "notes": {"type": "string"}}, "required": ["trade", "description", "materials"]}},
            "assumptions": {"type": "array", "items": {"type": "string"}},
            "missing_info": {"type": "array", "items": {"type": "string"}},
            "code_topics": {"type": "array", "items": {"type": "string", "enum": utah_code.TOPICS}},
            "cost_range": {"type": "object", "properties": {
                "low_usd": {"type": "number"}, "high_usd": {"type": "number"}, "basis": {"type": "string"},
                "confidence": {"type": "string", "enum": ["low", "medium", "high"]}}},
        },
        "required": ["summary", "work_items", "assumptions", "missing_info"],
    },
}


def _enabled():
    return os.environ.get("TAKEOFF_ENABLED", "").strip() == "1" and bool(os.environ.get("ANTHROPIC_API_KEY", "").strip())


def _daily_cap():
    try:
        return max(0, int(os.environ.get("TAKEOFF_DAILY_CAP", DEFAULT_DAILY_CAP)))
    except ValueError:
        return DEFAULT_DAILY_CAP


def _signed_url(path):
    """One-hour link to a file in the private bucket (service role). None if it cannot be made."""
    try:
        r = g.supabase.storage.from_(BUCKET).create_signed_url(path, 3600)
        return (r or {}).get("signedURL") or (r or {}).get("signedUrl")
    except Exception:
        log.exception("Could not sign %s", path)
        return None


def _download(path):
    return g.supabase.storage.from_(BUCKET).download(path)


def _call_model(blocks, text):
    """Ask Claude (vision) for the structured takeoff. Returns the tool input dict."""
    import anthropic
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    model = get_env("TAKEOFF_MODEL") or get_env("ANTHROPIC_MODEL", "claude-sonnet-4-6")
    msg = client.messages.create(
        model=model, max_tokens=4096, system=SYSTEM, tools=[TOOL], tool_choice={"type": "tool", "name": "record_takeoff"},
        messages=[{"role": "user", "content": blocks + [{"type": "text", "text": text}]}])
    for b in msg.content:
        if getattr(b, "type", None) == "tool_use":
            return dict(b.input), model
    raise ValueError("model returned no takeoff")


def fingerprint(result):
    """SHA-256 of the canonical JSON of a result: lets a copy be checked against the stored original."""
    return hashlib.sha256(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _s(v, n):
    return str(v or "").strip()[:n]


def _num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if x >= 0 and x < 1e9 else None


def clean_result(raw, county=None):
    """Never trust model output: bound sizes, drop malformed rows, fix reversed ranges."""
    out = {"summary": _s(raw.get("summary"), 800), "work_items": [], "assumptions": [], "missing_info": []}
    for it in (raw.get("work_items") or [])[:30]:
        if not isinstance(it, dict) or not _s(it.get("description"), 300):
            continue
        mats = []
        for m in (it.get("materials") or [])[:20]:
            if not isinstance(m, dict) or not _s(m.get("name"), 120):
                continue
            lo, hi = _num(m.get("qty_low")), _num(m.get("qty_high"))
            if lo is None or hi is None:
                continue
            if lo > hi:
                lo, hi = hi, lo
            conf = m.get("confidence") if m.get("confidence") in ("low", "medium", "high") else "low"
            mats.append({"name": _s(m.get("name"), 120), "spec": _s(m.get("spec"), 200), "qty_low": lo, "qty_high": hi,
                         "unit": _s(m.get("unit"), 20), "confidence": conf, "basis": _s(m.get("basis"), 200)})
        out["work_items"].append({"trade": _s(it.get("trade"), 60) or "General", "description": _s(it.get("description"), 300),
                                  "materials": mats, "notes": _s(it.get("notes"), 400)})
    for key in ("assumptions", "missing_info"):
        out[key] = [_s(x, 300) for x in (raw.get(key) or [])[:25] if _s(x, 300)]
    cr = raw.get("cost_range")
    if isinstance(cr, dict):
        lo, hi = _num(cr.get("low_usd")), _num(cr.get("high_usd"))
        if lo is not None and hi is not None:
            if lo > hi:
                lo, hi = hi, lo
            out["cost_range"] = {"low_usd": lo, "high_usd": hi, "basis": _s(cr.get("basis"), 300),
                                 "confidence": cr.get("confidence") if cr.get("confidence") in ("low", "medium", "high") else "low"}
    topics = [t for t in dict.fromkeys(raw.get("code_topics") or []) if t in utah_code.TOPICS][:20]
    out["code_topics"] = topics
    out["code_references"] = utah_code.references_for(topics)
    snow = utah_code.snow_load_for_county(county) if "snow_load" in topics or "deck_design" in topics else []
    if snow:
        out["snow_load_reference"] = snow
    out["code_disclaimer"] = utah_code.DISCLAIMER
    out["disclaimer"] = DISCLAIMER
    return out


@takeoff_bp.route("/run", methods=["POST"])
@require_auth
def run():
    if not _enabled():
        return jsonify({"error": "not_configured"}), 503
    data = request.get_json(silent=True) or {}
    job_id, files = data.get("job_id"), data.get("files")
    description = _s(data.get("description"), 2000)
    measurements = data.get("measurements") if isinstance(data.get("measurements"), dict) else {}
    measurements = {_s(k, 80): _s(v, 120) for k, v in list(measurements.items())[:30] if _s(v, 120)}
    share_files = data.get("share_files") is True
    if not job_id or not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        return jsonify({"error": f"Send 1 to {MAX_FILES} files"}), 400

    db, uid = g.supabase, str(g.user_id)
    jobs = db.table("jobs").select("id,owner_id,title,trade,location,county,description,source,status").eq("id", job_id).limit(1).execute().data
    if not jobs or jobs[0].get("source") != "tradedeck":
        return jsonify({"error": "Project not found"}), 404
    job = jobs[0]
    if str(job.get("owner_id")) == uid:
        role = "homeowner"
    elif db.table("job_invites").select("id,status").eq("job_id", job_id).eq("contractor_id", uid).eq("status", "invited").limit(1).execute().data:
        role = "contractor"
    else:
        return jsonify({"error": "Project not found"}), 404

    prefix = f"{uid}/{job_id}/"
    for p in files:
        if not isinstance(p, str) or not p.startswith(prefix) or ".." in p or os.path.splitext(p)[1].lower() not in (*MEDIA, ".pdf"):
            return jsonify({"error": "Files must be photos (jpg, png, webp) or a PDF you uploaded for this project"}), 400

    used = db.table("takeoff_runs").select("id").eq("job_id", job_id).eq("user_id", uid).eq("status", "done").limit(1).execute().data
    if used:
        return jsonify({"error": "allowance_used", "message": "You have used your AI takeoff for this project."}), 409
    today = datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00+00:00")
    if len(db.table("takeoff_runs").select("id").eq("status", "done").gte("created_at", today).execute().data) >= _daily_cap():
        return jsonify({"error": "busy", "message": "AI takeoffs are paused for today. Try again tomorrow."}), 429

    blocks = []
    try:
        for p in files:
            raw = _download(p)
            if not raw or len(raw) > MAX_FILE_BYTES:
                return jsonify({"error": "A file is missing or larger than 10 MB"}), 400
            ext = os.path.splitext(p)[1].lower()
            b64 = base64.b64encode(raw).decode("ascii")
            if ext == ".pdf":
                blocks.append({"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": b64}})
            else:
                blocks.append({"type": "image", "source": {"type": "base64", "media_type": MEDIA[ext], "data": b64}})
    except Exception:
        log.exception("Could not read takeoff files for %s", uid)
        return jsonify({"error": "Could not read an uploaded file"}), 400

    meas = "\n".join(f"- {k}: {v}" for k, v in measurements.items()) or "(none given)"
    text = (f"Project: {job.get('title')} ({job.get('trade') or 'general'}), {job.get('location') or ''} {job.get('county') or ''} County, Utah.\n"
            f"Project description: {_s(job.get('description'), 1500)}\n"
            f"Extra notes from the sender: {description or '(none)'}\n"
            f"Measurements the sender provided (treat only these as known):\n{meas}\n"
            f"Utah code topics you may choose from: {', '.join(utah_code.TOPICS)}.\n"
            f"Sender role: {role}. Produce the draft takeoff.")
    try:
        raw_result, model = _call_model(blocks, text)
        result = clean_result(raw_result, job.get("county"))
    except Exception:
        log.exception("AI takeoff failed for %s", uid)
        return jsonify({"error": "Could not produce a takeoff right now. Your one run was not used. Try again later."}), 502
    if not result["work_items"]:
        return jsonify({"error": "The photos did not give enough to draft a takeoff. Your one run was not used. Add clearer photos, a plan, or more detail."}), 422

    row = db.table("takeoff_runs").insert({"job_id": job_id, "user_id": uid, "role": role, "status": "done", "files": files,
                                          "description": description, "measurements": measurements, "result": result,
                                          "model": model, "result_sha256": fingerprint(result), "share_files": share_files}).execute().data[0]
    return jsonify({"run_id": row.get("id"), "result": result, "fingerprint": fingerprint(result)}), 200


@takeoff_bp.route("/mine", methods=["GET"])
@require_auth
def mine():
    """Whether takeoffs are switched on, and the caller's saved takeoff for a project if any (a reload does not lose it
    or cost a run). The app asks this BEFORE uploading, so no photo is sent while the feature is off."""
    job_id = request.args.get("job_id", "")
    rows = g.supabase.table("takeoff_runs").select("id,role,result,result_sha256,created_at").eq("job_id", job_id) \
        .eq("user_id", str(g.user_id)).eq("status", "done").limit(1).execute().data
    run = dict(rows[0], fingerprint=rows[0].get("result_sha256")) if rows else None
    return jsonify({"enabled": _enabled(), "run": run})


CONTRACTOR_NOTICE = ("This is an AI draft made from the homeowner's photos and notes. Nobody has verified it, and the "
                     "homeowner could not edit it. You decide the real materials, quantities and costs.")


@takeoff_bp.route("/for-project", methods=["GET"])
@require_auth
def for_project():
    """The HOMEOWNER's takeoff for a project, exactly as generated, for the project's owner and the contractors they
    invited (not declined). Never the uploaded files, never anyone's edits (there are none)."""
    job_id, uid, db = request.args.get("job_id", ""), str(g.user_id), g.supabase
    jobs = db.table("jobs").select("id,owner_id,source").eq("id", job_id).limit(1).execute().data
    if not jobs or jobs[0].get("source") != "tradedeck":
        return jsonify({"error": "Project not found"}), 404
    is_owner = str(jobs[0].get("owner_id")) == uid
    if not is_owner and not db.table("job_invites").select("id").eq("job_id", job_id).eq("contractor_id", uid).eq("status", "invited").limit(1).execute().data:
        return jsonify({"error": "Project not found"}), 404
    rows = db.table("takeoff_runs").select("id,result,result_sha256,created_at,description,measurements,files,share_files").eq("job_id", job_id) \
        .eq("role", "homeowner").eq("status", "done").limit(1).execute().data
    if not rows:
        return jsonify({"run": None})
    r = rows[0]
    run = {"id": r["id"], "result": r["result"], "fingerprint": r.get("result_sha256"), "created_at": r.get("created_at"),
           "source": "homeowner", "verified": False, "notice": CONTRACTOR_NOTICE,
           # what the homeowner typed: shown to contractors as the homeowner's own, unverified words and numbers
           "homeowner_notes": r.get("description") or "", "homeowner_measurements": r.get("measurements") or {},
           "photos_shared": bool(r.get("share_files")), "photos": []}
    if r.get("share_files"):
        # only when the homeowner chose to share them with the contractors they invite; short-lived links, never the bucket
        for p in (r.get("files") or [])[:MAX_FILES]:
            url = _signed_url(p)
            if url:
                run["photos"].append({"url": url, "kind": "pdf" if p.lower().endswith(".pdf") else "image"})
    return jsonify({"run": run})
