"""Plan takeoff, walkaround sync, Skyline costing, and Shield handoff references.

Quantities are stored only when the request already measured them (traced,
imported, typed, a LiDAR length, or a manual entry). A missing quantity, unit,
spec, or dimension is an open RFI with a blank quantity. Nothing here invents
a count, a waste factor, or a price for a different unit.

Shield stays a separate system. Capture & Lock writes a share code, a handoff
URL, locked_at, and a short preview onto the estimate. It does not call Shield
and it does not store a vault, a GPS fix, or a custody chain.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP

from flask import Blueprint, g, jsonify, request

from auth import require_auth, utc_now_iso
from skyline_catalog import QUOTE, get_sku, norm_unit, price_line

log = logging.getLogger(__name__)

plan_bp = Blueprint("plan_bid", __name__)

MAX_ITEMS = 200
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_MEASURED = {"traced", "imported", "typed", "lidar", "manual"}
_RFI_SOURCES = {"open_rfi", "rfi", "question", "missing"}
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_PHOTO_FIELDS = ("id", "name", "taken_at", "content_type")
HANDOFF_PREFIX = "https://shield.tradedeckapp.com/handoff?code="


class PlanError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def _s(value, limit):
    return str(value or "").strip()[:limit]


def _id_or(value, fallback):
    text = str(value or "").strip() or fallback
    if not _ID_RE.match(text):
        raise PlanError("Ids may only use letters, numbers, and . _ : -")
    return text


def _required_id(value, field):
    if value is None or str(value).strip() == "":
        raise PlanError(f"{field} is required")
    return _id_or(value, field)


def _qty(value):
    """A quantity the client actually sent. Blank, zero, and junk stay blank."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        text = value.strip().replace(",", "")
        if not text:
            return None
        try:
            value = float(text) if "." in text else int(text)
        except ValueError:
            return None
    if isinstance(value, (int, float)) and math.isfinite(value) and 0 < value < 1_000_000_000:
        if isinstance(value, float) and value.is_integer():
            return int(value)
        return value
    return None


def _dimensions_incomplete(raw):
    dims = raw.get("dimensions")
    if not isinstance(dims, dict) or not dims:
        return False
    return any(_qty(v) is None for v in dims.values())


def classify_takeoff_item(raw, index, id_prefix="line"):
    """Turn one submitted line into a measured item or an open RFI.

    A number on the request is kept only when the line is complete. An open
    RFI, a blank spec, a missing dimension, a missing unit, or a missing
    quantity is stored with qty null. The submitted number is not copied onto
    that RFI.
    """
    if not isinstance(raw, dict):
        raise PlanError("Each item must be an object")
    name = _s(raw.get("name") or raw.get("question"), 200)
    if not name:
        raise PlanError("Each item needs a name or a question")
    trade = _s(raw.get("trade"), 60) or "General"
    client_id = _id_or(raw.get("client_id") or raw.get("id"), f"{id_prefix}-{index + 1}")
    unit = norm_unit(raw.get("unit"))
    sku = _s(raw.get("sku") or raw.get("code"), 40).upper() or None
    spec_missing = "spec" in raw and not _s(raw.get("spec"), 200)
    dim_missing = _dimensions_incomplete(raw)
    source = _s(raw.get("source"), 32).lower()
    question = _s(raw.get("question"), 500)
    qty = _qty(raw.get("qty"))
    forced = source in _RFI_SOURCES or spec_missing or dim_missing or qty is None or not unit
    if forced:
        if question:
            why = question
        elif spec_missing:
            why = "Spec not on the plan"
        elif dim_missing:
            why = "Dimension not measured"
        elif qty is None:
            why = "Quantity not measured"
        else:
            why = "Unit not given"
        return {
            "kind": "open_rfi", "client_id": client_id, "trade": trade, "name": name,
            "sku": sku, "unit": unit or None, "qty": None, "source": "open_rfi",
            "spec": _s(raw.get("spec"), 200) or None, "basis": None, "question": why,
        }
    if source not in _MEASURED:
        source = "typed"
    return {
        "kind": "takeoff", "client_id": client_id, "trade": trade, "name": name,
        "sku": sku, "unit": unit, "qty": qty, "source": source,
        "spec": _s(raw.get("spec"), 200) or None, "basis": _s(raw.get("basis"), 300) or None,
        "question": None,
    }


def split_items(raw_items, id_prefix="line"):
    if not isinstance(raw_items, list):
        raise PlanError("items must be a list")
    if len(raw_items) > MAX_ITEMS:
        raise PlanError(f"Send at most {MAX_ITEMS} items")
    seen, takeoff, rfis = set(), [], []
    for index, raw in enumerate(raw_items):
        item = classify_takeoff_item(raw, index, id_prefix)
        if item["client_id"] in seen:
            raise PlanError(f"Duplicate id {item['client_id']}")
        seen.add(item["client_id"])
        (takeoff if item["kind"] == "takeoff" else rfis).append(item)
    return takeoff, rfis


def _parse_ts(value):
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _photo_meta(raw, index):
    if not isinstance(raw, dict):
        raise PlanError("Each photo must be an object")
    meta = {key: (_s(raw.get(key), 200) or None) for key in _PHOTO_FIELDS if key != "id"}
    meta["id"] = _id_or(raw.get("id"), f"photo-{index + 1}")
    return meta


def _rfi(client_id, trade, name, question, source):
    return {
        "kind": "open_rfi", "client_id": client_id, "trade": trade or "General",
        "name": name, "sku": None, "unit": None, "qty": None, "source": source,
        "spec": None, "basis": None, "question": question,
    }


def classify_walkaround(body):
    """Split a walkaround draft into measured lines and open questions.

    Voice text is always a question. A LiDAR length is a quantity only when
    the draft includes the length. Photo metadata is kept and never counted.
    Raw point coordinates and image bytes are not stored.
    """
    if not isinstance(body, dict):
        raise PlanError("Expected a JSON object")
    draft_id = _required_id(body.get("draft_id"), "draft_id")
    items, questions, seen = [], [], set()

    def add(entry):
        if entry["client_id"] in seen:
            raise PlanError(f"Duplicate id {entry['client_id']}")
        seen.add(entry["client_id"])
        (items if entry["kind"] == "takeoff" else questions).append(entry)

    transcripts = body.get("voice_transcripts") or []
    if not isinstance(transcripts, list) or len(transcripts) > 40:
        raise PlanError("voice_transcripts must be a list of at most 40")
    stored_voice = []
    for index, transcript in enumerate(transcripts):
        if not isinstance(transcript, dict):
            raise PlanError("Each voice transcript must be an object")
        text = _s(transcript.get("text"), 4000)
        if not text:
            continue
        cid = _id_or(transcript.get("id"), f"voice-{index + 1}")
        add(_rfi(cid, "General", text[:120], text, "voice"))
        stored_voice.append({"id": cid, "text": text})

    photos_in = body.get("photos") or []
    if not isinstance(photos_in, list) or len(photos_in) > 40:
        raise PlanError("photos must be a list of at most 40")
    photos = []
    for index, photo in enumerate(photos_in):
        meta = _photo_meta(photo, index)
        if meta["id"] in seen:
            raise PlanError(f"Duplicate id {meta['id']}")
        seen.add(meta["id"])
        photos.append(meta)

    lidar = body.get("lidar") or {}
    if not isinstance(lidar, dict):
        raise PlanError("lidar must be an object")
    dims = lidar.get("dimensions") or []
    if not isinstance(dims, list) or len(dims) > MAX_ITEMS:
        raise PlanError("lidar.dimensions must be a list")
    points = lidar.get("points")
    if isinstance(points, list):
        point_count = len(points)
    elif isinstance(lidar.get("point_count"), int) and not isinstance(lidar.get("point_count"), bool) and lidar["point_count"] >= 0:
        point_count = lidar["point_count"]
    else:
        point_count = None
    if isinstance(points, list) and not dims:
        add(_rfi("lidar-file", "General", "LiDAR capture", "LiDAR file had no dimensions", "lidar"))
    for index, dim in enumerate(dims):
        if not isinstance(dim, dict):
            raise PlanError("Each LiDAR dimension must be an object")
        cid = _id_or(dim.get("id"), f"lidar-{index + 1}")
        label = _s(dim.get("label") or dim.get("name"), 200) or "LiDAR dimension"
        trade = _s(dim.get("trade"), 60) or "General"
        length = _qty(dim.get("length_ft") if "length_ft" in dim else dim.get("qty"))
        unit = norm_unit(dim.get("unit"))
        if "length_ft" in dim and _qty(dim.get("length_ft")) is not None and not unit:
            unit = "ft"
        if length is None or not unit:
            add(_rfi(cid, trade, label, "Dimension not measured", "lidar"))
        else:
            add({
                "kind": "takeoff", "client_id": cid, "trade": trade, "name": label,
                "sku": _s(dim.get("sku"), 40).upper() or None, "unit": unit, "qty": length,
                "source": "lidar", "spec": _s(dim.get("spec"), 200) or None,
                "basis": "lidar", "question": None,
            })

    manual = body.get("manual") or []
    if not isinstance(manual, list) or len(manual) > MAX_ITEMS:
        raise PlanError("manual must be a list")
    for index, raw in enumerate(manual):
        if not isinstance(raw, dict):
            raise PlanError("Each manual entry must be an object")
        entry = dict(raw)
        if not str(entry.get("source") or "").strip():
            entry["source"] = "manual"
        add(classify_takeoff_item(entry, index, "manual"))

    payload = {
        "voice_transcripts": stored_voice,
        "photos": photos,
        "lidar_point_count": point_count,
        "lidar_dimension_count": len(dims),
        "manual_count": len(manual),
    }
    client_updated = _parse_ts(body.get("updated_at") or body.get("client_updated_at"))
    return {
        "draft_id": draft_id,
        "client_updated_at": client_updated.isoformat() if client_updated else None,
        "takeoff_items": items,
        "open_questions": questions,
        "photos": photos,
        "payload": payload,
    }


def _bps(value, field):
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise PlanError(f"{field} must be a number from 0 to 100")
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            raise PlanError(f"{field} must be a number from 0 to 100")
    if not isinstance(value, (int, float)):
        raise PlanError(f"{field} must be a number from 0 to 100")
    dec = Decimal(str(value))
    if not dec.is_finite() or dec < 0 or dec > 100:
        raise PlanError(f"{field} must be a number from 0 to 100")
    if dec.as_tuple().exponent < -2:
        raise PlanError(f"{field} supports at most two decimal places")
    return int(dec * 100)


def _percent_number(bps):
    return bps // 100 if bps % 100 == 0 else bps / 100


def _apply_percent(amount_cents, bps):
    return (amount_cents * bps + 5000) // 10000


def _extension(qty, unit_cents):
    amount = (Decimal(str(qty)) * Decimal(unit_cents)).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(amount)


def _cost_line(raw):
    if not isinstance(raw, dict):
        raise PlanError("Each cost line must be an object")
    sku = _s(raw.get("sku") or raw.get("code"), 40).upper()
    if not sku:
        raise PlanError("Each cost line needs a Skyline stock code")
    qty = _qty(raw.get("qty"))
    unit = norm_unit(raw.get("unit"))
    looked = price_line(sku, unit)
    item = looked["item"]
    line = {
        "trade": _s(raw.get("trade"), 60) or "General",
        "sku": sku,
        "name": (item["name"] if item and looked["match"] else _s(raw.get("name"), 200) or (item["name"] if item else sku)),
        "unit": (item["unit"] if looked["match"] else unit or None),
        "qty": qty,
        "catalog_unit": None if item is None else item["unit"],
    }
    if qty is None:
        line.update(priced=False, unit_cents=None, extension_cents=None, reason="quantity_missing")
        return line
    if not looked["match"]:
        line.update(priced=False, unit_cents=None, extension_cents=None, reason=looked["reason"])
        return line
    line.update(
        priced=True, unit_cents=item["unit_cents"], extension_cents=_extension(qty, item["unit_cents"]), reason=None,
    )
    return line


def _allowances(raw):
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_ITEMS:
        raise PlanError("allowances must be a list")
    out = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise PlanError("Each allowance must be an object")
        name = _s(entry.get("name"), 200)
        cents = entry.get("amount_cents")
        if not name:
            raise PlanError("Each allowance needs a name")
        if isinstance(cents, bool) or not isinstance(cents, int) or cents < 0 or cents > 1_000_000_000:
            raise PlanError("allowance amount_cents must be a whole number of cents")
        out.append({"trade": _s(entry.get("trade"), 60) or "General", "name": name, "amount_cents": cents})
    return out


def _exclusions(raw):
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 50:
        raise PlanError("exclusions must be a list")
    return [text for text in (_s(item, 300) for item in raw) if text]


def build_cost(lines, allowances, exclusions, overhead_percent, profit_percent):
    if not isinstance(lines, list) or len(lines) > MAX_ITEMS:
        raise PlanError("lines must be a list")
    priced = [_cost_line(line) for line in lines]
    allowance_rows = _allowances(allowances)
    exclusion_rows = _exclusions(exclusions)
    overhead_bps = _bps(overhead_percent, "overhead_percent")
    profit_bps = _bps(profit_percent, "profit_percent")
    materials = sum(line["extension_cents"] or 0 for line in priced)
    allowance_cents = sum(row["amount_cents"] for row in allowance_rows)
    direct = materials + allowance_cents
    overhead_cents = _apply_percent(direct, overhead_bps)
    profit_cents = _apply_percent(direct + overhead_cents, profit_bps)
    trades, index = [], {}
    for line in priced:
        slot = index.get(line["trade"])
        if slot is None:
            index[line["trade"]] = len(trades)
            trades.append({"trade": line["trade"], "lines": [], "priced_cents": 0, "unpriced": 0})
            slot = index[line["trade"]]
        trades[slot]["lines"].append(line)
        if line["priced"]:
            trades[slot]["priced_cents"] += line["extension_cents"]
        else:
            trades[slot]["unpriced"] += 1
    return {
        "supplier": {key: QUOTE[key] for key in (
            "name", "place", "quote", "date", "sales_tax_percent", "sales_tax_included")},
        "trades": trades,
        "lines": priced,
        "allowances": allowance_rows,
        "exclusions": exclusion_rows,
        "overhead_percent": _percent_number(overhead_bps),
        "profit_percent": _percent_number(profit_bps),
        "totals": {
            "materials_cents": materials,
            "allowances_cents": allowance_cents,
            "overhead_cents": overhead_cents,
            "profit_cents": profit_cents,
            "total_cents": direct + overhead_cents + profit_cents,
            "sales_tax_included": False,
        },
    }


def milestone_draws(raw, total_cents):
    """Percents are the contract. Amounts are computed here; a client amount is ignored.

    The last draw takes the leftover cent so the draws add up to the total.
    """
    if not isinstance(raw, list) or not raw or len(raw) > 20:
        raise PlanError("draws must be a list of 1 to 20 milestones")
    cleaned, total_pct = [], 0
    for entry in raw:
        if not isinstance(entry, dict):
            raise PlanError("Each draw must be an object")
        name = _s(entry.get("name"), 120)
        percent = entry.get("percent")
        if not name or isinstance(percent, bool) or not isinstance(percent, int) or not 1 <= percent <= 100:
            raise PlanError("Each draw needs a name and an integer percent from 1 to 100")
        cleaned.append({"name": name, "percent": percent})
        total_pct += percent
    if total_pct != 100:
        raise PlanError("Draw percents must add up to 100")
    allocated, out = 0, []
    for index, entry in enumerate(cleaned):
        if index == len(cleaned) - 1:
            cents = total_cents - allocated
        else:
            cents = total_cents * entry["percent"] // 100
            allocated += cents
        out.append({**entry, "amount_cents": cents})
    return out


def _force_rfis(raw):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PlanError("open_rfis must be a list")
    forced = []
    for entry in raw:
        if isinstance(entry, dict):
            entry = dict(entry)
            entry["source"] = "open_rfi"
        forced.append(entry)
    _ignored, rfis = split_items(forced, "rfi")
    return rfis


def build_snapshot(body):
    if not isinstance(body, dict):
        raise PlanError("Expected a JSON object")
    title = _s(body.get("title"), 200)
    if not title:
        raise PlanError("title is required")
    client_id = _required_id(body.get("client_id"), "client_id")
    cost = build_cost(
        body.get("lines") or [], body.get("allowances"), body.get("exclusions"),
        body.get("overhead_percent"), body.get("profit_percent"),
    )
    draws = milestone_draws(body.get("draws"), cost["totals"]["total_cents"])
    snapshot = {
        "title": title,
        "lines": cost["lines"],
        "trades": cost["trades"],
        "allowances": cost["allowances"],
        "exclusions": cost["exclusions"],
        "overhead_percent": cost["overhead_percent"],
        "profit_percent": cost["profit_percent"],
        "totals": cost["totals"],
        "draws": draws,
        "open_rfis": _force_rfis(body.get("open_rfis")),
        "supplier": cost["supplier"],
    }
    return client_id, snapshot, fingerprint(snapshot)


def fingerprint(snapshot):
    payload = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def shield_share_code(estimate_id, digest):
    """Deterministic code for one snapshot. The same id and fingerprint always match."""
    material = f"tradedeck-shield-handoff:v1:{estimate_id}:{digest}".encode("utf-8")
    number = int.from_bytes(hashlib.sha256(material).digest(), "big")
    chars = []
    for _ in range(10):
        number, rem = divmod(number, len(_CODE_ALPHABET))
        chars.append(_CODE_ALPHABET[rem])
    return "".join(chars)


def shield_handoff_url(code):
    return HANDOFF_PREFIX + code


def preview_for(snapshot):
    lines = snapshot["lines"]
    return {
        "title": snapshot["title"],
        "supplier": QUOTE["name"],
        "place": QUOTE["place"],
        "trade_count": len({line["trade"] for line in lines}),
        "line_count": len(lines),
        "priced_count": sum(1 for line in lines if line["priced"]),
        "unpriced_count": sum(1 for line in lines if not line["priced"]),
        "open_rfi_count": len(snapshot.get("open_rfis") or []),
        "total_cents": snapshot["totals"]["total_cents"],
    }


def _job(db, job_id, uid):
    rows = db.table("jobs").select("id,owner_id,source").eq("id", job_id).limit(1).execute().data
    if not rows or rows[0].get("source") != "tradedeck":
        raise PlanError("Project not found", 404)
    if str(rows[0].get("owner_id")) == str(uid):
        return rows[0]
    invited = (
        db.table("job_invites").select("id").eq("job_id", job_id).eq("contractor_id", uid)
        .eq("status", "invited").limit(1).execute().data
    )
    if not invited:
        raise PlanError("Project not found", 404)
    return rows[0]


def _first(db, table, **eqs):
    query = db.table(table).select("*")
    for key, value in eqs.items():
        query = query.eq(key, value)
    rows = query.limit(1).execute().data
    return rows[0] if rows else None


def _fail(exc):
    return jsonify({"error": exc.message}), exc.status


def _estimate_out(row):
    return {
        "estimate_id": row["id"],
        "client_id": row["client_id"],
        "job_id": row["job_id"],
        "title": row["title"],
        "fingerprint": row["fingerprint"],
        "snapshot": row["snapshot"],
        "shield_share_code": row.get("shield_share_code"),
        "shield_handoff_url": row.get("shield_handoff_url"),
        "locked_at": row.get("locked_at"),
        "preview": row.get("preview"),
    }


def _walk_out(row, stale=False):
    payload = row.get("payload") or {}
    return {
        "draft_id": row["draft_id"],
        "synced_at": row.get("synced_at"),
        "client_updated_at": row.get("client_updated_at"),
        "stale": stale,
        "takeoff_items": row.get("takeoff_items") or [],
        "open_questions": row.get("open_questions") or [],
        "photos": payload.get("photos") or [],
    }


@plan_bp.route("/jobs/<job_id>/plan/takeoff", methods=["GET"])
@require_auth
def get_takeoff(job_id):
    """The caller's stored lines and open RFIs for the job."""
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        row = _first(db, "plan_takeoffs", job_id=job_id, user_id=uid)
        items = (row or {}).get("items") or {"takeoff_items": [], "open_rfis": []}
        return jsonify({"job_id": job_id, **items})
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Takeoff read failed for %s", job_id)
        return jsonify({"error": "Could not read the takeoff"}), 500


@plan_bp.route("/jobs/<job_id>/plan/takeoff", methods=["POST"])
@require_auth
def save_takeoff(job_id):
    """Replace the caller's takeoff. Missing measures come back as open RFIs."""
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        body = request.get_json(silent=True) or {}
        if "items" not in body:
            raise PlanError("items is required")
        takeoff, rfis = split_items(body.get("items"))
        doc = {"takeoff_items": takeoff, "open_rfis": rfis}
        existing = _first(db, "plan_takeoffs", job_id=job_id, user_id=uid)
        if existing:
            db.table("plan_takeoffs").update({"items": doc, "updated_at": utc_now_iso()}).eq("job_id", job_id).eq("user_id", uid).execute()
        else:
            db.table("plan_takeoffs").insert({"job_id": job_id, "user_id": uid, "items": doc, "updated_at": utc_now_iso()}).execute()
        return jsonify({"job_id": job_id, **doc})
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Takeoff save failed for %s", job_id)
        return jsonify({"error": "Could not save the takeoff"}), 500


@plan_bp.route("/jobs/<job_id>/walkaround/sync", methods=["POST"])
@require_auth
def sync_walkaround(job_id):
    """Accept an offline draft. A retry of the same draft updates it; an older one does not."""
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        drafted = classify_walkaround(request.get_json(silent=True) or {})
        existing = _first(db, "walkaround_drafts", job_id=job_id, user_id=uid, draft_id=drafted["draft_id"])
        incoming_ts = _parse_ts(drafted["client_updated_at"])
        if existing and incoming_ts and _parse_ts(existing.get("client_updated_at")):
            if incoming_ts < _parse_ts(existing.get("client_updated_at")):
                return jsonify(_walk_out(existing, stale=True))
        now = utc_now_iso()
        stored = {
            "client_updated_at": drafted["client_updated_at"],
            "synced_at": now,
            "payload": drafted["payload"],
            "takeoff_items": drafted["takeoff_items"],
            "open_questions": drafted["open_questions"],
        }
        if existing:
            db.table("walkaround_drafts").update(stored).eq("job_id", job_id).eq("user_id", uid).eq("draft_id", drafted["draft_id"]).execute()
        else:
            db.table("walkaround_drafts").insert({"job_id": job_id, "user_id": uid, "draft_id": drafted["draft_id"], **stored}).execute()
        row = _first(db, "walkaround_drafts", job_id=job_id, user_id=uid, draft_id=drafted["draft_id"])
        return jsonify(_walk_out(row, stale=False))
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Walkaround sync failed for %s", job_id)
        return jsonify({"error": "Could not sync the walkaround"}), 500


@plan_bp.route("/jobs/<job_id>/walkaround/<draft_id>", methods=["GET"])
@require_auth
def get_walkaround(job_id, draft_id):
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        row = _first(db, "walkaround_drafts", job_id=job_id, user_id=uid, draft_id=draft_id)
        if not row:
            raise PlanError("Walkaround draft not found", 404)
        return jsonify(_walk_out(row, stale=False))
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Walkaround read failed for %s", job_id)
        return jsonify({"error": "Could not read the walkaround"}), 500


@plan_bp.route("/skyline/catalog", methods=["GET"])
@require_auth
def skyline_catalog():
    from skyline_catalog import catalog_public
    return jsonify(catalog_public())


@plan_bp.route("/skyline/skus/<code>", methods=["GET"])
@require_auth
def skyline_sku(code):
    item = get_sku(code)
    if not item:
        return jsonify({"error": "Skyline stock code not found"}), 404
    return jsonify({"supplier": QUOTE["name"], "place": QUOTE["place"], "quote": QUOTE["quote"], **item})


@plan_bp.route("/jobs/<job_id>/plan/cost", methods=["POST"])
@require_auth
def cost_takeoff(job_id):
    """Price Skyline codes for this job. Overhead defaults to zero, not a built-in percent."""
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        body = request.get_json(silent=True) or {}
        cost = build_cost(
            body.get("lines") or [], body.get("allowances"), body.get("exclusions"),
            body.get("overhead_percent"), body.get("profit_percent"),
        )
        return jsonify({"job_id": job_id, **cost})
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Costing failed for %s", job_id)
        return jsonify({"error": "Could not price the takeoff"}), 500


@plan_bp.route("/jobs/<job_id>/estimates", methods=["POST"])
@require_auth
def create_estimate(job_id):
    """Store a snapshot. The same client_id and the same contents return the original row."""
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        client_id, snapshot, digest = build_snapshot(request.get_json(silent=True) or {})
        existing = _first(db, "estimate_snapshots", job_id=job_id, user_id=uid, client_id=client_id)
        if existing:
            if existing.get("fingerprint") != digest:
                return jsonify({
                    "error": "An estimate with this client_id already exists and the contents differ.",
                    "estimate_id": existing["id"],
                }), 409
            return jsonify(_estimate_out(existing))
        inserted = db.table("estimate_snapshots").insert({
            "job_id": job_id, "user_id": uid, "client_id": client_id, "fingerprint": digest,
            "title": snapshot["title"], "snapshot": snapshot,
            "shield_share_code": None, "shield_handoff_url": None, "locked_at": None, "preview": None,
        }).execute()
        return jsonify(_estimate_out(inserted.data[0])), 201
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Estimate create failed for %s", job_id)
        return jsonify({"error": "Could not save the estimate"}), 500


@plan_bp.route("/jobs/<job_id>/estimates", methods=["GET"])
@require_auth
def list_estimates(job_id):
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        rows = db.table("estimate_snapshots").select("*").eq("job_id", job_id).eq("user_id", uid).execute().data or []
        return jsonify({"estimates": [_estimate_out(row) for row in rows]})
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Estimate list failed for %s", job_id)
        return jsonify({"error": "Could not list estimates"}), 500


@plan_bp.route("/jobs/<job_id>/estimates/<estimate_id>", methods=["GET"])
@require_auth
def get_estimate(job_id, estimate_id):
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        row = _first(db, "estimate_snapshots", id=estimate_id, job_id=job_id, user_id=uid)
        if not row:
            raise PlanError("Estimate not found", 404)
        return jsonify(_estimate_out(row))
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Estimate read failed for %s", estimate_id)
        return jsonify({"error": "Could not read the estimate"}), 500


@plan_bp.route("/jobs/<job_id>/estimates/<estimate_id>/shield-handoff", methods=["POST"])
@require_auth
def lock_shield_handoff(job_id, estimate_id):
    """Capture & Lock. The same snapshot always returns the same code, URL, and locked_at."""
    try:
        db, uid = g.supabase, str(g.user_id)
        _job(db, job_id, uid)
        row = _first(db, "estimate_snapshots", id=estimate_id, job_id=job_id, user_id=uid)
        if not row:
            raise PlanError("Estimate not found", 404)
        if row.get("shield_share_code"):
            return jsonify(_handoff_out(row))
        code = shield_share_code(row["id"], row["fingerprint"])
        preview = preview_for(row["snapshot"])
        locked_at = utc_now_iso()
        db.table("estimate_snapshots").update({
            "shield_share_code": code,
            "shield_handoff_url": shield_handoff_url(code),
            "locked_at": locked_at,
            "preview": preview,
        }).eq("id", estimate_id).eq("job_id", job_id).eq("user_id", uid).execute()
        saved = _first(db, "estimate_snapshots", id=estimate_id, job_id=job_id, user_id=uid)
        return jsonify(_handoff_out(saved))
    except PlanError as exc:
        return _fail(exc)
    except Exception:
        log.exception("Shield handoff failed for %s", estimate_id)
        return jsonify({"error": "Could not lock the Shield handoff"}), 500


def _handoff_out(row):
    return {
        "estimate_id": row["id"],
        "shield_share_code": row.get("shield_share_code"),
        "shield_handoff_url": row.get("shield_handoff_url"),
        "locked_at": row.get("locked_at"),
        "preview": row.get("preview"),
    }
