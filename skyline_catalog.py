"""Skyline Builders Supply stock codes used to price a takeoff line.

The rows are the 2026-12-07 quote (no. 21512) recorded in the merged TradeDeck
prototype for Skyline Builders Supply, 538 W 100 S, Ephraim, UT. Prices are
unit prices before sales tax, in cents. This is not a live inventory feed and
it does not add tax, overhead, or a quantity the takeoff did not already have.

A code is priced only when the line's unit is the same unit this sheet sells.
"""

from __future__ import annotations

QUOTE = {
    "name": "Skyline Builders Supply",
    "place": "Ephraim, UT",
    "address": "538 W 100 S, Ephraim, UT 84627",
    "quote": "21512",
    "date": "2026-12-07",
    "sales_tax_percent": 6.75,
    "sales_tax_included": False,
    "quote_subtotal_cents": 161770,
}

# code, description as printed, unit, unit price in cents
_ROWS = (
    ("2492D", "2X4X92-5/8 FIR", "ea", 409),
    ("24104D", "2X4X104-5/8 FIR", "ea", 469),
    ("2692D", "2X6X92-5/8 FIR", "ea", 609),
    ("26104D", "2X6X104-5/8 FIR", "ea", 759),
    ("248D", "2X4X8 FIR", "ea", 509),
    ("2410D", "2X4X10 FIR", "ea", 579),
    ("2412D", "2X4X12 FIR", "ea", 719),
    ("2414D", "2X4X14 FIR", "ea", 829),
    ("2416D", "2X4X16 FIR", "ea", 979),
    ("2418D", "2X4X18 FIR", "ea", 1039),
    ("2420D", "2X4X20 FIR", "ea", 1249),
    ("268D", "2X6X8 FIR", "ea", 759),
    ("2610D", "2X6X10 FIR", "ea", 879),
    ("2612D", "2X6X12 FIR", "ea", 1139),
    ("2614D", "2X6X14 FIR", "ea", 1309),
    ("2616D", "2X6X16 FIR", "ea", 1609),
    ("2618D", "2X6X18 FIR", "ea", 1599),
    ("2620D", "2X6X20 FIR", "ea", 1999),
    ("2812D", "2X8X12 FIR", "ea", 1409),
    ("2816D", "2X8X16 FIR", "ea", 2089),
    ("2820D", "2X8X20 FIR", "ea", 2499),
    ("21010D", "2X10X10 FIR", "ea", 1939),
    ("21012D", "2X10X12 FIR", "ea", 2499),
    ("21014D", "2X10X14 FIR", "ea", 1999),
    ("21016D", "2X10X16 FIR", "ea", 3389),
    ("21018D", "2X10X18 FIR", "ea", 2459),
    ("21020D", "2X10X20 FIR", "ea", 2989),
    ("21212D", "2X12X12 FIR SELECT STRUCT", "ea", 2369),
    ("21216D", "2X12X16 FIR SELECT STRUCT", "ea", 3629),
    ("21220D", "2X12X20 FIR SELECT STRUCT", "ea", 4229),
    ("716W", "7/16X4X8 WAFER BOARD OSB", "sheet", 1219),
    ("1532W", "15/32X4X8 WAFERBOARD OSB", "sheet", 1289),
    ("58W", "19/32X4X8 WAFERBOARD OSB", "sheet", 1709),
    ("34TGW", "3/4X4X8 T&G WAFER BOARD OSB", "sheet", 2099),
    ("12CDXFT", "1/2X4X8 CDX FIRE-TREATED", "sheet", 4936),
    ("34CD", "3/4X4X8 CDX PLYWOOD", "sheet", 4951),
    ("11IJRL", "2-9/16X11-7/8 BCI 6500 LFT. (BCI 6500 SERIES JOIST)", "lf", 332),
    ("9RB24", "1-1/8X9-1/2X24' RIMBOARD", "ea", 4872),
    ("11RB24", "1-1/8X11-7/8X24' RIMBOARD", "ea", 6194),
    ("9LVL", "1-3/4X9-1/2 LVL", "lf", 589),
    ("11LVL", "1-3/4X11-7/8 LVL LFT.", "lf", 699),
    ("11LVLSS16", "1-1/4X11-7/8X16' LVL STRINGER", "ea", 7835),
    ("11LVLSS20", "1-1/4X11-7/8X20' LVL STRINGER", "ea", 10058),
    ("1212TST", "5/4X12X12' OSB TREAD", "ea", 2693),
    ("18122P", "1X8X12 #2 PINE", "ea", 2012),
    ("9100TYVEK", "9X100' TYVEK HOUSE WRAP", "roll", 13817),
    ("BWTYVHW10", "10'X150' TYVEK HOUSE WRAP", "roll", 33264),
    ("083014102601", 'TYVEK 2"X164\' HOUSE WRAP TAPE', "roll", 1870),
    ("ZIP-4X8", "7/16X4X8' ZIP SHEETING", "sheet", 2436),
    ("ZIP-4X9", "7/16X4X9' ZIP SHEETING", "sheet", 2919),
    ("ZIP-4X10", "7/16X4X10' ZIP SHEETING", "sheet", 3430),
    ("088991414402", "3-3/4\"X90' ZIP SEAM TAPE", "roll", 3607),
)

_UNIT = {
    "each": "ea", "ea": "ea", "pc": "ea", "pcs": "ea", "piece": "ea", "pieces": "ea",
    "sheet": "sheet", "sheets": "sheet", "sht": "sheet",
    "roll": "roll", "rolls": "roll",
    "bag": "bag", "bags": "bag",
    "box": "box", "boxes": "box",
    "lf": "lf", "ft": "lf", "foot": "lf", "feet": "lf",
    "sf": "sf",
    "bundle": "bundle", "bundles": "bundle",
    "cy": "cy",
}


def norm_unit(value) -> str:
    """Fold obvious synonyms (each/ea, ft/lf). An unknown unit is kept, not guessed."""
    key = str(value or "").strip().lower().rstrip(".")
    if not key:
        return ""
    return _UNIT.get(key, key)


def _item(row):
    code, name, unit, cents = row
    return {"code": code, "name": name, "unit": norm_unit(unit), "unit_cents": cents}


ITEMS = {row[0].upper(): _item(row) for row in _ROWS}


def catalog_public():
    return {
        **QUOTE,
        "rows": len(ITEMS),
        "items": [ITEMS[code] for code in sorted(ITEMS)],
    }


def get_sku(code):
    if not code:
        return None
    return ITEMS.get(str(code).strip().upper())


def price_line(code, unit):
    """Return a match only when the sheet sells that code in that unit.

    ``reason`` is ``unknown_sku``, ``unit_missing``, or ``unit_mismatch``.
    """
    item = get_sku(code)
    if item is None:
        return {"match": False, "item": None, "reason": "unknown_sku"}
    want = norm_unit(unit)
    if not want:
        return {"match": False, "item": item, "reason": "unit_missing"}
    if want != item["unit"]:
        return {"match": False, "item": item, "reason": "unit_mismatch"}
    return {"match": True, "item": item, "reason": None}
