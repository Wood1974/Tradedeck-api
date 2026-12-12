"""Utah code table (first version, residential-focused). Every row was READ from its source on the date shown; nothing
here is from memory. The AI takeoff never writes a code section number itself: the model picks topic keys from
TOPICS and the app attaches the rows below. Keep it that way, and add a row only after opening its source.

Scope and honesty:
- Utah's State Construction Code (Utah Code 15A-2-103) adopts the 2024 IBC and the 2021 IRC (plus other codes below), with
  Utah's statewide amendments (Utah Code 15A-3) and local amendments (15A-4). A city or county can add local amendments, and a
  building official decides: every reference is "confirm with your building department", never a compliance finding.
- IRC rows marked amended=True quote or paraphrase the Utah amendment text in effect 7/1/2026 (15A-3-202). Base-IRC rows were
  read from the ICC's published 2021 IRC. Anything this table does not cover is simply absent, not "OK".
- IBC (2024) governs buildings outside the IRC's scope; this first version only records its adoption. Add IBC rows when a
  commercial or larger-residential takeoff needs them, each verified the same way.
- Summaries are short paraphrases for a homeowner and a contractor, not the code text. The code itself controls.
"""

VERIFIED_ON = "2026-12-05"
STATUTE_103 = "https://le.utah.gov/xcode/Title15A/Chapter2/15A-2-S103.html"
STATUTE_202 = "https://le.utah.gov/xcode/Title15A/Chapter3/15A-3-S202.html"
ICC_IRC_CH3 = "https://codes.iccsafe.org/content/IRC2021P2/chapter-3-building-planning"
ICC_IRC_CH5 = "https://codes.iccsafe.org/content/IRC2021P2/chapter-5-floors"

DISCLAIMER = ("Code references are for orientation, not a compliance finding. Utah adopts the 2024 IBC and the 2021 IRC with "
              "statewide amendments; your city or county may add local amendments and the building official decides. "
              "Confirm with your local building department before you build.")


def _row(id, topic, code, edition, section, title, summary, source, amended=False, source_note=""):
    return {"id": id, "topic": topic, "code": code, "edition": edition, "section": section, "title": title, "summary": summary,
            "utah_amended": amended, "source_url": source, "source_note": source_note, "verified_on": VERIFIED_ON}


TABLE = [
    # ── adoption ────────────────────────────────────────────────────────────────────────────────────────────────
    _row("adopt-irc", "adoption", "IRC", "2021", "Utah Code 15A-2-103(1)(b)", "Residential code adopted in Utah",
         "Utah's State Construction Code adopts the 2021 International Residential Code (with Appendix AQ), together with Utah's "
         "statewide amendments in Utah Code Title 15A, Chapter 3.", STATUTE_103, source_note="Version effective 7/1/2026; the version effective 1/1/2027 keeps the 2021 IRC."),
    _row("adopt-ibc", "adoption", "IBC", "2024", "Utah Code 15A-2-103(1)(a)", "Building code adopted in Utah",
         "Utah's State Construction Code adopts the 2024 International Building Code, including Appendices C and J.", STATUTE_103),
    _row("adopt-others", "adoption", "Other codes", "various", "Utah Code 15A-2-103(1)(d)-(i)", "Other codes adopted alongside",
         "Also adopted: 2024 International Plumbing, Mechanical, Fuel Gas, Energy Conservation and Existing Building Codes, and the "
         "2023 National Electrical Code (NFPA 70).", STATUTE_103),
    # ── permits ─────────────────────────────────────────────────────────────────────────────────────────────────
    _row("irc-r105-2-decks", "deck_permit", "IRC", "2021", "R105.2 (Building, item 10)", "Decks exempt from a building permit",
         "Utah's amendment exempts a deck that is not more than 30 inches above grade at any point, does not need guardrails, and "
         "does not serve an exit door required by R311.4. Other decks need a permit.", STATUTE_202, amended=True, source_note="15A-3-202(5)(b)"),
    # ── decks ───────────────────────────────────────────────────────────────────────────────────────────────────
    _row("irc-r507-1", "deck_design", "IRC", "2021", "R507.1", "Deck design load",
         "Wood-framed decks are designed for the live load in R301.5 or the ground snow load for the site, whichever is greater.", ICC_IRC_CH5),
    _row("irc-r507-2-1", "deck_materials", "IRC", "2021", "R507.2.1", "Deck wood materials",
         "Deck lumber must be No. 2 grade or better, preservative-treated (R317) or approved naturally durable lumber, and termite "
         "protected where required (R318). Treated wood in ground contact must be labeled for it. Utah adds a field-applied "
         "weather-resistant barrier on top of untreated material to R507.2.1 (see 15A-3-202(41)).", ICC_IRC_CH5, amended=True),
    _row("irc-r507-3", "deck_footings", "IRC", "2021", "R507.3", "Deck footings",
         "Decks sit on concrete footings or another approved structural system sized for the loads; there are narrow exceptions for "
         "free-standing decks that bear directly on grade or on precast pier blocks.", ICC_IRC_CH5),
    _row("irc-r507-9", "deck_ledger", "IRC", "2021", "R507.8, R507.9", "Deck attachment to the house",
         "A deck attached to a wall must be positively anchored to the structure (not by toenails or nails in withdrawal). Ledgers are "
         "at least 2x8 treated lumber, cannot carry concentrated loads from beams or girders, and cannot be supported on stone or "
         "masonry veneer. Lateral-load hold-down devices (1,500 lb minimum each) are required in at least two locations per deck "
         "when the figure R507.9.2(1) method is used.", ICC_IRC_CH5),
    # ── stairs, guards, handrails ───────────────────────────────────────────────────────────────────────────────
    _row("irc-r311-7-5", "stairs", "IRC", "2021", "R311.7.5.1 to R311.7.5.3", "Stair risers, treads and nosing",
         "Utah's amendment: riser height at most 8 inches; tread depth at least 9 inches; the greatest riser or tread in a flight may not "
         "exceed the smallest by more than 3/8 inch. Nosing and open-riser rules (4-inch sphere) apply, with exceptions for tread "
         "depth of 10 inches or more and stairs with total rise of 30 inches or less.", STATUTE_202, amended=True, source_note="15A-3-202(28)"),
    _row("irc-r311-7-1", "stairs", "IRC", "2021", "R311.7.1, R311.7.2", "Stair width and headroom",
         "Stairways are at least 36 inches clear width above the handrail, and headroom is at least 6 feet 8 inches.", ICC_IRC_CH3),
    _row("irc-r311-7-8", "handrails", "IRC", "2021", "R311.7.8.1 to R311.7.8.3", "Handrails",
         "Handrail height is 34 to 38 inches measured from the stair nosing line; handrails project no more than 4 1/2 inches into the "
         "stairway and need at least 1 1/2 inches clearance from a wall.", ICC_IRC_CH3),
    _row("irc-r312-1", "guards", "IRC", "2021", "R312.1.1, R312.1.2", "Guards (railings)",
         "Guards are required where an open-sided walking surface is more than 30 inches above the floor or grade below at any point "
         "within 36 inches of the edge. Guard height is at least 36 inches (34 inches on stairs). Utah deletes R312.2 "
         "(15A-3-202(29)).", ICC_IRC_CH3, amended=True),
    # ── egress, alarms ──────────────────────────────────────────────────────────────────────────────────────────
    _row("irc-r310-1", "egress", "IRC", "2021", "R310.1, R310.2.1 to R310.2.3", "Bedroom and basement egress openings",
         "Basements, habitable attics and every sleeping room need an operable emergency escape and rescue opening. Net clear opening at "
         "least 5.7 sq ft (5.0 sq ft at grade floor), at least 24 inches high and 20 inches wide, with the sill no more than 44 inches "
         "above the floor. Utah amends R310.1 so the opening must open directly to a public way or to a yard or court (the 36-inch "
         "width and 'opens to a public way' wording is removed) and deletes its Exception 3.", ICC_IRC_CH3, amended=True, source_note="15A-3-202(26)"),
    _row("irc-r314-3", "smoke_alarms", "IRC", "2021", "R314.3", "Smoke alarm locations",
         "Smoke alarms go in each sleeping room, outside each separate sleeping area near the bedrooms, and on each additional story "
         "including basements and habitable attics.", ICC_IRC_CH3),
    _row("irc-r315-3", "co_alarms", "IRC", "2021", "R315.3", "Carbon monoxide alarms",
         "Utah's amendment requires carbon monoxide alarms on each level of the dwelling unit (in addition to the base-code locations).",
         STATUTE_202, amended=True, source_note="15A-3-202(33)"),
    # ── structure / site ────────────────────────────────────────────────────────────────────────────────────────
    _row("irc-r301-2-3", "snow_load", "IRC", "2021", "Table R301.2(3), R301.6", "Ground snow loads in Utah",
         "Utah replaces the IRC snow-load figure with a table of ground snow loads for selected towns (see UTAH_GROUND_SNOW_LOAD); other "
         "locations use the Utah Snow Load Study (Utah State University, 2018). Roofs and decks are designed for these loads.",
         STATUTE_202, amended=True, source_note="15A-3-202(19), (20)"),
    _row("irc-r403-1-6", "anchor_bolts", "IRC", "2021", "R403.1.6, R403.1.6.1", "Foundation anchor bolts",
         "Utah's amendment lets anchor bolts at spacing of 32 inches or less use a minimum of two bolts per plate section, each not less "
         "than 4 inches from the end of the plate section.", STATUTE_202, amended=True, source_note="15A-3-202(36), (37)"),
    _row("irc-r405-1", "foundation_drainage", "IRC", "2021", "R405.1", "Foundation drainage",
         "Utah's exception: where a geotechnical report exists for the property, a drainage system is not required unless the report "
         "requires it, and the report must make a recommendation about drainage.", STATUTE_202, amended=True, source_note="15A-3-202(39)"),
    _row("irc-r506-2-3", "slab_vapor", "IRC", "2021", "R506.2.3", "Slab vapor retarder",
         "Utah's amendment allows a 6-mil vapor retarder under slabs (in place of 10-mil) and removes the ASTM E1745 Class A wording.",
         STATUTE_202, amended=True, source_note="15A-3-202(40)"),
]

TOPICS = sorted({r["topic"] for r in TABLE if r["topic"] != "adoption"})

# Utah ground snow loads (lb/ft2) and elevation for selected towns: Table R301.2(3) as replaced by Utah, read from 15A-3-202(19).
UTAH_GROUND_SNOW_LOAD = [
    ("Beaver", "Beaver", 35, 5886), ("Brigham City", "Box Elder", 42, 4423), ("Castle Dale", "Emery", 32, 5669),
    ("Coalville", "Summit", 57, 5581), ("Duchesne", "Duchesne", 39, 5508), ("Farmington", "Davis", 35, 4318),
    ("Fillmore", "Millard", 30, 5138), ("Heber City", "Wasatch", 60, 5604), ("Junction", "Piute", 27, 6030),
    ("Kanab", "Kane", 25, 4964), ("Loa", "Wayne", 37, 7060), ("Logan", "Cache", 43, 4531), ("Manila", "Daggett", 26, 6368),
    ("Manti", "Sanpete", 37, 5620), ("Moab", "Grand", 21, 4029), ("Monticello", "San Juan", 67, 7064), ("Morgan", "Morgan", 52, 5062),
    ("Nephi", "Juab", 39, 5131), ("Ogden", "Weber", 37, 4334), ("Panguitch", "Garfield", 41, 6630), ("Parowan", "Iron", 32, 6007),
    ("Price", "Carbon", 31, 5558), ("Provo", "Utah", 31, 4541), ("Randolph", "Rich", 50, 6286), ("Richfield", "Sevier", 27, 5338),
    ("St. George", "Washington", 21, 2585), ("Salt Lake City", "Salt Lake", 28, 4239), ("Tooele", "Tooele", 35, 5029),
    ("Vernal", "Uintah", 39, 5384),
]


def snow_load_for_county(county):
    """Rows of the Utah table for a county ('Wasatch' or 'Wasatch County'); note the table is selected towns only and the
    figure applies at and below the listed elevation (15A-3-202(19) notes)."""
    c = (county or "").replace("County", "").strip().lower()
    return [{"town": t, "county": co, "ground_snow_load_psf": p, "elevation_ft": e} for t, co, p, e in UTAH_GROUND_SNOW_LOAD if co.lower() == c]


def references_for(topics):
    """Table rows for the topics the model chose, plus the adoption rows, in table order. Unknown topics are ignored."""
    want = {t for t in (topics or []) if t in TOPICS} | {"adoption"}
    return [r for r in TABLE if r["topic"] in want]
