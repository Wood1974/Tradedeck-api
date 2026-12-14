# Memo: using Utah lien law and the State Construction Registry in TradeDeck

For the owner. Analysis, not legal advice; have a Utah construction lawyer confirm before relying on any of it. Evidence: `evidence/2026-12-08_utah_scr_lien_protection.md`.

## The finding that matters most
For a homeowner living in the house, Utah already gives near-complete protection from subcontractor and supplier liens, **if three things are true**: a written contract, a **licensed** general contractor, and **payment in full under that contract** (38-11-107, 38-11-204(4)). The contractor must also put a notice of these steps in the contract (38-11-108).

TradeDeck already produces two of the three: the Contracts tab is the written contract, and the draw record (when escrow is on) is the payment trail. The missing piece is the one TradeDeck currently leaves **self-reported: the GC's licence.** If the licence is not real, the protection fails and the homeowner can be liened for a sub the GC didn't pay.

This also answers an open item in the frontend CLAUDE.md: tier 1 says "Verified" and nothing is verified. A DOPL licence check is a real check that makes that word true, and it carries a concrete legal benefit for the homeowner.

## Options, cheapest first

| # | What | Cost | Data leaves / visibility change? | Value |
|---|---|---|---|---|
| 1 | Add the 38-11-108 notice to the contract template, plus a "how you're protected" checklist (licensed GC, written contract, pay in full, keep receipts) | none | no | Makes contractors compliant with a duty they already have; homeowners learn the rule |
| 2 | Tell homeowners to create a free SCR account and register for filing notifications on their parcel, so they get an email whenever a sub files a preliminary notice | none | no (homeowner does it on the state site) | Homeowner sees every party owed money on their project |
| 3 | Verify the GC's Utah licence against DOPL at sign-up and again before contract signing; show "Licence checked <date>" instead of a bare "Verified" | dev time; DOPL terms to check | adds a verified field to profiles; decision needed on what is shown publicly | Makes the badge true and is the precondition of the homeowner protection |
| 4 | Draw check: before each draw release, compare SCR preliminary-notice filers on the parcel against lien waivers collected (38-1a-802 forms); hold the draw if a filer has no waiver | fee to the designated agent (38-1a-207(4)) or manual lookups; dev time | yes: pulls third-party data; new data shown to both parties | Strongest for **non-owner-occupied** work (investors, spec builders, lenders), where 38-11 protection does not apply |

## Critique
- Option 4 is the flashy one, but for TradeDeck's current users (owner-occupied homeowners) options 1–3 deliver most of the protection: once the GC is licensed and paid in full under a written contract, sub liens are barred anyway. Option 4 matters for lenders and investors, which is the forecast's market, not today's TradeDeck user.
- Everything here assumes Utah. Other states differ sharply; don't generalise the copy.
- TradeDeck has zero accepted bids so far, so none of this changes revenue until a contract is signed. Option 1 is worth doing because it costs nothing and is a duty the contractor already has.

## Recommendation
Do 1 and 2 now (no cost, no data change). Decide on 3 (it changes what is shown on profiles). Hold 4 until escrow is on or a lender customer exists.

## Owner-only steps
- Approve the contract wording after a Utah lawyer reviews it (the consent text already needs that review).
- Decide whether a licence-checked field is shown publicly.
- Any paid data request to the SCR designated agent.

## Addendum, 2026-12-09 (cycle 11): automating the licence check

DOPL sells an official licensee list through Utah.gov Data Request. It can be filtered to contractor classifications and active or expired status. Fields: licence number, status, issue and expiry dates, disciplinary action and docket numbers. Price: $0.01 per record for the full list, or $5 minimum for a search, which includes 200 records, then $0.03 per record. Evidence: `evidence/2026-12-09_dopl_licence_data.md`.

**Recommendation:**
- Keep the manual check that is built in Tradeneck PR #105 for launch.
- Once there are contractors to check, buy the contractor list on a schedule, for example monthly.
- Re-check every listed number against it automatically. This would also catch expiries and discipline, which the manual check misses between visits.

**Owner decisions:**
- The spend (record count unknown until ordered).
- Asking dopllist@utah.gov about refresh frequency and reuse terms before building on it.

**Caveat added 2026-12-10 (cycle 12).** Utah's rule on DOPL licensee lists (R156-1-106, as amended in 2024) makes requesters agree not to disclose or disseminate the list beyond their own staff. It is unclear whether that term covers the plain public list or only lists that include contact details. Until DOPL answers:
- Treat the list as a way to re-check numbers internally only.
- Keep the public badge to TradeDeck's own result: "active, checked <date>".
- Ask DOPL before showing the licensee name from DOPL to homeowners.

Evidence: `evidence/2026-12-10_dopl_list_terms.md`.
