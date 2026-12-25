# Cycle log

Append-only. One entry per run.

## Cycle 1 — 2026-12-02 (first run)

**Selected (top 5 by decision impact, adapted for the first run):** verifying all 11 starting-context claims (S1–S11), plus U-04 (independent adoption series), U-06 (draw-cycle baseline), U-02 (loss base rates), U-07 (competitor claims) and U-08 (AI model-risk rules). Four research sub-agents ran in parallel (lending; construction economy and labor; adoption and competitors; regulation). The Census BTOS figures were then pulled from the primary file directly, because the third-party figures conflicted with the Minneapolis Fed's.

**Changed vs the starting context:**
- S2 corrected: 2025 spending was −1.4% (not −3.3%), and 2026 is running −2.8% YoY (not +7%).
- S3 out of date: bank C&D balances rose in Q3 2026 ($461.8B, +1.8% QoQ), ending the decline streak. Noncurrent rose to 1.02%, and the Oct 2026 SLOOS shows tightening.
- S4 not confirmed: the 14% is not a CBRE figure. MSCI's ~16% is adopted as the series.
- S5 corrected: Moody's $2.7T projection is global, not US.
- S10: the 25–40% default-reduction claim is unsupported (it traces to one blog).
- S11 narrowed: the Fed AI question covers C&I loans and the borrower's AI exposure, not construction.
- New independent adoption series: BTOS construction 15.7% (Nov 2026) vs 25.0% for all firms; plateaued since August.

**Predictions:** 29 created (9 near-term for calibration, 14 at 5 years, 6 at 10 years). None revised. None resolved.

**Score:** nothing due. `score.py` reports 29 open.

**Not done / limits:** no full papers or PDF reports were read except the FDIC QBP tables (by the sub-agent) and the BTOS file. The FDIC CFR monitoring paper (U-01) is the first thing to read in cycle 2. The MBA site returned 403.

**Next cycle checks first:** P-001 against the BTOS release of 2026-12-03; the BLS November jobs report of 2026-12-04 (U-09); the FDIC CFR monitoring paper (U-01); the QBP unused-commitments line (U-03); fraud incidence sources (U-05).

## Cycle 2 — 2026-12-02 (scheduled run, 21:23 UTC)

**Scoring:** nothing due. P-001 resolves on the BTOS release of 2026-12-03, and the BLS November jobs report is 2026-12-04; both are carried to cycle 3. `score.py`: 31 open, 0 resolved.

**Researched:** U-01, U-03 (with U-18), U-05, U-06, U-10. Three sub-agents ran in parallel; I read the Census paper and the QBP table directly.

**Changed:**
- U-01: the FDIC monitoring paper was read in full. Human inspection frequency reduces default (−3.64 pp per +1 pp inspection rate, ~5% base, IV, one bank). "72%" is not in the paper. Still no study of AI verification.
- U-03: the bank C&D rise is new commitments plus drawdown, not drawdown alone; growth continued to Nov 18 on the H.8.
- U-18: banks over the 100%-of-capital C&D threshold fell from 365 to 265 (2023 → 2026).
- U-05, U-06: no independent counts exist; regulatory ceilings (203(k): 5 business days, $375) are the only independent anchors.
- U-10: Census CES-WP-26-25 is correlational only. Employment-weighted AI use is ~1.8x the firm share, which partly confirms the cycle-1 critique that BTOS firm counts understate exposure.
- Data note: the QBP's $461.8B (checked directly) vs the call-report sum of $467.7B is unexplained; the QBP stays the resolution series.

**Predictions (append-only):** P-007 v2 0.55 → **0.75**; P-201 v2 0.50 → **0.55**. New: P-010 (H.8 C&D higher at end-December, 0.70) and P-305 (FDIC monitoring finding replicated by 2031, 0.30).

**Process note:** PR #46 was merged by the owner, so the branch was restarted from `origin/main`. A force-push was blocked by the permission check and was not needed (the remote branch was already merged; a normal push worked).

**Next cycle checks first:** P-001 (BTOS 2026-12-03); BLS jobs 2026-12-04 (U-09); U-02 base rates (QBP history 2015–19 NCO); U-07 (Zions disclosures); U-16 (site-photo computer-vision accuracy vs inspectors).

## Cycle 3 — 2026-12-03 (scheduled run, 21:23 UTC)

**Scored:** **P-001 resolved TRUE.** BTOS wave 202624 construction AI use 16.5% (SE 1.7) ≥ 15.0%; stated p 0.80, Brier 0.040. Running mean Brier 0.040 (n=1, too small to judge calibration).

**Researched:** U-16 and U-17 (verification accuracy, provenance), U-07, U-20 and U-39 (vendor claims, adoption, pricing), U-12, U-13 and U-02 (severity, overruns, base rates). Chosen partly to stress-test the thesis given to the owner in chat on 2026-12-03 (value shifts to tamper-evident proof of work, sold to lenders).

**Changed:**
- **The thesis was partly wrong as stated.** "No vendor offers tamper-evident site evidence to lenders" was false: **Truepic Vision** already sells controlled capture to construction lenders and is embedded in Verisk, Guidewire and Cotality. Built and Land Gorilla offer self or remote inspection, and Pixel 10 signs photos natively. The risk is distribution and commoditization, not technology. A signature also proves who captured an image, not percent-complete.
- Draw software is concentrated around Built (claims 300+ lenders, 14 of the top 25). No vendor outcome claim is independently measured.
- Severity ≈57% for C&D vs ≈44% for other CRE; it falls as the drawn share rises. Losses are a downturn phenomenon (2015–19 NCO averaged −0.03%).
- Fannie Mae already accepts virtual completion evidence (B4-1.2-05).

**Predictions (append-only):** P-202 v2 0.55 → **0.75**; P-302 v2 0.35 → **0.30**. New: P-011 (NIST detector results by mid-2027, 0.55), P-306 (GSE/HUD accepts controlled-capture for draws by 2029, 0.35), P-307 (draw platforms absorb controlled capture by 2028, 0.65).

**Not done:** BLS November jobs report (due 2026-12-04); EDGAR check of the named banks' filings.

**Next cycle checks first:** BLS jobs (U-09); EDGAR for Zions / U.S. Bank / Fifth Third / Regions (U-07); U-08 AI RFI status; U-11 non-bank construction share; U-43 private credit defaults.

## Cycle 4 — 2026-12-04 (scheduled, 21:23 UTC)

**Checked:** U-09/U-24 (BLS Nov jobs, FRED wages), U-07 (SEC EDGAR), U-08, U-43, U-11. Evidence: `evidence/2026-12-04_jobs_wages_edgar.md`, `evidence/2026-12-04_ai_rfi_private_credit_nonbank.md`.

**Changed:**
- **Correction (audit trail):** cycle 1 recorded $32.75 as construction production AHE; it was total-private (AHETPI). Construction production AHE is $39.65 (Oct) / $39.89 (Nov 2026). Old evidence row flagged, not deleted; S9 and U-24 corrected.
- U-09: construction employment flat ~8.37M Aug–Nov while construction pay +5.2% YoY vs +3.4% all-private — supply constraint, not weak demand. Conf 0.6→0.65.
- U-07: EDGAR shows no bank naming Built in 10-K/10-Q/8-K 2024–26. Vendor outcome claims remain unverifiable from filings.
- U-08: interagency AI RFI still not out. Two single-agency items appeared (OCC Bulletin 2026-54, Nov 4; FDIC IT-exam RFI, Dec 1, comments to 2027-01-15).
- U-43: private-credit defaults look past peak (Fitch 6.3%→6.2%; Proskauer down two quarters); CRE CLO distress 28.2% vs CMBS 7.87%.
- U-11: MSCI via press — non-banks 34% of 2025 construction originations (20% in 2023). Single vendor source seen only in snippets; RCA multifamily ~36% is consistent. Not yet a prediction anchor.

**Ledger:** P-008 v1 superseded by v2 — same 0.45, wording clarified to *interagency* publication so OCC 2026-54 does not resolve it by ambiguity. No other changes.

**Critique:** the 34% construction-origination figure, if right, means P-203 (all-CRE investor share ≥20% by 2031) is measuring the wrong thing for this project — construction is already well past 20%. Do not revise P-203 on a snippet; confirm MSCI primary first, then consider a construction-specific prediction. Strongest counter to the AI-draw thesis this cycle: no bank discloses vendor use in filings, so P-202 ("≥5 top-25 banks publicly named") depends on vendor press releases, which vendors control.

**Score:** open 33, resolved 1, overdue 0. Mean Brier 0.040 (n=1, not meaningful).

**No brief:** nothing changes a 5y/10y probability.

**Next cycle checks first:** MSCI Capital Trends primary for the 34% (U-11); OCC 2026-54 text (U-08); JOLTS Oct (U-09); FDIC RFI comments; P-010 H.8 data due 2027-01-10.

## Cycle 5 — 2026-12-05 (scheduled, 21:23 UTC)

**Checked:** U-11 (MSCI construction share, full article read), U-08 (OCC 2026-54 page). JOLTS Oct not yet released. Evidence: `evidence/2026-12-05_msci_construction_occ_si.md`.

**Changed:**
- U-11: the 34% (2025 construction originations, investor-driven lenders) is now read in full via The Real Deal citing MSCI. Conf 0.45→0.55. **Correction to cycle 4:** RCA is MSCI, so the "consistent second source" was the same data owner — the figure rests on one provider.
- S4 note: the starting "~14%" likely was MSCI's private-debt-fund share of all CRE (14% in 2025), not the investor-driven category.
- U-08: OCC 2026-54 sets no new standards for banks; it is an examiner resource. Interagency RFI still absent.

**Ledger:** new P-204 (near): MSCI investor-driven share of 2026 construction originations ≥34%, p=0.45, resolves 2027-05-31.

**Critique (P-204 and the non-bank thesis):** the case for a pause is two signals that each have another reading — the spring issuance drop could be a timing gap, and the Q3 bank C&D rise is one quarter. Against a pause: bank AD&C tightening for 19 straight quarters (NAHB −15.3) keeps pushing borrowers to funds. 0.45 is near a coin flip on purpose.

**Score:** open 34, resolved 1, overdue 0. No brief: nothing moves a 5y/10y probability.

**Next cycle checks first:** JOLTS Oct (U-09); P-010 H.8 (due 2027-01-10); Colorado SB 26-189 status (P-005, due 2027-01-15); FAA Part 108 (P-004).

## Cycle 6 — 2026-12-06 (scheduled, Sunday)

**Checked:** P-005 (Colorado), P-004 (FAA Part 108). JOLTS Oct not yet out. Evidence: `evidence/2026-12-06_colorado_faa.md`.

**Ledger:** P-005 v1 → v2, 0.60 → 0.85. The Colorado AG adopted the implementing rules on 2026-11-19 (SOS eDocket, IND; two law firms), which closes the main "wrong if" path. Residual risk: injunction or special-session delay. P-004 unchanged at 0.55: still at OIRA, statutory deadline 2026-12-07, every earlier target missed.

**Critique (P-005 at 0.85):** "takes effect" and "is enforced" differ — enforcement depends on the AG, and a federal preemption push against state AI laws could produce a suit or stay quickly. 0.85, not 0.95, prices that in.

**Score:** open 34, resolved 1, overdue 0. No brief.

**Next cycle checks first:** Federal Register for Part 108 after 2026-12-07 (P-004); JOLTS Oct (U-09); Colorado Register publication of 4 CCR 904-6; H.8 (P-010, 2027-01-10).

## Cycle 7 — 2026-12-07 (owner asked: "Utah law")

**Reading taken:** the owner wants Utah's legal position covered in the forecast (the owner's business is Utah-based). Scope chosen: Utah AI law plus Utah construction-lien and construction-loan statutes. Evidence: `evidence/2026-12-07_utah_law.md`.

**Changed:** new U-45 (Utah AI Policy Act extension and HB 320 mitigation agreements) and U-46 (State Construction Registry as data source). New P-012: Utah extends 13-72 beyond 2027-07-01, p=0.85, resolves 2027-04-15.

**Critique (P-012 at 0.85):** an interim draft is not a bill. Utah has extended once and expanded the program since, which supports a high number; the main risk is the Act being replaced by a differently structured chapter, handled in the resolution note. Federal preemption of state AI law would not stop Utah extending its own sandbox.

**Not verified:** final status of 2026 HB 286 and HB 276; the exact mortgage-priority exception in 38-1a-503(2)(b); SCR bulk-data terms.

**Next cycle checks first:** Federal Register for Part 108 (deadline today, P-004); JOLTS Oct (U-09); SCR data-access terms (U-46).

## Cycle 8 — 2026-12-07 (scheduled, 21:23 UTC)

**Checked:** P-004 (Part 108 deadline), U-46 (SCR access). JOLTS Oct not yet released. Evidence: `evidence/2026-12-07b_part108_scr.md`.

**Ledger:** P-004 v1 → v2, 0.55 → 0.45: the statutory deadline passed with no rule; it has sat at OIRA five months.

**Critique (P-004 at 0.45):** missing a statutory deadline is routine and carries no penalty, so it is weak evidence on its own; the stronger signal is five months at OIRA with no movement. Arguing the other way: OIRA reviews often end abruptly, and the FAA is already enabling BVLOS by other routes (Tulsa network), which lowers the cost of further delay for the agency.

**U-46:** the SCR access rule (R156-38b) exists with public-access sections; text not read (page timed out). Not stated as accessible until read.

**Score:** open 35, resolved 1, overdue 0. No brief.

**Next cycle checks first:** R156-38b access sections (adminrules.utah.gov); JOLTS Oct (U-09); P-010 H.8 (2027-01-10).

## Cycle 9 — 2026-12-08 (owner said "Yes" to going deeper on the Utah registry for TradeDeck draw checks)

**Checked:** Utah Code 38-1a Part 2 (registry access), 38-11 (residence lien restriction), 38-1a-802 (waiver forms), R156-38b. Statute text read directly. Evidence: `evidence/2026-12-08_utah_scr_lien_protection.md`. Memo: `memos/2026-12-08_utah_lien_draw_check.md` (new `memos/` folder for owner decision memos, so briefs stay forecast-only).

**Finding:** registry is a public record; bulk access is through the designated agent for a fee. More important: Utah bars sub liens on owner-occupied homes when the owner has a written contract with a **licensed** GC and paid in full — TradeDeck leaves the licence self-reported, which is the weak link.

**Ledger:** no change. U-46 updated (conf 0.35 → 0.5).

**Next cycle checks first:** designated agent fee schedule (U-46); DOPL licence lookup terms; JOLTS Oct (U-09); P-010 H.8 (2027-01-10).

## Cycle 10 — 2026-12-08 (scheduled; PR #48 merged, branch restarted from main)

**Checked:**
- JOLTS for October, released Dec 1. Construction openings were 259k, down 51k from September but up 63k on the year. Layoffs were 180k, up 33k, and the separations rate was 4.7%.
- The State Construction Registry fee page shows its table only after a Utah.gov login.

Evidence: `evidence/2026-12-08b_jolts_oct_scr_fees.md`.

**Scored:** nothing due (open=35, resolved=1, overdue=0).

**Register:**
- U-09 confidence 0.65 → 0.6. Rising layoffs mean demand is softening on top of supply limits.
- U-46 next step: the fee table needs a logged-in account, which is an owner step, or a question to the designated agent.

**Critique of the strongest call, P-003 (2026 a down year, 0.88):**
- Jan–Oct is -2.8% YoY. To flip, Nov–Dec would need roughly +14% YoY on combined spending.
- October "rebounded above forecasts" (Haver), but by about 1%.
- The real risk is the annual revision in the July 2027 release. The resolution source is the release with December data, so that revision does not affect this resolution.
- Keep at 0.88.

**No brief:** nothing material changed.

**Next cycle checks first:**
- DOPL licence lookup terms of use (carried forward).
- Census C30 November data, due about Jan 2.
- P-010 H.8 (2027-01-10).
- JOLTS November (U-09).

## Cycle 11 — 2026-12-09 (scheduled)

**Checked:** the DOPL licence lookup's terms and data access, carried over from cycle 10.
- The lookup is protected by reCAPTCHA and falls under Utah.gov's general terms.
- DOPL sells an official licensee list through Utah.gov Data Request. It includes contractor classifications, status, expiry date and discipline. It costs $0.01 per record for the full list, or $5 minimum for a search.

Evidence: `evidence/2026-12-09_dopl_licence_data.md`. Addendum added to `memos/2026-12-08_utah_lien_draw_check.md`.

**Scored:** nothing due (open=35, resolved=1, overdue=0).

**Register:** no confidence changes. This finding is about the TradeDeck product, not the forecast.

**Critique of P-002 (bank C&D noncurrent rate keeps rising, 0.70):**
- It rests on 0.92% in Q4 2025 rising to 1.02% in Q3 2026, plus tightening standards.
- Risks:
  - Q4 charge-offs can bring the noncurrent rate down, because banks write loans off rather than carry them.
  - Easing in Fed funds during 2026 lowers carry costs.
- Keep 0.70. Recheck the threshold logic at the Feb 2027 QBP re-forecast: noncurrent below 1.00% resolves no.

**No brief:** nothing material for the forecast.

**Next cycle checks first:**
- Census C30 November data (around Jan 2).
- P-010 H.8 (2027-01-10).
- JOLTS November (U-09).
- DOPL list refresh frequency, via the Data Request page or a public FAQ.

## Cycle 12 — 2026-12-10 (scheduled)

**Checked:** DOPL list terms and price, from a second source.
- The Legislature's fee schedule confirms the prices: $5 for the first 200 records, $0.03 each after that, $0.01 per record for the full list.
- The licensee-list rule R156-1-106 (2024 amendment) says requesters must not disclose or disseminate the data. It is unclear whether this covers the plain public list.
- The contractor record count could not be read.

Evidence: `evidence/2026-12-10_dopl_list_terms.md`. Caveat added to the memo.

**Scored:** nothing due (open=35, resolved=1, overdue=0).

**Register:** no confidence changes. No new macro data since cycle 10.

**Critique of P-005 v2 (0.85):** no new evidence. The interim draft extending Utah 13-72 to 2037 still points the same way. Keep it.

**No brief.**

**Product note for the owner:** the licence badge in TradeDeck PR #105 shows the licensee name as DOPL lists it. That name comes from an admin's manual lookup, not from a bought list, so the list terms do not apply to it. If TradeDeck later buys the list, ask DOPL before showing data from it.

**Next cycle checks first:**
- Census C30 November data (around Jan 2).
- P-010 H.8 (2027-01-10).
- JOLTS November (U-09).
- FOMC Dec 16 decision, as context for P-002.

## Cycle 13 — 2026-12-11

**Scored:** nothing due (open=35, resolved=1, overdue=0).

**New data:** H.8 C&D (commercial banks, SA) reached $466.8B on Dec 2, +2.2% since Sep 30 (evidence/2026-12-11_h8_cd_dec2.md). U-03 evidence updated; confidence unchanged at 0.7.

**Critique of P-007 v2 (0.75), the strongest open lending call:** the case got stronger. A miss now needs a December fall of more than 2%, about 3.5 times last quarter's quarter-end dip. The real risk is basis risk: H.8 covers commercial banks, the QBP covers all insured institutions. Raised to **v3 at 0.82**, not higher, for that reason.

**No brief:** this is the same direction with a wider margin, not a material change.

**Method note:** the Fed's `h8/current` page came back as a 2015 copy through the proxy. Use FRED for H.8.

**Next cycle checks first:**
- FOMC Dec 16 decision (context for P-002).
- H.8 weekly through year-end (P-007, P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).

## Cycle 14 — 2026-12-12 (Saturday, lean)

**Scored:** nothing due (open=35, resolved=1, overdue=0).

**New data:** none. The latest H.8 point is still Dec 2 ($466.8B); the next release is Dec 18. No register changes.

**Critique of P-006 (0.65, Jan 2027 SLOOS shows net tightening of construction and land development standards):** there is a tension. Balances (+2.2% since Sep 30) and unused commitments (+12.1% YoY) are rising, which fits easing at the margin, not tightening. But rising balances can come from drawing on old commitments while standards for new loans stay tight (U-03). Keep 0.65. Recheck after the Dec 16 FOMC decision and the year-end H.8 figures. If the January SLOOS shows net easing, that would mean the balance growth was a sign of easing, and it would support P-201 v2 (0.55, banks still the core construction lender in 2031).

**No brief.**

**Next cycle checks first:**
- FOMC Dec 16 decision (P-002 context).
- H.8 Dec 18 release (P-007, P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).

## Cycle 15 — 2026-12-13 (Sunday, lean)

**Scored:** nothing due (open=35, resolved=1, overdue=0). No new macro data.

**Critique of P-004 v2 (0.45: FAA Part 108 BVLOS final rule published by 2027-03-31):**
- Sources checked 2026-12-13: Dronelife (2026-12-08) and AvWeb (MED); dronebundle status page (VEN).
- All three agree the final rule is still under OIRA review (since 2026-07-10) and not published. The Federal Register API returned no JSON through the proxy, so that check was not made directly.
- For: five months at OIRA is long, so the rule may be near release. Political pressure (AUVSI, the missed statutory deadline) favours action.
- Against: every earlier target was missed, and Part 146 (the companion rule) may be tied to it.
- Keep 0.45, a coin flip with a lean to further delay.

**No brief.**

**Next cycle checks first:**
- FOMC Dec 16 decision (P-002 context).
- H.8 Dec 18 release (P-007, P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).

## Cycle 16 — 2026-12-14

**Branch:** PR #55 merged 2026-12-14 07:52Z. The branch was restarted from origin/main with a fast-forward and no force.

**Scored:** nothing due (open=35, resolved=1, overdue=0).

**Critique of P-010 (0.70, last December weekly H.8 C&D above $463.8B), never critiqued before:**
- The threshold is fixed, so the margin is only +0.65% even though the trend is strong. That makes P-010 more fragile than P-007.
- December history: the last four Decembers moved between −0.1% and +1.3% from early to late December. The worst recent quarter-end week was −0.6% (evidence/2026-12-14_h8_december_seasonality.md).
- Raised to **v2 at 0.85**. The remaining risk is a rare year-end dip together with a downward revision.

**No brief.**

**Next cycle checks first:**
- FOMC Dec 16 decision (P-002 context).
- H.8 Dec 18 release (P-007, P-010; the Dec 9 value).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).

## Owner question — 2026-12-14: 2027 multifamily

New evidence file: evidence/2026-12-14_multifamily_2027.md. New predictions, all scoreable on Census or BLS data in early 2028:
- P-013 (0.60): 2027 starts in buildings of 5+ units come in below 2026.
- P-014 (0.70): 2027 completions in buildings of 5+ units come in below 2026.
- P-015 (0.75): CPI rent for Dec 2027 is between 2.0% and 3.2% year over year.
- P-016 (0.75): the Census rental vacancy rate for Q4 2027 is at or above 7.0%.
- Utah follow-up (free Census permits, evidence/2026-12-14_utah_permits_5plus.md): permits for 5+ unit buildings in the four Utah metros were −17% YTD (Provo −52%), against about +5% nationally. The owner declined buying a paid apartment report. No Utah prediction yet: permits alone are not enough, so wait for the Kem C. Gardner / CBRE free year-end reports.

## Cycle 17 — 2026-12-15 (lean)

**Scored:** nothing due (open=39, resolved=1, overdue=0). **New data:** none. HOUST5F still ends at Oct, H.8 at Dec 2, JOLTS at Oct.

**Critique of P-016 (0.75, Census rental vacancy Q4 2027 ≥ 7.0%):**
- Source: Census HVS via FRED RRVRUSQ156N, 2015–2026, read 2026-12-15. IND.
- The series is noisy: the quarterly change has a standard deviation of 0.32 pp. So the 7.6% in Q3 2026 may be partly noise, and the underlying level is nearer 7.3–7.4%.
- Five-quarter drops of 0.4 pp or more happened in 6 of 42 windows since 2015, about 14%, mostly in 2020–21.
- With the 2027 supply trough on top, the risk of falling below 7.0% is roughly 20–25%. Keep 0.75. Revisit after the Q4 2026 HVS (early Feb 2027).

**No brief.**

**Next cycle checks first:**
- FOMC Dec 16 decision (P-002 context).
- Census November starts and permits (~Dec 17; P-013, P-014).
- H.8 Dec 18 (P-007, P-010).
- JOLTS November (U-09).

## Cycle 18 — 2026-12-16

**Scored:** nothing due.

**Material finding:** the Fed hiked to 4.00% on Sep 17 and to 4.25% on Dec 10 (evidence/2026-12-16_fed_hikes.md, three sources). Neither hike had been recorded. Cycles 12–17 checked an "FOMC Dec 16" date that was wrong. The root-cause fix is in the standing checks below: the Fed policy rate is now checked every cycle.
- P-006 v2 0.72.
- P-013 v2 0.65.
- Brief written: briefs/brief_2026-12-16.md.

**Critique of P-002 (0.70, Q4 2026 C&D noncurrent ≥ 1.00%):** the hikes affect only two weeks of Q4, so there is little direct effect on the Q4 print. Keep 0.70. The bigger effect is on the 2027 path.

**Standing checks every cycle (new):** Fed funds target (FRED DFEDTARU); H.8 C&D (CLDACBW027SBOG).

**Next cycle checks first:**
- Census November starts and permits (~Dec 17; P-013, P-014).
- H.8 Dec 18 (P-007, P-010).
- JOLTS November (U-09).
- Fed funds target.

## Cycle 19 — 2026-12-17

**Scored:** nothing due. **Standing checks:** the Fed funds target is still 4.25% upper bound. H.8 has not updated (Dec 2 is still the latest; next is Dec 18).

**New data:** Census November figures for 5+ units (evidence/2026-12-17_census_nov_starts.md):
- Starts 389k.
- Permits **396k (−16% m/m)**, the lowest since May 2024.
- Completions 361k.
- P-013 is kept at 0.65 until December confirms (one month is noise).

**Critique of P-014 (0.70, 2027 completions below 2026):**
- 2026 completions averaged 400k Jan–Nov, but the last five months ran 306–362k.
- 2027 would need to average about 400k to break the call. The 674k units under construction and Yardi's 2027 trough both say it won't.
- The risk is Yardi's early-stage pipeline (+15.6% YoY) finishing late in 2027.
- Raise slightly is tempting. Keep 0.70 until Q1 2027 completions are in.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 18 (P-007, P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).
- Fed funds target.

## Cycle 20 — 2026-12-18 (lean)

**Scored:** nothing due (open=39). **Standing checks:**
- Fed funds target: still 4.25%.
- H.8: Friday's release was not yet on FRED at 21:24 UTC, so Dec 2 ($466.8B) is still the latest. Recheck next cycle.

**Critique of P-012 (0.85, Utah extends the AI Policy Act beyond its 2027-07-01 repeal):**
- Searched 2027 prefiled bills (LegiScan, GovHawk). No extension bill is visible yet.
- The one AI-named 2027 item is SCR 3, on AI in public education. SB 13 turned out to be about workers' compensation (checked, not relevant).
- Absence of a bill is normal in December: most bills are numbered in January, and the session opens in mid-January.
- Keep 0.85. If no bill is filed by the session's third week (~early Feb), lower to 0.7.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 9 value (P-007, P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).
- Fed funds target.
- Utah 2027 bill list for a 13-72 extension (P-012).

## Cycle 21 — 2026-12-19

**Scored:** nothing due (open=39).

**Standing checks:**
- H.8 (Dec 18 release, read on federalreserve.gov because FRED returned an access error from here): C&D Dec 9 $466.2B; Dec 2 revised to $466.6B. P-010 margin now +0.52% (hold 0.85). P-007: +2.0% since Sep 30 (hold 0.82).
- Fed funds: not re-read (FRED blocked). The next FOMC is in late January, so 4.25% stands by schedule, but this is not verified from a source this cycle.

**Critique of P-015 (CPI rent stays within 2.0–3.2% at end-2027, 0.75):**
- Nov CPI rent is +3.0%, but Apartment List asking rent is only +0.5%.
- CPI rent lags new leases, so the gap points to deceleration through 2027.
- Lowered to **0.65** (v2). The risk is now a fall below 2.0%, not a rise above 3.2%.
- Source: evidence/2026-12-19_cpi_rent_gap.md. The BLS figure is second-hand; confirm next cycle.

**No brief** (holds plus one 0.10 change).

**Next cycle checks first:**
- CPI rent Nov on BLS/FRED (confirm 3.0%).
- H.8 Dec 16 (P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).
- Fed funds target.
- Utah 2027 bill list for a 13-72 extension (P-012).

## Cycle 22 — 2026-12-20 (lean, Sunday)

**Scored:** nothing due (open=39). No new releases over the weekend.

**Confirmed:**
- BLS Table 2: Nov CPI rent +3.0% YoY, and +0.2% m/m SA for three straight months (~2.4% annualized). Added to evidence/2026-12-19_cpi_rent_gap.md.
- P-015 holds at 0.65. The run-rate is inside the band; the asking-rent gap is the downside risk.

**Critique of P-007 (0.82, Q4 C&D above Q3 on FDIC QBP):**
- Main residual risk is a source mismatch. H.8 covers commercial banks only; QBP covers all FDIC-insured institutions, including savings institutions, and uses quarter-end call reports.
- Savings-institution C&D is small, and H.8 tracked the QBP direction in Q3.
- A quarter-end dip like the −0.6% seen before would still leave the balance +1.4% over Q3.
- Keep 0.82.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 16 (Fri Dec 26 release may slip for the holiday; P-010).
- JOLTS November (U-09).
- Census C30 November (~Jan 2).
- Fed funds target.
- Utah 2027 bill list for a 13-72 extension (P-012).
- Jan 1: monthly deep review.

## Cycle 23 — 2026-12-21 (owner instruction: verifiable, not falsifiable)

**Owner instruction:** predictions must be *verifiable*. Recorded in README step 4: each resolves against a named public record anyone can check, and vendor claims never settle one.

**Audit of all 39 open predictions:**
- 35 already resolve on government data, SEC filings or regulator publications at a fixed date. No change.
- 4 needed tightening (new versions, old rows superseded):
  - **P-202** (0.75 → 0.60): vendor case studies no longer count. Only a bank's own filing or press release, or a regulator record.
  - **P-304** (0.40 → 0.35): "peer" defined. A price must be stated in an SEC filing or a party's own announcement.
  - **P-307** (0.65 unchanged): resolves only that a vendor publicly offers the feature (archived page), not that it works.
  - **P-403** (0.70 → 0.60): each city must be named in a city or federal record. Vendor customer lists don't count.
- Probabilities fell where fewer events can now be proven, not because the forecast of what happens changed.

**Not changed:**
- Every prediction keeps its "wrong if" condition. Verifiable here means checkable both ways.
- P-301 and P-305 already require a published study that states its comparison group.

**Next cycle checks first:**
- H.8 Dec 16.
- JOLTS November.
- Census C30 November.
- Fed funds target.
- Utah 13-72 bill list.
- Jan 1 deep review.

## Cycle 24 — 2026-12-21 (lean)

**Scored:** nothing due (open=39). No scheduled release today for anything on the check list:
- H.8: next release Fri Dec 26 (may slip for the holiday).
- Census C30 November: ~Jan 2.
- JOLTS November: early January.

**Critique of P-003 (0.88, 2026 construction spending below 2025):**
- The arithmetic argues for more confidence, not less. Jan–Oct is −2.8% YoY (Census, Dec 1 2026), so Nov+Dec (about one-sixth of the year) would need roughly +14% YoY to close the gap. October alone was −1.1%.
- The only real risk is revisions to earlier months in the Jan–Mar releases, which are usually well under 1 pp.
- Raised to **0.94** (v2). The resolution source is unchanged.
- This is reasoning on data already in evidence (evidence/2026-12-02*). No new data was collected.

**No brief.**

**Pending owner action:** this folder is moving to a private repository (owner's go, 2026-12-21, because `Tradedeck-api` is public). Until it moves, the loop keeps running here.

**Next cycle checks first:**
- H.8 Dec 16 (P-010; Dec 26 release).
- Census C30 November (~Jan 2; P-003).
- JOLTS November (U-09).
- Fed funds target.
- Utah 13-72 bill list (P-012).
- Jan 1 deep review.

## Cycle 25 — 2026-12-22 (lean)

**Scored:** nothing due (open=39, resolved=1, overdue=0). Nothing on the check list was released today.

**P-012 check (0.85, Utah extends 13-72 past 2027-07-01):**
- A web search (2026-12-22) found no 2027 general session bill yet.
- It confirmed the current sunset is 2027-07-01 (Utah Code 63I-2-213, amended by 2025 SB 332).
- le.utah.gov's 2027 bill list was not checked directly.
- Absence of a numbered bill is expected this early: bills are usually numbered in January, and the session opens in late January.
- Kept at 0.85. The resolution source is unchanged.

**Tooling note:** Firecrawl's daily credit allowance ran out (resets 2026-12-23 ~13:20 UTC). I did not buy more credits, per the no-spend rule.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 16 (P-010; Dec 26 release).
- Census C30 November (~Jan 2; P-003).
- JOLTS November (U-09).
- Fed funds target.
- le.utah.gov 2027 bill list for 13-72 (P-012).
- Jan 1 deep review.

## Cycle 26 — 2026-12-23 (lean)

**Scored:** nothing due (open=39, resolved=1, overdue=0). Nothing on the check list was released today.

**Critique of P-006 (0.72, Jan 2027 SLOOS shows net tightening of CLD standards):**
- For: the Oct 2026 survey already showed tightening, and two rate hikes have happened since.
- Against: the SLOOS question asks about the change since the last survey, not the level. After several quarters of tightening, the net share can drift to zero even while standards stay tight. Loan demand has weakened, so some banks may report no change rather than further tightening.
- Kept at 0.72. This is reasoning only: no new data, and the SLOOS history was not re-checked this cycle.
- Action for the Jan 1 deep review: pull the last 8 SLOOS CLD net percentages from the Fed's site to set a base rate.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 16 (P-010; Dec 26 release).
- Census C30 November (~Jan 2; P-003).
- JOLTS November (U-09).
- Fed funds target.
- le.utah.gov 2027 bill list (P-012).
- Jan 1 deep review, including the SLOOS CLD base rate (P-006).

## Cycle 27 — 2026-12-24 (lean)

**Scored:** nothing due (open=39, resolved=1, overdue=0).

**Checks:**
- H.8 current release is still dated Dec 18, 2026 (federalreserve.gov, read 2026-12-24), so there is no new C&D data for P-010.
- Nothing else on the list was released; it is the holiday week.
- No critique this cycle: no new data, and the last three cycles already critiqued P-003, P-012 and P-006.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 16 week (P-010; release expected Dec 26, may slip).
- Census C30 November (~Jan 2; P-003).
- JOLTS November (U-09).
- Fed funds target.
- le.utah.gov 2027 bill list (P-012).
- Jan 1 deep review, including the SLOOS CLD base rate (P-006).

## Cycle 28 — 2026-12-25 (lean, federal holiday)

**Scored:** nothing due (open=39, resolved=1, overdue=0).

**Checks:**
- H.8 current release is still dated Dec 18, 2026 (federalreserve.gov, read 2026-12-25).
- No releases today (Christmas). No critique, since there was no new data.

**No brief.**

**Next cycle checks first:**
- H.8 Dec 16 week (P-010; release Dec 26 or later).
- Census C30 November (~Jan 2; P-003).
- JOLTS November (U-09).
- Fed funds target.
- le.utah.gov 2027 bill list (P-012).
- Jan 1 deep review, including the SLOOS CLD base rate (P-006).
