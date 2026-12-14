# Evidence — 2026-12-09 (cycle 11): Utah DOPL licence data for automated checks

| Finding | Source | Date | Type |
|---|---|---|---|
| DOPL Licensee Lookup ("Information Current as of 12/08/2026") searches by name or licence number (core + 4-digit), protected by reCAPTCHA; site terms are Utah.gov's general Terms of Use | secure.utah.gov/llv/search/index.html | read 2026-12-09 | IND |
| **Official bulk list exists:** Utah.gov Data Request "Professions Licensed in Utah" sells DOPL lists filterable by profession incl. every contractor classification (B100, R100, R101, E100, S-series), status (active/expired), ZIP, licence/update/expiry date ranges | secure.utah.gov/datarequest/professionals/index.html | read 2026-12-09 | IND |
| Price: **search min $5.00 incl. first 200 records, $0.03 each extra; full list $0.01 per record** | same page | read 2026-12-09 | IND |
| Fields: profession, licence name/type, **licence no.**, **status**, name, **issue date**, **expiry date**, **disciplinary action, docket numbers**; address/phone/email only with DOPL approval (exempt under Utah Code 58-1-106(2), R156-1-106(2)); questions to dopllist@utah.gov | secure.utah.gov/datarequest/professionals/listExample.html | read 2026-12-09 | IND |
| Benchmark: Colorado (DORA daily extract) and Oregon (CCB) publish contractor licence data on open-data portals usable without a CAPTCHA | Firecrawl Alexandria catalogue entries data-colorado-gov, data-oregon-gov | 2026-12-09 | TA |

**Read-across for TradeDeck (memo 2026-12-08, option 3):** the manual admin check is not the only lawful route. A periodic paid DOPL contractor list (status, expiry, discipline) would let TradeDeck re-check every listed number automatically and flag expiries and discipline, with no scraping. Cost is per record; the contractor record count was not seen (the page computes it on order), so the total is unknown. Buying it is spending: owner decision. Not done: no order placed, no account created.

**Not checked:** how often DOPL refreshes the list behind Data Request; whether a standing/subscription order exists; licence terms on reuse/redisplay of the list (ask dopllist@utah.gov).
