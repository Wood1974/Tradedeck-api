# Evidence: AI adoption, investment, competitors, fraud, LLM accuracy (cycle 1, 2026-12-02)

Gathered by a research sub-agent from pages and search excerpts; no full report PDFs read.

## Investment (all from ONE investor source: Cemex Ventures, VEN-adjacent; no second source found)
- 2025: $5,051M into AI construction solutions; $3,906M (~60%) "Enhanced Productivity"; $1,668M BIM/digital twin. cemexventures.com/?p=112947
- Q2 2026: $1.031B, 84 deals (92 in Q2 2025); H1 2026 $2.884B / 153 deals. cemexventures.com/construction-tech-investment-q2-h1-2026/ (search excerpt)
- Q3 2026: $7.541B / 92 deals incl. Autodesk–MaintainX $3.6B; ex-MaintainX $3.941B / 91 deals; ~69% of deals AI. Includes M&A, not comparable with Q2. cemexventures.com/construction-tech-investment-q3-2026/

## Adoption
| Measure | Value | Source | Type |
|---|---|---|---|
| Census BTOS, construction firms using AI in past 2 weeks | **16.8%** (±0.9) avg Sep 7–Oct 18 2026; 17.1% latest; ~8.3–8.5% late 2025 (question changed Nov 2025) | third-party analysis startbusinessbystate.com of BTOS; census.gov/library/stories/2026/05/ai-use-businesses.html. **Not yet checked against Census tables; date inconsistency on that page.** | IND data via MED |
| Bluebeam "2027 Building the Future", n=750 US AEC, Hanover Research | 28% AI in production; 7% across multiple core workflows; 50% cite cost | ForConstructionPros / BDC Network, fall 2026 | VEN |
| ServiceTitan 2026 Commercial Specialty Contractor report (2026-03-30), n>1,000 | 38% measurable AI impact vs 17% in 2025; Sept 2026: only 15% "significant" impact with clear ROI | servicetitan.com press | VEN |
| BRG (published 2026-10-09), n=109 (58 builders, 51 owners) | 15% "fully integrated" | thinkbrg.com; Construction Dive | consultancy |

## The "25–40% default reduction" claim
**Unsupported.** Only source: The AI Consulting Network blog, cites no study. Closest real evidence: an FDIC Center for Financial Research working paper on construction-loan monitoring *frequency* (not AI) lowering default from ~5% base; Abrigo (VEN) says 72% reduction — not checked against the paper. → queued as U-07.

## Fraud
- Inscribe 2026 Document Fraud Report (VEN): 1 in 16 documents on its network flagged fraudulent in 2025; AI-generated fakes ~5x Apr→Dec 2025 but <5% of fraudulent docs.
- Celent May 2026, 115 US FIs (seen via vendor blog): 93% say fraud adds to credit losses.
- FTI Consulting May 2026: qualitative warning on forged draw invoices and lien waivers.
- No FinCEN/ACFE/Experian figure specific to construction draws or lien waivers found.

## LLM accuracy on construction documents (arXiv preprints, not peer reviewed)
- AECV-Bench (2601.04819, Jan 2026): text/OCR questions on drawings up to 0.95; counting doors/windows 0.40–0.55.
- CEQuest (2508.16081), AECBench (2509.18776, 4,800 questions), AEC-Bench (2603.29199, 196 agent tasks; vendor-hosted code).
- No cross-model benchmark on specs or contracts found.

## Competitors (no outcome claim independently verified)
| Company | AI product | Named customers | Claims |
|---|---|---|---|
| Built Technologies | Draw Agent (Nov 2025): invoices, lien waivers, permits, inspections, photos vs lender rules | Zions Bancorporation, AgSouth Farm Credit (early adopters) | up to 95% faster review, 2–5x capacity, 2x more risks flagged (early-adopter data) |
| Land Gorilla | 8 agents per draw; X-RAY due diligence (2026-06-16) | none found | draws up to 80% faster |
| Rabbet | invoice reading/coding, AI document router (Dec 2025) | none found | own survey: 71% trust AI to read docs, 21% to calculate |
| Northspyre | Draw Co-Pilot (rules-based checks) | none found | — |
| Procore | Agent Builder paused for Datagrid-based next gen; **acquired DroneDeploy $845M (closed 2026-09-09, SEC 10-Q)** | — | imagery + AI |
| Trimble | Agent Studio; AI scheduling | none found | — |
| OpenSpace / Buildots ($130M raise Q3 2026) / Doxel | site capture, progress tracking | no lender/draw use found | — |
