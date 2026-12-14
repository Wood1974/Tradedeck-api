# Evidence (cycle 3): remote verification accuracy and image provenance (U-16, U-17)

Gathered by a research sub-agent. Rows marked "snippet" were seen only in search results.

## U-16 Remote / computer-vision verification
| Question | Finding | Source | Type |
|---|---|---|---|
| CV install-stage accuracy | Window tracking (YOLOv8): mAP@50 0.953, precision 0.91, recall 0.88; >87% stage accuracy on an unseen site; weaker at 60–85% stages; no human error comparison (time only: 4h vs 1.5h) | PLOS ONE 20(10) e0333262, 2025-10-09 | IND |
| Drone quantities | Stockpile: drone −2.3% vs total station +2.9%; other studies within ~1–4% of GPS/RTK (snippet) | Quaestiones Geographicae, 2021 | IND |
| CV vs human inspector, percent-complete | **NOT FOUND** | — | — |
| DOT / FHWA | NCHRP Report 1172 (2026): remote virtual inspection guide; no error rates. FHWA evaluating for possible future rules | nationalacademies.org/publications/29530; NY Thruway SMART report (2026-05) | IND |
| GSE acceptance | **Fannie Mae Selling Guide B4-1.2-05: completion reports may rely on virtual inspection, photos or video** ("visually verifiable exhibits"); borrower attestation + photos allowed for repairs but **not HomeStyle Renovation**. Freddie/HUD/USDA unverified | selling-guide.fanniemae.com | IND (GSE) |
| Lender remote draw inspection | Built Inspect (consumer inspections), Land Gorilla (live video + OneSite self-inspection), Truepic Vision (borrower link). No adoption counts or accuracy data | vendor sites | VEN |

## U-17 Fake detection and provenance
| Question | Finding | Source | Type |
|---|---|---|---|
| Detector robustness | AIGIBench: 11 detectors drop sharply on real-world data | arXiv 2505.12335 (NeurIPS 2025 D&B) | IND |
| Against new generators | Open-source detectors 37.5–75% average; on Flux / Firefly v4 / Midjourney v7, 18–30% (abstract snippet) | arXiv 2602.07814 (2026-02) | IND |
| NIST GenAI image pilot | Ran Aug 2025–Apr 2026; results not published | ai-challenges.nist.gov/t2i | IND |
| Phones signing natively | Pixel 10: C2PA on all camera photos. Galaxy S25: AI-edited only. iPhone 17: none. iPhone 18 Pro: opt-in "Apple Reference Image", not C2PA | blog.google (VEN); PetaPixel 2026-10-12 (MED) | VEN/MED |
| C2PA weaknesses | Manifests can be stripped (the spec says so); validly signed "misleading manifests"; timestamp swap; weak revocation checks | c2pa.org (IND); arXiv 2603.02378, 2604.24890 (IND preprints) | IND |
| Insurance image fraud | Verisk study: 98% of insurers say AI editing is driving more media fraud; 32% very confident they can spot deepfakes. Allianz UK: fake damage on listing photos (2026-06) | Verisk; allianz.co.uk | TA/VEN, MED |
| Controlled capture in market | **Truepic** in Verisk ClaimSearch, Guidewire, Cotality mortgage (2026-06), Aqua Finance, Credibly; **Truepic Vision sold to construction / private / hard-money lenders**; claims denials in ~12h for ~8.5% of applications at one residential construction lender | truepic.com; verisk.com | VEN |
| AI-faked construction photos | Taichung, Taiwan (2026-09): contractors used AI-generated progress photos to get homeowners to pay; aggravated-fraud case (~2.5–4M TWD per local press; OECD's "400M" looks like a unit error). US draw-photo AI case NOT CONFIRMED; the SD Indiana case used fabricated lien waivers | oecd.ai incident 2026-09-29-2939 (IND); justice.gov (IND) | IND |

## Implications
- For the thesis: Fannie accepts virtual completion evidence; after-the-fact detectors fail on new generators, which favours verification at capture; insurers already embed controlled capture; a real AI-faked construction-photo fraud exists.
- Against it: no remote-vs-inspector accuracy study; C2PA can be stripped or mislead; a signature proves who captured a file, **not percent-complete**; the documented US draw fraud is paperwork (lien waivers).
- **Correction to the 2026-12-03 advice in chat:** "no vendor offers tamper-evident site evidence to lenders" was wrong. **Truepic Vision already sells controlled capture to construction lenders**, and phone makers are making signed capture an OS feature. The biggest risk to a startup here is distribution and commoditization, not the technology.
