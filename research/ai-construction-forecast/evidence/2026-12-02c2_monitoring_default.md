# Evidence (cycle 2): does monitoring reduce construction-loan default? (U-01)

A research sub-agent read the FDIC paper in full. The other papers were read only as abstracts.

| Study | Data | Design | Effect as stated | Relevance to AI draw monitoring |
|---|---|---|---|---|
| Heitz, Martin & Ufier, "Bank Monitoring with On-Site Inspections", FDIC CFR WP 2022-09 (updated 2023-07-20), https://www.fdic.gov/analysis/cfr/working-papers/2022/cfr-wp2022-09.pdf. Listed as *Journal of Finance* 2026 (doi 10.1111/jofi.70026); the published version could not be opened (403). **IND** | 28,939 multiple-draw construction loans (~11.6M loan-days, ~10 years), one large US bank that failed in the crisis; small builders and homeowners | Instrumental variable: draw-attempt rate as an instrument for inspection frequency; first-stage F = 11 (weak-ish); within-bank comparison | +1 pp inspection rate (e.g. 2 → 3 inspections per 100 days) **lowers default probability by 3.64 pp on a ~5% base**; one SD: −5.61 pp (IV), −2.85 pp (OLS); default = 60+ days past due | Intervention is **human on-site inspection frequency**, not AI |
| Gustafson, Ivanov & Meisenzahl, "Bank monitoring: Evidence from syndicated loans", *JFE* 139(2), 2021. **IND** | Examiner-reviewed syndicated loans; ~20% actively monitored | Observational | Monitoring rises after borrowers deteriorate; no default-reduction estimate | Shows the reverse causality the FDIC IV is designed to fix |
| Chen, Guo, Xia & Zhang, "The Transformative Role of AI and Big Data in Banking", Jul 2025 (hosted by FDIC CFR; authors not FDIC staff). **IND (academic)** | 4.5M+ loans, one Chinese state bank, 2015–2023 | Difference-in-differences around a 2019 FinTech mandate (SMEs treated, large firms control) | AI/big-data credit rating **cuts default 29.6% (2.7 pp on a 9.12% base)** | About AI *underwriting and screening*, not draw or photo monitoring; not construction |

Findings:
- **"72%" is not in the paper**, and Abrigo's current page doesn't say it either. It is a derived relative figure (3.6 ÷ 5) from a linear-probability IV with a weak first stage. Do not cite it.
- **No independent study** measures AI, photo, drone or satellite draw verification against loss or fraud. Vendor material only (Truepic, Built, Land Gorilla, DroneDeploy, TraceAir).
- Mechanism for forecasts: *if* AI makes verification cheaper, so lenders verify more often, the FDIC result implies lower default. The open link is whether remote or AI checks detect what an inspector detects; photos and GPS can be spoofed.
