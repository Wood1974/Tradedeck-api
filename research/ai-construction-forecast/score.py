#!/usr/bin/env python3
"""Score the predictions ledger and rebuild calibration_table.md.

Ledger rules (predictions_ledger.csv):
- One row per prediction version. Never edit a row in place: to revise, set the
  old row's status to "superseded" and append a new row with the same id and
  version+1. That keeps the audit trail in the file itself.
- outcome: blank (open), 1 (came true), 0 (did not). Only rows with
  status "resolved" are scored.
Brier score = (probability - outcome)^2; lower is better, 0.25 = coin flip.
"""
import csv, sys, datetime, pathlib

HERE = pathlib.Path(__file__).parent
LEDGER = HERE / "predictions_ledger.csv"
OUT = HERE / "calibration_table.md"
BUCKETS = [(0.0, 0.1), (0.1, 0.2), (0.2, 0.3), (0.3, 0.4), (0.4, 0.5),
           (0.5, 0.6), (0.6, 0.7), (0.7, 0.8), (0.8, 0.9), (0.9, 1.0001)]

def main():
    rows = list(csv.DictReader(LEDGER.open()))
    ids = [(r["id"], r["version"]) for r in rows]
    if len(ids) != len(set(ids)):
        sys.exit("duplicate (id, version) in ledger")
    for r in rows:
        p = float(r["probability"])
        if not 0 <= p <= 1:
            sys.exit(f"bad probability on {r['id']}")
    scored = [r for r in rows if r["status"] == "resolved" and r["outcome"] in ("0", "1")]
    open_ = [r for r in rows if r["status"] == "open"]
    today = datetime.date.today().isoformat()
    overdue = [r for r in open_ if r["resolution_date"] <= today]
    lines = [f"# Calibration table", "", f"Generated {today} by `score.py` from `predictions_ledger.csv`. Do not edit by hand.", "",
             f"Open predictions: {len(open_)}. Resolved: {len(scored)}. Open past their resolution date (score these next): {len(overdue)}.", ""]
    if scored:
        b = sum((float(r['probability']) - int(r['outcome'])) ** 2 for r in scored) / len(scored)
        lines += [f"Mean Brier score: **{b:.3f}** (0 = perfect, 0.25 = always saying 50%).", ""]
    else:
        lines += ["Mean Brier score: n/a — nothing has resolved yet.", ""]
    lines += ["| Bucket | Resolved | Came true | Hit rate | Mean stated p |", "|---|---|---|---|---|"]
    for lo, hi in BUCKETS:
        rs = [r for r in scored if lo <= float(r["probability"]) < hi]
        n = len(rs); k = sum(int(r["outcome"]) for r in rs)
        mp = sum(float(r["probability"]) for r in rs) / n if n else None
        lines.append(f"| {int(lo*100)}–{min(int(hi*100),100)}% | {n} | {k} | {f'{k/n:.0%}' if n else '–'} | {f'{mp:.0%}' if n else '–'} |")
    if overdue:
        lines += ["", "## Overdue for scoring", ""] + [f"- {r['id']} v{r['version']}: due {r['resolution_date']} — {r['resolution_source']}" for r in overdue]
    OUT.write_text("\n".join(lines) + "\n")
    print(f"open={len(open_)} resolved={len(scored)} overdue={len(overdue)}")

if __name__ == "__main__":
    main()
