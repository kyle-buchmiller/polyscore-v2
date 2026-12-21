#!/usr/bin/env python3
"""Stage 03a — what the sandbox found for each cohort file, for the label

One row per cohort file the rescan pool holds a scored detonation report for: the score,
whether a family was named, the report's day and the analyzer's version. Stage 03 reads it
as the label's second source (decisions/0023). It is never a feature: stage 04 does not
read it, and a file without a row here simply has no report.

Reads : data/runs/<run_id>/cohort.parquet, --pool-days
Writes: data/runs/<run_id>/sandbox_findings.parquet (+ manifest: coverage, scores, report years)

Contract: specs/04-pipeline.md (03a · sandbox findings), specs/03-labels.md.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import subprocess
from pathlib import Path

from polyscore_v2 import sandbox
from polyscore_v2.config import LABEL_SANDBOX_SCORE
from polyscore_v2.io import write_snapshot
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import fresh, load_run

log = configure()


def day_file(path: str) -> list[tuple]:
    lines = subprocess.run(["zstd", "-dc", path], capture_output=True, check=True).stdout.splitlines()
    found = (sandbox.finding(json.loads(line)) for line in lines)
    return [row for row in found if row is not None]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool-days", type=Path, required=True,
                    help="the pool's days/ folder of <day>.jsonl.zst")
    ap.add_argument("--processes", type=int, default=8)
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    run = load_run()
    out = fresh(run.dir / "sandbox_findings.parquet", a.overwrite)

    days = sorted(str(p) for p in a.pool_days.glob("*/*.jsonl.zst"))
    if not days:
        raise SystemExit(f"no day files under {a.pool_days}")
    with multiprocessing.Pool(a.processes) as pool:
        rows = [row for part in pool.map(day_file, days, chunksize=4) for row in part]
    findings = sandbox.findings_frame(rows)
    findings = findings[findings["sha256"].isin(set(run.cohort["sha256"]))].reset_index(drop=True)

    score = findings["sandbox_score"]
    strong = int((score >= LABEL_SANDBOX_SCORE).sum())
    by_score = {int(k): int(v) for k, v in score.value_counts().sort_index().items()}
    by_year = findings["sandbox_reported"].str.slice(0, 4).fillna("unknown").value_counts().sort_index()
    by_version = findings["sandbox_version"].fillna("unknown").value_counts()
    write_snapshot(findings, out, stage="03a_sandbox_findings", run_id=run.run_id,
                   report=sandbox.REPORT, pool_days=str(a.pool_days), cohort_rows=int(len(run.cohort)),
                   strong_score=LABEL_SANDBOX_SCORE, rows_at_or_above=strong,
                   family_named=int(findings["sandbox_family"].sum()), by_score=by_score,
                   by_report_year={str(k): int(v) for k, v in by_year.items()},
                   by_version={str(k): int(v) for k, v in by_version.items()})
    log.info("sandbox findings written", extra={"rows": len(findings), "strong": strong})
    print(f"sandbox findings -- run {run.run_id}: {len(findings)} of {len(run.cohort)} cohort files hold a "
          f"scored report; {strong} score {LABEL_SANDBOX_SCORE} or more, "
          f"{int(findings['sandbox_family'].sum())} name a family\n"
          "by score: " + ", ".join(f"{k}={v}" for k, v in by_score.items()) + "\n"
          "by report year: " + ", ".join(f"{k}={v}" for k, v in by_year.items()) + "\n"
          "by analyzer version: " + ", ".join(f"{k}={v}" for k, v in by_version.items()))


if __name__ == "__main__":
    main()
