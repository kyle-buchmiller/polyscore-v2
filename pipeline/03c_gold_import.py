#!/usr/bin/env python3
"""Stage 03c — import the gold verdicts

The adjudicator's table becomes grade-3 rows beside the gold draw. The table is refused
unless it holds every file of the sheet once and no other, each on the line number the
sheet gave it, with a verdict among the four labels (estimand SS3). `--content` names a
second table, line number and label, for files recorded undecidable because they cannot
start: the label their content would carry, kept beside the verdict for a side reading.

The adjudicator's notes are not kept, and neither table is copied: both stay under data/,
with every other list of sample hashes.

Reads : data/gold/<run_id>/{draw.parquet, hashes.txt}; the verdict table (--verdicts), a
        tab-separated file with the columns n, sha256, group, verdict, confidence; the
        content table (--content), tab-separated n and label
Writes: data/gold/<run_id>/verdicts.parquet (+ manifest)

Contract: specs/04-pipeline.md (03c · gold import), specs/03-labels.md.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import pandas as pd

from polyscore_v2.config import settings
from polyscore_v2.gold import VERDICTS, verdict_rows
from polyscore_v2.io import read_snapshot, write_snapshot
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import fresh

log = configure()


def _table(path: Path) -> tuple[pd.DataFrame, str]:
    return (pd.read_csv(path, sep="\t", dtype=str, keep_default_na=False),
            hashlib.sha256(path.read_bytes()).hexdigest())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verdicts", required=True, type=Path, help="the adjudicator's table, tab-separated")
    ap.add_argument("--content", type=Path,
                    help="line number and label by content of files that cannot start")
    ap.add_argument("--signed-off", required=True, metavar="WHO, DATE",
                    help="who closed the table and when; recorded in the manifest")
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    gold_dir = settings.path("gold", settings.run_id)
    drawn, dm = read_snapshot(gold_dir / "draw.parquet")
    sheet = (gold_dir / "hashes.txt").read_text().split()
    if set(sheet) != set(drawn["sha256"]):
        raise SystemExit("hashes.txt is not the sheet of this draw")
    out = fresh(gold_dir / "verdicts.parquet", a.overwrite)
    table, table_sha = _table(a.verdicts)
    content, content_sha = _table(a.content) if a.content else (None, None)
    try:
        rows = verdict_rows(table, sheet, content)
    except ValueError as e:
        raise SystemExit(str(e)) from e

    counts = {v: int((rows["label"] == v).sum()) for v in VERDICTS}
    by_content = {v: int((rows["label_by_content"] == v).sum()) for v in VERDICTS}
    write_snapshot(rows, out, stage="03c_gold_import", run_id=settings.run_id, grade=3,
                   signed_off=a.signed_off, verdicts=counts, by_content=by_content,
                   table={"path": str(a.verdicts), "sha256": table_sha},
                   content_table={"path": str(a.content), "sha256": content_sha} if a.content else None,
                   draw_content_sha256=dm.get("content_sha256"))
    moved = int((rows["label"] != rows["label_by_content"]).sum())
    print("\n".join([
        f"gold import -- run {settings.run_id}: {len(rows)} verdicts, signed off by {a.signed_off}",
        "  " + ", ".join(f"{v} {n}" for v, n in counts.items()),
        f"  by content, for the {moved} files that cannot start: "
        + ", ".join(f"{v} {n}" for v, n in by_content.items()),
        f"  programs by the adjudicator's groups: {rows['cluster'].nunique()}",
        f"written: {out}"]))
    log.info("gold verdicts written", extra={"path": str(out), "rows": len(rows)})


if __name__ == "__main__":
    main()
