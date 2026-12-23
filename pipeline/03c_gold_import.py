#!/usr/bin/env python3
"""Stage 03c — import the gold verdicts

The adjudicator's table becomes grade-3 rows beside the gold draw. The table is refused
unless it holds every file of the sheet once and no other, each on the line number the
sheet gave it, with a verdict among the four labels (estimand SS3). `--content` names a
second table, line number and label, for files recorded undecidable because they cannot
start: the label their content would carry, kept beside the verdict for a side reading.

A SLICE SIGNED OFF IN PART (decisions/0032). `--lines` names a text file of sheet line
numbers, separated by white space: the lines whose files are signed off. The table must
then hold exactly the files on those lines, and the rows written are those files alone. The
manifest records the part, and stage 07c reads the imported files and no other.

A SLICE DRAWN ACROSS A FOLD (decisions/0034) is named with `--slice`, and imported under the
run it was drawn from. Its sheet is the queue: hashes.txt must be the queued files of the draw
in queue order. Within every stratum the signed-off files must be the stratum's first k in the
draw's order, for a k that may differ between strata. A part that passes a file over and holds
a later file of its stratum is refused, with the number of strata that fail and no file. The
weights are fixed here, since a file's inclusion probability exists only once the part is
known: each row gets its stratum, k, the stratum's size and pi_gold = k / n_eligible. The
stage prints counts per stratum and never a file's stratum.

The table may say what each label rests on. `basis` is analyst, content, copy or tiebreak,
and `analyst_verdict` is what the analyst's report concluded, empty for a copy no analyst
read. Both are optional; without them every label rests on the analyst.

The adjudicator's notes are not kept, and no input is copied: the tables and the list of
lines stay under data/, with every other list of sample hashes.

Reads : data/gold/<run_id>/{draw.parquet, hashes.txt}, or with --slice those two files under
        data/gold/<slice>/; the verdict table (--verdicts), a tab-separated file with the
        columns n, sha256, group, verdict, confidence and, optionally, analyst_verdict and
        basis; the content table (--content), tab-separated n and label; the lines of a part
        (--lines), sheet line numbers
Writes: data/gold/<run_id>/verdicts.parquet (+ manifest), or with --slice the same file under
        data/gold/<slice>/

Contract: specs/04-pipeline.md (03c · gold import), specs/03-labels.md.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import pandas as pd

from polyscore_v2.config import settings
from polyscore_v2.gold import BASES, FOLD_PART, VERDICTS, fold_part, fold_queue, is_fold_draw, verdict_rows
from polyscore_v2.io import read_snapshot, write_snapshot
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import fresh

log = configure()


def _table(path: Path) -> tuple[pd.DataFrame, str]:
    return (pd.read_csv(path, sep="\t", dtype=str, keep_default_na=False),
            hashlib.sha256(path.read_bytes()).hexdigest())


def _lines(path: Path) -> tuple[list[int], str]:
    """The sheet line numbers a part names, and the hash of the file that names them."""
    raw = path.read_bytes()
    try:
        return [int(token) for token in raw.split()], hashlib.sha256(raw).hexdigest()
    except ValueError as e:
        raise SystemExit(f"{path} is not a list of sheet line numbers: {e}") from e


def _strata(strata: dict[str, dict[str, int]]) -> list[str]:
    """What the import of a slice drawn across a fold prints of its strata: counts, and never a
    file's stratum."""
    every = {"eligible": sum(c["eligible"] for c in strata.values()),
             "signed_off": sum(c["signed_off"] for c in strata.values())}
    table = {**strata, f"all {len(strata)} strata": every}
    wide = max(len(name) for name in table)
    empty = [name for name, c in strata.items() if not c["signed_off"]]
    return [
        "  per stratum, the eligible files of the fold and the files signed off (k); the inclusion "
        "probability of a signed-off file is k over the eligible files",
        *(f"    {name:{wide}s}  eligible {c['eligible']:8d}  signed off {c['signed_off']:5d}"
          for name, c in table.items()),
        *([f"  strata with no signed-off file: {len(empty)} ({', '.join(empty)}). a reading of this part "
           "speaks for the fold without them"] if empty else [])]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verdicts", required=True, type=Path, help="the adjudicator's table, tab-separated")
    ap.add_argument("--content", type=Path,
                    help="line number and label by content of files that cannot start")
    ap.add_argument("--lines", type=Path,
                    help="for a slice signed off in part: a text file of the sheet line numbers that are "
                         "signed off, separated by white space; the table holds those files alone")
    ap.add_argument("--slice", dest="slice_id", metavar="NAME",
                    help="a slice drawn across a fold of the run, by its name: its files are under "
                         "data/gold/NAME/. Without it, the slice of the run itself")
    ap.add_argument("--signed-off", required=True, metavar="WHO, DATE",
                    help="who closed the table and when; recorded in the manifest")
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    gold_dir = settings.path("gold", a.slice_id or settings.run_id)
    drawn, dm = read_snapshot(gold_dir / "draw.parquet")
    sheet = (gold_dir / "hashes.txt").read_text().split()
    across = is_fold_draw(dm)
    if across:
        if a.slice_id is None:
            raise SystemExit(f"{gold_dir / 'draw.parquet'} is of a slice drawn across a fold: it is imported "
                             "by its name, with --slice, under the run it was drawn from")
        if dm.get("run_id") != settings.run_id:
            raise SystemExit(f"slice {a.slice_id} was drawn across a fold of run {dm.get('run_id')}, and "
                             f"POLYSCORE_RUN_ID names run {settings.run_id}: it is imported under the run it "
                             "was drawn from")
        try:
            queue = fold_queue(drawn)
        except ValueError as e:
            raise SystemExit(str(e)) from e
        if sheet != queue:
            raise SystemExit("hashes.txt is not the queue of this draw: the queued files in queue order")
    elif a.slice_id not in (None, settings.run_id):
        raise SystemExit(f"--slice {a.slice_id}: that slice was not drawn across a fold. The slice of a run "
                         "is imported under that run, without --slice")
    elif set(sheet) != set(drawn["sha256"]):
        raise SystemExit("hashes.txt is not the sheet of this draw")
    out = fresh(gold_dir / "verdicts.parquet", a.overwrite)
    table, table_sha = _table(a.verdicts)
    content, content_sha = _table(a.content) if a.content else (None, None)
    lines, lines_sha = _lines(a.lines) if a.lines else (None, None)
    try:
        rows = verdict_rows(table, sheet, content, lines)
        # A fold slice gets its weights here: a file's chance exists only once the part is known.
        weights, strata = fold_part(drawn, rows["sha256"].tolist()) if across else (None, None)
    except ValueError as e:
        raise SystemExit(str(e)) from e
    if across:
        rows = rows.assign(**{column: weights[column].to_numpy() for column in FOLD_PART})

    counts = {v: int((rows["label"] == v).sum()) for v in VERDICTS}
    by_content = {v: int((rows["label_by_content"] == v).sum()) for v in VERDICTS}
    by_basis = {b: int((rows["basis"] == b).sum()) for b in BASES}
    # A part is named by its lines: the files outside it have no row, and stay unread.
    part = ({"lines": len(rows), "of": len(sheet), "path": str(a.lines), "sha256": lines_sha}
            if a.lines else None)
    write_snapshot(rows, out, stage="03c_gold_import", run_id=settings.run_id, grade=3,
                   signed_off=a.signed_off, verdicts=counts, by_content=by_content, by_basis=by_basis,
                   table={"path": str(a.verdicts), "sha256": table_sha},
                   content_table={"path": str(a.content), "sha256": content_sha} if a.content else None,
                   part=part, draw_content_sha256=dm.get("content_sha256"),
                   **({"slice": a.slice_id, "fold": dm["fold"], "strata": strata} if across else {}))
    moved = int((rows["label"] != rows["label_by_content"]).sum())
    whose = (f"slice {a.slice_id}, drawn across a fold of run {settings.run_id}" if across
             else f"run {settings.run_id}")
    print("\n".join([
        f"gold import -- {whose}: {len(rows)} verdicts, signed off by {a.signed_off}",
        *([f"  a part of the {'queue' if across else 'slice'}: {part['lines']} of its {part['of']} files are "
           f"signed off and imported; the other {part['of'] - part['lines']} have no verdict here"]
          if part else []),
        *(_strata(strata) if across else []),
        "  " + ", ".join(f"{v} {n}" for v, n in counts.items()),
        *(["  what the labels rest on: " + ", ".join(f"{b} {n}" for b, n in by_basis.items())]
          if by_basis["analyst"] != len(rows) else []),
        f"  by content, for the {moved} files that cannot start: "
        + ", ".join(f"{v} {n}" for v, n in by_content.items()),
        f"  programs by the adjudicator's groups: {rows['cluster'].nunique()}",
        f"written: {out}"]))
    log.info("gold verdicts written", extra={"path": str(out), "rows": len(rows)})


if __name__ == "__main__":
    main()
