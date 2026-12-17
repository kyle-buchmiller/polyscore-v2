#!/usr/bin/env python3
"""Stage 00d — the rescan pool: a run from files that already have a later scan.

The pool is an export of the metadata index, one file per first-scan day: every row holds a
file's first scan and its latest one, 30 days apart or more. So the label is a natural rescan
(decisions/0010) and nothing is submitted. One pass, no network:

  screen   judge every file the byte reader examined, all records at once: memory images are
           not training material (decisions/0017) and only a file's bytes say whether it is one
           (decisions/0018). A file with no settled record is not examined and is not in the run.
  collect  read the pool's day files; the first scan is T, the latest the label scan. Write the
           files in frame as a base + its assertions (01a's shape) and the run cohort (01b's
           shape), so 02 -> 09 run unchanged.

The cohort takes every file in frame above the floor, pi = 1: the labels are already paid for, so
nothing is rationed. --cohort-size draws at the SS9 shares instead.

Reads : <pool>/run.json, <pool>/days/<year>/<day>.jsonl.zst; the byte reader's records (--bytes)
Writes: data/pool/<run_id>/{frame.parquet (+ manifest), collect.report.txt}
        data/base/pool_<run_id>.parquet (+ .assertions.parquet, manifest)
        data/runs/<run_id>/cohort.parquet (+ manifest)
Contract: specs/13-rescan-pool.md; specs/04-pipeline.md stage 00d.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import multiprocessing
import os
import sys
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from polyscore_v2 import image_bytes, pool  # noqa: E402
from polyscore_v2.config import (  # noqa: E402
    CONSENSUS_MALICIOUS,
    CONTESTED_LOWER,
    CONTESTED_UPPER,
    MIN_ANSWERING_ENGINES,
    STRATUM_TARGETS,
    settings,
)
from polyscore_v2.draw import check_draw, stratified_draw  # noqa: E402
from polyscore_v2.io import write_snapshot  # noqa: E402
from polyscore_v2.logging_setup import configure  # noqa: E402
from polyscore_v2.runs import fresh  # noqa: E402

SOURCE = "rescan_pool"
DEVIATIONS = [
    "T is the index's first scan and the label is its latest scan at pull time, a natural rescan",
    "engines are keyed by display name: engines that share a name are one column, and the export"
    " kept one of their verdicts",
    "no bid, mask or scanner version: the export holds none",
    "provenance is unknown for every row: no calibration from this base",
    "memory images are out of frame, told by each file's own bytes: an image captured before the"
    " loader ran and saved in file layout at its link-time base is not seen",
    "a file whose bytes could not be read is out of frame: it cannot be shown to stay",
]
#: What the base manifest keeps of the pull's own record, `run.json`.
PULL_KEYS = ("schema_version", "community", "date_field", "gap_days", "predicate")
PULL_RUN_KEYS = ("exporter_commit", "started_at")
#: What the workers read; set before the pool of processes forks, so each inherits it.
_EXAMINED: dict[str, str | None] = {}
_GAP: tuple[dt.timedelta, dt.timedelta | None] = (dt.timedelta(0), None)


def _read(path: Path) -> pool.Day:
    with pool.open_text(path) as lines:
        return pool.read_day(lines, _EXAMINED, min_gap=_GAP[0], max_gap=_GAP[1])


def _reviewed(path: str | None) -> dict[str, str]:
    """sha256 -> note, from a tab-separated list with those two columns; empty without a list."""
    if not path:
        return {}
    listed = pd.read_csv(path, sep="\t", dtype=str).fillna("")
    return dict(zip(listed["sha256"], listed["note"], strict=True))


def _gap_lines(cohort: pd.DataFrame) -> list[str]:
    days = pd.to_timedelta(cohort["label_gap"]).dt.total_seconds() / 86400.0
    q = days.groupby(cohort["stratum"]).quantile([0.1, 0.5, 0.9]).unstack().round(0)
    q["max"] = days.groupby(cohort["stratum"]).max().round(0)
    return ["label gap (days) per band: p10, p50, p90, max", q.astype("int64").to_string()]


def main() -> None:
    global _EXAMINED, _GAP
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", default=settings.run_id)
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--pool", type=Path, default=settings.data_dir / "firehose_pool",
                    help="the export's folder: run.json and days/<year>/<day>.jsonl.zst")
    ap.add_argument("--bytes", action="append", required=True, type=Path, metavar="JSONL",
                    help="the byte reader's records, one JSON line per file; repeat for several")
    ap.add_argument("--reviewed", metavar="TSV",
                    help="files a person found to be memory images where no rule says so: sha256, note")
    ap.add_argument("--min-gap-days", type=int, default=settings.horizon_days,
                    help="the label scan is at least this long after the first scan")
    ap.add_argument("--max-gap-days", type=int, default=None,
                    help="and at most this long; unset keeps every gap")
    ap.add_argument("--cohort-size", type=int, default=None,
                    help="draw this many at the SS9 shares; unset takes every file in frame")
    ap.add_argument("--allow-unexamined", action="store_true",
                    help="write a run whose bands hold files with no byte record: left out, and counted")
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("--shards", type=int, default=8,
                    help="the screen judges this many shards of builds in turn")
    a = ap.parse_args()
    log = configure()

    days = sorted((a.pool / "days").glob("*/*.jsonl.zst"))
    if not days:
        sys.exit(f"no day files under {a.pool / 'days'}")
    pull = json.loads((a.pool / "run.json").read_text())
    base_out = fresh(settings.path("base", f"pool_{a.run_id}.parquet"), a.overwrite)
    frame_out = fresh(settings.path("pool", a.run_id, "frame.parquet"), a.overwrite)
    run_out = fresh(settings.path("runs", a.run_id, "cohort.parquet"), a.overwrite)
    assertions_out = base_out.with_suffix(".assertions.parquet")
    part = assertions_out.with_suffix(".parquet.part")

    reviewed = _reviewed(a.reviewed)
    _EXAMINED, verdicts = pool.screen(a.bytes, reviewed, shards=a.shards)
    max_gap = dt.timedelta(days=a.max_gap_days) if a.max_gap_days else None
    _GAP = (dt.timedelta(days=a.min_gap_days), max_gap)
    seen = {k: int(v) for k, v in verdicts["verdict"].value_counts().items()}
    log.info("screened", extra={"examined": len(verdicts), "verdicts": seen})

    files = {c: [] for c in pool.FILE_COLUMNS}
    rows = {c: [] for c in pool.BASE_COLUMNS}
    engines: dict[str, set[str]] = {}
    drift = assertion_rows = 0
    with pq.ParquetWriter(part, pool.ASSERTION_SCHEMA) as writer, \
            multiprocessing.get_context("fork").Pool(a.workers) as workers:
        for done, day in enumerate(workers.imap(_read, days, chunksize=4), 1):
            for column in files:
                files[column] += day.files[column]
            for column in rows:
                rows[column] += day.base[column]
            for key, names in day.engines.items():
                engines.setdefault(key, set()).update(names)
            drift += day.count_drift
            if day.base["sha256"]:
                writer.write_table(pool.assertion_table(day.assertions))
                assertion_rows += len(day.assertions["sha256"])
            if done % 200 == 0 or done == len(days):
                log.info("day files", extra={"done": done, "of": len(days), "in_frame": len(rows["sha256"])})
    shared = sorted(key for key, names in engines.items() if not key or len(names) > 1)
    if shared:
        part.unlink()
        sys.exit(f"{len(shared)} engine keys stand for no name or for several: {shared}")
    if not rows["sha256"]:
        part.unlink()
        sys.exit("no pool file is in frame: check --bytes and the label gap")

    files = pool.banded(pd.DataFrame(files))
    if files["sha256"].duplicated().any():
        part.unlink()
        sys.exit("a file is in the pool twice")
    base = pool.base_frame(rows)
    underfilled: list[str] = []
    if a.cohort_size is None:
        cohort = pool.take_all(base)
    else:
        cohort, drawn = stratified_draw(base, cohort_size=a.cohort_size, seed=settings.random_seed)
        underfilled = [r.stratum for r in drawn if r.underfilled]
    reports = pool.band_reports(files, cohort)
    problems = check_draw(cohort, reports)
    part_read = [r.stratum for r in reports if r.n_draw and r.not_examined]
    if part_read and not a.allow_unexamined:
        problems.append(f"bands with files that have no byte record: {part_read}"
                        " (--allow-unexamined leaves them out)")
    if problems:
        part.unlink()
        sys.exit("; ".join(problems))

    statuses = {k: int(v) for k, v in files["status"].value_counts().items()}
    per_band = pd.DataFrame([dataclasses.asdict(r) for r in reports]).set_index("stratum")
    below = files[files["stratum"] == "below_floor"]
    not_examined = int(per_band.loc[per_band["n_draw"] > 0, "not_examined"].sum())
    upper = f"{a.max_gap_days} at most" if a.max_gap_days else "no upper bound"
    gap = f"{a.min_gap_days} days or more, {upper}"
    deviations = [*DEVIATIONS, f"the label gap is {gap}: it is recorded per file"]
    if a.cohort_size is None:
        deviations.append("nothing is rationed: every file in frame above the floor is in the cohort at"
                          " pi = 1, so the bands keep the pool's shares and not SS9's")
    if not_examined:
        deviations.append(f"{not_examined} files of the drawn bands have no byte record and are out of this"
                          " run: it stands for the examined files")
    if reviewed:
        deviations.append("a file on the reviewed list is out of frame: a person found it to be a memory"
                          " image where no rule says so")

    frame = files.merge(verdicts, on="sha256", how="left").sort_values("sha256").reset_index(drop=True)
    write_snapshot(frame, frame_out, stage="00d_pool", source=SOURCE, run_id=a.run_id,
                   reader=pool.READER, rules_version=image_bytes.RULES_VERSION, reviewed_rows=len(reviewed),
                   bytes=[p.name for p in a.bytes], statuses=statuses)
    part.replace(assertions_out)
    window = (str(base["scoring_moment"].min().date()), str(base["scoring_moment"].max().date()))
    write_snapshot(
        base, base_out, stage="00d_pool", source=SOURCE, run_id=a.run_id,
        window=f"{window[0]}_{window[1]}", window_start=window[0], window_end=window[1],
        horizon_days=a.min_gap_days, horizon_max_days=a.max_gap_days, pi_base=1.0,
        pull={k: pull["config"].get(k) for k in PULL_KEYS} | {k: pull.get(k) for k in PULL_RUN_KEYS},
        pool_day_files=len(days), pool_rows=int(len(files)), statuses=statuses,
        below_floor=int(len(below)), assertion_rows=assertion_rows, engines=len(engines),
        count_drift=int(drift), reader=pool.READER, rules_version=image_bytes.RULES_VERSION,
        engine_key="author = the engine's display name as a key (lowercase, other characters as _);"
                   " author_name is the name",
        deviations=deviations,
    )
    base_manifest = json.loads(base_out.with_suffix(".manifest.json").read_text())
    write_snapshot(
        cohort, run_out, stage="00d_pool", source=SOURCE, run_id=a.run_id,
        base_snapshot=str(base_out), base_content_sha256=base_manifest["content_sha256"],
        base_window=base_manifest["window"], horizon_max_days=a.max_gap_days,
        cohort_size_requested=a.cohort_size,
        band_edges={"lower": CONTESTED_LOWER, "upper": CONTESTED_UPPER, "consensus": CONSENSUS_MALICIOUS},
        min_definite=MIN_ANSWERING_ENGINES, targets=STRATUM_TARGETS if a.cohort_size else None,
        strata=[dataclasses.asdict(r) for r in reports], underfilled=underfilled, deviations=deviations,
    )

    lines = [
        f"rescan pool -- run {a.run_id}: {len(files)} pool rows in {len(days)} day files; "
        f"{len(verdicts)} files examined, reader {pool.READER[:12]}, rules {image_bytes.RULES_VERSION}",
        "status: " + ", ".join(f"{k}={v}" for k, v in statuses.items()),
        f"below the floor of {MIN_ANSWERING_ENGINES} definite verdicts at T (in no band): {len(below)}",
        "", per_band.to_string(), "",
        *_gap_lines(cohort), "",
        f"engines: {len(engines)} display names; files in frame whose definite count at T differs from "
        f"the index's: {drift}",
        f"base: {base_out} ({len(base)} rows, {assertion_rows} assertion rows)",
        f"run cohort: {run_out} ({len(cohort)} rows); next: make compose RUN={a.run_id}, then label",
    ]
    report = settings.path("pool", a.run_id, "collect.report.txt")
    report.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    log.info("pool run written", extra={"base": str(base_out), "rows": len(base), "cohort": len(cohort)})


if __name__ == "__main__":
    main()
