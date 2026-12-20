#!/usr/bin/env python3
"""Stage 03d — build the static block stage 04 merges

Signature and static-metadata columns for every cohort row, as of its scoring moment. The
facts come from the rescan pool's day files (the analyzers' exiftool and pefile metadata)
and from the local signature read's records (prod's lief parser run over each file's bytes,
with the checks that leave certificate dates out). With --pool-resources the block also
carries the resource columns. Nothing here reads a label or a later scan.

Reads : data/runs/<run_id>/cohort.parquet, --pool-days, --records, --pool-resources
Writes: data/runs/<run_id>/static_block.parquet (+ manifest: columns, vocabulary, coverage)

Contract: specs/04-pipeline.md (03d · static block), decisions/0021, decisions/0022.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import subprocess
from pathlib import Path

from polyscore_v2 import static_block
from polyscore_v2.io import write_snapshot
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import fresh, load_run

log = configure()
SPAN = 128 << 20


def day_file(path: str) -> list[tuple]:
    lines = subprocess.run(["zstd", "-dc", path], capture_output=True, check=True).stdout.splitlines()
    return [static_block.metadata_facts(json.loads(line)) for line in lines]


def resource_day_file(path: str) -> list[tuple]:
    lines = subprocess.run(["zstd", "-dc", path], capture_output=True, check=True).stdout.splitlines()
    return [static_block.resource_facts(json.loads(line)) for line in lines]


def record_span(task: tuple[str, int, int]) -> list[tuple]:
    """The records whose line starts in [start, end) of a plain JSONL file."""
    path, start, end = task
    rows = []
    with open(path, "rb") as handle:
        if start:
            handle.seek(start - 1)
            handle.readline()
        while handle.tell() < end:
            line = handle.readline()
            if not line:
                break
            rows.append(static_block.record_facts(json.loads(line)))
    return rows


def records_compressed(path: Path) -> list[tuple]:
    with subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE) as stream:
        rows = [static_block.record_facts(json.loads(line)) for line in stream.stdout]
    if stream.returncode:
        raise SystemExit(f"zstd could not read {path}")
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool-days", type=Path, required=True,
                    help="the pool's days/ folder of <day>.jsonl.zst")
    ap.add_argument("--records", type=Path, required=True,
                    help="the signature read's records, .jsonl or .jsonl.zst")
    ap.add_argument("--pool-resources", type=Path, default=None,
                    help="the resources pull's days/ folder: adds the rs_ columns")
    ap.add_argument("--vocabulary", type=Path, default=None,
                    help="another run's static_block manifest: reuse its one-column-per-item vocabulary")
    ap.add_argument("--processes", type=int, default=8)
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    run = load_run()
    out = fresh(run.dir / "static_block.parquet", a.overwrite)

    days = sorted(str(p) for p in a.pool_days.glob("*/*.jsonl.zst"))
    if not days:
        raise SystemExit(f"no day files under {a.pool_days}")
    with multiprocessing.Pool(a.processes) as pool:
        metadata = [row for part in pool.map(day_file, days, chunksize=4) for row in part]
        if a.records.suffix == ".zst":
            records = records_compressed(a.records)
        else:
            size = a.records.stat().st_size
            spans = [(str(a.records), start, min(start + SPAN, size)) for start in range(0, size, SPAN)]
            records = [row for part in pool.map(record_span, spans, chunksize=1) for row in part]
        resources = None
        if a.pool_resources:
            pulled = sorted(str(p) for p in a.pool_resources.glob("*/*.jsonl.zst"))
            if not pulled:
                raise SystemExit(f"no day files under {a.pool_resources}")
            resources = [row for part in pool.map(resource_day_file, pulled, chunksize=4) for row in part]
    facts = static_block.facts_frame(records, metadata, resources)
    vocabulary = json.loads(a.vocabulary.read_text())["vocabulary"] if a.vocabulary else None
    block, vocabulary = static_block.build(run.cohort, facts, vocabulary)
    if len(block) != len(run.cohort):   # row-count assertion at the boundary
        raise SystemExit(f"{len(block)} block rows for {len(run.cohort)} cohort rows")

    columns = [c for c in block.columns if c not in ("sha256", "pe_as_of")]
    read = int(block["sg_unsigned"].notna().sum())
    described = int(block["st_sec_count"].notna().sum())
    tabled = int(block["rs_has"].notna().sum()) if "rs_has" in block else None
    write_snapshot(block, out, stage="03d_static_block", run_id=run.run_id,
                   columns=columns, vocabulary=vocabulary,
                   rows_with_signature_read=read, rows_with_analyzer_metadata=described,
                   rows_with_resource_facts=tabled,
                   pool_days=str(a.pool_days), records=str(a.records),
                   pool_resources=str(a.pool_resources) if a.pool_resources else None,
                   vocabulary_from=str(a.vocabulary) if a.vocabulary else None)
    log.info("static block built", extra={"rows": len(block), "columns": len(columns),
                                          "signature_read": read, "analyzer_metadata": described})
    print(f"static block -- run {run.run_id}: {len(block)} rows, {len(columns)} columns "
          f"({sum(c.startswith('sg_') for c in columns)} signature, "
          f"{sum(c.startswith('st_') for c in columns)} static, "
          f"{sum(c.startswith('rs_') for c in columns)} resource); "
          f"signature read on {read}, analyzer metadata on {described}, resource facts on {tabled}")


if __name__ == "__main__":
    main()
