"""One run's files, and the checks that keep a stage from reading the wrong ones.

A run lives under data/runs/<run_id>/ (estimand SS11): the cohort 01b drew, then what
each later stage adds beside it. Every stage reads through here so the cohort-to-base
linkage is verified once, the same way, and an output is never silently overwritten.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from .config import settings
from .io import read_snapshot


@dataclass(frozen=True)
class Run:
    run_id: str
    dir: Path
    cohort: pd.DataFrame
    cohort_manifest: dict
    base: pd.DataFrame
    base_manifest: dict
    assertions_path: Path
    control: pd.DataFrame | None = None            # 01a's control sample: unlabellable artifacts, T scan only
    control_assertions: pd.DataFrame | None = None

    @cached_property
    def assertions(self) -> pd.DataFrame:
        """Every assertion of the base in one frame: only for a base that fits in memory."""
        return pd.read_parquet(self.assertions_path)

    def assertion_pieces(self, columns: list[str] | None = None,
                         rows: int | None = None) -> Iterator[pd.DataFrame]:
        """The base's assertions a piece at a time, each file's rows whole in one piece."""
        return assertion_pieces(self.assertions_path, columns=columns, rows=rows or settings.piece_rows)


def _piece_groups(source: pq.ParquetFile, rows: int) -> list[list[int]]:
    """The file's row groups gathered into pieces of about `rows` rows. Row groups that
    hold rows of one file always land in the same piece, however the file was written."""
    meta = source.metadata
    parent = list(range(meta.num_row_groups))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # Keyed on hash(sha256) to stay small: a collision can only join two pieces, never split a file.
    first_group: dict[int, int] = {}
    for i in range(meta.num_row_groups):
        for sha in source.read_row_group(i, columns=["sha256"]).column("sha256").unique().to_pylist():
            j = first_group.setdefault(hash(sha), i)
            if j != i:
                parent[root(i)] = root(j)
    joined: dict[int, list[int]] = {}
    for i in range(meta.num_row_groups):
        joined.setdefault(root(i), []).append(i)
    pieces: list[list[int]] = [[]]
    held = 0
    for groups in joined.values():
        n = sum(meta.row_group(i).num_rows for i in groups)
        if pieces[-1] and held + n > rows:
            pieces.append([])
            held = 0
        pieces[-1] += groups
        held += n
    return [p for p in pieces if p]


def _null_counts(source: pq.ParquetFile) -> dict[str, int] | None:
    """Nulls per column over the whole file, from the row groups' statistics; None when a
    row group carries none."""
    meta = source.metadata
    counts = dict.fromkeys(meta.schema.names, 0)
    for g in range(meta.num_row_groups):
        for c, name in enumerate(meta.schema.names):
            stats = meta.row_group(g).column(c).statistics
            if stats is None or not stats.has_null_count:
                return None
            counts[name] += stats.null_count
    return counts


def assertion_pieces(path: Path, *, columns: list[str] | None = None, rows: int) -> Iterator[pd.DataFrame]:
    """An assertions parquet as frames of about `rows` rows that together are exactly what
    one read of the file returns: the same rows and the same dtypes, and no file's rows
    split between two frames. see specs/04-pipeline.md § Shape"""
    source = pq.ParquetFile(path)
    nulls = _null_counts(source)
    if nulls is None:   # dtypes cannot be matched without the counts: one piece, read whole
        yield pd.read_parquet(path, columns=columns)
        return
    for groups in _piece_groups(source, rows):
        table = source.read_row_groups(groups, columns=columns)
        piece = table.to_pandas()
        # pandas types a column by whether any row is null. A piece without nulls would
        # otherwise differ from the same rows inside a whole read.
        for field in table.schema:
            if nulls[field.name] and table.column(field.name).null_count == 0:
                if pa.types.is_boolean(field.type):
                    piece[field.name] = piece[field.name].astype(object)
                elif pa.types.is_integer(field.type):
                    piece[field.name] = piece[field.name].astype("float64")
        yield piece


def load_run(run_id: str | None = None) -> Run:
    """The cohort, the base it was drawn from, and where that base's assertions are -- verified.

    The cohort manifest records the base's content hash; the base's own manifest is
    verified by read_snapshot; the two are compared here. A cohort drawn from one base
    and labelled against another would be wrong in no way a later stage could see.
    The assertions are not read here: a stage that needs them takes them in pieces.
    """
    run_id = run_id or settings.run_id
    run_dir = settings.path("runs", run_id)
    cohort, cm = read_snapshot(run_dir / "cohort.parquet")
    # The manifest names the base by path; POLYSCORE_BASE_SNAPSHOT may point at it after a
    # move. The content hash below is what proves it is the same base, not the path.
    base_path = Path(settings.base_snapshot) if settings.base_snapshot else Path(cm["base_snapshot"])
    base, bm = read_snapshot(base_path)
    if bm.get("content_sha256") != cm.get("base_content_sha256"):
        raise SystemExit(f"run {run_id} was drawn from a base other than {base_path} "
                         f"(cohort manifest {str(cm.get('base_content_sha256'))[:12]}, "
                         f"base manifest {str(bm.get('content_sha256'))[:12]})")
    assertions_path = base_path.with_suffix(".assertions.parquet")
    if not assertions_path.is_file():
        raise SystemExit(f"run {run_id}: the base's assertions are missing at {assertions_path}")
    control = control_assertions = None
    cpath = base_path.with_suffix(".control.parquet")
    if cpath.exists():
        control, _ = read_snapshot(cpath)
        control_assertions = pd.read_parquet(cpath.with_suffix(".assertions.parquet"))
    return Run(run_id, run_dir, cohort, cm, base, bm, assertions_path, control, control_assertions)


def fresh(path: Path, overwrite: bool) -> Path:
    """Make `path` writable by write_snapshot: refuse if it exists, unless told to replace it."""
    manifest = path.with_suffix(".manifest.json")
    if path.exists() or manifest.exists():
        if not overwrite:
            raise SystemExit(f"{path} exists; outputs are written once -- pass --overwrite to replace it")
        path.unlink(missing_ok=True)
        manifest.unlink(missing_ok=True)
    return path


def read_manifest(path: Path) -> dict:
    return json.loads(path.with_suffix(".manifest.json").read_text())


#: Where stage 09 keeps the score of every test row, under a run's reports/, and the log of
#: every read of it. see specs/05-evaluation.md § The look-once rule
KEPT_SCORES, KEPT_SCORES_LOG = "test_scores.parquet", "test_scores_access.log"


def kept_test_scores(run_dir: Path, reader: str) -> tuple[pd.DataFrame, dict]:
    """The score stage 09 kept for every test row, and the file's manifest. The file holds the
    fold's labels, so every read is appended to the log beside it, as an opening of the fold is
    to test_access.log. Any other read of the file is a bug."""
    path = run_dir / "reports" / KEPT_SCORES
    if not path.exists():
        raise SystemExit(f"{path} is not there: stage 09 writes it at an opening with --keep-scores")
    with (run_dir / "reports" / KEPT_SCORES_LOG).open("a") as f:
        f.write(f"{dt.datetime.now(dt.UTC).isoformat()} {reader}\n")
    return read_snapshot(path)


# The stages that fit, by the manifest each writes under models/.
FITTED = {"models": "07 and 08", "refit": "07d and 08", "calibration": "08"}


def same_split(run_dir: Path, *fitted: str, tail: str = "") -> str | None:
    """The id stage 05 gave the run's split, once each named manifest under models/ is seen to
    carry it. A model or a calibrator fitted on another split has seen other rows, so a fold of
    this one is not held out from it. None for a split written before the id existed."""
    here = read_manifest(run_dir / "splits" / "splits").get("split_id")
    for name in fitted:
        there = read_manifest(run_dir / "models" / name).get("split_id")
        if there != here:
            raise SystemExit(f"models/{name}.manifest.json was written from split {there}, and splits/ holds "
                             f"split {here}: re-run {FITTED[name]}.{tail}")
    return here
