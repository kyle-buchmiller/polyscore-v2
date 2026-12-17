"""The rescan pool as a source: an export row as the base's row and its assertions, the frame rule
over the byte reader's records, and the cohort that takes every file in frame.

A pool row holds a file's first scan and its latest one, so the label needs no rescan.
see specs/13-rescan-pool.md
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import re
import zlib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd
import pyarrow as pa

from . import image_bytes
from .config import MIN_ANSWERING_ENGINES
from .draw import DRAWN_STRATA, assign_stratum

VERDICT = {"malicious": True, "benign": False}
#: What reading a file can end in for good. `reader_error`: the reader raised on the bytes.
SETTLED = ("ok", "not_found", "withheld", "too_large", "reader_error")
#: Which reader wrote a record: facts read by another version of the rule are not this rule's.
READER = hashlib.sha256(Path(image_bytes.__file__).read_bytes()).hexdigest()
REVIEWED = "reviewed"
NO_BYTES = "no_bytes"
#: A pool row's place in a run. Only `in_frame` rows reach the base.
IN_FRAME, NOT_EXAMINED, MEMORY_IMAGE = "in_frame", "not_examined", "memory_image"
NO_LATER_SCAN, OVER_MAX_GAP = "no_later_scan", "over_max_gap"
OUT = {image_bytes.MEMORY_IMAGE: MEMORY_IMAGE, NO_BYTES: NO_BYTES}
PROVENANCE_UNKNOWN = "unknown"
FILE_COLUMNS = ("sha256", "status", "n_definite", "n_malicious")
BASE_COLUMNS = ("sha256", "instance_number", "scoring_moment", "label_instance_number", "label_moment",
                "label_gap", "n_definite", "n_malicious", "n_responded", "scan_config", "provenance",
                "incumbent_polyscore", "label_polyscore")
ASSERTION_COLUMNS = ("sha256", "scan_role", "instance_number", "author", "author_name", "verdict",
                     "malware_family")
SCREEN_COLUMNS = ("sha256", "verdict", "tells", "as_built", "build")


def open_text(path: Path) -> io.TextIOWrapper:
    """A JSONL file as text; pyarrow decompresses by the file's extension (`.zst`)."""
    return io.TextIOWrapper(pa.input_stream(str(path)), encoding="utf-8")


def engine_key(name: str) -> str:
    """A display name as the engine's column key: lowercase, every other run of characters `_`."""
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def scan(text: str | None) -> list[tuple[str, bool | None, str | None]]:
    """One scan of the export, a JSON map by engine name, as (name, verdict, family) in name order.
    A verdict is None when the engine answered "unknown"; an engine that is absent was silent."""
    out = []
    for name, entry in sorted((json.loads(text) if text else {}).items()):
        family = (entry.get("metadata") or {}).get("malware_family")
        out.append((name, VERDICT.get(entry.get("assertion")), family or None))
    return out


def _moment(text: str) -> dt.datetime:
    """An export timestamp as naive UTC, the base's convention."""
    moment = dt.datetime.fromisoformat(text)
    return moment.astimezone(dt.UTC).replace(tzinfo=None) if moment.tzinfo else moment


@dataclass
class Day:
    """What one day file of the pool gives a run, as columns."""

    #: every row of the day, in the run or not
    files: dict[str, list] = field(default_factory=lambda: {c: [] for c in FILE_COLUMNS})
    #: the base's row of each file in frame
    base: dict[str, list] = field(default_factory=lambda: {c: [] for c in BASE_COLUMNS})
    assertions: dict[str, list] = field(default_factory=lambda: {c: [] for c in ASSERTION_COLUMNS})
    #: engine key -> the display names seen under it
    engines: dict[str, set[str]] = field(default_factory=dict)
    #: files in frame whose count of definite verdicts at T is not the index's own
    count_drift: int = 0


def _append(columns: dict[str, list], names: Sequence[str], values: Sequence) -> None:
    for name, value in zip(names, values, strict=True):
        columns[name].append(value)


def read_day(lines: Iterable[str], examined: Mapping[str, str | None], *, min_gap: dt.timedelta,
             max_gap: dt.timedelta | None = None) -> Day:
    """The rows of one day file. `examined` maps a file to why it is out of frame, None when it
    stays; a file it does not hold was not examined. T is the first scan, the label the latest."""
    day = Day()
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        sha = row["sha256"]
        first, latest = _moment(row["first_created"]), _moment(row["latest_created"])
        at_t = scan(row.get("first_assertions"))
        n_definite = sum(1 for _, verdict, _ in at_t if verdict is not None)
        n_malicious = sum(1 for _, verdict, _ in at_t if verdict is True)
        if latest - first < min_gap:
            status = NO_LATER_SCAN
        elif max_gap is not None and latest - first > max_gap:
            status = OVER_MAX_GAP
        elif sha not in examined:
            status = NOT_EXAMINED
        else:
            status = examined[sha] or IN_FRAME
        _append(day.files, FILE_COLUMNS, (sha, status, n_definite, n_malicious))
        if status != IN_FRAME:
            continue
        day.count_drift += row.get("first_definite") is not None and int(row["first_definite"]) != n_definite
        t_instance, l_instance = int(row["first_instance"]), int(row["latest_instance"])
        _append(day.base, BASE_COLUMNS, (
            sha, t_instance, first, l_instance, latest, str(pd.Timedelta(latest - first)), n_definite,
            n_malicious, len(at_t), None, PROVENANCE_UNKNOWN, row.get("first_polyscore"),
            row.get("latest_polyscore"),
        ))
        scans = (("feature", t_instance, at_t), ("label", l_instance, scan(row.get("latest_assertions"))))
        for role, instance, verdicts in scans:
            keyed = sorted((engine_key(name), name, verdict, family) for name, verdict, family in verdicts)
            for key, name, verdict, family in keyed:
                day.engines.setdefault(key, set()).add(name)
                _append(day.assertions, ASSERTION_COLUMNS, (sha, role, instance, key, name, verdict, family))
    return day


def base_frame(columns: Mapping[str, list]) -> pd.DataFrame:
    """Base rows in 01a's shape and types, in sha256 order."""
    df = pd.DataFrame({c: columns[c] for c in BASE_COLUMNS}).sort_values("sha256").reset_index(drop=True)
    for column in ("instance_number", "label_instance_number", "n_definite", "n_malicious", "n_responded"):
        df[column] = df[column].astype("int64")
    for column in ("scoring_moment", "label_moment"):
        df[column] = pd.to_datetime(df[column]).astype("datetime64[us]")
    for column in ("incumbent_polyscore", "label_polyscore"):
        df[column] = df[column].astype("float64")
    df["scan_config"] = pd.array([None] * len(df), dtype="string")
    return df


def _assertion_schema() -> pa.Schema:
    """The assertion table's types with pandas' own notes, so the verdict reads back nullable."""
    text = {c: pd.Series([], dtype="str") for c in ASSERTION_COLUMNS}
    typed = {"instance_number": pd.Series([], dtype="int64"), "verdict": pd.Series([], dtype="boolean")}
    empty = pd.DataFrame({**text, **typed})[list(ASSERTION_COLUMNS)]
    return pa.Schema.from_pandas(empty, preserve_index=False)


ASSERTION_SCHEMA = _assertion_schema()


def assertion_table(columns: Mapping[str, list]) -> pa.Table:
    """One chunk of assertion rows in the base's types."""
    return pa.Table.from_pydict({c: columns[c] for c in ASSERTION_COLUMNS}, schema=ASSERTION_SCHEMA)


def _settled(paths: Sequence[Path]) -> Iterator[tuple[int, dict]]:
    """Each record by this reader that settled a file, with its line's position over all paths."""
    position = 0
    for path in paths:
        with open_text(path) as lines:
            for line in lines:
                position += 1
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("status") in SETTLED and record.get("reader") == READER:
                    yield position, record


def _shard(facts: Mapping | None, shards: int) -> int:
    return zlib.crc32(facts["build"].encode()) % shards if facts else 0


def screen(paths: Sequence[Path], reviewed: Mapping[str, str] | None = None, *,
           shards: int = 8) -> tuple[dict[str, str | None], pd.DataFrame]:
    """Every examined file -> why it is out of frame, None when it stays; and the verdict table.

    A file's last settled record wins. The tells that compare files only compare files of one
    build, so the records are judged one shard of builds at a time: memory holds one shard.
    A file on the reviewed list is a memory image whatever its bytes showed the reader.
    """
    last: dict[str, int] = {}
    status: dict[str, str] = {}
    for position, record in _settled(paths):
        last[record["sha256"]] = position
        status[record["sha256"]] = record["status"]
    rows = [{"sha256": sha, "verdict": NO_BYTES, "tells": why, "as_built": "", "build": None}
            for sha, why in status.items() if why != "ok"]
    for shard in range(shards):
        held = sorted(
            ((record["sha256"], record["facts"]) for position, record in _settled(paths)
             if record["status"] == "ok" and last[record["sha256"]] == position
             and _shard(record["facts"], shards) == shard),
            key=lambda pair: pair[0],
        )
        builds = {sha: facts["build"] if facts else None for sha, facts in held}
        rows += [{**row, "build": builds[row["sha256"]]} for row in image_bytes.verdicts(held)]
    by_sha = {row["sha256"]: row for row in rows}
    for sha in sorted(reviewed or {}):
        row = by_sha.get(sha)
        if row is None:
            row = by_sha[sha] = {"sha256": sha, "verdict": "", "tells": "", "as_built": "", "build": None}
            rows.append(row)
        if row["verdict"] != image_bytes.MEMORY_IMAGE:
            row.update(verdict=image_bytes.MEMORY_IMAGE, tells=REVIEWED)
    table = pd.DataFrame(rows, columns=list(SCREEN_COLUMNS)).sort_values("sha256").reset_index(drop=True)
    return {row["sha256"]: OUT.get(row["verdict"]) for row in rows}, table


@dataclass(frozen=True)
class BandReport:
    """One band of a run. `n_band` counts the pool's files of the band inside the label gap,
    `n_available` the ones in frame."""

    stratum: str
    n_band: int
    not_examined: int
    no_bytes: int
    memory_image: int
    n_available: int
    n_draw: int
    pi: float


def banded(files: pd.DataFrame, *, min_definite: int | None = MIN_ANSWERING_ENGINES) -> pd.DataFrame:
    """`files` with each row's band at T; a row outside the label gap has none."""
    out = files.copy()
    out["stratum"] = assign_stratum(out["n_malicious"], out["n_definite"], min_definite=min_definite)
    out.loc[out["status"].isin([NO_LATER_SCAN, OVER_MAX_GAP]), "stratum"] = None
    return out


def take_all(base: pd.DataFrame, *, min_definite: int | None = MIN_ANSWERING_ENGINES) -> pd.DataFrame:
    """The cohort that rations nothing: every base file above the floor, banded at T, pi = 1."""
    if "stratum" in base.columns:
        raise ValueError("the base must be edge-agnostic; stratum is computed here, not stored")
    cohort = base.copy()
    cohort["stratum"] = assign_stratum(cohort["n_malicious"], cohort["n_definite"], min_definite=min_definite)
    cohort = cohort[cohort["stratum"].isin(DRAWN_STRATA)].copy()
    cohort["pi"] = 1.0
    cohort["n_available"] = cohort["stratum"].map(cohort["stratum"].value_counts()).astype("int64")
    cohort["n_draw"] = cohort["n_available"]
    return cohort.sort_values(["stratum", "sha256"]).reset_index(drop=True)


def band_reports(files: pd.DataFrame, cohort: pd.DataFrame) -> list[BandReport]:
    """Per drawn band: what kept its files out, how many are in frame, how many the cohort took.
    `files` is the banded table of every pool row."""
    counts = files.groupby(["stratum", "status"]).size().unstack(fill_value=0)
    drawn = cohort["stratum"].value_counts()
    reports = []
    for stratum in DRAWN_STRATA:
        of = counts.loc[stratum] if stratum in counts.index else pd.Series(dtype="int64")
        available, n_draw = int(of.get(IN_FRAME, 0)), int(drawn.get(stratum, 0))
        reports.append(BandReport(
            stratum, int(of.sum()), int(of.get(NOT_EXAMINED, 0)), int(of.get(NO_BYTES, 0)),
            int(of.get(MEMORY_IMAGE, 0)), available, n_draw,
            n_draw / available if available else float("nan"),
        ))
    return reports
