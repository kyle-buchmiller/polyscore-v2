"""The sandbox as the label's second source: what a pool row's detonation report found.

Only the answer column reads this. Nothing here is a feature, and a quiet report is not a
finding. see specs/03-labels.md § A strong sandbox finding raises the label
"""

from __future__ import annotations

import re
from collections.abc import Iterable

import pandas as pd

#: The analyzer section of a pool row the finding is read from.
REPORT = "triage_sandbox_v0"
FINDING_FIELDS = ("sha256", "sandbox_score", "sandbox_family", "sandbox_reported", "sandbox_version")
_SAMPLE_DAY = re.compile(r"^(\d{2})(\d{2})(\d{2})-")


def finding(row: dict) -> tuple | None:
    """One pool row as a row of FINDING_FIELDS, or None when it holds no scored report.

    The report's day is read from its sample id, which opens with the submission date."""
    report = (row.get("metadata") or {}).get(REPORT) or {}
    analysis = report.get("analysis") or {}
    score = analysis.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    day = _SAMPLE_DAY.match(str(report.get("sample_id") or ""))
    return (row["sha256"], int(score), bool(analysis.get("family") or report.get("malware_family")),
            f"20{day[1]}-{day[2]}-{day[3]}" if day else None,
            str(report["version"]) if report.get("version") else None)


def findings_frame(rows: Iterable[tuple]) -> pd.DataFrame:
    """The findings as a frame, one row per file. A file reported twice is refused: which
    report speaks for it would otherwise be decided by row order."""
    frame = pd.DataFrame(list(rows), columns=list(FINDING_FIELDS))
    twice = int(frame["sha256"].duplicated().sum())
    if twice:
        raise ValueError(f"{twice} files hold more than one sandbox finding")
    return frame.astype({"sandbox_score": "int16", "sandbox_family": "bool"})
