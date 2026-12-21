"""Splitting forward in time, and the family a row belongs to. See specs/01-estimand.md SS5,
specs/04-pipeline.md (05).

Two traps this exists to avoid:
  TIME    -- production always scores tomorrow's files with yesterday's model, so the test
             fold must be later than training, with a horizon-sized gap between them.
  FAMILY  -- ten thousand samples of one family are nearly one sample. The folds are cut by
             date alone, so every row says whether its family is in the train fold, and the
             test fold is read a second time on the rows whose family is not.
The refit (decisions/0025) is fitted on the train fold and the earlier validate rows; every row
says whether it is one of them, and whether its family is among them.
The random split is computed deliberately, beside the honest one, so the gap between the
two -- what the model loses on files later than everything it learned from -- can be reported.
"""

from __future__ import annotations

import datetime as dt
import hashlib

import numpy as np
import pandas as pd

FOLDS = ("train", "validate", "test")


def grouping_key(df: pd.DataFrame) -> pd.Series:
    """The family group: a TLSH cluster when one exists, else imphash, else the modal
    family string at T (the stand-in of decisions/0011), else the artifact itself."""
    for col in ("tlsh_cluster", "imphash"):
        if col in df.columns and df[col].notna().any():
            key = df[col].astype(str).where(df[col].notna(), "")
            return key.where(key != "", df["sha256"])
    fam = df["modal_family"].fillna("").astype(str) if "modal_family" in df.columns else pd.Series("", index=df.index)
    return fam.where(fam != "", df["sha256"])


def joined(keys: list[pd.Series]) -> np.ndarray:
    """One group id per row: two rows are one group when any key holds the same value on both,
    directly or through other rows. A missing value joins nothing."""
    n = len(keys[0])
    parent = np.arange(n)

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for key in keys:
        first: dict = {}
        for i, value in enumerate(key.to_numpy()):
            if pd.isna(value):
                continue
            j = first.setdefault(value, i)
            if j != i:
                a, b = find(j), find(i)
                if a != b:
                    parent[b] = a
    return np.array([find(i) for i in range(n)])


def temporal(df: pd.DataFrame, *, train_frac: float,
             validate_frac: float) -> tuple[pd.Series, pd.Timestamp, pd.Timestamp]:
    """Fold per row by scoring moment alone, and the two cuts. Validate begins at the moment of
    the first row past the train fraction and test at the first past both, so rows that share a
    moment share a fold. A cut no row reaches is NaT, and its fold is empty; two cuts on one
    moment leave validate empty. A row with no moment has no place in time and is refused."""
    moments = df["scoring_moment"]
    if moments.isna().any():
        raise ValueError(f"{int(moments.isna().sum())} rows have no scoring moment")
    ordered = moments.sort_values(ignore_index=True)
    n_train = int(round(train_frac * len(ordered)))
    n_validate = int(round(validate_frac * len(ordered)))
    validate_from, test_from = (ordered.iloc[k] if k < len(ordered) else pd.NaT
                                for k in (n_train, n_train + n_validate))
    fold = pd.Series("train", index=df.index)
    fold[moments >= validate_from] = "validate"
    fold[moments >= test_from] = "test"
    return fold, validate_from, test_from


def horizon_gap(df: pd.DataFrame, fold: pd.Series, *, horizon_days: int) -> tuple[pd.Series, pd.Timestamp, pd.Timestamp]:
    """Test rows inside the horizon after the last training row: they are dropped, not kept,
    because their label was still forming when training ended."""
    train_end = df.loc[fold == "train", "scoring_moment"].max()
    gap_start = train_end + dt.timedelta(days=horizon_days)
    in_gap = (fold == "test") & (df["scoring_moment"] < gap_start)
    return in_gap, train_end, gap_start


def family_in(df: pd.DataFrame, rows: pd.Series) -> pd.Series:
    """Whether the row's family group has a row among `rows`. A row with no family is its own
    group, so outside `rows` it never does."""
    return df["group"].isin(set(df.loc[rows, "group"]))


def family_in_train(df: pd.DataFrame, fold: pd.Series) -> pd.Series:
    """Whether the row's family group has a row in the train fold."""
    return family_in(df, fold == "train")


def refit_rows(df: pd.DataFrame, fold: pd.Series, *, horizon_days: int) -> tuple[pd.Series, pd.Timestamp]:
    """The rows the refit is fitted on, and the last moment one may have: the train fold, and
    the validate rows at least the horizon before the first test row. With no test fold every
    validate row is one of them and the moment is NaT. see specs/04-pipeline.md § Stage contracts"""
    until = df.loc[fold == "test", "scoring_moment"].min() - dt.timedelta(days=horizon_days)
    early = pd.Series(True, index=df.index) if pd.isna(until) else df["scoring_moment"] <= until
    return (fold == "train") | ((fold == "validate") & early), until


def split_id(df: pd.DataFrame, folds: tuple[str, ...] = ("fold", "fold_random")) -> str:
    """One id for the folds as dealt: two splits share it only when every row sits in the same
    fold of each, whatever the order of the rows."""
    key = df["sha256"].astype(str)
    for column in folds:
        key = key + "\t" + df[column].astype(str)
    return hashlib.sha256("\n".join(sorted(key)).encode()).hexdigest()[:16]


def random_split(df: pd.DataFrame, *, seed: int, train_frac: float, validate_frac: float) -> pd.Series:
    """The naive split: a seeded shuffle, no groups, no gap. Named optimistic wherever it is reported."""
    order = np.random.default_rng(seed).permutation(len(df))
    fold = np.empty(len(df), dtype=object)
    n_train = int(round(train_frac * len(df)))
    n_val = int(round(validate_frac * len(df)))
    fold[order[:n_train]] = "train"
    fold[order[n_train:n_train + n_val]] = "validate"
    fold[order[n_train + n_val:]] = "test"
    return pd.Series(fold, index=df.index)


def prevalence(df: pd.DataFrame, y_col: str = "y") -> dict:
    """Positive share of a fold, raw and reweighted by 1/pi (estimand SS9)."""
    y = df[y_col].astype(float)
    w = 1.0 / df["pi"]
    return {"n": int(len(df)), "raw": round(float(y.mean()), 4) if len(df) else None,
            "reweighted": round(float((w * y).sum() / w.sum()), 4) if len(df) else None}
