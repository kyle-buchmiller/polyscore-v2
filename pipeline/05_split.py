#!/usr/bin/env python3
"""Stage 05 — temporal split

Trainable rows only (labels.trainable: malicious / benign); the rate-only rows are
counted and left out. Cut by scoring moment alone at the estimand SS5 fractions, and
enforce the horizon gap between the end of train and the start of test.

A family may sit on both sides of a cut (decisions/0019), so every row carries
`family_in_train`: whether its family group has a row in the train fold. Stage 09 reads the
test fold twice, on every row and on the rows whose family is not in train. The group is
PROVISIONAL (decisions/0011): the modal family string from the T scan, standing in for a
TLSH cluster; rows with no family are their own group.

The refit (decisions/0025) is fitted on the train fold and the validate rows at least the
horizon before the first test row. Every row carries `in_refit`, whether it is one of those
rows, and `family_in_refit`, whether its family group has a row among them: the second
reading of a refit model.

Also writes the naive random split, named optimistic. Nothing is rebalanced here: the SS9
draw already supplied balance, and 1/pi travels with every row so validate and test keep
natural prevalence.

The manifest's `split_id` names the folds as dealt; 07 and 08 copy it and 09 compares the
three, so no model is read on the test fold of a split it was not fitted on.

Reads : data/runs/<run_id>/features.parquet + labels.parquet
Writes: data/runs/<run_id>/splits/{train,validate,test}.parquet (+ *_random.parquet) + splits.manifest.json

Contract: specs/04-pipeline.md (05 · split), estimand SS5.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json

import pandas as pd

from polyscore_v2.config import settings
from polyscore_v2.io import read_snapshot
from polyscore_v2.labels import BANDS_AT_T, SANDBOX_REASON, band_at_t, is_positive
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import load_run, read_manifest
from polyscore_v2.splits import (FOLDS, family_in, family_in_train, grouping_key, horizon_gap,
                                 prevalence, random_split, refit_rows, split_id, temporal)

#: The columns that speak of the temporal folds; the random split's files do not carry them.
TEMPORAL_ONLY = ["family_in_train", "in_refit", "family_in_refit"]

log = configure()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    run = load_run()
    out_dir = run.dir / "splits"
    if out_dir.exists() and not a.overwrite:
        raise SystemExit(f"{out_dir} exists; pass --overwrite to replace it")
    out_dir.mkdir(parents=True, exist_ok=True)

    features, fm = read_snapshot(run.dir / "features.parquet")
    labels, _ = read_snapshot(run.dir / "labels.parquet")
    keep = ["sha256", "label", "grade", "reason", "trainable", "provisional", "horizon_days", "band_t"]
    df = features.merge(labels[keep], on="sha256")
    if len(df) != len(features):
        raise SystemExit(f"{len(df)} rows after joining labels to {len(features)} feature rows")
    excluded = df[~df["trainable"]]
    df = df[df["trainable"]].copy()
    df["y"] = is_positive(df["label"]).astype("int8")
    # 03's band and 04's m come from the same T assertions; a disagreement means the two
    # stages read different bases, which no later stage could see.
    disagree = int((df["band_t"] != df["m"].map(band_at_t)).sum())
    if disagree:
        raise SystemExit(f"{disagree} trainable rows where labels.band_t disagrees with features.m")
    df["scoring_moment"] = pd.to_datetime(df["scoring_moment"])
    df["group"] = grouping_key(df)

    df["fold"], validate_from, test_from = temporal(df, train_frac=settings.train_frac,
                                                    validate_frac=settings.validate_frac)
    in_gap, train_end, gap_start = horizon_gap(df, df["fold"], horizon_days=settings.horizon_days)
    dropped = df[in_gap]
    df = df[~in_gap]
    df["family_in_train"] = family_in_train(df, df["fold"])
    df["in_refit"], refit_until = refit_rows(df, df["fold"], horizon_days=settings.horizon_days)
    df["family_in_refit"] = family_in(df, df["in_refit"])
    df["fold_random"] = random_split(df, seed=settings.random_seed, train_frac=settings.train_frac,
                                     validate_frac=settings.validate_frac)
    unseen = df[~df["family_in_train"]]
    test = df[df["fold"] == "test"]
    test_by_band = {b: {"n": int(m.sum()), "family_not_in_train": int((m & ~test["family_in_train"]).sum()),
                        "of_which_no_family": int((m & (test["group"] == test["sha256"])).sum()),
                        "family_not_in_refit": int((m & ~test["family_in_refit"]).sum())}
                    for b, m in ((b, test["band_t"] == b) for b in BANDS_AT_T) if m.any()}

    manifest = {"stage": "05_split", "run_id": run.run_id, "written_at": dt.datetime.now(dt.UTC).isoformat(),
                "fractions": {"train": settings.train_frac, "validate": settings.validate_frac,
                              "test": round(1 - settings.train_frac - settings.validate_frac, 4)},
                "rule": "by scoring moment alone; a family may sit in more than one fold (decisions/0019)",
                "split_id": split_id(df),
                "validate_from": str(validate_from), "test_from": str(test_from),
                "horizon_gap_days": settings.horizon_days, "train_end": str(train_end), "test_not_before": str(gap_start),
                "dropped_in_gap": int(len(dropped)), "excluded_rate_only": int(len(excluded)),
                "excluded_by_label": excluded["label"].value_counts().to_dict(),
                "group": "tlsh_cluster, else imphash, else modal_family (provisional, decisions/0011), else sha256",
                "groups": {f: int(df.loc[df["fold"] == f, "group"].nunique()) for f in FOLDS},
                "provisional_negatives": {f: int(df.loc[df["fold"] == f, "provisional"].sum())
                                          for f in FOLDS},
                "sandbox_positives": {f: int(((df["fold"] == f) & (df["reason"] == SANDBOX_REASON)).sum())
                                      for f in FOLDS},
                "folds": {f: prevalence(df[df["fold"] == f]) for f in FOLDS},
                "family_not_in_train": {f: prevalence(unseen[unseen["fold"] == f])
                                        for f in ("validate", "test")},
                "test_by_band": test_by_band,
                "refit": {"rule": "the train fold and the validate rows at least the horizon before the "
                                  "first test row (decisions/0025)",
                          "until": str(refit_until), "rows": prevalence(df[df["in_refit"]]),
                          "validate_rows_left_out": int(((df["fold"] == "validate") & ~df["in_refit"]).sum()),
                          "groups": int(df.loc[df["in_refit"], "group"].nunique()),
                          "family_not_in_refit": {"test": prevalence(test[~test["family_in_refit"]])}},
                "folds_random": {f: prevalence(df[df["fold_random"] == f]) for f in FOLDS},
                "feature_groups": fm.get("groups"), "random_seed": settings.random_seed}
    total = sum(manifest["folds"][f]["n"] for f in FOLDS) + len(dropped) + len(excluded)
    if total != len(features):   # row-count assertion: every row is in a fold, the gap, or excluded
        raise SystemExit(f"{total} rows accounted for out of {len(features)}")
    for f in FOLDS:
        df[df["fold"] == f].drop(columns=["fold", "fold_random"]).to_parquet(out_dir / f"{f}.parquet", index=False)
        df[df["fold_random"] == f].drop(columns=["fold", "fold_random", *TEMPORAL_ONLY]).to_parquet(
            out_dir / f"{f}_random.parquet", index=False)
    (out_dir / "splits.manifest.json").write_text(json.dumps(manifest, indent=2, default=str))
    shown = ("folds", "family_not_in_train", "test_by_band", "refit", "sandbox_positives", "folds_random",
             "groups",
             "dropped_in_gap", "excluded_by_label", "validate_from", "test_from", "train_end",
             "test_not_before")
    print(json.dumps({k: manifest[k] for k in shown}, indent=2, default=str))
    log.info("splits written", extra={"dir": str(out_dir), **{f: manifest["folds"][f]["n"] for f in FOLDS}})


if __name__ == "__main__":
    main()
