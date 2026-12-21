#!/usr/bin/env python3
"""Stage 07d — the refit: the tuned models fitted again through the validate window

Stage 07 fits on the train fold and tunes on validate, so its models have learned nothing from
the validate window, the months just before the test fold. This stage fits (b) and (c) again,
at the parameters 07 tuned, on the refit rows stage 05 marked: the train fold and the validate
rows at least the horizon before the first test row (decisions/0025). Each is saved beside the
tuned model, as (b_refit) and (c_refit), and stage 09 reads both on the test fold.

A refit has seen validate, so validate can neither check it nor calibrate it. Two readings
stand in, both per band at T:

  OUT OF FOLD    one family-grouped, label-stratified K-fold over the refit rows at the same
                 parameters, dealt as 07b deals its folds. The validate rows' out-of-fold
                 scores are what stage 08 fits the refit's calibrator on.
  THE GAP ROWS   the validate rows inside the horizon before the test fold, which the refit is
                 not fitted on: the tuned and the refit models side by side on later files.

FITS, AND NEVER READS THE TEST FOLD. The rows come from the train and validate files alone, and
the stage stops when they are not the rows stage 05 counted.

Reads : data/runs/<run_id>/splits/{train,validate}.parquet, models/{b,c}.joblib + models.manifest.json
Writes: data/runs/<run_id>/models/{b,c}_refit.joblib, refit_oof.parquet, refit.manifest.json,
        reports/refit.txt

Contract: specs/04-pipeline.md (07d · refit), decisions/0025.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json

import joblib
import numpy as np
import pandas as pd

from polyscore_v2.config import settings
from polyscore_v2.logging_setup import configure
from polyscore_v2.metrics import fmt_bands, fmt_gaps, metrics_table, paired_gap_by_band
from polyscore_v2.modelling import (
    REFIT,
    REFIT_SUFFIX,
    design,
    fit_b,
    fit_c,
    oof_scores,
    raw_score,
    training_weights,
)
from polyscore_v2.runs import load_run, read_manifest, same_split

log = configure()


def bands(df: pd.DataFrame, score: np.ndarray) -> dict | None:
    return metrics_table(df, score).get("per_band") if len(df) else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--folds", type=int, default=5, help="folds of the out-of-fold reading")
    a = ap.parse_args()
    run = load_run()
    splits, models_dir = run.dir / "splits", run.dir / "models"
    # The parameters are 07's, tuned on this split: on another, validate was not held out from them.
    split_id = same_split(run.dir, "models")
    manifest_path = models_dir / "refit.manifest.json"
    if manifest_path.exists() and not a.overwrite:
        raise SystemExit(f"{manifest_path} exists; pass --overwrite to replace the refit")
    split = read_manifest(splits / "splits")
    if "refit" not in split:
        raise SystemExit(f"{splits} marks no refit rows: re-run 05")
    missing = [k for k in REFIT if not (models_dir / f"{k}.joblib").exists()]
    if missing:
        raise SystemExit(f"07 wrote no model {missing}: there is nothing to fit again")
    tuned = {k: joblib.load(models_dir / f"{k}.joblib") for k in REFIT}
    columns = tuned["c"]["columns"]
    if tuned["b"]["columns"] != columns:
        raise SystemExit("(b) and (c) were fitted on different columns")
    params = {k: tuned[k]["params"] for k in REFIT}
    scheme = read_manifest(models_dir / "models").get("band_weights", {}).get("scheme", "none")

    train, val = pd.read_parquet(splits / "train.parquet"), pd.read_parquet(splits / "validate.parquet")
    rows = pd.concat([train[train["in_refit"]], val[val["in_refit"]]], ignore_index=True)
    gap = val[~val["in_refit"]].reset_index(drop=True)
    from_validate = (np.arange(len(rows)) >= int(train["in_refit"].sum()))
    if len(rows) != split["refit"]["rows"]["n"]:   # row-count assertion against what 05 dealt
        raise SystemExit(f"{len(rows)} refit rows in the fold files, "
                         f"{split['refit']['rows']['n']} in 05's manifest")

    w = training_weights(rows, scheme)
    fits = {"b": fit_b(rows, columns, params["b"]["C"], w),
            "c": fit_c(rows, columns, params["c"], settings.random_seed, w)}
    log.info("refits fitted", extra={"rows": len(rows)})
    oof, k_fold = oof_scores(rows, columns, params["b"], params["c"], n_splits=a.folds,
                             seed=settings.random_seed, band_weights=scheme)
    log.info("out-of-fold scores done", extra={"folds": a.folds})

    held = rows[from_validate]
    on = {"validate rows in the refit": held, "gap rows": gap}
    count = {name: df["n_malicious"].to_numpy(dtype="float64") for name, df in on.items()}
    tuned_on = {k: {name: raw_score(tuned[k]["model"], design(df, columns, impute=tuned[k]["impute"]))
                    for name, df in on.items()} for k in REFIT}
    refit_gap = {k: raw_score(fits[k], design(gap, columns, impute=tuned[k]["impute"])) for k in REFIT}

    manifest = {"stage": "07d_refit", "run_id": run.run_id, "written_at": dt.datetime.now(dt.UTC).isoformat(),
                "split_id": split_id, "refit_until": split["refit"]["until"],
                "random_seed": settings.random_seed, "band_weights": scheme, "n_refit": int(len(rows)),
                "n_validate_in_refit": int(len(held)), "n_gap": int(len(gap)),
                "out_of_fold": {"folds": a.folds, "seed": settings.random_seed},
                "count": {name: bands(df, count[name]) for name, df in on.items()}, "models": {}}
    L = [f"refit -- run {run.run_id}: {len(rows)} rows, the train fold and {len(held)} validate rows up to "
         f"{split['refit']['until']}; {len(gap)} validate rows inside the horizon before the test fold "
         "left out",
         f"{'':11s}fitted at 07's parameters, band weights {scheme}; out of fold: {a.folds} folds, "
         "family-grouped",
         "", "THE VALIDATE ROWS IN THE REFIT, per band at T",
         f"{'count at T':34s} {fmt_bands(manifest['count']['validate rows in the refit'])}"]
    for k in REFIT:
        key = k + REFIT_SUFFIX
        entry = {"refit_of": k, "params": params[k], "n_train": int(len(rows)),
                 "tuned_on_validate_in_refit": bands(held, tuned_on[k]["validate rows in the refit"]),
                 "out_of_fold_validate_in_refit": bands(held, oof[k][from_validate]),
                 "out_of_fold_train": bands(rows[~from_validate], oof[k][~from_validate]),
                 "out_of_fold_raw_score": [float(np.nanmin(oof[k])), float(np.nanmax(oof[k]))]}
        manifest["models"][key] = entry
        L += [f"{'(' + k + ') fitted on train, later files':34s} "
              f"{fmt_bands(entry['tuned_on_validate_in_refit'])}",
              f"{'(' + key + ') out of fold':34s} {fmt_bands(entry['out_of_fold_validate_in_refit'])}"]
    L += ["", "THE TRAIN ROWS, out of fold, per band at T"]
    L += [f"{'(' + k + REFIT_SUFFIX + ') out of fold':34s} "
          f"{fmt_bands(manifest['models'][k + REFIT_SUFFIX]['out_of_fold_train'])}" for k in REFIT]
    L += ["", "THE GAP ROWS, later than every refit row, per band at T"]
    if len(gap):
        L.append(f"{'count at T':34s} {fmt_bands(manifest['count']['gap rows'])}")
        for k in REFIT:
            key, entry = k + REFIT_SUFFIX, manifest["models"][k + REFIT_SUFFIX]
            entry["gap_rows"] = {
                "tuned": bands(gap, tuned_on[k]["gap rows"]), "refit": bands(gap, refit_gap[k]),
                "refit_minus_tuned": paired_gap_by_band(gap, refit_gap[k], tuned_on[k]["gap rows"],
                                                        seed=settings.random_seed),
                "refit_raw_score": [float(refit_gap[k].min()), float(refit_gap[k].max())]}
            low, high = entry["gap_rows"]["refit_raw_score"]
            L += [f"{'(' + k + ')':34s} {fmt_bands(entry['gap_rows']['tuned'])}",
                  f"{'(' + key + ')':34s} {fmt_bands(entry['gap_rows']['refit'])}",
                  f"{'':11s}({key}) minus ({k}), 95% over resampled rows: "
                  + fmt_gaps(entry["gap_rows"]["refit_minus_tuned"]),
                  f"{'':11s}raw score of ({key}) {low:.1f} to {high:.1f}"]
    else:
        L.append("  no rows: every validate row is a refit row")

    for k in REFIT:
        key = k + REFIT_SUFFIX
        joblib.dump({"model": fits[k], "columns": columns, "impute": tuned[k]["impute"], "key": key,
                     "params": params[k], "refit_of": k, "family_seen": "family_in_refit"},
                    models_dir / f"{key}.joblib")
    scored = pd.DataFrame({"sha256": rows["sha256"], "from_validate": from_validate, "fold": k_fold,
                           **{k + REFIT_SUFFIX: oof[k] for k in REFIT}})
    scored.to_parquet(models_dir / "refit_oof.parquet", index=False)
    (run.dir / "reports").mkdir(exist_ok=True)
    text = "\n".join(L) + "\n"
    (run.dir / "reports" / "refit.txt").write_text(text)
    manifest_path.write_text(json.dumps(manifest, indent=2, default=str))
    print(text)
    log.info("refit written", extra={"dir": str(models_dir), "models": list(manifest["models"])})


if __name__ == "__main__":
    main()
