#!/usr/bin/env python3
"""Stage 07 — the three comparisons

Exactly three, tuned on validate only, against log loss -- never a threshold metric:

  (a) logistic regression, OLD one-column encoding
  (b) logistic regression, NEW two-column encoding
  (c) gradient-boosted trees (LightGBM), new encoding

plus (b_random): (b) refitted on the random split, which stage 09 reads the temporal split against, and
(b_verdicts): (b) without the coverage features -- which engines answered and how many --
the model estimand SS8 quotes in a band where stage 06's coverage probe says who answered
predicts the label on its own.

Prediction on record: (b) lands close to (c), and the gap between (a) and (b) -- an
ENCODING change, not a model change -- dwarfs both.

Every validate AUC is printed per band at T beside the count at T (SS6): the pooled
number is owned by the consensus bands and decides nothing. Validate is read by label gap
as well, per band at T, beside each fold's rows and malicious share: a cohort that keeps
every gap shows there whether a fit leans on old labels (specs/13-rescan-pool.md).

The trees are sized by a search over the leaves a tree, the trees and the fewest rows a leaf
may hold; every tree is grown on a share of the columns and of the rows, and every leaf is
bounded (decisions/0024). Beside each model the report prints its raw score range on
validate, what the fit was tuned to -- loudly when that is an end of the values tried -- and
the validate AUC on the rows whose family has no row in train, stage 09's second reading.

No class_weight. No synthetic oversampling. A cohort that kept every file can have the SS9
band shares back as weights on the fit (POLYSCORE_BAND_WEIGHTS=design, specs/13-rescan-pool.md);
selection on validate is never weighted by band. The SS9 draw supplied balance reversibly;
what it costs is paid back explicitly: the manifest records logit(pi_p) with pi_p the
validate fold's reweighted prevalence -- PROVISIONAL, since the true pi_p comes from an
adjudicated sample (R3) -- and stage 08 refits intercepts on held-out data regardless.

Reads : data/runs/<run_id>/splits/{train,validate}[_random].parquet
Writes: data/runs/<run_id>/models/{a,b,c,b_random}.joblib + models.manifest.json

Contract: specs/04-pipeline.md (07 · train).
"""

from __future__ import annotations

import argparse
import datetime as dt
import itertools
import json
import math

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import log_loss

from polyscore_v2.config import settings
from polyscore_v2.features import coverage_columns
from polyscore_v2.logging_setup import configure
from polyscore_v2.metrics import GAP_EDGES_DAYS, by_gap, fmt_bands, fmt_by_gap, metrics_table
from polyscore_v2.modelling import (
    DETERMINISTIC,
    LEAF_BOUNDS,
    design,
    fit_b,
    fit_c,
    raw_score,
    training_weights,
)
from polyscore_v2.runs import load_run, read_manifest

log = configure()


#: The values each fit is tried at: the logistic penalty, and for the trees the leaves a tree, the
#: trees, and the fewest rows a leaf may hold. see specs/04-pipeline.md § Stage contracts
C_GRID = (0.01, 0.1, 1.0, 10.0)
TREE_LEAVES = (7, 15, 31, 63, 127)
TREE_COUNTS = (100, 300, 600, 1000, 1500, 2000, 3000)
TREE_LEAF_ROWS = (20, 100)

#: What every tree fit shares: the rate, and the share of columns and of rows each tree is grown on.
TREE_SHAPE = {"learning_rate": 0.05, "colsample_bytree": 0.5, "subsample": 0.7, "subsample_freq": 1}


def val_loss(model, X, y, w, trees=None):
    """Validate log loss; `trees` reads a boosted model at its first so many trees."""
    if len(np.unique(y)) < 2:
        return math.nan
    proba = model.predict_proba(X) if trees is None else model.predict_proba(X, num_iteration=trees)
    return float(log_loss(y, np.clip(proba[:, 1], 1e-6, 1 - 1e-6), sample_weight=w))


def at_an_end(params: dict, tried: dict) -> list[str]:
    """The tuned settings that sit at an end of the values tried, where the best may lie beyond.
    A setting tried at fewer than three values has no middle and is never named."""
    return [k for k, values in tried.items() if len(values) > 2 and params[k] in (min(values), max(values))]


def tuned_line(params: dict, tried: dict) -> str:
    """What a fit was tuned to, and a loud word when that is an end of the values tried."""
    ends = at_an_end(params, tried)
    return ("tuned to " + ", ".join(f"{k} {params[k]}" for k in tried)
            + (f"; AT AN END of the values tried: {', '.join(ends)}" if ends else ""))


def fit_lr(train, val, columns):
    Xv = design(val, columns, impute=True)
    yv, wv = val["y"].to_numpy(), (1.0 / val["pi"]).to_numpy()
    wt = training_weights(train, settings.band_weights)
    best = None
    for C in C_GRID:
        m = fit_b(train, columns, C, wt)
        loss = val_loss(m, Xv, yv, wv)
        if best is None or (not math.isnan(loss) and loss < best[1]):
            best = (m, loss, {"C": C})
    return (*best, {"C": C_GRID})


def fit_lgbm(train, val, columns):
    """One fit per leaf count and leaf minimum at the most trees, read on validate at every tree
    count: a boosted model's first k trees are the model fitted with k trees. The winner is refitted
    at its own size."""
    Xv = design(val, columns, impute=False)
    yv, wv = val["y"].to_numpy(), (1.0 / val["pi"]).to_numpy()
    wt = training_weights(train, settings.band_weights)
    base = {**TREE_SHAPE, **LEAF_BOUNDS, **DETERMINISTIC, "random_state": settings.random_seed,
            "verbose": -1}
    leaf_rows = sorted({max(1, min(rows, len(train) // 10)) for rows in TREE_LEAF_ROWS})
    best = None
    for leaves, rows in itertools.product(TREE_LEAVES, leaf_rows):
        shape = {**base, "num_leaves": leaves, "min_child_samples": rows}
        m = fit_c(train, columns, {**shape, "n_estimators": max(TREE_COUNTS)}, settings.random_seed, wt)
        for trees in TREE_COUNTS:
            loss = val_loss(m, Xv, yv, wv, trees)
            if best is None or (not math.isnan(loss) and loss < best[0]):
                best = (loss, {**shape, "n_estimators": trees})
    params = best[1]
    m = fit_c(train, columns, params, settings.random_seed, wt)
    tried = {"num_leaves": TREE_LEAVES, "n_estimators": TREE_COUNTS, "min_child_samples": tuple(leaf_rows)}
    return m, val_loss(m, Xv, yv, wv), params, tried


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args()
    run = load_run()
    splits = run.dir / "splits"
    out_dir = run.dir / "models"
    if out_dir.exists() and not a.overwrite:
        raise SystemExit(f"{out_dir} exists; pass --overwrite to replace it")
    out_dir.mkdir(exist_ok=True)
    split = read_manifest(splits / "splits")
    groups = split["feature_groups"]
    train, val = pd.read_parquet(splits / "train.parquet"), pd.read_parquet(splits / "validate.parquet")
    train_r, val_r = pd.read_parquet(splits / "train_random.parquet"), pd.read_parquet(splits / "validate_random.parquet")

    coverage = set(coverage_columns(groups["features_new"]))
    verdict_only = [c for c in groups["features_new"] if c not in coverage]
    specs = {
        "a": ("logistic regression, old one-column encoding", fit_lr, groups["features_old"], True, train, val),
        "b": ("logistic regression, new two-column encoding", fit_lr, groups["features_new"], True, train, val),
        "c": ("LightGBM, new two-column encoding", fit_lgbm, groups["features_new"], False, train, val),
        "b_random": ("(b) on the random split -- optimistic", fit_lr, groups["features_new"], True, train_r, val_r),
        "b_verdicts": ("(b) without the coverage features (SS8)", fit_lr, verdict_only, True, train, val),
    }
    manifest = {"stage": "07_train", "run_id": run.run_id, "written_at": dt.datetime.now(dt.UTC).isoformat(),
                "split_id": split.get("split_id"), "random_seed": settings.random_seed, "class_weight": None,
                "oversampling": None, "models": {}}
    wt = training_weights(train, settings.band_weights)
    per_band = {} if wt is None else {
        str(b): float(w) for b, w in pd.Series(wt).groupby(train["stratum"].to_numpy()).first().items()}
    manifest["band_weights"] = {"scheme": settings.band_weights, "per_band_train": per_band}
    w_val = (1.0 / val["pi"]).to_numpy()
    pi_p = float(np.sum(w_val * val["y"].to_numpy()) / np.sum(w_val)) if len(val) else math.nan
    manifest["intercept_shift_provisional"] = {
        "pi_p_reweighted_validate": pi_p,
        "logit": float(np.log(pi_p / (1 - pi_p))) if 0 < pi_p < 1 else None,
        "note": "pi_p must come from an adjudicated sample (R3); this is the validate fold's reweighted prevalence",
    }
    val_scores = {"count": val["n_malicious"].to_numpy(dtype="float64")}
    count_bands = metrics_table(val, val_scores["count"]).get("per_band")
    # the validate rows whose family has no row in train: what stage 09 reads the test fold on a second time
    unseen = ~val["family_in_train"].to_numpy(dtype=bool) if "family_in_train" in val.columns else None
    lines = [f"train -- run {run.run_id}: train n={len(train)}, validate n={len(val)}",
             f"{'':11s}band weights on the fit: {settings.band_weights}"
             + "".join(f"  {b} x{w:.2f}" for b, w in per_band.items()),
             f"{'':11s}count at T on validate, per band: {fmt_bands(count_bands)}"]
    if unseen is not None:
        count_unseen = metrics_table(val[unseen], val_scores["count"][unseen]).get("per_band")
        manifest["validate_count_family_not_in_train"] = count_unseen
        lines.append(f"{'':11s}family not in train: {fmt_bands(count_unseen)}")
    lines.append("")
    for key, (desc, fitter, columns, impute, tr, va) in specs.items():
        entry = {"description": desc, "n_features": len(columns), "n_train": int(len(tr)), "n_validate": int(len(va))}
        if tr["y"].nunique() < 2:
            entry["skipped"] = "training fold has one class"
        else:
            try:
                model, loss, params, tried = fitter(tr, va, columns)
                joblib.dump({"model": model, "columns": columns, "impute": impute, "key": key, "params": params},
                            out_dir / f"{key}.joblib")
                score = raw_score(model, design(va, columns, impute=impute))
                entry.update({"params": params, "validate_log_loss": loss,
                              "values_tried": tried, "tuned_at_an_end": at_an_end(params, tried),
                              "validate_raw_score": [float(score.min()), float(score.max())],
                              "validate_auc": metrics_table(va, score)})
                if va is val:
                    val_scores[key] = score
                    if unseen is not None:
                        entry["validate_auc_family_not_in_train"] = metrics_table(
                            va[unseen], score[unseen]).get("per_band")
            except Exception as exc:  # noqa: BLE001 -- a draft on tiny folds; the manifest says what failed
                entry["failed"] = f"{type(exc).__name__}: {exc}"
        manifest["models"][key] = entry
        auc = entry.get("validate_auc", {})
        lines.append(f"({key:8s}) {desc:48s} " + (
            f"val log loss {entry['validate_log_loss']:.3f}  AUC pooled {auc.get('pooled_reweighted', math.nan):.3f}"
            if "validate_log_loss" in entry else entry.get("skipped") or entry.get("failed", "")))
        if "validate_auc" in entry:
            lines.append(f"{'':11s}per band at T: {fmt_bands(auc.get('per_band'))}")
            if "validate_auc_family_not_in_train" in entry:
                lines.append(f"{'':11s}family not in train: "
                             + fmt_bands(entry["validate_auc_family_not_in_train"]))
            low, high = entry["validate_raw_score"]
            lines.append(f"{'':11s}raw score on validate {low:.1f} to {high:.1f}; "
                         + tuned_line(entry["params"], entry["values_tried"]))
    lines += ["", "by label gap -- days from the scoring moment to the label scan; AUC on validate"]
    if {"band_t", "horizon_days"} <= set(train.columns) & set(val.columns):
        manifest["validate_by_gap"] = {"bucket_starts_days": list(GAP_EDGES_DAYS),
                                       "per_band": by_gap(train, val, val_scores)}
        lines += fmt_by_gap(manifest["validate_by_gap"]["per_band"])
    else:
        manifest["validate_by_gap"] = None
        lines.append("  no table: the folds carry no band at T or no label gap")
    lines += ["", f"provisional intercept shift logit(pi_p) = {manifest['intercept_shift_provisional']['logit']}"]
    (out_dir / "models.manifest.json").write_text(json.dumps(manifest, indent=2, default=str))
    print("\n".join(lines))
    log.info("models written", extra={"dir": str(out_dir), "models": list(manifest["models"])})


if __name__ == "__main__":
    main()
