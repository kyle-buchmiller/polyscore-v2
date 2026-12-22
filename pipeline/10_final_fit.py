#!/usr/bin/env python3
"""Stage 10 — the final fit: the model that ships, fitted on every fold

Stage 09 reads the test fold on the refit, the model as it would have stood on the fold's first
day. A model released after that reading is later than the refit, so this stage fits (c) once
more, at the parameters 07 tuned, on every trainable row of the three folds (decisions/0028).
Nothing is tuned, and nothing is chosen from what an opening of the fold printed.

THE TEST FOLD IS TRAINING MATERIAL HERE, AND NOWHERE ELSE. The stage runs only once stage 09 has
kept the score of every test row (decisions/0027), and stops before it reads a row otherwise.
Its model has no held-out row left: what is quoted for it is the refit's reading of the fold.
It is written under final/, apart from models/, and stage 09 refuses to read it.

Two readings stand in for a held-out check, both per band at T:

  OUT OF FOLD       one family-grouped, label-stratified K-fold over every row at the same
                    parameters, read on the rows of each fold of the date split.
  BESIDE THE REFIT  on the test rows, that out-of-fold score beside the score (c_refit) gave
                    the same rows at the opening, from the kept scores.

The calibrator is a stand-in: Platt scaling on the out-of-fold scores of the latest fold's rows,
marked provisional.

Reads : data/runs/<run_id>/splits/{train,validate,test}.parquet, models/c.joblib +
        models.manifest.json, reports/test_scores.parquet (through runs.kept_test_scores)
Writes: data/runs/<run_id>/final/{c_final.joblib, calibrator_c_final.joblib, final_oof.parquet,
        final.manifest.json}, reports/final.txt

Contract: specs/04-pipeline.md (10 · final fit), decisions/0028.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json

import joblib
import numpy as np
import pandas as pd

from polyscore_v2.calibration import fit_calibrator
from polyscore_v2.config import ESTIMAND_VERSION, settings
from polyscore_v2.logging_setup import configure
from polyscore_v2.metrics import fmt_bands, fmt_gaps, metrics_table, paired_gap_by_band, prob_metrics
from polyscore_v2.modelling import fit_c, oof_scores, training_weights
from polyscore_v2.runs import KEPT_SCORES, kept_test_scores, load_run, read_manifest, same_split
from polyscore_v2.splits import FOLDS

log = configure()

#: The key the released model is saved under, and the tuned model whose recipe it repeats.
FINAL, OF = "c_final", "c"
#: The fold whose rows the stand-in calibrator is fitted on: the latest of the date split.
LATEST = FOLDS[-1]
#: The frozen model the out-of-fold reading is set beside on the test rows.
BESIDE = "c_refit"
#: What a fold file gives besides the model's columns.
BOOKKEEPING = ("sha256", "y", "pi", "group", "band_t", "stratum", "provenance")


def bands(df: pd.DataFrame, score: np.ndarray) -> dict | None:
    return metrics_table(df, score).get("per_band") if len(df) else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--folds", type=int, default=5, help="folds of the out-of-fold reading")
    a = ap.parse_args()
    run = load_run()
    splits, models_dir, final_dir = run.dir / "splits", run.dir / "models", run.dir / "final"
    unread = " No fold was read."
    # The parameters are 07's, tuned on this split and fixed before the fold was first opened.
    split_id = same_split(run.dir, "models", tail=unread)
    manifest_path = final_dir / "final.manifest.json"
    if manifest_path.exists() and not a.overwrite:
        raise SystemExit(f"{manifest_path} exists; pass --overwrite to replace the final fit.{unread}")
    kept_path = run.dir / "reports" / KEPT_SCORES
    if not kept_path.exists():   # the fold becomes training rows only after its reading is kept
        raise SystemExit(f"{kept_path} is not there: the test fold's reading is not kept. Run 09 with "
                         f"--keep-scores first.{unread}")
    kept_manifest = read_manifest(kept_path)
    if kept_manifest.get("split_id") != split_id or BESIDE not in kept_manifest.get("models", []):
        raise SystemExit(f"{kept_path} is of split {kept_manifest.get('split_id')} with models "
                         f"{kept_manifest.get('models')}; this run is split {split_id} and the reading "
                         f"is ({BESIDE})'s: re-run 09 with --keep-scores.{unread}")
    if not (models_dir / f"{OF}.joblib").exists():
        raise SystemExit(f"07 wrote no model ({OF}): there is no recipe to repeat.{unread}")
    tuned = joblib.load(models_dir / f"{OF}.joblib")
    columns, params = tuned["columns"], tuned["params"]
    scheme = read_manifest(models_dir / "models").get("band_weights", {}).get("scheme", "none")
    dealt = read_manifest(splits / "splits")

    need = list(dict.fromkeys([*BOOKKEEPING, *columns]))
    parts = []
    for name in FOLDS:
        part = pd.read_parquet(splits / f"{name}.parquet", columns=need)
        if len(part) != dealt["folds"][name]["n"]:   # row-count assertion against what 05 dealt
            raise SystemExit(f"{len(part)} rows in the {name} fold file, {dealt['folds'][name]['n']} in "
                             "05's manifest")
        parts.append(part.assign(fold_of_split=name))
    rows = pd.concat(parts, ignore_index=True)
    del parts
    origin = rows["fold_of_split"].to_numpy()
    if rows["sha256"].duplicated().any():
        raise SystemExit("a file is in more than one fold")

    model = fit_c(rows, columns, params, settings.random_seed, training_weights(rows, scheme))
    log.info("final fit done", extra={"rows": len(rows)})
    oof, k_fold = oof_scores(rows, columns, {}, params, n_splits=a.folds, seed=settings.random_seed,
                             band_weights=scheme, models=(OF,))
    score = oof[OF]
    log.info("out-of-fold scores done", extra={"folds": a.folds})

    count = rows["n_malicious"].to_numpy(dtype="float64")
    by_fold = {name: {"n": int((origin == name).sum()), "positives": int(rows.loc[origin == name, "y"].sum()),
                      "count": bands(rows[origin == name], count[origin == name]),
                      "out_of_fold": bands(rows[origin == name], score[origin == name])}
               for name in FOLDS}

    latest = origin == LATEST
    held = rows[latest].reset_index(drop=True)
    kept, _ = kept_test_scores(run.dir, "10_final_fit")
    frozen = held["sha256"].map(kept.set_index("sha256")[BESIDE]).to_numpy(dtype="float64")
    if len(kept) != len(held) or np.isnan(frozen).any():
        raise SystemExit(f"the kept scores do not hold every {LATEST} row once")
    beside = {"model": BESIDE, "per_band": bands(held, frozen),
              "final_out_of_fold_minus_frozen": paired_gap_by_band(held, score[latest], frozen,
                                                                   seed=settings.random_seed)}

    cal = fit_calibrator(score[latest], held["y"].to_numpy(), sample_weight=(1.0 / held["pi"]).to_numpy(),
                         provisional=True)
    pm = prob_metrics(held, cal.predict_proba(score[latest]))

    manifest = {"stage": "10_final_fit", "run_id": run.run_id,
                "written_at": dt.datetime.now(dt.UTC).isoformat(), "estimand_version": ESTIMAND_VERSION,
                "split_id": split_id, "random_seed": settings.random_seed,
                "model": FINAL, "final_of": OF, "params": params, "band_weights": scheme,
                "n_features": len(columns), "n_train": int(len(rows)), "fitted_on": list(FOLDS),
                "held_out": "none: the released model is quoted by the refit's reading of the test fold",
                "test_fold_openings": sum(1 for _ in (run.dir / "reports" / "test_access.log").open()),
                "kept_scores_content_sha256": kept_manifest.get("content_sha256"),
                "out_of_fold": {"folds": a.folds, "seed": settings.random_seed, "by_fold_of_split": by_fold,
                                "raw_score": [float(np.nanmin(score)), float(np.nanmax(score))]},
                "beside_the_refit": beside,
                "calibrator": {"a": cal.a, "b": cal.b, "n_fit": cal.n_fit, "calibration": "provisional",
                               "calibration_set": f"the {LATEST} fold's rows, scored out of fold", **pm}}

    L = [f"final fit -- run {run.run_id}: ({FINAL}), {len(rows)} rows, every row of the "
         + ", ".join(f"{name} ({by_fold[name]['n']})" for name in FOLDS) + " folds",
         f"{'':11s}fitted at 07's parameters for ({OF}), band weights {scheme}; out of fold: "
         f"{a.folds} folds, family-grouped",
         f"{'':11s}NO HELD-OUT ROW IS LEFT FOR THIS MODEL: quote ({BESIDE})'s reading of the test fold", ""]
    for name in FOLDS:
        L += [f"THE {name.upper()} ROWS, per band at T",
              f"{'count at T':34s} {fmt_bands(by_fold[name]['count'])}",
              f"{'(' + FINAL + ') out of fold':34s} {fmt_bands(by_fold[name]['out_of_fold'])}"]
    L += [f"{'(' + BESIDE + ') at the opening':34s} {fmt_bands(beside['per_band'])}",
          f"{'':11s}({FINAL}) out of fold minus ({BESIDE}), 95% over resampled rows: "
          + fmt_gaps(beside["final_out_of_fold_minus_frozen"]),
          f"{'':11s}an out-of-fold reading flatters: it can show a broken fit, not size a sound one", "",
          f"calibrator, provisional: a={cal.a:+.3f} b={cal.b:+.3f} on the {cal.n_fit} {LATEST} rows scored "
          f"out of fold; Brier {pm['brier']:.3f} vs base-rate {pm['brier_base_rate']:.3f}"]

    final_dir.mkdir(exist_ok=True)
    joblib.dump({"model": model, "columns": columns, "impute": tuned["impute"], "key": FINAL,
                 "params": params, "final_of": OF, "fitted_on": list(FOLDS)}, final_dir / f"{FINAL}.joblib")
    joblib.dump(cal, final_dir / f"calibrator_{FINAL}.joblib")
    pd.DataFrame({"sha256": rows["sha256"], "fold_of_split": origin, "fold": k_fold, FINAL: score}
                 ).to_parquet(final_dir / "final_oof.parquet", index=False)
    (run.dir / "reports").mkdir(exist_ok=True)
    text = "\n".join(L) + "\n"
    (run.dir / "reports" / "final.txt").write_text(text)
    manifest_path.write_text(json.dumps(manifest, indent=2, default=str))
    print(text)
    log.info("final fit written", extra={"dir": str(final_dir), "model": FINAL})


if __name__ == "__main__":
    main()
