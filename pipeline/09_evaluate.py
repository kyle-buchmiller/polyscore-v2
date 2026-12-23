#!/usr/bin/env python3
"""Stage 09 — open the test set, once

Load the frozen models AND the fitted calibrators/combiner from stage 08, score the test
split, print the primary metric beside all four baselines, and draw the reliability
diagram with bootstrap bands. FITS NOTHING.

THE LOOK-ONCE RULE. This is the only stage permitted to read splits/test.parquet. Every
access is appended to reports/test_access.log; when the count exceeds two it is printed
next to the metric, because after twenty looks the number carries the optimism of a
best-of-twenty draw.

The headline is ROC-AUC on the SS1 slice, reweighted by 1/pi; pooled AUC is printed and
quoted nowhere. THE TEST FOLD IS READ TWICE (SS5): on every row, and on the rows whose family
is not among the rows the model was fitted on, each scorer and baseline on both; (b_random) is
read on the random split's own test file and gets no second reading. Also: temporal vs random
split (model b vs b_random), the shuffled-label control (must be ~0.5), per-stratum and
per-provenance slices, Brier against the base-rate Brier, and the width of the reliability
bands -- which is the finding that sizes the adjudication budget.

THE REFITS (stage 07d, decisions/0025) are read beside the tuned models they repeat. A refit's
second reading is on the rows whose family is not among the refit rows, and the baselines are
read on those rows too. Each refit's AUC less its tuned model's is printed per band at T with
an interval over resampled rows. The reliability diagram is drawn for (c_refit) when it has a
calibrator, else for (c), and that model's AUC less the count's is printed the same way, on
both readings. Every model on the temporal fold is also read by calendar month, per band at
T: how a fit ages over the fold.

BEFORE THE FOLD IS OPENED the stage checks, on schemas and manifests alone, that the split
carries each family marker it will read, that 07, 07d and 08 were fitted on this split
(`split_id`), that the refit ends where 05 says it does, and that 08 has seen every model: a
model from an earlier split may have trained on rows that are test rows now. Every model,
calibrator and the combiner are loaded before it too, so the one opening cannot stop on a
missing file. --check runs all of that, prints what would be read, and stops there.

--compare-runs r1 r2 ...: score each run's model (b) on THIS run's test fold and report
the spread -- AUC, per-artifact score MAD, pairwise Spearman. The spec's shared set is
the forced validation tranche; until it exists this fold stands in, and the report says so.

--gold r1 ...: the gold slices of the named runs whose files are test rows of this run. The
score each model gives those files at this opening is written to
reports/test_scores_<slice>.parquet, with no label, and stage 07c reads the slice from it: a
slice inside the test fold is read with the fold, in the one opening. Before the opening the
stage counts the slice's files among the test rows, on the two `sha256` columns alone.

--keep-scores: every test row leaves the opening with its score (decisions/0027). The raw
score of each model read on the temporal fold, the probability of each that has a calibrator,
and the fold's own columns a metric is read against (KEPT) are written to
reports/test_scores.parquet. The file holds the fold's labels: runs.kept_test_scores is the
one way to read it, and logs each read.

--gold r1 ... --from-kept: THE FOLD IS NOT OPENED (decisions/0032). For a slice named after
the opening, the same reports/test_scores_<slice>.parquet is cut from the scores an opening
kept: the slice's files among the kept rows, their family markers and the raw score of every
model the kept scores name. No row of splits/test.parquet is read and nothing is appended to
test_access.log; the one read of the kept scores is logged beside them. The stage stops before
that read when the kept scores are of another split, when a slice has no draw, and when a
score file of the slice is already there.

A LATER OPENING MUST GIVE THE NUMBERS OF THE EARLIER ONE. The models are frozen and the stage
fits nothing, so when a report of an earlier opening is there, the stage keeps it as
evaluation.opening<k>.json (+ .txt), compares every value the two reports share, and prints
whether they agree.

Reads : data/runs/<run_id>/models/* + splits/test[_random].parquet; with --gold, the `sha256`
        column of data/gold/<slice>/draw.parquet; with --from-kept, that column, the manifest
        of the split and reports/test_scores.parquet (through runs.kept_test_scores), and
        nothing else
Writes: data/runs/<run_id>/reports/evaluation.txt (+ .json), reliability.png, test_access.log;
        with --gold, test_scores_<slice>.parquet; with --keep-scores, test_scores.parquet; at a
        later opening, evaluation.opening<k>.json (+ .txt); with --from-kept,
        test_scores_<slice>.parquet and a line in test_scores_access.log, and nothing else

Contract: specs/04-pipeline.md (09 · evaluate), specs/05-evaluation.md.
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
import pyarrow.parquet as pq

from polyscore_v2.calibration import Combiner
from polyscore_v2.config import settings
from polyscore_v2.gold import rows_of_slice, slice_from_kept
from polyscore_v2.io import write_snapshot
from polyscore_v2.logging_setup import configure
from polyscore_v2.metrics import (
    auc,
    by_month,
    differences,
    fmt,
    fmt_bands,
    fmt_by_month,
    fmt_gaps,
    metrics_table,
    paired_gap_by_band,
    prob_metrics,
    reliability,
)
from polyscore_v2.modelling import design, raw_score
from polyscore_v2.runs import KEPT_SCORES, Run, fresh, kept_test_scores, load_run, read_manifest, same_split

log = configure()

#: What each family marker of the test fold is called in the report: the rows it is false on.
NOT_IN = {"family_in_train": "family not in train", "family_in_refit": "family not in the refit"}
#: The model the reliability diagram is drawn for: the first of these with a calibrator.
HEADLINE = ("c_refit", "c", "b_refit", "b")
#: The fold's own columns that leave with the kept scores: what a metric is read against.
#: see specs/04-pipeline.md § Stage contracts
KEPT = ("sha256", "scoring_moment", "band_t", "stratum", "provenance", "pi", "label", "grade", "y",
        "group", "n_responded", "n_malicious", "incumbent_polyscore")
#: What two openings of one fold may differ in: the count, and what each was asked to write.
NOT_COMPARED = ("test_accesses", "kept_scores", "gold_slices", "stability", "reproduces")


def log_access(run_dir, what: str) -> int:
    p = run_dir / "reports" / "test_access.log"
    p.parent.mkdir(exist_ok=True)
    with p.open("a") as f:
        f.write(f"{dt.datetime.now(dt.UTC).isoformat()} {what}\n")
    return sum(1 for _ in p.open())


def cut_from_kept(run: Run, slice_ids: list[str]) -> None:
    """--from-kept: the scores of each named gold slice's test rows, cut from the scores an opening
    kept. The fold stays shut: no row of splits/test.parquet is read and no opening is logged.
    see specs/04-pipeline.md § Stage contracts"""
    unread = " The test set was not opened, and the kept scores were not read."
    kept_path = run.dir / "reports" / KEPT_SCORES
    if not kept_path.exists():
        raise SystemExit(f"{kept_path} is not there: stage 09 writes it at an opening with "
                         f"--keep-scores.{unread}")
    split = read_manifest(run.dir / "splits" / "splits").get("split_id")
    kept_split = read_manifest(kept_path).get("split_id")
    if split is None or kept_split != split:   # scores of another split are scores of other test rows
        raise SystemExit(f"{kept_path.name} was written from split {kept_split}, and splits/ holds split "
                         f"{split}.{unread}")
    slices = {}
    for slice_id in slice_ids:
        draw_path = settings.path("gold", slice_id) / "draw.parquet"
        if not draw_path.exists():
            raise SystemExit(f"no gold draw at {draw_path}.{unread}")
        path = run.dir / "reports" / f"test_scores_{slice_id}.parquet"
        if path.exists() or path.with_suffix(".manifest.json").exists():
            raise SystemExit(f"{path} exists: a slice's scores are written once, and stage 07c may have "
                             f"read them.{unread}")
        slices[slice_id] = (set(pd.read_parquet(draw_path, columns=["sha256"])["sha256"]),
                            read_manifest(draw_path).get("content_sha256"), path)

    # One read serves every slice named, and its line in the log beside the kept scores names each.
    reader = " ".join(["09_evaluate", *(f"--gold {s}" for s in slices), "--from-kept"])
    kept, kept_manifest = kept_test_scores(run.dir, reader)
    cuts = {}
    for slice_id, (files, _, _) in slices.items():
        try:
            cuts[slice_id] = slice_from_kept(kept, kept_manifest, files)
        except ValueError as e:
            raise SystemExit(f"{kept_path.name} {e}. The test set was not opened.") from e
    opening = kept_manifest.get("test_access")
    print(f"evaluate --from-kept -- run {run.run_id}: the test set is not opened. The scores are the ones "
          f"opening {opening} kept for the fold's {len(kept)} rows.")
    for slice_id, (files, _, _) in slices.items():
        print(f"  gold slice of {slice_id}: {len(cuts[slice_id])} of its {len(files)} files are test rows")
    absent = sorted(s for s, cut in cuts.items() if not len(cut))
    if absent:
        raise SystemExit(f"no file of the gold slice of {absent} is a test row of this run: nothing was "
                         "written. The test set was not opened.")
    for slice_id, (_, draw_hash, path) in slices.items():
        write_snapshot(cuts[slice_id], path, stage="09_evaluate", run_id=run.run_id, split_id=split,
                       slice=slice_id, draw_content_sha256=draw_hash, models=list(kept_manifest["models"]),
                       test_access=opening, from_kept=True)
        print(f"  gold slice of {slice_id}: the scores of its {len(cuts[slice_id])} test rows -> "
              f"reports/{path.name}, for stage 07c")
        log.info("slice scores written from the kept scores",
                 extra={"path": str(path), "rows": len(cuts[slice_id]), "reader": reader})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compare-runs", nargs="*", default=[], help="other run_ids whose model b is scored on this test fold")
    ap.add_argument("--check", action="store_true",
                    help="run every check that needs no test row, print what would be read, and stop: "
                         "the test set is not opened")
    ap.add_argument("--gold", nargs="*", default=[], metavar="RUN",
                    help="gold slices whose files are test rows of this run: the score each model gives "
                         "them at this opening is written for stage 07c")
    ap.add_argument("--keep-scores", action="store_true",
                    help="write every test row's score from this opening, beside the fold's labels, to "
                         f"reports/{KEPT_SCORES}: later metrics are read from it and not from the fold")
    ap.add_argument("--from-kept", action="store_true",
                    help="with --gold: write each named slice's scores for stage 07c from the scores an "
                         f"opening kept (reports/{KEPT_SCORES}), and stop: the test set is not opened")
    a = ap.parse_args()
    if a.from_kept and (not a.gold or a.keep_scores or a.check or a.compare_runs):
        ap.error("--from-kept cuts the slices --gold names from the kept scores and opens nothing: it "
                 "needs --gold, and is not used with --keep-scores, --check or --compare-runs")
    run = load_run()
    if a.from_kept:   # the fold stays shut on this path: nothing below this line runs
        cut_from_kept(run, a.gold)
        return
    closed = " The test set was not opened."
    test_path = run.dir / "splits" / "test.parquet"
    models_dir = run.dir / "models"
    bundles = {b["key"]: b for b in (joblib.load(p) for p in sorted(models_dir.glob("*.joblib"))
                                     if not p.name.startswith("calibrator_"))}
    spent = sorted(key for key, b in bundles.items() if "fitted_on" in b)
    if spent:   # stage 10's model holds the fold's rows (decisions/0028): the fold cannot test it
        raise SystemExit(f"the models {spent} were fitted on the test fold and cannot be read on it.{closed}")
    refits = [key for key, b in bundles.items() if "refit_of" in b]
    seen_by = {key: b.get("family_seen", "family_in_train") for key, b in bundles.items()}
    strange = sorted(set(seen_by.values()) - set(NOT_IN))
    if strange:
        raise SystemExit(f"a model names the family marker {strange}, which this stage cannot read.{closed}")
    markers = [m for m in NOT_IN if m == "family_in_train" or m in seen_by.values()]
    names = pq.read_schema(test_path).names   # checked on the schema: no row is read
    for marker in markers:
        if marker not in names:
            raise SystemExit(f"{test_path} has no {marker} column: re-run 05.{closed}")
    lacking = [c for c in KEPT if c not in names] if a.keep_scores else []
    if lacking:
        raise SystemExit(f"{test_path} has no {lacking} column to keep beside the scores.{closed}")
    split = same_split(run.dir, "models", *(["refit"] if refits else []), "calibration", tail=closed)
    if split is None:
        raise SystemExit(f"{test_path.parent} carries no split_id: re-run 05.{closed}")
    dealt = read_manifest(test_path.parent / "splits")
    if refits:
        fitted_until = read_manifest(models_dir / "refit").get("refit_until")
        if fitted_until != dealt.get("refit", {}).get("until"):
            raise SystemExit(f"the refit was fitted up to {fitted_until}, and 05 ends the refit rows at "
                             f"{dealt.get('refit', {}).get('until')}: re-run 07d and 08.{closed}")
    cal_manifest = json.loads((models_dir / "calibration.manifest.json").read_text())
    unknown = sorted(set(bundles) - set(cal_manifest.get("calibrators", {})))
    if unknown:   # a model written after 08 ran would be read without a calibrator
        raise SystemExit(f"08 has not seen the models {unknown}: re-run 08.{closed}")
    calibrators = {key: joblib.load(models_dir / f"calibrator_{key}.joblib") for key in bundles
                   if (models_dir / f"calibrator_{key}.joblib").exists()}
    headline = next((key for key in HEADLINE if key in calibrators), None)
    comb_json = json.loads((models_dir / "combiner.json").read_text())
    combiner = Combiner(weights=comb_json["weights"], provisional=comb_json["provisional"])
    slices = {}
    for slice_id in a.gold:
        draw_path = settings.path("gold", slice_id) / "draw.parquet"
        if not draw_path.exists():
            raise SystemExit(f"no gold draw at {draw_path}.{closed}")
        slices[slice_id] = (set(pd.read_parquet(draw_path, columns=["sha256"])["sha256"]),
                            read_manifest(draw_path).get("content_sha256"))
    in_fold = {}
    if slices:   # membership alone, on the `sha256` column, as 07b and 07c read it
        test_files = set(pd.read_parquet(test_path, columns=["sha256"])["sha256"])
        in_fold = {s: len(files & test_files) for s, (files, _) in slices.items()}
        absent = sorted(s for s, n in in_fold.items() if not n)
        if absent:
            raise SystemExit(f"no file of the gold slice of {absent} is a test row of this run.{closed}")
    if a.check:
        log_path = run.dir / "reports" / "test_access.log"
        print("\n".join([
            f"evaluate --check -- run {run.run_id}: every check passed.{closed}",
            f"  split {split}; test rows {pq.read_metadata(test_path).num_rows}; openings so far "
            f"{sum(1 for _ in log_path.open()) if log_path.exists() else 0}",
            "  models: " + ", ".join(f"({key})" + ("" if key in calibrators else " no calibrator")
                                     for key in bundles),
            "  second reading on: " + "; ".join(NOT_IN[m] for m in markers),
            f"  reliability diagram for: ({headline})" if headline else "  no reliability diagram",
            *[f"  gold slice of {s}: {in_fold[s]} of its {len(files)} files are test rows; their scores "
              "would be written for 07c" for s, (files, _) in slices.items()],
            *([f"  every test row's score would be kept: reports/{KEPT_SCORES}"] if a.keep_scores else []),
            "  test rows per band at T, as 05 counted them: " + json.dumps(dealt.get("test_by_band"))]))
        return

    n_access = log_access(run.dir, " ".join(["09_evaluate", *(f"--gold {s}" for s in slices),
                                             *(["--keep-scores"] if a.keep_scores else [])]))
    test = pd.read_parquet(test_path)
    test_r = pd.read_parquet(run.dir / "splits" / "test_random.parquet")
    rng = np.random.default_rng(settings.random_seed)
    unseen = {m: ~test[m].to_numpy(dtype=bool) for m in markers}

    def not_in(marker: str) -> str:
        return "family_not_" + marker.removeprefix("family_")

    out = {"run_id": run.run_id, "split_id": split, "test_n": int(len(test)), "test_accesses": n_access,
           "calibration": cal_manifest.get("calibration"), "headline": headline, "baselines": {},
           "models": {},
           **{not_in(m): {"test_n": int(unseen[m].sum()), "baselines": {}, "models": {}} for m in markers}}
    L = [f"evaluate -- run {run.run_id}: test n={len(test)}, of which "
         + ", ".join(f"{NOT_IN[m]} n={int(unseen[m].sum())}" for m in markers)
         + f", calibration={out['calibration']}"
         + (f"   ** test set opened {n_access} times **" if n_access > 2 else ""),
         "", "BASELINES on test                    pooled  x1/pi    SS1   x1/pi"]

    def row(name, m):
        return f"{name:34s} {fmt(m['pooled_raw'])} {fmt(m['pooled_reweighted'])}   {fmt(m['s1_raw'])} {fmt(m['s1_reweighted'])}  (n={m['s1_n']})"

    def second(kind: str, key: str, score: np.ndarray, marker: str = "family_in_train") -> str:
        """The second reading of SS5: the scorer on the test rows whose family the fit did not hold."""
        if not unseen[marker].any():
            return f"      {NOT_IN[marker]}: no rows"
        m = out[not_in(marker)][kind][key] = metrics_table(test[unseen[marker]], score[unseen[marker]])
        return f"      {NOT_IN[marker]}, per band: " + fmt_bands(m.get("per_band"))

    count = test["n_malicious"].to_numpy(dtype="float64")
    out["baselines"]["3_engine_count"] = metrics_table(test, count)
    L.append(row("3 malicious-engine count at T", out["baselines"]["3_engine_count"]))
    L.append("      per band at T (SS6): " + fmt_bands(out["baselines"]["3_engine_count"].get("per_band")))
    L += [second("baselines", "3_engine_count", count, m) for m in markers]
    if "incumbent_polyscore" in test.columns and test["incumbent_polyscore"].notna().any():
        incumbent = test["incumbent_polyscore"].fillna(0).to_numpy(dtype="float64")
        out["baselines"]["4_incumbent"] = metrics_table(test, incumbent)
        L.append(row("4 incumbent PolyScore at T", out["baselines"]["4_incumbent"]))
        L.append("      per band at T (SS6): " + fmt_bands(out["baselines"]["4_incumbent"].get("per_band")))
        L += [second("baselines", "4_incumbent", incumbent, m) for m in markers]
    L += ["", "MODELS on test (raw score ranks; calibrated probability for Brier)"]

    scores, probs = {}, {}
    for key, b in bundles.items():
        fold = test_r if key == "b_random" else test
        s = raw_score(b["model"], design(fold, b["columns"], impute=b["impute"]))
        scores[key] = (fold, s)
        m = metrics_table(fold, s)
        entry = {"auc": m}
        if key in calibrators:
            prob, _ = combiner.apply(calibrators[key].predict_proba(s))
            probs[key] = prob
            entry["prob"] = prob_metrics(fold, prob)
            if key == headline:
                entry["reliability"] = reliability(fold["y"].to_numpy(dtype="float64"), prob, (1.0 / fold["pi"]).to_numpy(),
                                                   run.dir / "reports" / "reliability.png", seed=settings.random_seed)
        out["models"][key] = entry
        L.append(row(f"({key})", m)
                 + (f"   Brier {entry['prob']['brier']:.3f} vs base-rate {entry['prob']['brier_base_rate']:.3f}" if "prob" in entry else ""))
        if m["per_stratum"]:
            L.append("      per stratum: " + ", ".join(f"{k}={fmt(v).strip()}" for k, v in m["per_stratum"].items())
                     + "   per provenance: " + ", ".join(f"{k}={fmt(v).strip()}" for k, v in m["per_provenance"].items()))
        if m.get("per_band"):
            L.append("      per band at T (SS6): " + fmt_bands(m["per_band"]))
        if fold is test:
            L.append(second("models", key, s, seen_by[key]))

    gold_lines = []
    for slice_id, (files, draw_hash) in slices.items():   # a slice in the fold is read with it, by 07c
        model_scores = {key: s for key, (fold, s) in scores.items() if fold is test}
        kept = rows_of_slice(test, model_scores, files, keep=markers)
        path = fresh(run.dir / "reports" / f"test_scores_{slice_id}.parquet", overwrite=True)
        write_snapshot(kept, path, stage="09_evaluate", run_id=run.run_id, split_id=split, slice=slice_id,
                       draw_content_sha256=draw_hash, models=list(model_scores), test_access=n_access)
        out.setdefault("gold_slices", {})[slice_id] = {"files": len(files), "test_rows": int(len(kept))}
        gold_lines.append(f"gold slice of {slice_id}: the scores of its {len(kept)} test rows of "
                          f"{len(files)} files -> reports/{path.name}, for stage 07c")

    if a.keep_scores:   # every row leaves with its score, so a later metric needs no opening
        on_fold = [key for key, (fold, _) in scores.items() if fold is test]
        kept = test[[*KEPT, *markers]].reset_index(drop=True)
        for key in on_fold:
            kept[key] = scores[key][1]
            if key in probs:
                kept[f"p_{key}"] = probs[key]
        path = fresh(run.dir / "reports" / KEPT_SCORES, overwrite=True)
        write_snapshot(kept, path, stage="09_evaluate", run_id=run.run_id, split_id=split, models=on_fold,
                       calibrated=[key for key in on_fold if key in probs],
                       calibration=cal_manifest.get("calibration"), test_access=n_access)
        out["kept_scores"] = {"rows": int(len(kept)), "models": on_fold}
        gold_lines.append(f"every test row's score: {len(kept)} rows, {len(on_fold)} models -> "
                          f"reports/{path.name}, read through runs.kept_test_scores")

    L.append("")
    if "band_t" in test.columns:
        out["refit_minus_tuned"] = {}
        for key in refits:
            of = bundles[key]["refit_of"]
            if of in scores:
                gaps = out["refit_minus_tuned"][key] = paired_gap_by_band(
                    test, scores[key][1], scores[of][1], seed=settings.random_seed)
                L.append(f"({key}) minus ({of}), per band at T, 95% over resampled rows: {fmt_gaps(gaps)}")
        if headline in scores:   # the model the fold is opened for, against baseline 3, on both readings
            s, rows = scores[headline][1], unseen[seen_by[headline]]
            lead = out["headline_minus_count"] = {
                "every_row": paired_gap_by_band(test, s, count, seed=settings.random_seed),
                not_in(seen_by[headline]): paired_gap_by_band(test[rows], s[rows], count[rows],
                                                              seed=settings.random_seed)}
            L += [f"({headline}) minus the count at T, per band, 95% over resampled rows: "
                  + fmt_gaps(lead["every_row"]),
                  f"      {NOT_IN[seen_by[headline]]}: " + fmt_gaps(lead[not_in(seen_by[headline])])]
        on_test = {"count": count, **{key: s for key, (fold, s) in scores.items() if fold is test}}
        out["by_month"] = by_month(test, on_test)
        L += ["", "by calendar month of the scoring moment, per band at T; AUC on test",
              *fmt_by_month(out["by_month"]), ""]
    if "b" in scores and "b_random" in scores:
        g = out["models"]["b"]["auc"]["pooled_reweighted"]; r = out["models"]["b_random"]["auc"]["pooled_reweighted"]
        out["random_split_gap"] = {"temporal": g, "random_optimistic": r, "gap": (r - g) if not (math.isnan(g) or math.isnan(r)) else None}
        L.append(f"temporal vs random split, model b: {fmt(g)} vs {fmt(r)}  -> gap {fmt(out['random_split_gap']['gap'])}  (what scoring later files costs)")
    if "b" in scores:
        fold, s = scores["b"]
        y_shuf = rng.permutation(fold["y"].to_numpy())
        out["shuffled_label_control"] = auc(y_shuf, s)
        L.append(f"shuffled-label control, model b: {fmt(out['shuffled_label_control'])}  (must be ~0.5; above ~0.55 is leakage)")
    if headline and "reliability" in out["models"][headline]:
        rel = out["models"][headline]["reliability"]
        L.append(f"reliability of ({headline}), band width (mean, 90% bootstrap, {rel['bins']} bins): "
                 f"{fmt(rel['band_width_mean'])}  -> reports/reliability.png")

    if a.compare_runs:
        L += ["", f"STABILITY across runs, model b scored on THIS run's test fold (stand-in for the forced validation set):"]
        per = {}
        for rid in [run.run_id] + list(a.compare_runs):
            p = settings.path("runs", rid, "models", "b.joblib")
            if not p.exists():
                L.append(f"  {rid}: no model b"); continue
            b = joblib.load(p)
            per[rid] = raw_score(b["model"], design(test, b["columns"], impute=b["impute"]))
        aucs = {rid: auc(test["y"].to_numpy(), s) for rid, s in per.items()}
        pairs = list(itertools.combinations(per, 2))
        mad = [float(np.mean(np.abs(per[x] - per[y]))) for x, y in pairs]
        rho = [float(pd.Series(per[x]).corr(pd.Series(per[y]), method="spearman")) for x, y in pairs]
        out["stability"] = {"auc": aucs, "auc_spread": (max(aucs.values()) - min(aucs.values())) if aucs else None,
                            "score_mad_pairwise_mean": float(np.mean(mad)) if mad else None,
                            "spearman_pairwise_mean": float(np.mean(rho)) if rho else None}
        L.append("  AUC per run: " + ", ".join(f"{k}={fmt(v).strip()}" for k, v in aucs.items()))
        L.append(f"  AUC spread {fmt(out['stability']['auc_spread'])}   score MAD {fmt(out['stability']['score_mad_pairwise_mean'])}   Spearman {fmt(out['stability']['spearman_pairwise_mean'])}")

    L += gold_lines
    report = run.dir / "reports" / "evaluation.json"
    if report.exists():   # the models are frozen, so a later opening gives the earlier one's numbers
        earlier = json.loads(report.read_text())
        k = earlier.get("test_accesses")
        if earlier.get("split_id") != split:
            L.append(f"the report of opening {k} is of split {earlier.get('split_id')}: not compared")
        else:
            for kind in (".json", ".txt"):
                was = report.with_name(f"evaluation.opening{k}{kind}")
                if not was.exists():
                    was.write_text(report.with_suffix(kind).read_text())
            found = differences({key: v for key, v in earlier.items() if key not in NOT_COMPARED},
                                {key: v for key, v in json.loads(json.dumps(out, default=str)).items()
                                 if key not in NOT_COMPARED})
            same = not (found["differ"] or found["in_one_only"])
            out["reproduces"] = {"opening": k, "same": same, **found}
            L.append(f"opening {n_access} gives every number opening {k} gave" if same else
                     f"** opening {n_access} DOES NOT REPRODUCE opening {k}: {len(found['differ'])} values "
                     f"differ ({', '.join(found['differ'][:8])}); in one report only: "
                     f"{', '.join(found['in_one_only'][:8]) or 'none'} **")
    text = "\n".join(L) + "\n"
    (run.dir / "reports" / "evaluation.txt").write_text(text)
    report.write_text(json.dumps(out, indent=2, default=str))
    print(text)
    log.info("evaluation written", extra={"dir": str(run.dir / "reports"), "test_accesses": n_access})


if __name__ == "__main__":
    main()
