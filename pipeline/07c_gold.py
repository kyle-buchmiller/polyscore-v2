#!/usr/bin/env python3
"""Stage 07c — the gold reading

The cheap label and the scorers, read against the adjudicated verdicts of the gold slice
(specs/05-evaluation.md, "Reading the gold slice"). Three numbers, each raw on the slice and
reweighted by 1/pi with the draw's recorded pi_overall:

  1. the cheap label against gold -- within each group of the draw, the share of each verdict;
  2. the band's make-up -- the share of each verdict over both groups;
  3. the scorers against gold -- ROC-AUC of the count at T, the incumbent PolyScore, (b) and
     (c), adjudicated malicious against adjudicated benign, unwanted and undecidable left out.

(b) and (c) are refit as in 07b, on the cheap label, and every gold file is scored out of
fold. The folds keep a PROGRAM whole: files that share the program key the run was given, the
byte reader's header build id, or (among the gold files) the adjudicator's group.

Intervals are bootstrap, two ways: files resampled within their group, and whole programs
resampled. Four side readings are printed and decide nothing: files that cannot start
labelled by their content, unwanted counted with benign, unwanted counted with malicious,
and malicious against unwanted alone. Every run is logged; the slice is not a tuning set.

Reads : data/gold/<run_id>/{draw,verdicts}.parquet, data/runs/<run_id>/{features,labels}.parquet,
        splits/test.parquet (its rows are left out), models/models.manifest.json (07's
        parameters); --programs, a parquet of sha256 and program; --bytes, 00b's bytes.jsonl
Writes: data/runs/<run_id>/reports/gold.txt (+ .json), gold_scores.parquet (one row per gold
        file: its group, verdict, program, weight and scores), gold_access.log

Contract: specs/04-pipeline.md (07c · gold), specs/05-evaluation.md (Reading the gold slice).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path

import numpy as np
import pandas as pd

from polyscore_v2.config import settings
from polyscore_v2.gold import (
    GROUPS,
    READINGS,
    VERDICTS,
    classes,
    exact_ends,
    interval,
    measure,
    resamples,
    shares,
)
from polyscore_v2.io import read_snapshot
from polyscore_v2.labels import Label, is_positive
from polyscore_v2.logging_setup import configure
from polyscore_v2.metrics import auc, fmt
from polyscore_v2.modelling import REFIT, oof_scores
from polyscore_v2.runs import load_run, read_manifest
from polyscore_v2.splits import joined

log = configure()
MAL, BEN = str(Label.MALICIOUS), str(Label.BENIGN)
SCORERS = ("count", "incumbent", *REFIT)
BY = ("file", "program")


def log_access(run_dir: Path, what: str) -> int:
    p = run_dir / "reports" / "gold_access.log"
    p.parent.mkdir(exist_ok=True)
    with p.open("a") as f:
        f.write(f"{dt.datetime.now(dt.UTC).isoformat()} {what}\n")
    return sum(1 for _ in p.open())


def header_ids(path: Path) -> dict[str, str]:
    """sha256 -> the byte reader's header build id, for the files 00b read as PE."""
    out = {}
    with path.open() as f:
        for line in f:
            record = json.loads(line)
            build = (record.get("facts") or {}).get("build")
            if build:
                out[record["sha256"]] = build
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=settings.stability_runs)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--resamples", type=int, default=2000)
    ap.add_argument("--programs", type=Path,
                    help="a parquet of sha256 and program: files of one program share a value")
    ap.add_argument("--bytes", type=Path,
                    help="00b's bytes.jsonl; default data/forced/<run_id>/bytes.jsonl when it exists")
    a = ap.parse_args()
    run = load_run()
    gold_dir = settings.path("gold", run.run_id)
    drawn, dm = read_snapshot(gold_dir / "draw.parquet")
    verdicts, vm = read_snapshot(gold_dir / "verdicts.parquet")
    if vm.get("draw_content_sha256") != dm.get("content_sha256"):
        raise SystemExit("the verdicts were imported against another draw")
    features, fm = read_snapshot(run.dir / "features.parquet")
    labels, _ = read_snapshot(run.dir / "labels.parquet")
    columns = fm["groups"]["features_new"]
    trained = read_manifest(run.dir / "models" / "models")
    fitted, scheme = trained["models"], trained.get("band_weights", {}).get("scheme", "none")
    params_b, params_c = fitted["b"]["params"], fitted["c"]["params"]
    n_access = log_access(run.dir, f"07c_gold verdicts {str(vm.get('content_sha256'))[:12]}")

    renamed = verdicts.rename(columns={"label": "gold", "label_by_content": "gold_by_content",
                                       "group": "adjudicator_group"})
    gold = drawn.rename(columns={"label": "cheap_label"}).merge(renamed, on="sha256", validate="one_to_one")
    if len(gold) != len(drawn):
        raise SystemExit(f"{len(gold)} of the {len(drawn)} drawn files have a verdict")
    gold["w"] = 1.0 / gold["pi_overall"]

    # A program: the union of every key that says two files are the same thing.
    every = features[["sha256"]].copy()
    keys, named = [], []
    if a.programs:
        table = pd.read_parquet(a.programs)
        every = every.merge(table[["sha256", "program"]], on="sha256", how="left", validate="one_to_one")
        keys.append(every["program"])
        named.append(f"the program table {a.programs.name}")
    bytes_path = a.bytes or settings.path("forced", run.run_id, "bytes.jsonl")
    if bytes_path.exists():
        keys.append(every["sha256"].map(header_ids(bytes_path)))
        named.append("the header build id")
    keys.append(every["sha256"].map(gold.set_index("sha256")["cluster"]))
    named.append("the adjudicator's group")
    every["program_id"] = joined(keys)
    program_of = every.set_index("sha256")["program_id"]
    gold["program"] = gold["sha256"].map(program_of)

    df = features.merge(labels[["sha256", "label", "trainable", "band_t"]], on="sha256")
    df = df[df["trainable"]].copy()
    test_path = run.dir / "splits" / "test.parquet"
    if test_path.exists():
        df = df[~df["sha256"].isin(set(pd.read_parquet(test_path, columns=["sha256"])["sha256"]))]
    df["y"] = is_positive(df["label"]).astype("int8")
    df["group"] = df["sha256"].map(program_of)
    df = df.reset_index(drop=True)
    at = pd.Series(np.arange(len(df)), index=df["sha256"]).reindex(gold["sha256"])
    if at.isna().any():
        raise SystemExit(f"{int(at.isna().sum())} gold files are not trainable rows outside the test fold")
    at = at.to_numpy(dtype=int)

    raw = {m: [] for m in REFIT}
    rank = {m: np.zeros(len(gold)) for m in REFIT}
    for r in range(a.repeats):
        seed = settings.random_seed + r
        oof, _ = oof_scores(df, columns, params_b, params_c, n_splits=a.folds, seed=seed, band_weights=scheme)
        for m in REFIT:
            raw[m].append(oof[m][at])
            rank[m] += pd.Series(oof[m]).rank(pct=True).to_numpy()[at] / a.repeats
        log.info("repeat done", extra={"repeat": r, "seed": seed})
    side = features.set_index("sha256").reindex(gold["sha256"])
    scores = {"count": side["n_malicious"].fillna(0).to_numpy(dtype="float64"),
              "incumbent": side["incumbent_polyscore"].fillna(0).to_numpy(dtype="float64"), **rank}

    point = measure(gold, scores, np.arange(len(gold)))
    rng = np.random.default_rng(settings.random_seed)
    strata, clusters = gold["group"].to_numpy(), gold["program"].to_numpy()
    ci = {}
    for by in BY:
        draws = [measure(gold, scores, rows) for rows in resamples(strata, clusters, a.resamples, rng, by=by)]
        ci[by] = exact_ends(point, {k: interval([d[k] for d in draws]) for k in point}, gold, by=by)

    band = dm.get("band")
    in_band = labels.merge(run.cohort[["sha256"]], on="sha256")
    in_band = in_band[in_band["band_t"] == band]
    accrued = (in_band["label"] == MAL) & in_band["reason"].isin(GROUPS["accrued"][1])
    stayed = (in_band["label"] == BEN) & in_band["reason"].isin(GROUPS["stayed"][1])
    outside = in_band[~accrued & ~stayed].groupby(["label", "reason"]).size()

    out = {"stage": "07c_gold", "run_id": run.run_id, "written_at": dt.datetime.now(dt.UTC).isoformat(),
           "band": band, "files": int(len(gold)), "programs": int(gold["program"].nunique()),
           "accesses": n_access, "signed_off": vm.get("signed_off"),
           "verdicts_content_sha256": vm.get("content_sha256"), "program_keys": named,
           "repeats": a.repeats, "folds": a.folds, "resamples": a.resamples,
           "rows_fitted": int(len(df)), "groups_in_folds": int(df["group"].nunique()),
           "rows_sharing_a_program_with_a_gold_file": int(df["group"].isin(set(gold["program"])).sum()),
           "frame": {"band_files": int(len(in_band)),
                     "eligible": {g: int(dm["groups"][g]["eligible"]) for g in GROUPS},
                     "outside": {f"{label}/{reason}": int(n) for (label, reason), n in outside.items()}},
           "raw_share_of_slice": shares(gold["gold"].to_numpy(), np.ones(len(gold))),
           "counts": {}, "programs_by_cell": {}, "point": point, "interval": ci, "auc": {}}
    for group in GROUPS:
        g = gold[gold["group"] == group]
        out["counts"][group] = {v: int((g["gold"] == v).sum()) for v in VERDICTS}
        out["programs_by_cell"][group] = {v: int(g.loc[g["gold"] == v, "program"].nunique())
                                          for v in VERDICTS}
    w = gold["w"].to_numpy()
    for reading, (column, positive, negative) in READINGS.items():
        y = classes(gold, reading)
        keep = y >= 0
        entry = {"column": column, "positive": list(positive), "negative": list(negative), "scorers": {},
                 "n": {name: {"files": int((y == value).sum()),
                              "programs": int(gold.loc[y == value, "program"].nunique())}
                       for name, value in (("positive", 1), ("negative", 0))}}
        for s in SCORERS:
            entry["scorers"][s] = {"raw": auc(y[keep], scores[s][keep])}
            if s in REFIT:
                per = [auc(y[keep], one[keep], w[keep]) for one in raw[s]]
                entry["scorers"][s]["per_repeat"] = {"mean": float(np.mean(per)), "min": float(np.min(per)),
                                                     "max": float(np.max(per))}
        out["auc"][reading] = entry

    out_dir = run.dir / "reports"
    per_file = gold[["sha256", "n", "group", "cheap_label", "reason", "gold", "gold_by_content", "confidence",
                     "cluster", "program", "pi_overall", "w"]].assign(**scores)
    for m in REFIT:
        for r, one in enumerate(raw[m]):
            per_file[f"{m}_raw_{r}"] = one
    per_file.to_parquet(out_dir / "gold_scores.parquet", index=False)
    text = render(out)
    (out_dir / "gold.txt").write_text(text)
    (out_dir / "gold.json").write_text(json.dumps(out, indent=2, default=str))
    print(text)
    log.info("gold reading written", extra={"path": str(out_dir / "gold.txt"), "accesses": n_access})


def render(out: dict) -> str:
    """The report: the three numbers, then the side readings."""
    point, ci = out["point"], out["interval"]

    def cell(key: str, signed: bool = False) -> str:
        f = (lambda x: f"{x:+.3f}") if signed else (lambda x: fmt(x).strip())
        both = "  ".join(f"[{f(ci[by][key][0])}, {f(ci[by][key][1])}]" for by in BY)
        return f"{f(point[key]):>6s}  {both}"

    frame, n = out["frame"], out["accesses"]
    held = out["rows_sharing_a_program_with_a_gold_file"]
    looks = f"   ** the slice has been read {n} times **" if n > 2 else ""
    lines = [
        f"gold -- run {out['run_id']}, band {out['band']}: {out['files']} files in {out['programs']} "
        f"programs; verdicts signed off by {out['signed_off']}{looks}",
        f"a program: files joined by {', '.join(out['program_keys'])}.",
        f"{held} of the {out['rows_fitted']} fitted rows share a program with a gold file and are held out "
        f"with it; {out['groups_in_folds']} groups in the folds.",
        f"reweighted by 1/pi_overall. intervals: 95% over {out['resamples']} resamples, "
        "[files within their group]  [whole programs].",
        "a cell with no file: the exact bound at the group's effective files, or its programs; "
        "read the other way it has no interval.",
        "a model's number is its mean over the repeats; its interval and its gaps are on its mean rank.",
        "",
        "1. the cheap label against gold -- files (programs) of each verdict, by the group of the draw",
        f"   {'group':9s} " + " ".join(f"{v:>17s}" for v in VERDICTS)]
    for group in GROUPS:
        counts, programs = out["counts"][group], out["programs_by_cell"][group]
        lines.append(f"   {group:9s} " + " ".join(f"{counts[v]:>11d} ({programs[v]:3d})" for v in VERDICTS))
    lines += ["", "   reweighted share of each verdict within the group"]
    lines += [f"   {group:8s} {v:12s} {cell(f'share|{group}|{v}')}" for group in GROUPS for v in VERDICTS]
    lines += ["", "   read the other way: of the files with this verdict, the share in each group"]
    lines += [f"   {v:12s} in {group:8s} {cell(f'caught|{v}|{group}')}"
              for v in (MAL, BEN) for group in GROUPS]

    eligible = ", ".join(f"{g} {k}" for g, k in frame["eligible"].items())
    left = ", ".join(f"{k} {v}" for k, v in sorted(frame["outside"].items())) or "none"
    lines += ["", f"2. the band's make-up -- the two groups hold {sum(frame['eligible'].values())} of the "
              f"band's {frame['band_files']} cohort files ({eligible}); outside both: {left}"]
    for v in VERDICTS:
        raw_share = out["raw_share_of_slice"][v]
        lines.append(f"   {v:12s} {cell(f'band|{v}')}   (raw share of the slice {raw_share:.3f})")

    lines += ["", "3. the scorers against gold -- ROC-AUC; (b) and (c) scored out of fold by program"]
    for reading, e in out["auc"].items():
        sides = [f"{' + '.join(e[k])} ({e['n'][k]['files']} files, {e['n'][k]['programs']} programs)"
                 for k in ("positive", "negative")]
        kind = "the reading" if reading == "primary" else "side reading"
        lines += ["", f"   {kind} `{reading}`: {sides[0]} against {sides[1]}"]
        for s in SCORERS:
            name, pad = (f"({s})" if s in REFIT else s), " " * 10
            raw = fmt(e["scorers"][s]["raw"])
            if s in REFIT:
                per = {k: fmt(v).strip() for k, v in e["scorers"][s]["per_repeat"].items()}
                lines.append(f"   {name:10s} raw {raw}   reweighted {per['mean']:>6s}  over the repeats, "
                             f"{per['min']} to {per['max']}")
                lines.append(f"   {pad} on its mean rank       {cell(f'auc|{reading}|{s}')}")
            else:
                lines.append(f"   {name:10s} raw {raw}   reweighted {cell(f'auc|{reading}|{s}')}")
            if s != "count":
                gap = cell(f"gap_count|{reading}|{s}", signed=True)
                lines.append(f"   {pad} gap over the count     {gap}")
            if s in REFIT:
                gap = cell(f"gap_incumbent|{reading}|{s}", signed=True)
                lines.append(f"   {pad} gap over the incumbent {gap}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
