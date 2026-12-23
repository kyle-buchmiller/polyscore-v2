#!/usr/bin/env python3
"""Stage 07c — the gold reading

The cheap label and the scorers, read against the adjudicated verdicts of the gold slice
(specs/05-evaluation.md, "Reading the gold slice"). Three numbers, each raw on the slice and
reweighted by 1/pi with the draw's recorded pi_overall:

  1. the cheap label against gold -- within each group of the draw, the share of each verdict;
  2. the band's make-up -- the share of each verdict over both groups;
  3. the scorers against gold -- ROC-AUC of the count at T, the incumbent PolyScore, (b) and
     (c), adjudicated malicious and unwanted against adjudicated benign, undecidable left out:
     the score's own positive class (decisions/0030).

(b) and (c) are refit as in 07b, on the cheap label, and every gold file is scored out of
fold. The folds keep a PROGRAM whole: files that share the program key the run was given, the
byte reader's header build id, or (among the gold files) the adjudicator's group.

Intervals are bootstrap, two ways: files resampled within their group, and whole programs
resampled. Five side readings are printed and decide nothing: files that cannot start
labelled by their content, unwanted left out, that one by content too, unwanted counted with
benign, and malicious against unwanted alone. Every reading is logged, once its inputs have
passed every check; the slice is not a tuning set.

Two side runs, each written beside the reading and never over it. `--slice <run>` reads
another run's slice with this run's refits: the third number alone, logged with that slice.
`--hold-family` also keeps out of a gold file's folds every row that shares its family string.

A SLICE INSIDE THE TEST FOLD is read with the fold. When every gold file is a test row of the
run, nothing is refit: a model's score is the one stage 09 wrote for the file when it opened
the fold (`09_evaluate.py --gold <slice>`), so the models read are the ones the fold was
opened for, 07d's refits among them. For a slice named after the opening, stage 09 cuts the
same scores from the ones it kept (`--gold <slice> --from-kept`) and the fold stays shut.
Until that file exists the stage stops and reads nothing.

A SLICE SIGNED OFF IN PART is read on its imported files (decisions/0032). When the manifest
of the verdicts carries a `part`, the drawn rows are cut to the files 03c imported, and every
number is computed on them as it is defined, with the weights the draw recorded. The report,
its JSON and the access log say that a part was read. The slice's other files stay unread.

Reads : data/gold/<slice>/{draw,verdicts}.parquet, data/runs/<run_id>/{features,labels}.parquet,
        splits/test.parquet (its `sha256` column: its rows are left out, or are the slice),
        models/models.manifest.json (07's parameters); --programs, a parquet of sha256 and
        program; --bytes, 00b's bytes.jsonl or 00d's frame.parquet; for a slice inside the
        test fold, reports/test_scores_<slice>.parquet
Writes: data/runs/<run_id>/reports/gold.txt (+ .json), gold_scores.parquet (one row per gold
        file: its group, verdict, program, weight and scores); the slice's run's
        reports/gold_access.log. A side run's three files are gold_<slice>, gold_family or
        gold_<slice>_family in place of gold, and a reading from the test read adds _test.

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
    HEADLINE,
    READINGS,
    VERDICTS,
    classes,
    exact_ends,
    interval,
    measure,
    resamples,
    scores_for_slice,
    shares,
    with_family,
)
from polyscore_v2.io import read_snapshot
from polyscore_v2.labels import Label, is_positive
from polyscore_v2.logging_setup import configure
from polyscore_v2.metrics import auc, fmt
from polyscore_v2.modelling import REFIT, REFIT_SUFFIX, oof_scores
from polyscore_v2.runs import load_run, read_manifest
from polyscore_v2.splits import joined

log = configure()
MAL, BEN = str(Label.MALICIOUS), str(Label.BENIGN)
BASELINES = ("count", "incumbent")
#: What a test row carries of the fits: whether its family has a row among the rows each was fitted on.
MARKERS = {"family_in_train": "in the train fold", "family_in_refit": "among the refit rows"}
BY = ("file", "program")


def log_access(run_dir: Path, what: str) -> int:
    p = run_dir / "reports" / "gold_access.log"
    p.parent.mkdir(exist_ok=True)
    with p.open("a") as f:
        f.write(f"{dt.datetime.now(dt.UTC).isoformat()} {what}\n")
    return sum(1 for _ in p.open())


def header_ids(path: Path) -> dict[str, str]:
    """sha256 -> the byte reader's header build id, for the files read as PE: 00b's bytes.jsonl,
    or 00d's frame.parquet."""
    if path.suffix == ".parquet":
        frame = pd.read_parquet(path, columns=["sha256", "build"]).dropna(subset=["build"])
        return dict(zip(frame["sha256"], frame["build"], strict=True))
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
    ap.add_argument("--bytes", type=Path, nargs="+",
                    help="header build ids, 00b's bytes.jsonl or 00d's frame.parquet; default the run's own")
    ap.add_argument("--slice", dest="slice_id", metavar="RUN",
                    help="side run: read this run's gold slice with the refits of the run at hand")
    ap.add_argument("--hold-family", action="store_true",
                    help="side run: a gold file's folds also keep out the rows that share its family string")
    a = ap.parse_args()
    run = load_run()
    slice_id = a.slice_id or run.run_id
    borrowed = slice_id != run.run_id
    gold_dir = settings.path("gold", slice_id)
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

    renamed = verdicts.rename(columns={"label": "gold", "label_by_content": "gold_by_content",
                                       "group": "adjudicator_group"})
    part = vm.get("part")
    if part:   # a slice signed off in part: the reading is of the files 03c imported, and no other
        drawn = drawn[drawn["sha256"].isin(set(verdicts["sha256"]))]
        if len(drawn) != len(verdicts):
            raise SystemExit(f"{len(drawn)} of the {len(verdicts)} files imported as a part are files of "
                             "the draw")
    gold = drawn.rename(columns={"label": "cheap_label"}).merge(renamed, on="sha256", validate="one_to_one")
    if len(gold) != len(drawn):
        raise SystemExit(f"{len(gold)} of the {len(drawn)} drawn files have a verdict")
    gold["w"] = 1.0 / gold["pi_overall"]

    # A program: the union of every key that says two files are the same thing.
    every = features[["sha256"]].copy()
    keys, named, in_table = [], [], None
    if a.programs:
        table = pd.read_parquet(a.programs)
        # A table row outside the run still ties the rows it shares a key with to one program.
        outside = table.loc[~table["sha256"].isin(set(every["sha256"])), ["sha256"]]
        if len(outside):
            every = pd.concat([every, outside], ignore_index=True)
        every = every.merge(table[["sha256", "program"]], on="sha256", how="left", validate="one_to_one")
        keys.append(every["program"])
        named.append(f"the program table {a.programs.name}")
        in_table = set(table["sha256"])
    own = (settings.data_dir / "forced" / run.run_id / "bytes.jsonl",
           settings.data_dir / "pool" / run.run_id / "frame.parquet")
    builds: dict[str, str] = {}
    for path in a.bytes or [p for p in own if p.exists()][:1]:
        for sha, build in header_ids(path).items():
            if builds.setdefault(sha, build) != build:
                raise SystemExit(f"{path} gives {sha[:12]} a second header build id")
    if builds:
        keys.append(every["sha256"].map(builds))
        named.append("the header build id")
    keys.append(every["sha256"].map(gold.set_index("sha256")["cluster"]))
    named.append("the adjudicator's group")
    every["program_id"] = joined(keys)
    program_of = every.set_index("sha256")["program_id"]
    gold["program"] = gold["sha256"].map(program_of)

    test_path = run.dir / "splits" / "test.parquet"
    test_files = set()
    if test_path.exists():
        test_files = set(pd.read_parquet(test_path, columns=["sha256"])["sha256"])
    in_test = gold["sha256"].isin(test_files)
    from_test = bool(len(gold)) and bool(in_test.all())   # a slice inside the test fold is read with it
    if in_test.any() and not from_test:
        raise SystemExit(f"{int(in_test.sum())} of the {len(gold)} gold files are test rows of run "
                         f"{run.run_id} and the rest are not: no one reading holds both")
    side = features.set_index("sha256").reindex(gold["sha256"])
    scored, opened, models, df, at, held = None, {}, [], None, None, None
    if from_test:
        if a.hold_family:
            raise SystemExit("--hold-family acts on folds, and a slice inside the test fold is read from the "
                             "test read's scores: nothing is refit")
        scores_path = run.dir / "reports" / f"test_scores_{slice_id}.parquet"
        if not scores_path.exists():
            raise SystemExit(f"the gold files of run {slice_id} are test rows of run {run.run_id}, so they "
                             f"are read with the test fold: run 09 with --gold {slice_id} first, at the "
                             "opening or, once it has kept every test row's score, with --from-kept")
        written, opened = read_snapshot(scores_path)
        try:
            scored = scores_for_slice(written, opened, files=gold["sha256"].tolist(),
                                      split_id=read_manifest(run.dir / "splits" / "splits").get("split_id"),
                                      draw_hash=dm.get("content_sha256"))
        except ValueError as e:
            raise SystemExit(f"{scores_path.name}: {e}") from e
        # The reading is of (b) and (c), tuned and refitted; the comparison models are 09's to read.
        models = [m for m in opened["models"] if m.removesuffix(REFIT_SUFFIX) in REFIT]
        if not models:
            raise SystemExit(f"{scores_path.name} holds no score of (b) or (c)")
        moments = side["scoring_moment"].to_numpy()
    else:
        df = features.merge(labels[["sha256", "label", "trainable", "band_t"]], on="sha256")
        df = df[df["trainable"] & ~df["sha256"].isin(test_files)].copy()
        df["y"] = is_positive(df["label"]).astype("int8")
        df["group"] = df["sha256"].map(program_of)
        df = df.reset_index(drop=True)
        at = pd.Series(np.arange(len(df)), index=df["sha256"]).reindex(gold["sha256"])
        if at.isna().any():
            raise SystemExit(f"{int(at.isna().sum())} gold files are not trainable rows outside the test "
                             "fold")
        at = at.to_numpy(dtype=int)
        moments = df["scoring_moment"].to_numpy()[at]
    # The draw's weights and band speak for a file as it stood at the draw's scoring moment.
    if borrowed and not (moments == gold["scoring_moment"].to_numpy()).all():
        raise SystemExit(f"a gold file of run {slice_id} has another scoring moment in run {run.run_id}")
    if not from_test:
        if a.hold_family:
            df["group"] = with_family(df["group"], df["modal_family"], at)
        held = df["group"].isin(set(df["group"].to_numpy()[at]))

    # Every look at a slice is counted in one place, the log of the run it was drawn from. The
    # line is written after the last check of the inputs: a run that stops there read nothing.
    look = (f"07c_gold{f' run {run.run_id}' if borrowed else ''}{' family held out' if a.hold_family else ''}"
            f"{' from the test read' if from_test else ''}"
            + (f" part {part['lines']} of {part['of']}" if part else ""))
    n_access = log_access(run.dir.parent / slice_id, f"{look} verdicts {str(vm.get('content_sha256'))[:12]}")

    raw = {m: [] for m in REFIT}
    if from_test:
        rank = {m: scored[m].to_numpy(dtype="float64") for m in models}
    else:
        rank = {m: np.zeros(len(gold)) for m in REFIT}
        for r in range(a.repeats):
            seed = settings.random_seed + r
            oof, _ = oof_scores(df, columns, params_b, params_c, n_splits=a.folds, seed=seed,
                                band_weights=scheme)
            for m in REFIT:
                raw[m].append(oof[m][at])
                rank[m] += pd.Series(oof[m]).rank(pct=True).to_numpy()[at] / a.repeats
            log.info("repeat done", extra={"repeat": r, "seed": seed})
    scores = {"count": side["n_malicious"].fillna(0).to_numpy(dtype="float64"),
              "incumbent": side["incumbent_polyscore"].fillna(0).to_numpy(dtype="float64"), **rank}

    point = measure(gold, scores, np.arange(len(gold)))
    rng = np.random.default_rng(settings.random_seed)
    strata, clusters = gold["group"].to_numpy(), gold["program"].to_numpy()
    ci = {}
    for by in BY:
        draws = [measure(gold, scores, rows) for rows in resamples(strata, clusters, a.resamples, rng, by=by)]
        ci[by] = exact_ends(point, {k: interval([d[k] for d in draws]) for k in point}, gold, by=by)

    band, frame = dm.get("band"), None
    if not borrowed:   # the band's frame belongs to the run the slice was drawn from
        in_band = labels.merge(run.cohort[["sha256"]], on="sha256")
        in_band = in_band[in_band["band_t"] == band]
        accrued = (in_band["label"] == MAL) & in_band["reason"].isin(GROUPS["accrued"][1])
        stayed = (in_band["label"] == BEN) & in_band["reason"].isin(GROUPS["stayed"][1])
        outside = in_band[~accrued & ~stayed].groupby(["label", "reason"]).size()
        frame = {"band_files": int(len(in_band)),
                 "eligible": {g: int(dm["groups"][g]["eligible"]) for g in GROUPS},
                 "outside": {f"{label}/{reason}": int(n) for (label, reason), n in outside.items()}}

    out = {"stage": "07c_gold", "run_id": run.run_id, "slice": slice_id, "hold_family": a.hold_family,
           "written_at": dt.datetime.now(dt.UTC).isoformat(),
           "band": band, "files": int(len(gold)), "programs": int(gold["program"].nunique()),
           "accesses": n_access, "signed_off": vm.get("signed_off"), "part": part,
           "verdicts_content_sha256": vm.get("content_sha256"), "program_keys": named,
           "scorers": list(scores), "resamples": a.resamples,
           "from_test": None if not from_test else {
               "models": models, "test_access": opened.get("test_access"),
               "from_kept": bool(opened.get("from_kept")),
               **{m: int(scored[m].sum()) for m in MARKERS if m in scored}},
           "repeats": None if from_test else a.repeats, "folds": None if from_test else a.folds,
           "rows_fitted": None if from_test else int(len(df)),
           "groups_in_folds": None if from_test else int(df["group"].nunique()),
           "rows_sharing_a_program_with_a_gold_file": None if from_test else int(held.sum()),
           "rows_in_the_program_table": (None if from_test or in_table is None
                                         else int(df["sha256"].isin(in_table).sum())),
           "frame": frame,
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
        for s in scores:
            entry["scorers"][s] = {"raw": auc(y[keep], scores[s][keep])}
            if raw.get(s):
                per = [auc(y[keep], one[keep], w[keep]) for one in raw[s]]
                entry["scorers"][s]["per_repeat"] = {"mean": float(np.mean(per)), "min": float(np.min(per)),
                                                     "max": float(np.max(per))}
        out["auc"][reading] = entry

    out_dir = run.dir / "reports"
    out_dir.mkdir(exist_ok=True)
    stem = ("gold" + (f"_{slice_id}" if borrowed else "") + ("_family" if a.hold_family else "")
            + ("_test" if from_test else ""))
    per_file = gold[["sha256", "n", "group", "cheap_label", "reason", "gold", "gold_by_content", "confidence",
                     "cluster", "program", "pi_overall", "w"]].assign(**scores)
    for m in REFIT:
        for r, one in enumerate(raw[m]):
            per_file[f"{m}_raw_{r}"] = one
    for m in MARKERS:
        if scored is not None and m in scored:
            per_file[m] = scored[m].to_numpy()
    per_file.to_parquet(out_dir / f"{stem}_scores.parquet", index=False)
    text = render(out)
    (out_dir / f"{stem}.txt").write_text(text)
    (out_dir / f"{stem}.json").write_text(json.dumps(out, indent=2, default=str))
    print(text)
    log.info("gold reading written", extra={"path": str(out_dir / f"{stem}.txt"), "accesses": n_access})


def render(out: dict) -> str:
    """The report: the three numbers, then the side readings."""
    point, ci = out["point"], out["interval"]

    def cell(key: str, signed: bool = False) -> str:
        f = (lambda x: f"{x:+.3f}") if signed else (lambda x: fmt(x).strip())
        both = "  ".join(f"[{f(ci[by][key][0])}, {f(ci[by][key][1])}]" for by in BY)
        return f"{f(point[key]):>6s}  {both}"

    frame, n = out["frame"], out["accesses"]
    held, named = out["rows_sharing_a_program_with_a_gold_file"], out["rows_in_the_program_table"]
    looks = f"   ** the slice has been read {n} times **" if n > 2 else ""
    whose = f"run {out['run_id']}"
    if frame is None:
        whose += f" read against the gold slice of run {out['slice']}"
    shared = "a program or a family string" if out["hold_family"] else "a program"
    part = out["part"]
    lines = [
        f"gold -- {whose}, band {out['band']}: {out['files']} files in {out['programs']} "
        f"programs; verdicts signed off by {out['signed_off']}{looks}",
        *([f"a part of the slice: {part['lines']} of its {part['of']} files are signed off and imported. "
           "the reading is of those files alone; the others are not read."] if part else []),
        f"a program: files joined by {', '.join(out['program_keys'])}."]
    if named not in (None, out["rows_fitted"]):
        rest = ("a copy among the others is held out by its header build id alone."
                if "the header build id" in out["program_keys"]
                else "no header build id was read, so a copy among the others is not held out.")
        lines.append(f"the program table names {named} of the fitted rows: {rest}")
    if out["hold_family"]:
        lines.append("side run, family held out: a gold file's folds also keep out every row that shares "
                     "its family string at T.")
    read = out["from_test"]
    if read:
        seen = [f"{read[m]} have a family {where}" for m, where in MARKERS.items() if m in read]
        whole = "every file of the part" if part else "every file of the slice"
        lines += [f"{whole} is a test row of the run: nothing is refit, and a model's score "
                  f"is the one stage 09 wrote when it opened the test fold (opening {read['test_access']}).",
                  *(["the scores were cut from the ones that opening kept for every test row: the fold was "
                     "not opened for this slice."] if read["from_kept"] else []),
                  f"of the {out['files']} files, {' and '.join(seen)}; a model may have trained on an "
                  "earlier file of a gold file's program."]
    else:
        lines.append(f"{held} of the {out['rows_fitted']} fitted rows share {shared} with a gold file and "
                     f"are held out with it; {out['groups_in_folds']} groups in the folds.")
    lines += [
        f"reweighted by 1/pi_overall. intervals: 95% over {out['resamples']} resamples, "
        "[files within their group]  [whole programs].",
        "a cell with no file: the exact bound at the group's effective files, or its programs; "
        "read the other way it has no interval."]
    if not read:
        lines.append("a model's number is its mean over the repeats; its interval and its gaps are on its "
                     "mean rank.")
    if frame is None:
        lines += ["", f"1, 2. the cheap label against gold and the band's make-up belong to the slice: "
                  f"run {out['slice']}, reports/gold.txt"]
    else:
        lines += ["", "1. the cheap label against gold -- files (programs) of each verdict, "
                  "by the group of the draw",
                  f"   {'group':9s} " + " ".join(f"{v:>17s}" for v in VERDICTS)]
        for group in GROUPS:
            counts, programs = out["counts"][group], out["programs_by_cell"][group]
            cells = " ".join(f"{counts[v]:>11d} ({programs[v]:3d})" for v in VERDICTS)
            lines.append(f"   {group:9s} {cells}")
        lines += ["", "   reweighted share of each verdict within the group"]
        lines += [f"   {group:8s} {v:12s} {cell(f'share|{group}|{v}')}" for group in GROUPS for v in VERDICTS]
        lines += ["", "   read the other way: of the files with this verdict, the share in each group"]
        lines += [f"   {v:12s} in {group:8s} {cell(f'caught|{v}|{group}')}"
                  for v in (MAL, BEN) for group in GROUPS]

        eligible = ", ".join(f"{g} {k}" for g, k in frame["eligible"].items())
        left = ", ".join(f"{k} {v}" for k, v in sorted(frame["outside"].items())) or "none"
        lines += ["", f"2. the band's make-up -- the two groups hold {sum(frame['eligible'].values())} of "
                  f"the band's {frame['band_files']} cohort files ({eligible}); outside both: {left}"]
        for v in VERDICTS:
            raw_share = out["raw_share_of_slice"][v]
            lines.append(f"   {v:12s} {cell(f'band|{v}')}   (raw share of the slice {raw_share:.3f})")

    how = "each model as fitted, reading test rows" if read else "(b) and (c) scored out of fold by program"
    lines += ["", f"3. the scorers against gold -- ROC-AUC; {how}"]
    for reading, e in out["auc"].items():
        sides = [f"{' + '.join(e[k])} ({e['n'][k]['files']} files, {e['n'][k]['programs']} programs)"
                 for k in ("positive", "negative")]
        kind = "the reading" if reading == HEADLINE else "side reading"
        lines += ["", f"   {kind} `{reading}`: {sides[0]} against {sides[1]}"]
        for s in out["scorers"]:
            model = s not in BASELINES
            name, pad = (f"({s})" if model else s), " " * 10
            raw = fmt(e["scorers"][s]["raw"])
            if "per_repeat" in e["scorers"][s]:
                per = {k: fmt(v).strip() for k, v in e["scorers"][s]["per_repeat"].items()}
                lines.append(f"   {name:10s} raw {raw}   reweighted {per['mean']:>6s}  over the repeats, "
                             f"{per['min']} to {per['max']}")
                lines.append(f"   {pad} on its mean rank       {cell(f'auc|{reading}|{s}')}")
            else:
                lines.append(f"   {name:10s} raw {raw}   reweighted {cell(f'auc|{reading}|{s}')}")
            if s != "count":
                gap = cell(f"gap_count|{reading}|{s}", signed=True)
                lines.append(f"   {pad} gap over the count     {gap}")
            if model:
                gap = cell(f"gap_incumbent|{reading}|{s}", signed=True)
                lines.append(f"   {pad} gap over the incumbent {gap}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
