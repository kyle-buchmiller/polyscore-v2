#!/usr/bin/env python3
"""Stage 03b — draw the gold slice

The 200 files a human adjudicates against estimand SS3 (decisions/0004; specs/03-labels.md,
"Why the gold slice matters"): drawn at RANDOM from the contested band at T -- never by a
model's score -- in two equal groups, files whose detections accrued (label malicious,
reason `grew` or `consensus`) and files that stayed contested (the provisional negatives),
so both outcomes of the cheap label get checked. Every row's inclusion probability is
recorded at draw time (R3: it cannot be added later): the gold draw's own, and its product
with the cohort's pi.

Two outputs, deliberately separate. draw.parquet carries everything -- group, cheap label,
reason, movement -- and is for the import step, not the adjudicator. review.csv is the
adjudicator's sheet: the hash, a portal link and empty verdict columns, in a shuffled order
with no group, so the judgement is blind to what we think the answer is.

`--continues <run>` tops that run's slice up instead of drawing a new one: its files that are
still eligible stay, each group is filled back up at random, and every row's probability
counts both ways into the slice.

A DRAW ACROSS A FOLD (decisions/0033). `--fold test` draws a slice from the run's test fold
instead, every band. The eligible files are the fold's rows that are in no slice `--excludes`
names, in strata of band at T x side of the cheap label. An excluded slice that was itself
drawn across a fold leaves with every file it recorded, not with its queue alone: a top-up of
it reads further down that order. Each stratum is put in one random order and its first
`--keep` files are recorded. The analysts read a queue of `--rounds` rounds, one file per
stratum per round with the strata reshuffled in each, so a file's number says nothing about
its stratum and any prefix of the queue is a stratified random sample. The slice has its own
name (`--slice`) and its own stream of the seed (`--stream`). The name is one no run has,
since data/gold/<run_id>/ belongs to that run's own slice: a name with a folder under
data/runs/ is refused, and a run that later takes such a slice's name draws no band slice
there. Such a draw is made once: the stage stops when the slice has one.
`--verify` recomputes it from the inputs, compares it with the recorded draw row for row and
with the queue line for line, and writes nothing. In this mode the stage reads the columns it
needs and never the run's base, and it prints counts: never a file's stratum, side, label,
reason or band.

Reads : data/runs/<run_id>/{cohort,labels}.parquet; with --continues, the earlier run's
        cohort and labels and its data/gold/<run>/draw.parquet; with --fold, splits/test.parquet
        (its `sha256` column and no other), the columns of the run's labels and cohort that the
        draw records, the manifests of the labels and of the split, and of each excluded slice
        its draw manifest and then its hashes.txt or, when that manifest carries a `fold`, the
        `sha256` column of its draw.parquet and no other; with --verify, the slice's
        draw.parquet, its manifest and hashes.txt
Writes: data/gold/<run_id>/draw.parquet (+ manifest), review.csv, hashes.txt; with
        --continues, new_hashes.txt (the files that were not in the earlier slice); with --fold,
        the same three files under data/gold/<slice>/, hashes.txt and review.csv in queue
        order; with --verify, nothing

Contract: specs/04-pipeline.md (03b · gold draw), specs/03-labels.md, decisions/0004,
decisions/0033.
"""

from __future__ import annotations

import argparse
import re
from itertools import zip_longest
from pathlib import Path

import numpy as np
import pandas as pd

from polyscore_v2.config import settings
from polyscore_v2.gold import (
    GROUPS,
    Earlier,
    draw,
    draw_differences,
    fold_draw,
    fold_eligible,
    is_fold_draw,
    pools,
)
from polyscore_v2.io import as_written, read_snapshot, write_snapshot
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import fresh, load_run, read_manifest

log = configure()
PORTAL = "https://polyswarm.network/scan/results/file/{sha256}"
RUBRIC = ("estimand SS3: malicious if, run as intended in a typical environment, it does things a "
          "fully-informed owner of that machine would not agree to, for someone else's benefit, "
          "as of a stated date; verdicts malicious | benign | unwanted | undecidable")
COLUMNS = ["sha256", "group", "carried_from", "instance_number", "label_instance_number", "scoring_moment",
           "label_moment", "horizon_days", "label", "reason", "provisional", "band_t", "stratum", "m_t", "m",
           "delta_m", "n_definite_t", "n_definite", "n_both", "pi", "pi_gold", "pi_overall", "n_eligible"]
PER_GROUP, BAND = 100, "contested"

#: A draw across a fold: what it reads of the run's labels and of its cohort, the columns it
#: records, and its defaults. see specs/04-pipeline.md § Stage contracts
FOLD_LABELS = ["sha256", "label", "reason", "provisional", "band_t", "m_t", "m", "delta_m", "n_definite_t",
               "n_definite", "n_both", "horizon_days", "pi", "trainable"]
FOLD_COHORT = ["sha256", "instance_number", "label_instance_number", "scoring_moment", "label_moment"]
FOLD_COLUMNS = ["sha256", "label", "reason", "provisional", "band_t", "m_t", "m", "delta_m", "n_definite_t",
                "n_definite", "n_both", "horizon_days", "pi", "instance_number", "label_instance_number",
                "scoring_moment", "label_moment", "side", "gold_stratum", "order_in_stratum", "n_eligible",
                "queue_n", "round"]
FOLD_KEEP, FOLD_ROUNDS = 250, 60
FOLD_BLIND = ("hashes.txt and review.csv carry no stratum; nobody reads a drawn file's stratum, side, label, "
              "reason or band before its verdict is signed off")


def _earlier(run_id: str, band: str) -> Earlier:
    """An earlier run's gold draw and the pools it was drawn from, rebuilt from that run's labels."""
    drawn, dm = read_snapshot(settings.path("gold", run_id, "draw.parquet"))
    labels, lm = read_snapshot(settings.path("runs", run_id, "labels.parquet"))
    cohort, _ = read_snapshot(settings.path("runs", run_id, "cohort.parquet"))
    if dm.get("band") != band:
        raise SystemExit(f"the gold slice of run {run_id} is of band {dm.get('band')!r}, not {band!r}")
    if dm.get("continues"):
        raise SystemExit(f"the gold slice of run {run_id} is itself a top-up; only a plain draw continues")
    if lm.get("content_sha256") != dm.get("labels_content_sha256"):
        raise SystemExit(f"the labels of run {run_id} changed after its gold draw: no pool to rebuild")
    before = pools(labels.merge(cohort[["sha256"]], on="sha256"), band)
    for group, pool in before.items():
        if len(pool) != dm["groups"][group]["eligible"]:
            raise SystemExit(f"run {run_id}, group {group!r}: the rebuilt pool is not the one its draw saw")
    was = {s: g for g, pool in before.items() for s in pool["sha256"]}
    return Earlier(run_id, frozenset(drawn["sha256"]), was)


def _checked(a: argparse.Namespace) -> argparse.Namespace:
    """The flags with their mode's defaults filled in. A flag of the other mode stops the stage."""
    of_band = {"--band": a.band is not None, "--per-group": a.per_group is not None,
               "--continues": a.continues is not None, "--overwrite": a.overwrite}
    of_fold = {"--slice": a.slice is not None, "--keep": a.keep is not None, "--rounds": a.rounds is not None,
               "--stream": a.stream is not None, "--excludes": a.excludes is not None, "--verify": a.verify}
    if a.fold is None:
        given = [flag for flag, on in of_fold.items() if on]
        if given:
            raise SystemExit(f"{', '.join(given)}: for a draw across a fold, and --fold is not given")
        a.per_group = PER_GROUP if a.per_group is None else a.per_group
        a.band = BAND if a.band is None else a.band
        return a
    given = [flag for flag, on in of_band.items() if on]
    if given:
        raise SystemExit(f"{', '.join(given)}: not for a draw across a fold, which takes every band, records "
                         "--keep files per stratum, continues no slice and is made once")
    if a.slice is None or a.stream is None:
        raise SystemExit("a draw across a fold needs a name and a stream of the seed of its own: "
                         "--slice NAME --stream INT")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", a.slice):
        raise SystemExit(f"--slice {a.slice!r}: the name is a folder under data/gold/, made of letters, "
                         "digits, '.', '_' and '-'")
    if a.stream < 0:
        raise SystemExit("--stream is an integer from 0 up")
    a.keep = FOLD_KEEP if a.keep is None else a.keep
    a.rounds = FOLD_ROUNDS if a.rounds is None else a.rounds
    a.excludes = list(dict.fromkeys(a.excludes or []))
    if a.slice in a.excludes:
        raise SystemExit(f"--excludes names slice {a.slice} itself")
    return a


def _verify(drawn: pd.DataFrame, queue: list[str], out: Path, asked: dict) -> tuple[bool, list[str]]:
    """Whether a recomputed fold draw is the recorded one, and the lines that say so. The lines
    carry counts and column names, never a row."""
    try:
        recorded, manifest = read_snapshot(out)
    except ValueError as e:
        raise SystemExit(str(e)) from e
    written, content = as_written(drawn)
    found = draw_differences(recorded, written)
    sheet = out.with_name("hashes.txt").read_text().splitlines()
    lines_off = sum(x != y for x, y in zip_longest(sheet, queue))
    same = found["same"] and not lines_off
    if same:
        lines = [f"verify: the recorded draw is reproduced row for row: {len(recorded)} rows and "
                 f"{len(recorded.columns)} columns of draw.parquet, {len(sheet)} queued files of hashes.txt"]
    else:
        parts = []
        if found["rows"][0] != found["rows"][1]:
            parts.append(f"draw.parquet holds {found['rows'][0]} rows and the recomputed draw "
                         f"{found['rows'][1]}")
        if found["only_recorded"]:
            parts.append(f"the recomputed draw lacks the columns {found['only_recorded']}")
        if found["only_recomputed"]:
            parts.append(f"draw.parquet lacks the columns {found['only_recomputed']}")
        if found["columns"]:
            parts.append(f"{found['rows_differing']} of the {min(found['rows'])} rows compared differ, in "
                         f"the columns {found['columns']}")
        if lines_off:
            parts.append(f"{lines_off} lines of hashes.txt differ ({len(sheet)} recorded, {len(queue)} "
                         "recomputed)")
        lines = ["verify: the recorded draw is NOT reproduced: " + "; ".join(parts)]
    recorded_hash = manifest.get("content_sha256")
    if content == recorded_hash:
        lines.append(f"verify: the recomputed draw has the content hash of the recorded manifest, {content}")
    elif found["same"]:
        why = [f"the dtype of {sorted(found['dtypes'])}"] if found["dtypes"] else []
        why += [] if found["column_order"] else ["the order of the columns"]
        cause = f"{' and '.join(why)} differs" if why else "no dtype and no column order explains it"
        lines.append("verify: every value is the same and the content hash is not the recorded manifest's "
                     f"({content} against {recorded_hash}): {cause}")
    else:
        lines.append("verify: the content hash differs, as the values do "
                     f"({content} against {recorded_hash})")
    other = [key for key, value in asked.items() if manifest.get(key) != value]
    if other:
        lines.append(f"note: the recorded manifest does not carry this run's {', '.join(other)}")
    return same, lines


def _left_out(folder: Path) -> list[str]:
    """The files an excluded slice takes out of a draw across a fold: every file it recorded when
    it was itself drawn across a fold, and the files of its sheet otherwise. Of a recorded draw
    the `sha256` column is read and no other. see specs/04-pipeline.md § Stage contracts"""
    recorded = folder / "draw.parquet"
    manifest = recorded.with_suffix(".manifest.json")
    if not manifest.is_file():
        raise SystemExit(f"{manifest} is not there: the draw manifest of an excluded slice says whether the "
                         "slice leaves with the files of its sheet or with every file it recorded")
    whole = is_fold_draw(read_manifest(recorded))
    source = recorded if whole else folder / "hashes.txt"
    if not source.is_file():
        raise SystemExit(f"{source} is not there: this excluded slice leaves with "
                         f"{'every file it recorded' if whole else 'the files of its sheet'}")
    if whole:
        return pd.read_parquet(source, columns=["sha256"])["sha256"].tolist()
    return source.read_text().split()


def _fold(a: argparse.Namespace) -> None:
    """A slice drawn across a fold of the run or, with --verify, its recorded draw recomputed."""
    run_id, seed = settings.run_id, (settings.random_seed, a.stream)
    run_dir, gold = settings.data_dir / "runs" / run_id, settings.data_dir / "gold"
    if (settings.data_dir / "runs" / a.slice).exists():
        raise SystemExit(f"--slice {a.slice}: a run has that name, and data/gold/{a.slice}/ belongs to the "
                         "slice that run draws from one band. A slice across a fold takes a name no run has")
    out = gold / a.slice / "draw.parquet"
    sheet, review = out.with_name("hashes.txt"), out.with_name("review.csv")
    if a.verify:
        missing = [p for p in (out, out.with_suffix(".manifest.json"), sheet) if not p.exists()]
        if missing:
            raise SystemExit(f"{missing[0]} is not there: slice {a.slice} has no recorded draw to verify")
    else:
        made = [p for p in (out, out.with_suffix(".manifest.json"), sheet, review) if p.exists()]
        if made:
            raise SystemExit(f"{made[0]} exists; a blind draw is made once. --verify recomputes it and "
                             "writes nothing")
    fold_path = run_dir / "splits" / f"{a.fold}.parquet"
    labels_path, cohort_path = run_dir / "labels.parquet", run_dir / "cohort.parquet"
    missing = [p for p in (fold_path, labels_path, cohort_path) if not p.is_file()]
    if missing:
        raise SystemExit(f"{missing[0]} is not there: the draw reads run {run_id}'s {a.fold} fold, labels "
                         "and cohort")
    earlier = {name: _left_out(gold / name) for name in a.excludes}
    if not a.verify:
        try:
            labels_hash = read_manifest(labels_path)["content_sha256"]
            split = read_manifest(run_dir / "splits" / "splits")["split_id"]
        except (FileNotFoundError, KeyError) as e:
            raise SystemExit(f"run {run_id}: the manifest of the labels or of the split is not there, or "
                             f"carries no hash or id ({e})") from e

    # Of the fold only its `sha256` column is read: which files it holds, and nothing about them.
    fold = pd.read_parquet(fold_path, columns=["sha256"])
    labels = pd.read_parquet(labels_path, columns=FOLD_LABELS)
    cohort = pd.read_parquet(cohort_path, columns=FOLD_COHORT)
    try:
        df = fold.merge(labels, on="sha256", validate="one_to_one")
        df = df.merge(cohort, on="sha256", validate="one_to_one")
    except pd.errors.MergeError:
        # pandas names the files in its message, so the message is not passed on.
        raise SystemExit("the fold, the run's labels or its cohort holds a file twice: the three join one "
                         "to one") from None
    try:
        if len(df) != len(fold):
            raise ValueError(f"{len(fold) - len(df)} rows of the fold have no row in the run's labels or "
                             "cohort")
        eligible, held = fold_eligible(df, earlier)
        rng = np.random.default_rng(np.random.SeedSequence(seed))
        drawn, queue, counts = fold_draw(eligible, rng, keep=a.keep, rounds=a.rounds)
    except ValueError as e:
        raise SystemExit(str(e)) from e
    drawn = drawn[FOLD_COLUMNS]

    in_slices = ", ".join(f"{name} {n}" for name, n in held.items()) or "none named"
    lines = [f"gold draw -- run {run_id}, {a.fold} fold, slice {a.slice}: every band, seed {seed}",
             f"fold rows {len(fold)}; of them in the excluded slices: {in_slices} "
             f"({len(fold) - len(eligible)} files excluded); eligible {len(eligible)}",
             *(f"  {name:32s} eligible {c['eligible']:7d}  recorded {c['recorded']:5d}"
               for name, c in counts.items()),
             f"  {f'all {len(counts)} strata':32s} eligible {len(eligible):7d}  recorded {len(drawn):5d}",
             f"queue: {len(queue)} files in {a.rounds} rounds of {len(counts)} strata"]
    if a.verify:
        asked = {"run_id": run_id, "seed": list(seed), "keep_per_stratum": a.keep, "rounds_queued": a.rounds,
                 "excluded": sorted(a.excludes), "strata": counts}
        same, said = _verify(drawn, queue, out, asked)
        print("\n".join([*lines, *said]))
        log.info("gold draw verified", extra={"path": str(out), "reproduced": same})
        if not same:
            raise SystemExit(1)
        return

    write_snapshot(drawn, out, stage="03b_gold_draw", run_id=run_id, slice=a.slice, fold=a.fold,
                   seed=list(seed), keep_per_stratum=a.keep, rounds_queued=a.rounds, strata=counts,
                   strata_rule="band_t x side; positive = cheap label malicious or unwanted",
                   fold_rows=len(fold), eligible_rows=len(eligible), earlier_slices_in_fold=held,
                   excluded=sorted(a.excludes),
                   inclusion="a stratum's first k files by order_in_stratum are a simple random sample: "
                             "k / n_eligible",
                   queue="one file per stratum per round, strata shuffled inside the round; queue_n is the "
                         "sample number",
                   labels_content_sha256=labels_hash, split_id=split, portal=PORTAL, rubric=RUBRIC,
                   blind=FOLD_BLIND)
    # The analysts' sheet: the queue in its order, and nothing that says what we think.
    sheet.write_text("\n".join(queue) + "\n")
    pd.DataFrame({"sha256": queue, "portal": [PORTAL.format(sha256=s) for s in queue], "verdict": "",
                  "confidence": "", "notes": "", "adjudicator": "", "adjudicated_at": ""}
                 ).to_csv(review, index=False)
    print("\n".join([*lines, f"rubric: {RUBRIC}",
                     f"analysts' sheet, in queue order: {review}  (hashes alone: {sheet})",
                     f"the draw with its strata and their sizes, not for the analysts: {out}"]))
    log.info("gold draw written", extra={"path": str(out), "rows": len(drawn)})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-group", type=int, help=f"files drawn per group (default {PER_GROUP})")
    ap.add_argument("--band", help=f"the band at T the slice is drawn from (default {BAND})")
    ap.add_argument("--continues", metavar="RUN", help="top that run's gold slice up instead of drawing anew")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--fold", choices=("test",), help="draw a slice across this fold of the run, every band")
    ap.add_argument("--slice", metavar="NAME",
                    help="with --fold: the slice's own name; its files go to data/gold/NAME/")
    ap.add_argument("--keep", type=int, help=f"with --fold: files recorded per stratum (default {FOLD_KEEP})")
    ap.add_argument("--rounds", type=int, help=f"with --fold: rounds of the queue (default {FOLD_ROUNDS})")
    ap.add_argument("--stream", type=int,
                    help="with --fold: the draw's own stream of the seed, beside POLYSCORE_RANDOM_SEED")
    ap.add_argument("--excludes", nargs="+", metavar="NAME",
                    help="with --fold: earlier slices, whose files are not eligible")
    ap.add_argument("--verify", action="store_true",
                    help="with --fold: recompute the slice's recorded draw and compare; writes nothing")
    a = _checked(ap.parse_args())
    if a.fold:
        _fold(a)
        return
    run = load_run()
    labels, lm = read_snapshot(run.dir / "labels.parquet")
    out = settings.path("gold", run.run_id, "draw.parquet")
    # A slice drawn across a fold is made once: --overwrite must not reach it through its name.
    if out.with_suffix(".manifest.json").is_file() and is_fold_draw(read_manifest(out)):
        raise SystemExit(f"{out} is of a slice drawn across a fold, which is made once: a run of that "
                         "name draws no band slice there")
    out = fresh(out, a.overwrite)
    out_dir = out.parent

    keep = ["sha256", "instance_number", "label_instance_number", "scoring_moment", "label_moment"]
    df = labels.merge(run.cohort[keep], on="sha256")
    rng = np.random.default_rng(settings.random_seed)
    earlier = _earlier(a.continues, a.band) if a.continues else None
    try:
        gold, report = draw(pools(df, a.band), a.per_group, rng, earlier)
    except ValueError as e:
        raise SystemExit(str(e)) from e
    groups = {g: {"label": str(GROUPS[g][0]), "reasons": list(GROUPS[g][1]), **r} for g, r in report.items()}
    if earlier is None:
        for v in groups.values():   # a plain draw has one share per group
            v["pi_gold"] = v["pi_new"]
    gold["pi_overall"] = gold["pi"] * gold["pi_gold"]
    gold = gold[COLUMNS]
    if gold["sha256"].duplicated().any():   # the groups are disjoint by construction
        raise SystemExit("a file was drawn into both groups")

    write_snapshot(gold, out, stage="03b_gold_draw", run_id=run.run_id, band=a.band, per_group=a.per_group,
                   continues=a.continues, groups=groups,
                   labels_content_sha256=lm.get("content_sha256"), portal=PORTAL,
                   rubric=RUBRIC,
                   blind="review.csv carries no group or label; the adjudicator reads that file only")
    # The adjudicator's sheet: a shuffled order and nothing that says what we think.
    order = rng.permutation(len(gold))
    shas = gold["sha256"].to_numpy()[order]
    review = pd.DataFrame({"sha256": shas, "portal": [PORTAL.format(sha256=s) for s in shas],
                           "verdict": "", "confidence": "", "notes": "", "adjudicator": "",
                           "adjudicated_at": ""})
    review.to_csv(out_dir / "review.csv", index=False)
    (out_dir / "hashes.txt").write_text("\n".join(shas) + "\n")
    carried = set(gold.loc[gold["carried_from"] != "", "sha256"])
    if earlier is not None:
        (out_dir / "new_hashes.txt").write_text("".join(f"{s}\n" for s in shas if s not in carried))

    h = gold["horizon_days"]
    kept = f"; {len(carried)} carried from run {a.continues}, {len(gold) - len(carried)} new"
    lines = [f"gold draw -- run {run.run_id}, band {a.band}: {len(gold)} files, seed {settings.random_seed}"
             + (kept if earlier else ""),
             *(f"  {g:8s} {v['drawn']:4d} of {v['eligible']:5d} eligible ({v['label']}: "
               f"{', '.join(v['reasons'])}), carried {v['carried']}, new {v['new']} at pi {v['pi_new']:.4f}"
               for g, v in groups.items()),
             f"horizon at the label scan (days): p50 {h.median():.0f}  min {h.min():.0f}  max {h.max():.0f}",
             f"rubric: {RUBRIC}",
             f"adjudicator's sheet: {out_dir / 'review.csv'}  (hashes alone: {out_dir / 'hashes.txt'})",
             f"the draw with its groups and probabilities, not for the adjudicator: {out}"]
    print("\n".join(lines))
    log.info("gold draw written", extra={"path": str(out), "rows": len(gold)})


if __name__ == "__main__":
    main()
