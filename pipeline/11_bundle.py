#!/usr/bin/env python3
"""Stage 11 — the bundle: a run's model as files a scorer reads

A scorer outside this repo cannot import it, so the model leaves as a folder: the trees in
LightGBM's text format, the columns in order, what the columns took from the training rows,
the calibrator, golden cases and a manifest with every file's hash (decisions/0029). The
stage fits nothing and reads no label.

THE ONE-FILE PATH IS CHECKED AGAINST THE MATRIX. A scorer builds one file's row at a time;
training built 1.3 million at once. With --pool-days and --records the stage rebuilds a sample
of the run's rows one file at a time from the pool's own evidence and stops unless every one
equals its row of features.parquet, value for value. Some of those rows become golden cases.

A BUNDLE IS NEVER COMMITTED HERE. It is written under data/bundles/, which git ignores, and
its model file names engines. --fixture writes a bundle of a small model fitted on made-up
rows with made-up engines instead: the layout and the code paths, and no number that means
anything.

Reads : data/runs/<run_id>/final/<key>.joblib + calibrator_<key>.joblib + final.manifest.json
        (or the same under models/), the static block's manifest, features.parquet,
        --pool-days, --records
Writes: data/bundles/<bundle_version>/, data/runs/<run_id>/reports/bundle_<bundle_version>.txt

Contract: specs/14-bundle.md, specs/04-pipeline.md (11 · bundle), decisions/0029.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import multiprocessing
import subprocess
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from polyscore_v2 import bundle as bundles
from polyscore_v2 import static_block
from polyscore_v2.config import ESTIMAND_VERSION, settings
from polyscore_v2.logging_setup import configure
from polyscore_v2.runs import load_run, read_manifest

log = configure()

#: Columns whose value says which state a row is in: the parity sample takes rows of every state.
STATES = ("sg_unsigned", "sg_mismatch", "sg_verified", "sg_verified_lapsed", "sg_chain_broken",
          "sg_failed_robust_verification", "sg_self_signed", "st_sec_count", "st_hdr_compile_unreadable",
          "st_hdr_compile_future", "st_hdr_compile_before_2000", "st_dbg_has_rich_header",
          "st_ver_claims_big_vendor", "n_unknown", "n_pup", "n_dual_use", "m_defined")
_WANTED: frozenset[str] = frozenset()
_WITH_RICH = False
_PINS: tuple[list[str], dict] = ([], {})


def _day_init(wanted: frozenset[str], with_rich: bool) -> None:
    global _WANTED, _WITH_RICH
    _WANTED, _WITH_RICH = wanted, with_rich


def day_file(path: str) -> tuple[list[tuple[str, str | None]], list[tuple[str, bytes]]]:
    """One day file of the pool: every row's rich-header value when asked, and the wanted rows' lines."""
    lines = subprocess.run(["zstd", "-dc", path], capture_output=True, check=True).stdout.splitlines()
    rich, kept = [], []
    for line in lines:
        row = json.loads(line)
        if _WITH_RICH:
            pe = (row.get("metadata") or {}).get("pefile") or {}
            rich.append((row["sha256"], pe.get("rich_header_hash_sha256")))
        if row["sha256"] in _WANTED:
            kept.append((row["sha256"], line))
    return rich, kept


def records_of(path: Path, wanted: frozenset[str]) -> dict[str, dict]:
    """The signature-read records of the wanted files; a file's last record stands."""
    marker, out = b'"sha256": "', {}
    if path.suffix == ".zst":
        process = subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE)
        stream = process.stdout
    else:
        process, stream = None, path.open("rb")
    with stream:
        for line in stream:
            at = line.rfind(marker)   # the record's own hash is its last: the nested ones sit under "lief"
            if at >= 0 and line[at + len(marker):at + len(marker) + 64].decode() in wanted:
                record = json.loads(line)
                out[record["sha256"]] = record
    if process is not None and process.wait():
        raise SystemExit(f"zstd could not read {path}")
    return out


def _row_init(columns: list[str], vocabulary: dict) -> None:
    global _PINS
    _PINS = (columns, vocabulary)


def one_row(task: tuple[bytes, dict | None]) -> np.ndarray:
    line, record = task
    return bundles.input_row(bundles.pool_evidence(json.loads(line), record), *_PINS)[0]


def sample(states: pd.DataFrame, n: int, seed: int) -> list[str]:
    """`n` files of the matrix: some of every state the state columns show, then at random."""
    rng = np.random.default_rng(seed)
    keys = states.drop(columns="sha256").apply(lambda c: np.where(c.isna(), -1.0, np.sign(c)))
    groups = keys.groupby(list(keys.columns), sort=True).indices
    per = max(n // max(len(groups), 1) // 2, 3)
    chosen: list[int] = []
    for rows in groups.values():
        chosen += list(rng.choice(rows, size=min(per, len(rows)), replace=False))
    rest = np.setdiff1d(np.arange(len(states)), chosen)
    need = max(n - len(chosen), 0)
    chosen += list(rng.choice(rest, size=min(need, len(rest)), replace=False))
    order = rng.permutation(len(chosen))
    return states["sha256"].to_numpy()[np.array(chosen)[order]].tolist()


def repo_state() -> dict:
    repo = Path(__file__).resolve().parent.parent

    def git(*args: str) -> str:
        done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
        return done.stdout.strip()

    return {"commit": git("rev-parse", "HEAD"),
            "dirty": bool(git("status", "--porcelain", "--untracked-files=no"))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", type=Path, default=None,
                    help="write a bundle of a small model fitted on made-up rows into this folder, and stop")
    ap.add_argument("--model", default="c_final",
                    help="the model's key: looked for under final/, then models/")
    ap.add_argument("--bundle-version", default=None, help="default: <run_id>.<model>.<UTC date>")
    ap.add_argument("--pool-days", type=Path, default=None, help="the pool's days/ folder of <day>.jsonl.zst")
    ap.add_argument("--records", type=Path, default=None,
                    help="the signature read's records, .jsonl or .jsonl.zst")
    ap.add_argument("--parity", type=int, default=2000, help="rows rebuilt one file at a time and compared")
    ap.add_argument("--golden-rows", type=int, default=200, help="how many of them become golden input cases")
    ap.add_argument("--processes", type=int, default=8)
    ap.add_argument("--allow-dirty", action="store_true", help="export from a tree with uncommitted changes")
    a = ap.parse_args()
    if a.fixture is not None:
        made = bundles.fixture(a.fixture)
        print(f"fixture bundle -- {made.folder}: {made.manifest['bundle_version']}, hash {made.hash}\n"
              f"{'':15s}made-up rows and made-up engines: no score means anything")
        return

    run = load_run()
    state = repo_state()
    if state["dirty"] and not a.allow_dirty:
        raise SystemExit("the tree has uncommitted changes: commit them, or pass --allow-dirty to "
                         "record that")
    homes = (run.dir / "final", run.dir / "models")
    where = next((d for d in homes if (d / f"{a.model}.joblib").exists()), None)
    if where is None:
        raise SystemExit(f"no model ({a.model}) under final/ or models/ of run {run.run_id}")
    fitted = joblib.load(where / f"{a.model}.joblib")
    if fitted["impute"] or not hasattr(fitted["model"], "booster_"):
        raise SystemExit(f"({a.model}) is not a LightGBM model: only the trees have a text format")
    columns = list(fitted["columns"])
    cal_path = where / f"calibrator_{a.model}.joblib"
    if not cal_path.exists():
        raise SystemExit(f"{cal_path} is not there: the model has no calibrator")
    cal = joblib.load(cal_path)
    fit_manifest = read_manifest(where / ("final" if where.name == "final" else "models"))
    features_manifest = read_manifest(run.dir / "features")
    block_path = Path(features_manifest.get("static_block") or run.dir / "static_block.parquet")
    block_manifest = read_manifest(block_path if block_path.with_suffix(".manifest.json").exists()
                                   else run.dir / "static_block.parquet")
    vocabulary = {k: list(v) for k, v in block_manifest["vocabulary"].items()}
    version = a.bundle_version or f"{run.run_id}.{a.model}.{dt.datetime.now(dt.UTC):%Y%m%d}"
    folder = settings.path("bundles", version)
    if folder.exists():
        raise SystemExit(f"{folder} exists; a bundle is written once -- give another --bundle-version")

    checks: dict = {"parity": "not run: no --pool-days and --records"}
    golden_rows: dict[str, np.ndarray] = {}
    pinned = bool(vocabulary.get(static_block.RICH_ABSENT))
    if a.pool_days is None or a.records is None:
        if not pinned:
            raise SystemExit("the static block's manifest does not say which value stands for no rich "
                             "header, and only the pool's day files can: pass --pool-days and --records")
    else:
        days = sorted(str(p) for p in a.pool_days.glob("*/*.jsonl.zst"))
        if not days:
            raise SystemExit(f"no day files under {a.pool_days}")
        present = [c for c in STATES if c in columns]
        states = pd.read_parquet(run.dir / "features.parquet", columns=["sha256", *present])
        wanted = sample(states, a.parity, settings.random_seed)
        with multiprocessing.Pool(a.processes, _day_init, (frozenset(wanted), not pinned)) as pool:
            parts = pool.map(day_file, days, chunksize=4)
        lines = {sha: line for _, kept in parts for sha, line in kept}   # a file's last row stands, as in 03d
        if set(lines) != set(wanted):
            raise SystemExit(f"{len(set(wanted) - set(lines))} sampled files are not in the pool's day files")
        if not pinned:
            rich = pd.Series(dict(pair for found, _ in parts for pair in found), dtype=object)
            mine = states["sha256"].map(rich)
            absent = static_block._commonest(mine)
            expect = ((mine.fillna("") != "") & (mine != absent)).astype("float32").where(mine.notna())
            stored = states["st_dbg_has_rich_header"]
            off = int((expect.isna() != stored.isna()).sum() + (expect.fillna(-1) != stored.fillna(-1)).sum())
            if off:
                raise SystemExit(f"the rich-header column of {off} rows is not what the day files give")
            vocabulary[static_block.RICH_ABSENT] = [absent]
            checks["rich_absent"] = {"from": "the pool's day files, as stage 03d fits it",
                                     "rows_checked_against_the_matrix": int(len(states)), "rows_differing": 0}
            del rich, mine
        del parts
        records = records_of(a.records, frozenset(wanted))
        want = pd.read_parquet(run.dir / "features.parquet", columns=["sha256", *columns],
                               filters=[("sha256", "in", wanted)]).set_index("sha256").loc[wanted]
        tasks = [(lines[sha], records.get(sha)) for sha in wanted]
        with multiprocessing.Pool(a.processes, _row_init, (columns, vocabulary)) as pool:
            got = np.vstack(pool.map(one_row, tasks, chunksize=16))
        off = bundles.differing(got, want.to_numpy(dtype="float64"))
        by_column = {c: int(n) for c, n in zip(columns, off.sum(axis=0), strict=True)
                     if n and not c.startswith("engine_")}
        checks["parity"] = {"rows": len(wanted), "columns": len(columns),
                            "rows_differing": int(off.any(axis=1).sum()), "cells_differing": int(off.sum()),
                            "without_a_signature_record": len(wanted) - len(records)}
        if off.any():
            in_engines = int(off[:, [c.startswith("engine_") for c in columns]].sum())
            raise SystemExit(f"the one-file path differs from the matrix on {int(off.any(axis=1).sum())} of "
                             f"{len(wanted)} rows ({in_engines} cells in engine columns; others: "
                             f"{by_column}). No bundle was written.")
        golden_rows = {f"row-{i + 1:04d}": want.iloc[i].to_numpy(dtype="float64")
                       for i in range(min(a.golden_rows, len(wanted)))}
        log.info("parity held", extra=checks["parity"])

    moments = pd.to_datetime(run.cohort["scoring_moment"])
    fitted_on = fit_manifest.get("calibrator", {}).get("calibration_set", "the validate fold")
    made = bundles.write(
        folder, bundle_version=version, model=fitted["model"], columns=columns, vocabulary=vocabulary,
        calibrators=[{"id": "standin" if cal.provisional else "adjudicated", "a": cal.a, "b": cal.b,
                      "status": "provisional" if cal.provisional else "adjudicated", "n_fit": cal.n_fit,
                      "fitted_on": fitted_on}],
        golden_rows=golden_rows, checks=checks,
        source={"repo": "polyscore-v2", **state, "run_id": run.run_id, "stage": fit_manifest.get("stage"),
                "model": a.model, "fitted_at": fit_manifest.get("written_at"),
                "estimand_version": fit_manifest.get("estimand_version", ESTIMAND_VERSION),
                "split_id": fit_manifest.get("split_id"), "random_seed": fit_manifest.get("random_seed"),
                "params": fitted.get("params"), "n_train": fit_manifest.get("n_train"),
                "fitted_on": fitted.get("fitted_on"), "held_out": fit_manifest.get("held_out"),
                "label": "the stand-in: engine consensus at a later scan, grade 1",
                "positive_class": ["malicious", "unwanted"]},
        frame={"file_families_trained": ["pe"],
               "min_definite_verdicts": run.cohort_manifest.get("min_definite"), "memory_images": "left out",
               "first_scans": [f"{moments.min():%Y-%m-%d}", f"{moments.max():%Y-%m-%d}"]})

    m = made.manifest
    main_model = m["models"]["main"]
    size = sum(f["bytes"] for f in m["files"].values())
    parity = checks["parity"]
    by_group = ", ".join(f"{n} {g}" for g, n in main_model["groups"].items())
    L = [f"bundle -- run {run.run_id}: ({a.model}) as {version}",
         f"{'':10s}folder {made.folder}",
         f"{'':10s}hash   {made.hash}",
         f"{'':10s}{main_model['n_trees']} trees over {main_model['n_features']} columns ({by_group}), "
         f"{main_model['n_engines']} engines; {len(m['files'])} files, {size / 1e6:.1f} MB",
         f"{'':10s}calibrator ({main_model['default_calibrator']}): a={cal.a:+.4f} b={cal.b:+.4f}"
         + (", PROVISIONAL" if m["provisional"] else ""),
         f"{'':10s}golden cases: {m['golden']['evidence']['n']} of made-up evidence, "
         f"{m['golden']['inputs']['n']} input rows; replayed through the written files",
         f"{'':10s}one-file path against the matrix: "
         + (f"{parity['rows']} rows x {parity['columns']} columns, {parity['cells_differing']} cells differ"
            if isinstance(parity, dict) else parity),
         f"{'':10s}the stored model scores {m['checks']['stored_model_against_fitted']:.3g} from the fitted "
         "one at most, over the golden rows",
         f"{'':10s}THE FOLDER IS NOT FOR THIS REPO: its model file names engines"]
    text = "\n".join(L) + "\n"
    (run.dir / "reports").mkdir(exist_ok=True)
    (run.dir / "reports" / f"bundle_{version}.txt").write_text(text)
    print(text)
    log.info("bundle written", extra={"dir": str(made.folder), "hash": made.hash})


if __name__ == "__main__":
    main()
