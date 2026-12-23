"""The gold slice: its two draws, the adjudicator's verdicts, and the shares and intervals read from them.

One draw takes files of one band at T, at random, in two groups by the cheap label. Such a slice
can continue an earlier one: the earlier files that are still eligible stay, and each group is
filled back up at random. The other draw goes across a fold of a run, every band: each stratum
of band and label side is put in one random order, and the analysts read a queue that takes one
file per stratum per round, so that any prefix of it is a stratified sample. A part of such a
slice gets its weights when it is signed off, and it is read in scopes: the fold, each band,
and the two bands between the clean and the consensus one together.
see specs/04-pipeline.md § Stage contracts
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass

import numpy as np
import pandas as pd

from polyscore_v2.labels import BANDS_AT_T, Grade, Label, is_positive
from polyscore_v2.metrics import auc
from polyscore_v2.splits import joined

#: The four verdicts, in the order the reports print them.
VERDICTS = tuple(str(v) for v in (Label.MALICIOUS, Label.UNWANTED, Label.UNDECIDABLE, Label.BENIGN))
CONFIDENCES = ("high", "medium", "low")
#: The columns the import reads from the adjudicator's table; its other columns are notes.
TABLE_COLUMNS = ("n", "sha256", "group", "verdict", "confidence")
#: What a label of record rests on: the analyst's own verdict, the file's content, an analysed
#: twin's verdict, or a third reader's. see specs/03-labels.md § How the gold slice is adjudicated
BASES = ("analyst", "content", "copy", "tiebreak")
#: The two columns a table may add: what the analyst concluded, and what the label rests on.
OPTIONAL_COLUMNS = ("analyst_verdict", "basis")
#: The family markers a test row carries beside its scores, in the order stage 09 writes them.
FAMILY_MARKERS = ("family_in_train", "family_in_refit")

#: group -> (the cheap label, its reasons) that make a file eligible
GROUPS = {
    "accrued": (Label.MALICIOUS, ("grew", "consensus")),
    "stayed": (Label.BENIGN, ("stayed_contested",)),
}

#: The sides of the cheap label in a draw across a fold: a stratum is named `<band_t>|<side>`.
SIDES = ("positive", "benign")
#: What the import of a fold slice's part adds to each row: the file's stratum, the files of it
#: that are signed off, its size, and the inclusion probability k / n_eligible.
FOLD_PART = ("gold_stratum", "k", "n_eligible", "pi_gold")
#: The two bands a fold slice is also read in together, as one scope beside each of them.
FOLD_PAIR = ("contested", "leaning_malicious")


@dataclass(frozen=True)
class Earlier:
    """An earlier gold draw that a new one continues: its files, and every file of its pools."""

    run_id: str
    drawn: frozenset[str]
    #: sha256 -> the group whose pool held the file when the earlier slice was drawn
    pool: Mapping[str, str]


def pools(labelled: pd.DataFrame, band: str) -> dict[str, pd.DataFrame]:
    """Each group's eligible files of the band, in sha256 order."""
    in_band = labelled[labelled["band_t"] == band]
    out = {}
    for group, (label, reasons) in GROUPS.items():
        eligible = (in_band["label"] == str(label)) & in_band["reason"].isin(reasons)
        out[group] = in_band[eligible].sort_values("sha256")
    return out


def draw(
    by_group: Mapping[str, pd.DataFrame],
    per_group: int,
    rng: np.random.Generator,
    earlier: Earlier | None = None,
) -> tuple[pd.DataFrame, dict[str, dict]]:
    """`per_group` files of each pool, with `group`, `n_eligible`, `pi_gold` and `carried_from`.

    With `earlier`, its files still in a pool are kept and the group is filled from the rest
    of the pool. Returns the slice and a report per group. Raises ValueError when a pool cannot
    fill its group, or holds more earlier files than the group takes.
    """
    parts, report = [], {}
    for group, pool in by_group.items():
        n = len(pool)
        kept = np.zeros(n, dtype=bool) if earlier is None else pool["sha256"].isin(earlier.drawn).to_numpy()
        need = per_group - int(kept.sum())
        rest = np.flatnonzero(~kept)
        if need < 0:
            raise ValueError(f"group {group!r} holds {int(kept.sum())} earlier files, {per_group} asked")
        if len(rest) < need:
            raise ValueError(f"{n} eligible files in group {group!r}, {per_group} asked")
        new = rest[np.sort(rng.choice(len(rest), size=need, replace=False))]
        p_new = need / len(rest) if len(rest) else 0.0
        p_kept = pd.Series(0.0, index=pool.index)
        cells: dict[str, dict] = {}
        if earlier is not None:
            was = pool["sha256"].map(earlier.pool)
            if was[kept].isna().any():
                raise ValueError(f"group {group!r}: an earlier file is not in the earlier pools")
            # An earlier file is a random one of its cell: the files here that shared its earlier pool.
            carried = pd.Series(kept, index=pool.index)
            p_kept = (carried.groupby(was).transform("sum") / was.groupby(was).transform("size")).fillna(0.0)
            cells = {
                str(cell): {"in_pool": int(len(rows)), "carried": int(carried[rows.index].sum())}
                for cell, rows in was.dropna().groupby(was.dropna())
            }
        chosen = np.sort(np.concatenate([np.flatnonzero(kept), new]))
        take = pool.iloc[chosen].copy()
        take["group"], take["n_eligible"] = group, n
        # Kept in the earlier phase, or passed over there and drawn in this one.
        take["pi_gold"] = (p_kept + (1.0 - p_kept) * p_new).iloc[chosen].to_numpy()
        take["carried_from"] = np.where(kept[chosen], earlier.run_id if earlier else "", "")
        parts.append(take)
        report[group] = {"eligible": n, "drawn": per_group, "carried": int(kept.sum()), "new": need,
                         "pi_new": p_new, "earlier_pools": cells}
    return pd.concat(parts, ignore_index=True), report


def _side(label: pd.Series) -> pd.Series:
    """`positive` where the cheap label is of the training target's positive class, malicious or
    unwanted, and `benign` for any other label."""
    return pd.Series(np.where(is_positive(label.astype(str)), "positive", "benign"), index=label.index)


def fold_strata(labelled: pd.DataFrame) -> pd.Series:
    """Each file's stratum in a draw across a fold, `<band_t>|<side>`: its band at T and the side
    of its cheap label, `positive` for malicious or unwanted and `benign` for any other label.
    Raises ValueError when a file has no band at T or no label.
    see specs/04-pipeline.md § Stage contracts"""
    if labelled[["band_t", "label"]].isna().any(axis=None):
        raise ValueError("a file has no band at T or no label")
    return labelled["band_t"].astype(str) + "|" + _side(labelled["label"])


def fold_eligible(labelled: pd.DataFrame, earlier: Mapping[str, Collection[str]]
                  ) -> tuple[pd.DataFrame, dict[str, int]]:
    """The files a draw across a fold may take: the fold's files that are in no earlier slice, each
    with its `side` and its `gold_stratum`.

    `labelled` is the fold, one row per file, with `sha256`, `label`, `band_t` and `trainable`;
    `earlier` gives the files of each earlier slice by its name: for a slice that was itself drawn
    across a fold, every file it recorded (`is_fold_draw`). Also returned: how many files of
    the fold each earlier slice holds, a file of two slices counted in both. Raises ValueError
    when the fold holds a file twice or a row that is not trainable.
    see specs/04-pipeline.md § Stage contracts"""
    if labelled["sha256"].duplicated().any():
        raise ValueError("the fold holds a file twice")
    if not labelled["trainable"].all():
        raise ValueError("the fold holds a row that is not trainable")
    in_fold = set(labelled["sha256"])
    held = {name: len(set(files) & in_fold) for name, files in earlier.items()}
    taken = set().union(*earlier.values())
    eligible = labelled[~labelled["sha256"].isin(taken)].copy()
    eligible["side"] = _side(eligible["label"])
    eligible["gold_stratum"] = fold_strata(eligible)
    return eligible, held


def fold_draw(eligible: pd.DataFrame, rng: np.random.Generator, *, keep: int, rounds: int
              ) -> tuple[pd.DataFrame, list[str], dict[str, dict[str, int]]]:
    """A draw across a fold: every stratum in one random order, and the queue the analysts read.

    The files of each `gold_stratum` are put in sha256 order and permuted once. The first `keep`
    of that order are recorded, with `order_in_stratum` from 0 and `n_eligible`, the stratum's
    size. The queue has `rounds` rounds: each takes one file per stratum, the strata in a fresh
    random order, and a stratum gives its file number r in round r while it has one recorded.
    `queue_n` is a file's place in the queue from 1, 0 for a file recorded and not queued, and
    `round` is `order_in_stratum + 1`.

    Returns the recorded rows sorted by `queue_n`, stratum and order, the queued files in queue
    order, and each stratum's `eligible` and `recorded` counts. A stratum's first k files are a
    simple random sample of it, so any prefix of the queue is a stratified sample. Raises
    ValueError when no file is eligible, a file is eligible twice or has no stratum, or the
    queue is asked for no round or for more rounds than `keep`.
    see specs/04-pipeline.md § Stage contracts"""
    if keep < 1 or not 1 <= rounds <= keep:
        raise ValueError(f"keep {keep}, rounds {rounds}: both are at least 1, and a round past the files "
                         "recorded per stratum would be empty")
    if eligible.empty:
        raise ValueError("no file is eligible")
    if eligible["sha256"].duplicated().any() or eligible["gold_stratum"].isna().any():
        raise ValueError("a file is eligible twice, or has no stratum")
    parts, counts = [], {}
    # The calls on the generator fix a recorded draw: one per stratum in name order, then one
    # per round. A call more, a call fewer or a call in another place draws other files.
    for name in sorted(eligible["gold_stratum"].unique()):
        pool = eligible[eligible["gold_stratum"] == name].sort_values("sha256").reset_index(drop=True)
        order = rng.permutation(len(pool))
        kept = pool.iloc[order[:keep]].copy()
        kept["order_in_stratum"] = np.arange(len(kept))
        kept["n_eligible"] = len(pool)
        parts.append(kept)
        counts[name] = {"eligible": int(len(pool)), "recorded": int(len(kept))}
    drawn = pd.concat(parts, ignore_index=True)

    names = sorted(counts)
    queue: list[tuple[str, int]] = []
    for r in range(rounds):
        for i in rng.permutation(len(names)):
            if r < counts[names[i]]["recorded"]:
                queue.append((names[i], r))
    position = {key: n for n, key in enumerate(queue, 1)}
    drawn["queue_n"] = [position.get(key, 0)
                        for key in zip(drawn["gold_stratum"], drawn["order_in_stratum"], strict=True)]
    drawn["round"] = drawn["order_in_stratum"] + 1
    drawn = drawn.sort_values(["queue_n", "gold_stratum", "order_in_stratum"]).reset_index(drop=True)
    files = drawn.loc[drawn["queue_n"] > 0, "sha256"].tolist()
    if len(set(files)) != len(files) or len(files) != len(queue):
        raise ValueError("the queue is not one row per file")
    return drawn, files, counts


def is_fold_draw(manifest: Mapping) -> bool:
    """Whether a draw's manifest is of a slice drawn across a fold: such a manifest carries a
    `fold`. A later draw across a fold leaves that slice out with every file it recorded, not
    with its queue alone, because a top-up of it reads further down the recorded order.
    see specs/04-pipeline.md § Stage contracts"""
    return "fold" in manifest


def _need(frame: pd.DataFrame, columns: Sequence[str], what: str) -> None:
    """Raises ValueError when the frame lacks one of the columns."""
    missing = [c for c in columns if c not in frame.columns]
    if missing:
        raise ValueError(f"{what} has no column {missing}")


def fold_queue(drawn: pd.DataFrame) -> list[str]:
    """The queue of a draw across a fold, as its `hashes.txt` lists it: the files whose `queue_n`
    is above 0, in that order. Raises ValueError unless those numbers run from 1 without a gap or
    a repeat.
    see specs/04-pipeline.md § Stage contracts"""
    _need(drawn, ("sha256", "queue_n"), "the draw")
    queued = drawn.loc[drawn["queue_n"] > 0].sort_values("queue_n")
    if queued["queue_n"].tolist() != list(range(1, len(queued) + 1)):
        raise ValueError("the queue numbers of the draw do not run from 1 without a gap or a repeat")
    return queued["sha256"].tolist()


def fold_part(drawn: pd.DataFrame, files: Sequence[str]) -> tuple[pd.DataFrame, dict[str, dict[str, int]]]:
    """The weights of a signed-off part of a slice drawn across a fold. They exist only once the
    part is known.

    `drawn` is the recorded draw and `files` the signed-off files. Within every stratum those
    files must be exactly its first k by `order_in_stratum`, for a k that may differ between
    strata and may be 0: the first k files of a stratum are a simple random sample of it, each
    with the inclusion probability k / n_eligible. Returns one row per file in the order given,
    with `sha256`, `gold_stratum`, `k`, `n_eligible` and `pi_gold`, and for every stratum of the
    draw its `eligible` and `signed_off` counts.

    Raises ValueError when a file is given twice or is not of the draw, when the draw does not
    hold each stratum as one order from 0 with one size, and when the files of a stratum are not
    its first k. That message counts the strata, and names neither a stratum nor a file.
    see specs/04-pipeline.md § Stage contracts"""
    _need(drawn, ("sha256", "gold_stratum", "order_in_stratum", "n_eligible"), "the draw")
    files = [str(f) for f in files]
    if len(set(files)) != len(files):
        raise ValueError("a file is signed off twice")
    if drawn["sha256"].duplicated().any() or drawn["gold_stratum"].isna().any():
        raise ValueError("the draw holds a file twice, or a file with no stratum")
    drawn = drawn.reset_index(drop=True)
    signed = drawn["sha256"].isin(set(files)).to_numpy()
    if int(signed.sum()) != len(files):
        raise ValueError(f"{len(files) - int(signed.sum())} of the {len(files)} signed-off files are not "
                         "files of the draw")
    strata: dict[str, dict[str, int]] = {}
    failing = 0
    for name, rows in drawn.groupby("gold_stratum", sort=True):
        order, sizes = rows["order_in_stratum"].to_numpy(), rows["n_eligible"].unique()
        if len(sizes) != 1 or sorted(order) != list(range(len(rows))) or len(rows) > sizes[0]:
            raise ValueError("the draw does not hold each stratum as one order from 0 with one size")
        chosen = signed[rows.index]
        k = int(chosen.sum())
        # A file past place k is signed off only where an earlier file of the stratum is not.
        failing += bool((order[chosen] >= k).any())
        strata[str(name)] = {"eligible": int(sizes[0]), "signed_off": k}
    if failing:
        raise ValueError(f"in {failing} of the {len(strata)} strata the signed-off files are not the "
                         "stratum's first k by order_in_stratum: a file was passed over there, and a "
                         "later file of its stratum is signed off")
    stratum = drawn.set_index("sha256")["gold_stratum"].astype(str).reindex(files)
    out = pd.DataFrame({"sha256": files, "gold_stratum": stratum.to_numpy()})
    out["k"] = [strata[s]["signed_off"] for s in out["gold_stratum"]]
    out["n_eligible"] = [strata[s]["eligible"] for s in out["gold_stratum"]]
    out["pi_gold"] = out["k"] / out["n_eligible"]
    return out, strata


def _kind(dtype: object) -> str:
    """The kind of a column's dtype. Two dtypes of one kind compare value for value exactly."""
    for kind, test in (("bool", pd.api.types.is_bool_dtype), ("integer", pd.api.types.is_integer_dtype),
                       ("float", pd.api.types.is_float_dtype),
                       ("datetime", pd.api.types.is_datetime64_any_dtype)):
        if test(dtype):
            return kind
    return "text" if pd.api.types.is_string_dtype(dtype) else str(dtype)


def _equal(a: pd.Series, b: pd.Series) -> np.ndarray:
    """Row by row, whether two columns hold the same value. Two missing values are the same, and
    no value is the same across two kinds of dtype: an integer read as a float can lose digits."""
    a, b = a.reset_index(drop=True), b.reset_index(drop=True)
    if _kind(a.dtype) != _kind(b.dtype):
        return np.zeros(len(a), dtype=bool)
    try:
        same = (a == b).to_numpy(dtype=bool, na_value=False)
    except (TypeError, ValueError, NotImplementedError):
        same = np.zeros(len(a), dtype=bool)
    return same | (a.isna() & b.isna()).to_numpy()


def draw_differences(recorded: pd.DataFrame, recomputed: pd.DataFrame) -> dict:
    """Where a recomputed draw departs from the recorded one, row for row in the order given:
    counts and column names, never a row.

    `rows` is the two lengths, and `only_recorded` and `only_recomputed` the columns one frame
    lacks. Over the columns and rows both hold, `columns` names those in which a value differs
    and `rows_differing` counts the rows that hold such a value. `dtypes` gives the columns whose
    dtype differs, which is no difference of values while the two are of one kind, and
    `column_order` says whether the shared columns come in the same order. `same` is True when
    the frames hold the same columns and rows and no value differs.
    see specs/04-pipeline.md § Stage contracts"""
    shared = [c for c in recorded.columns if c in recomputed.columns]
    n = min(len(recorded), len(recomputed))
    differs, columns = np.zeros(n, dtype=bool), []
    for column in shared:
        off = ~_equal(recorded[column].iloc[:n], recomputed[column].iloc[:n])
        if off.any():
            columns.append(column)
            differs |= off
    out = {
        "rows": [len(recorded), len(recomputed)],
        "only_recorded": [c for c in recorded.columns if c not in recomputed.columns],
        "only_recomputed": [c for c in recomputed.columns if c not in recorded.columns],
        "columns": columns,
        "rows_differing": int(differs.sum()),
        "dtypes": {c: [str(recorded[c].dtype), str(recomputed[c].dtype)] for c in shared
                   if recorded[c].dtype != recomputed[c].dtype},
        "column_order": shared == [c for c in recomputed.columns if c in recorded.columns],
    }
    out["same"] = not (len(recorded) != len(recomputed) or out["only_recorded"] or out["only_recomputed"]
                       or columns)
    return out


def _cluster(group: str, n: int) -> str:
    """The adjudicator's group as one name per program: `A (A1 form)` is `A`, a single file is itself."""
    name = group.split(" (")[0].strip()
    return f"single:{n}" if not name or name.startswith("single") else name


def _part_lines(lines: Collection[int], n_sheet: int) -> list[int]:
    """The sheet lines a part names, in order. Raises ValueError when it names none, names a line
    twice, or names a line the sheet does not have."""
    numbers = sorted(int(n) for n in lines)
    if not numbers:
        raise ValueError("the part names no line of the sheet")
    if len(set(numbers)) != len(numbers):
        raise ValueError("the part names a line of the sheet twice")
    if numbers[0] < 1 or numbers[-1] > n_sheet:
        raise ValueError(f"the part names a line outside the sheet's {n_sheet}")
    return numbers


def verdict_rows(table: pd.DataFrame, sheet: Sequence[str], content: pd.DataFrame | None = None,
                 lines: Collection[int] | None = None) -> pd.DataFrame:
    """The adjudicator's table as grade-3 rows, in sheet order.

    Refused unless it holds every file of the sheet once and no other, each on the line number the
    sheet gave it. `lines` names the sheet lines (from 1) of a slice signed off in part: the table
    must then hold exactly the files on those lines, and the rows are those files alone. `content`
    gives files that cannot start the label their content would carry.

    Two columns are optional. `basis` says what a label rests on (BASES; `analyst` when absent),
    and `analyst_verdict` what the analyst concluded (the verdict when absent; empty for a copy no
    analyst read). The rows carry them as `basis` and `analyst_label`.
    """
    missing = [c for c in TABLE_COLUMNS if c not in table.columns]
    if missing:
        raise ValueError(f"the verdict table has no column {missing}")
    given = [c for c in OPTIONAL_COLUMNS if c in table.columns]
    rows = table[[*TABLE_COLUMNS, *given]].copy()
    rows["n"] = rows["n"].astype(int)
    for column in ("sha256", "group", "verdict", "confidence", *given):
        rows[column] = rows[column].astype(str).str.strip()
    if rows["sha256"].duplicated().any() or rows["n"].duplicated().any():
        raise ValueError("the verdict table holds a file or a line number twice")
    numbers = list(range(1, len(sheet) + 1)) if lines is None else _part_lines(lines, len(sheet))
    files = [sheet[n - 1] for n in numbers]
    if set(rows["sha256"]) != set(files) or len(rows) != len(files):
        held = (f"the sheet {len(sheet)}" if lines is None
                else f"the part {len(files)} of the sheet's {len(sheet)} lines")
        raise ValueError(f"the verdict table holds {len(rows)} files and {held}, "
                         "and they are not the same files")
    rows = rows.sort_values("n").reset_index(drop=True)
    if rows["n"].tolist() != numbers or rows["sha256"].tolist() != files:
        raise ValueError("a file is not on the line number the sheet gave it")
    for column, allowed in (("verdict", VERDICTS), ("confidence", CONFIDENCES)):
        bad = sorted(set(rows[column]) - set(allowed))
        if bad:
            raise ValueError(f"{column} outside {allowed}: {bad}")
    basis = rows["basis"] if "basis" in rows else pd.Series("analyst", index=rows.index)
    analyst = rows["analyst_verdict"] if "analyst_verdict" in rows else rows["verdict"]
    bad = sorted(set(basis) - set(BASES))
    if bad:
        raise ValueError(f"basis outside {BASES}: {bad}")
    bad = sorted(set(analyst) - set(VERDICTS) - {""})
    if bad:
        raise ValueError(f"analyst_verdict outside {VERDICTS}: {bad}")
    if ((analyst == "") & (basis != "copy")).any():
        raise ValueError("an analyst's verdict is empty on a basis other than copy")
    if ((basis == "analyst") & (analyst != rows["verdict"])).any():
        raise ValueError("a label rests on the analyst, and the analyst's verdict is another")
    undecidable = str(Label.UNDECIDABLE)
    if ((basis == "content") & ~((analyst == undecidable) & (rows["verdict"] != undecidable))).any():
        raise ValueError("a label rests on the content, unless the analyst's verdict is undecidable and "
                         "the label is not")
    out = pd.DataFrame({
        "sha256": rows["sha256"], "n": rows["n"], "label": rows["verdict"], "grade": int(Grade.ADJUDICATED),
        "confidence": rows["confidence"], "group": rows["group"],
        "cluster": [_cluster(g, n) for g, n in zip(rows["group"], rows["n"], strict=True)],
        "label_by_content": rows["verdict"],
        "basis": basis, "analyst_label": analyst.mask(analyst == ""),
    })
    if content is not None:
        by_n = content.assign(n=content["n"].astype(int)).set_index("n")["label"].astype(str).str.strip()
        if by_n.index.duplicated().any() or not set(by_n.index) <= set(out["n"]):
            raise ValueError("the content table names a line twice, or a line the sheet does not have")
        if not set(by_n) <= set(VERDICTS):
            raise ValueError(f"a content label outside {VERDICTS}")
        named = out["n"].isin(by_n.index)
        if (out.loc[named, "label"] != str(Label.UNDECIDABLE)).any():
            raise ValueError("a content label is given for a file whose verdict is not undecidable")
        out.loc[named, "label_by_content"] = out.loc[named, "n"].map(by_n)
    return out


def shares(values: np.ndarray, weights: np.ndarray, of: Sequence[str] = VERDICTS) -> dict[str, float]:
    """The weighted share of each value. NaN for every one when no weight is left."""
    values, weights = np.asarray(values), np.asarray(weights, dtype="float64")
    total = weights.sum()
    return {v: float(weights[values == v].sum() / total) if total > 0 else float("nan") for v in of}


def with_family(program: pd.Series, family: pd.Series, gold_rows: np.ndarray) -> np.ndarray:
    """Fold groups that keep a gold file's family out of its training folds as well: the programs,
    joined through each family string a gold row carries. A string no gold row carries joins
    nothing, so a row that shares none keeps its program."""
    named = family.where(family.notna() & (family != ""))
    carried = set(named.iloc[gold_rows].dropna())
    return joined([program, named.where(named.isin(carried))])


def rows_of_slice(test: pd.DataFrame, scores: Mapping[str, np.ndarray], files: Collection[str],
                  keep: Sequence[str] = ()) -> pd.DataFrame:
    """The test rows that are files of a gold slice, each with the score every model gave it when
    the fold was opened: `sha256`, the `keep` columns, one column per model.
    see specs/04-pipeline.md § Stage contracts"""
    rows = test["sha256"].isin(set(files)).to_numpy()
    out = test.loc[rows, ["sha256", *keep]].reset_index(drop=True)
    for key, score in scores.items():
        out[key] = np.asarray(score, dtype="float64")[rows]
    return out


def slice_from_kept(kept: pd.DataFrame, manifest: Mapping, files: Collection[str]) -> pd.DataFrame:
    """A gold slice's test rows cut from the scores stage 09 kept for every test row, in the shape
    `rows_of_slice` gives at an opening: `sha256`, the family markers the kept rows carry, one
    column per model the kept manifest names. No label and no probability leaves with them.
    Raises ValueError when the manifest names no model, or one the rows have no column for.
    see specs/04-pipeline.md § Stage contracts"""
    models = list(manifest.get("models") or [])
    if not models:
        raise ValueError("names no model")
    lacking = [m for m in models if m not in kept.columns]
    if lacking:
        raise ValueError(f"has no column for the models {lacking}")
    markers = [m for m in FAMILY_MARKERS if m in kept.columns]
    return rows_of_slice(kept, {m: kept[m].to_numpy() for m in models}, files, keep=markers)


def scores_for_slice(scored: pd.DataFrame, manifest: Mapping, *, split_id: str | None,
                     draw_hash: str | None, files: Sequence[str]) -> pd.DataFrame:
    """A slice's scores from the test read, one row per file in the slice's order. Raises ValueError
    unless they were written from this split and for this draw, and hold every file once."""
    if manifest.get("split_id") != split_id:
        raise ValueError(f"written from split {manifest.get('split_id')}, and splits/ holds {split_id}")
    if manifest.get("draw_content_sha256") != draw_hash:
        raise ValueError("written for another draw of the slice")
    models = list(manifest.get("models") or [])
    if not models:
        raise ValueError("names no model")
    if scored["sha256"].duplicated().any():
        raise ValueError("holds a file twice")
    out = scored.set_index("sha256").reindex(list(files))
    short = int(out[models].isna().any(axis=1).sum())
    if short:
        raise ValueError(f"{short} of the slice's {len(out)} files have no score")
    return out.reset_index()


def resamples(strata: np.ndarray, clusters: np.ndarray, n: int, rng: np.random.Generator, *,
              by: str) -> Iterator[np.ndarray]:
    """Row positions of `n` bootstrap resamples: files drawn within their stratum (`file`), or
    whole clusters drawn with every file they hold (`program`)."""
    strata, clusters = np.asarray(strata), np.asarray(clusters)
    if by == "file":
        parts = [np.flatnonzero(strata == s) for s in pd.unique(strata)]
        for _ in range(n):
            yield np.concatenate([rng.choice(rows, size=len(rows), replace=True) for rows in parts])
    elif by == "program":
        members = [np.flatnonzero(clusters == c) for c in pd.unique(clusters)]
        for _ in range(n):
            yield np.concatenate([members[i] for i in rng.integers(0, len(members), len(members))])
    else:
        raise ValueError(f"resample by 'file' or 'program', not {by!r}")


def interval(values: Sequence[float], level: float = 0.95) -> tuple[float, float]:
    """The percentile interval of the values that are numbers; NaN when fewer than two are."""
    v = np.asarray(values, dtype="float64")
    v = v[~np.isnan(v)]
    if len(v) < 2:
        return float("nan"), float("nan")
    lo, hi = np.quantile(v, [(1 - level) / 2, 1 - (1 - level) / 2])
    return float(lo), float(hi)


def effective_n(weights: Sequence[float]) -> float:
    """Kish's effective size of a weighted sample: the equal-weight sample that is as precise."""
    w = np.asarray(weights, dtype="float64")
    squares = float((w ** 2).sum())
    return float(w.sum() ** 2 / squares) if squares > 0 else 0.0


def empty_cell(n: float, level: float = 0.95) -> float:
    """The exact upper end of a share that none of `n` drawn units shows. NaN when `n` is 0."""
    return float(1.0 - ((1.0 - level) / 2.0) ** (1.0 / n)) if n > 0 else float("nan")


def exact_ends(point: Mapping[str, float], ends: Mapping[str, tuple[float, float]], gold: pd.DataFrame,
               *, by: str) -> dict[str, tuple[float, float]]:
    """`ends` with the intervals no resample can give. A share of 0 or 1 gets the exact bound at
    its group's size, effective files or programs; the same cell read the other way gets none.
    see specs/04-pipeline.md § Stage contracts"""
    def size(rows: pd.DataFrame) -> float:
        return effective_n(rows["w"]) if by == "file" else float(rows["program"].nunique())

    cells = {f"share|{group}|": gold[gold["group"] == group] for group in GROUPS} | {"band|": gold}
    out = dict(ends)
    for key, value in point.items():
        if value not in (0.0, 1.0):
            continue
        rows = next((r for prefix, r in cells.items() if key.startswith(prefix)), None)
        if rows is not None:
            end = empty_cell(size(rows))
            out[key] = (0.0, end) if value == 0.0 else (1.0 - end, 1.0)
        elif key.startswith("caught|"):
            out[key] = (float("nan"), float("nan"))
    return out


_MAL, _UNW, _BEN = str(Label.MALICIOUS), str(Label.UNWANTED), str(Label.BENIGN)
#: reading -> (the column the verdict is read from, the positive class, the negative class).
#: see specs/04-pipeline.md § Stage contracts
READINGS = {
    "unwanted_with_malicious": ("gold", (_MAL, _UNW), (_BEN,)),
    "unwanted_with_malicious_by_content": ("gold_by_content", (_MAL, _UNW), (_BEN,)),
    "unwanted_left_out": ("gold", (_MAL,), (_BEN,)),
    "unwanted_left_out_by_content": ("gold_by_content", (_MAL,), (_BEN,)),
    "unwanted_with_benign": ("gold", (_MAL,), (_BEN, _UNW)),
    "malicious_vs_unwanted": ("gold", (_MAL,), (_UNW,)),
}
#: The reading that decides: the score's own positive class, unwanted counted as malicious
#: (decisions/0020, decisions/0030). Every other reading is a side reading.
HEADLINE = "unwanted_with_malicious"


def classes(gold: pd.DataFrame, reading: str) -> np.ndarray:
    """1 for the reading's positive class, 0 for its negative, -1 for a row it leaves out."""
    column, positive, negative = READINGS[reading]
    return np.where(gold[column].isin(positive), 1, np.where(gold[column].isin(negative), 0, -1))


def measure(gold: pd.DataFrame, scores: Mapping[str, np.ndarray], rows: np.ndarray, *,
            baseline: str = "count", incumbent: str = "incumbent") -> dict[str, float]:
    """Every reweighted number of the gold reading on one set of row positions: all rows, or a resample.

    `gold` carries `group` (the draw's), `gold` and `gold_by_content` (the verdicts) and `w` (1/pi).
    """
    g = gold.iloc[rows]
    w = g["w"].to_numpy()
    out: dict[str, float] = {}
    for group in GROUPS:
        m = (g["group"] == group).to_numpy()
        for verdict, share in shares(g["gold"].to_numpy()[m], w[m]).items():
            out[f"share|{group}|{verdict}"] = share
    for verdict, share in shares(g["gold"].to_numpy(), w).items():
        out[f"band|{verdict}"] = share
    for verdict in (_MAL, _BEN):   # the same table read the other way
        m = (g["gold"] == verdict).to_numpy()
        for group, share in shares(g["group"].to_numpy()[m], w[m], tuple(GROUPS)).items():
            out[f"caught|{verdict}|{group}"] = share
    for reading in READINGS:
        y = classes(gold, reading)[rows]
        keep = y >= 0
        got = {s: auc(y[keep], np.asarray(score)[rows][keep], w[keep]) for s, score in scores.items()}
        for s, value in got.items():
            out[f"auc|{reading}|{s}"] = value
            if s != baseline:
                out[f"gap_count|{reading}|{s}"] = value - got[baseline]
            if s not in (baseline, incumbent):
                out[f"gap_incumbent|{reading}|{s}"] = value - got[incumbent]
    return out


def fold_weights(drawn: pd.DataFrame, imported: pd.DataFrame
                 ) -> tuple[pd.DataFrame, dict[str, dict[str, int]]]:
    """The part of a slice drawn across a fold as its reading takes it, and the counts of every
    stratum of the draw. One row per imported file in the order of the import: `sha256`,
    `gold_stratum`, its `side` (the end of the stratum's name), `order_in_stratum`, `n_eligible`,
    `k`, `pi` (the draw's), `pi_gold` (the import's) and the weight `w`, 1 / (pi x pi_gold).

    Raises ValueError when no file was imported, or the rows not as a part of such a slice, when
    the files are not each stratum's first k (`fold_part`), when what the import recorded of a
    file is not what the draw gives for the imported files, k being the number of them in the
    stratum, and when a file has no probability above 0 in the draw.
    see specs/04-pipeline.md § Stage contracts"""
    lacking = [c for c in ("sha256", *FOLD_PART) if c not in imported.columns]
    if lacking:
        raise ValueError(f"the verdicts carry no {lacking}: they were not imported as a part of a slice "
                         "drawn across a fold")
    _need(drawn, ("pi",), "the draw")
    if imported.empty:
        raise ValueError("the import holds no file")
    again, strata = fold_part(drawn, imported["sha256"].tolist())
    off = [c for c in FOLD_PART if not (again[c].to_numpy() == imported[c].to_numpy()).all()]
    if off:
        raise ValueError(f"the import's {off} are not what the draw gives for the imported files: k is the "
                         "number of imported files of a stratum, and pi_gold is k / n_eligible")
    rows = drawn.set_index("sha256").loc[again["sha256"], ["order_in_stratum", "pi"]]
    pi = rows["pi"].to_numpy(dtype="float64")
    if not (np.isfinite(pi) & (pi > 0)).all():
        raise ValueError("a file of the part has no inclusion probability above 0 in the draw")
    part = again.assign(side=again["gold_stratum"].str.rsplit("|", n=1).str[-1],
                        order_in_stratum=rows["order_in_stratum"].to_numpy(), pi=pi,
                        w=1.0 / (pi * again["pi_gold"].to_numpy()))
    return part[["sha256", "gold_stratum", "side", "order_in_stratum", "n_eligible", "k", "pi", "pi_gold",
                 "w"]], strata


def fold_scopes(strata: Collection[str]) -> dict[str, tuple[str, ...]]:
    """The scopes a slice drawn across a fold is read in, each a set of strata: `fold` holds every
    stratum, each band its own, and `contested+leaning_malicious` those of the two bands together
    when the strata hold both. The bands come in the order of BANDS_AT_T, any other after them.
    see specs/04-pipeline.md § Stage contracts"""
    names = sorted({str(s) for s in strata})
    band = {name: name.rsplit("|", 1)[0] for name in names}
    bands = sorted(set(band.values()),
                   key=lambda b: (BANDS_AT_T.index(b) if b in BANDS_AT_T else len(BANDS_AT_T), b))
    scopes = {"fold": tuple(names)} | {b: tuple(n for n in names if band[n] == b) for b in bands}
    if set(FOLD_PAIR) <= set(bands):
        scopes["+".join(FOLD_PAIR)] = tuple(n for n in names if band[n] in FOLD_PAIR)
    return scopes


def measure_fold(gold: pd.DataFrame, scores: Mapping[str, np.ndarray], rows: np.ndarray,
                 scopes: Mapping[str, Collection[str]], *, baseline: str = "count",
                 incumbent: str = "incumbent") -> dict[str, float]:
    """Every reweighted number of a fold slice's reading on one set of row positions: all rows, or
    a resample. A scope's numbers are computed on the rows given that fall in its strata.

    `gold` carries `gold_stratum` and `side` (the draw's), `gold` and `gold_by_content` (the
    verdicts) and `w`. Per stratum of a scope: `share|<stratum>|<verdict>`. Per scope:
    `makeup|<scope>|<verdict>`; `caught|<scope>|<verdict>|<side>`, of the files of a verdict the
    share on each side of the cheap label; and for every reading `auc|<scope>|<reading>|<scorer>`
    with `gap_count|...` and `gap_incumbent|...` as `measure` gives them.
    see specs/04-pipeline.md § Stage contracts"""
    g = gold.iloc[rows]
    w = g["w"].to_numpy()
    stratum, verdict, side = g["gold_stratum"].to_numpy(), g["gold"].to_numpy(), g["side"].to_numpy()
    picked = {s: np.asarray(score)[rows] for s, score in scores.items()}
    y_of = {reading: classes(gold, reading)[rows] for reading in READINGS}
    out: dict[str, float] = {}
    for name in dict.fromkeys(s for members in scopes.values() for s in members):
        m = stratum == name
        for v, share in shares(verdict[m], w[m]).items():
            out[f"share|{name}|{v}"] = share
    for scope, members in scopes.items():
        inside = np.isin(stratum, list(members))
        for v, share in shares(verdict[inside], w[inside]).items():
            out[f"makeup|{scope}|{v}"] = share
        for v in VERDICTS:   # the same table read the other way
            m = inside & (verdict == v)
            for s, share in shares(side[m], w[m], SIDES).items():
                out[f"caught|{scope}|{v}|{s}"] = share
        for reading, y in y_of.items():
            keep = inside & (y >= 0)
            got = {s: auc(y[keep], score[keep], w[keep]) for s, score in picked.items()}
            for s, value in got.items():
                out[f"auc|{scope}|{reading}|{s}"] = value
                if s != baseline:
                    out[f"gap_count|{scope}|{reading}|{s}"] = value - got[baseline]
                if s not in (baseline, incumbent):
                    out[f"gap_incumbent|{scope}|{reading}|{s}"] = value - got[incumbent]
    return out


def fold_exact_ends(point: Mapping[str, float], ends: Mapping[str, tuple[float, float]], gold: pd.DataFrame,
                    scopes: Mapping[str, Collection[str]], *, by: str) -> dict[str, tuple[float, float]]:
    """`ends` with the intervals no resample can give, for a slice drawn across a fold. A share of
    0 or 1 within a stratum or in a scope's make-up gets the exact bound at the size of that
    stratum or scope, effective files or programs; the same table read the other way gets none.
    see specs/04-pipeline.md § Stage contracts"""
    def size(rows: pd.DataFrame) -> float:
        return effective_n(rows["w"]) if by == "file" else float(rows["program"].nunique())

    cells = {f"share|{name}|": gold[gold["gold_stratum"] == name]
             for name in dict.fromkeys(s for members in scopes.values() for s in members)}
    cells |= {f"makeup|{scope}|": gold[gold["gold_stratum"].isin(list(members))]
              for scope, members in scopes.items()}
    out = dict(ends)
    for key, value in point.items():
        if value not in (0.0, 1.0):
            continue
        rows = next((r for prefix, r in cells.items() if key.startswith(prefix)), None)
        if rows is not None:
            end = empty_cell(size(rows))
            out[key] = (0.0, end) if value == 0.0 else (1.0 - end, 1.0)
        elif key.startswith("caught|"):
            out[key] = (float("nan"), float("nan"))
    return out


def fold_classes(gold: pd.DataFrame, scopes: Mapping[str, Collection[str]]) -> dict[str, dict[str, dict]]:
    """For every scope and reading, the two classes the reading ranks there: the files and the
    programs of each, and Kish's effective number of its files under the weights.
    see specs/04-pipeline.md § Stage contracts"""
    out: dict[str, dict[str, dict]] = {}
    for scope, members in scopes.items():
        inside = gold["gold_stratum"].isin(list(members)).to_numpy()
        out[scope] = {}
        for reading in READINGS:
            y = classes(gold, reading)
            out[scope][reading] = {
                name: {"files": int(rows.sum()), "programs": int(gold.loc[rows, "program"].nunique()),
                       "effective_files": effective_n(gold.loc[rows, "w"])}
                for name, rows in (("positive", inside & (y == 1)), ("negative", inside & (y == 0)))}
    return out


def fold_reading(gold: pd.DataFrame, scores: Mapping[str, np.ndarray],
                 scopes: Mapping[str, Collection[str]], *, n: int, rng: np.random.Generator
                 ) -> tuple[dict[str, float], dict[str, dict[str, tuple[float, float]]]]:
    """Every number of a fold slice's reading on the part (`measure_fold`), and its 95% intervals
    two ways: files resampled within their stratum (`file`), and whole programs resampled
    (`program`). One set of `n` resamples of the whole part serves every scope, so the resamples
    do not depend on the scopes asked for. `gold` carries `program` beside what `measure_fold`
    reads.
    see specs/04-pipeline.md § Stage contracts"""
    point = measure_fold(gold, scores, np.arange(len(gold)), scopes)
    strata, clusters = gold["gold_stratum"].to_numpy(), gold["program"].to_numpy()
    ci = {}
    for by in ("file", "program"):
        draws = [measure_fold(gold, scores, rows, scopes)
                 for rows in resamples(strata, clusters, n, rng, by=by)]
        ci[by] = fold_exact_ends(point, {k: interval([d[k] for d in draws]) for k in point}, gold, scopes,
                                 by=by)
    return point, ci
