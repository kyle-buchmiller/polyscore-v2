"""Guards on the gold slice: its two draws and what each records, the import of the verdicts,
and the shares and bootstrap resamples the reading uses."""

from __future__ import annotations

import itertools
from collections.abc import Mapping
from fractions import Fraction

import numpy as np
import pandas as pd
import pytest

from polyscore_v2.gold import (
    FOLD_PART,
    GROUPS,
    HEADLINE,
    READINGS,
    Earlier,
    classes,
    draw,
    draw_differences,
    effective_n,
    empty_cell,
    exact_ends,
    fold_classes,
    fold_draw,
    fold_eligible,
    fold_exact_ends,
    fold_part,
    fold_queue,
    fold_reading,
    fold_scopes,
    fold_strata,
    fold_weights,
    interval,
    is_fold_draw,
    measure,
    measure_fold,
    pools,
    resamples,
    rows_of_slice,
    scores_for_slice,
    shares,
    slice_from_kept,
    verdict_rows,
    with_family,
)
from polyscore_v2.io import as_written, read_snapshot, write_snapshot
from polyscore_v2.labels import Grade, Label

MAL, BEN, UNW = str(Label.MALICIOUS), str(Label.BENIGN), str(Label.UNWANTED)


def _labelled(n_accrued: int, n_stayed: int, other: int = 0, start: int = 0) -> pd.DataFrame:
    """A labelled band: files that accrued, files that stayed contested, and files of neither group."""
    rows = [(MAL, "grew" if i % 2 else "consensus") for i in range(n_accrued)]
    rows += [(BEN, "stayed_contested")] * n_stayed + [(BEN, "retracted")] * other
    return pd.DataFrame({
        "sha256": [f"{start + i:064x}" for i in range(len(rows))],
        "label": [label for label, _ in rows],
        "reason": [reason for _, reason in rows],
        "band_t": "contested",
    })


def test_pools_hold_each_groups_files_of_the_band_only():
    labelled = pd.concat([_labelled(5, 4, other=3), _labelled(2, 2, start=100).assign(band_t="clean")])
    got = pools(labelled, "contested")
    assert list(got) == list(GROUPS)
    assert (len(got["accrued"]), len(got["stayed"])) == (5, 4)
    assert set(got["accrued"]["label"]) == {MAL} and set(got["stayed"]["reason"]) == {"stayed_contested"}
    assert got["accrued"]["sha256"].is_monotonic_increasing


def test_a_plain_draw_takes_per_group_at_random_and_records_its_share():
    by_group = pools(_labelled(40, 25), "contested")
    gold, report = draw(by_group, 10, np.random.default_rng(7))
    assert gold.groupby("group").size().to_dict() == {"accrued": 10, "stayed": 10}
    assert not gold["sha256"].duplicated().any() and (gold["carried_from"] == "").all()
    assert gold.loc[gold["group"] == "accrued", "pi_gold"].unique().tolist() == [10 / 40]
    assert gold.loc[gold["group"] == "stayed", "pi_gold"].unique().tolist() == [10 / 25]
    assert report["stayed"] == {"eligible": 25, "drawn": 10, "carried": 0, "new": 10, "pi_new": 10 / 25,
                                "earlier_pools": {}}
    again, _ = draw(by_group, 10, np.random.default_rng(7))
    assert gold["sha256"].tolist() == again["sha256"].tolist()
    other, _ = draw(by_group, 10, np.random.default_rng(8))
    assert gold["sha256"].tolist() != other["sha256"].tolist()


def test_a_pool_that_cannot_fill_its_group_is_refused():
    with pytest.raises(ValueError, match="4 eligible files in group 'stayed'"):
        draw(pools(_labelled(40, 4), "contested"), 10, np.random.default_rng(0))


def _continued(per_group: int = 10, seed: int = 3):
    """An earlier slice of 10 per group, then a band that lost some of its files and gained others."""
    before = pools(_labelled(40, 30), "contested")
    first, _ = draw(before, 10, np.random.default_rng(1))
    earlier = Earlier("run-a", frozenset(first["sha256"]),
                      {s: g for g, pool in before.items() for s in pool["sha256"]})
    # Every third file of the earlier band is gone; forty files are new to it.
    stays = pd.concat(before.values()).iloc[lambda d: np.arange(len(d)) % 3 != 0]
    now = pools(pd.concat([stays, _labelled(25, 15, start=1000)]), "contested")
    gold, report = draw(now, per_group, np.random.default_rng(seed), earlier)
    return first, earlier, now, gold, report


def test_a_top_up_keeps_the_earlier_files_still_eligible_and_fills_each_group():
    first, earlier, now, gold, report = _continued()
    assert gold.groupby("group").size().to_dict() == {"accrued": 10, "stayed": 10}
    assert not gold["sha256"].duplicated().any()
    eligible = {s for pool in now.values() for s in pool["sha256"]}
    still = set(first["sha256"]) & eligible
    carried = set(gold.loc[gold["carried_from"] == "run-a", "sha256"])
    assert carried == still and 0 < len(still) < len(first)
    fresh = gold[gold["carried_from"] == ""]
    assert not set(fresh["sha256"]) & earlier.drawn and set(fresh["sha256"]) <= eligible
    for group, rows in gold.groupby("group"):
        assert report[group]["carried"] == int((rows["carried_from"] == "run-a").sum())
        assert report[group]["carried"] + report[group]["new"] == 10
        assert (rows["n_eligible"] == len(now[group])).all()


def test_a_top_up_records_the_chance_of_either_way_into_the_slice():
    _, earlier, now, gold, report = _continued()
    kinds = gold["sha256"].isin(earlier.pool.keys())
    assert kinds.any() and not kinds.all()
    for group, rows in gold.groupby("group"):
        pool, r = now[group], report[group]
        p_new = r["new"] / (len(pool) - r["carried"])
        assert r["pi_new"] == pytest.approx(p_new)
        was_there = pool["sha256"].isin(earlier.pool.keys())
        cell = r["earlier_pools"][group]
        assert cell == {"in_pool": int(was_there.sum()), "carried": r["carried"]}
        p_kept = cell["carried"] / cell["in_pool"]
        old = rows["sha256"].isin(earlier.pool.keys())
        assert rows.loc[old, "pi_gold"].to_numpy() == pytest.approx(p_kept + (1 - p_kept) * p_new)
        assert rows.loc[~old, "pi_gold"].to_numpy() == pytest.approx(p_new)
        assert (rows.loc[old, "pi_gold"] > p_new).all()


def test_the_recorded_chance_is_the_exact_one_given_how_many_were_carried():
    """Every earlier draw and every top-up of a small band, counted: the share of slices a file is in."""
    old_pool = [f"{i:064x}" for i in range(6)]
    now_pool = old_pool[:4] + [f"{i:064x}" for i in range(10, 13)]
    frame = pd.DataFrame({"sha256": sorted(now_pool), "label": MAL, "reason": "grew", "band_t": "contested"})
    by_group = {"accrued": pools(frame, "contested")["accrued"]}
    inside, total = {}, {}
    for first in itertools.combinations(old_pool, 2):
        kept = set(first) & set(now_pool)
        rest = [s for s in now_pool if s not in kept]
        fills = list(itertools.combinations(rest, 3 - len(kept)))
        for fill in fills:
            weight = Fraction(1, len(fills))
            total[len(kept)] = total.get(len(kept), 0) + weight
            for s in kept | set(fill):
                inside[len(kept), s] = inside.get((len(kept), s), 0) + weight
    seen = set()
    for first in itertools.combinations(old_pool, 2):
        earlier = Earlier("run-a", frozenset(first), dict.fromkeys(old_pool, "accrued"))
        gold, report = draw(by_group, 3, np.random.default_rng(0), earlier)
        k = report["accrued"]["carried"]
        seen.add(k)
        for sha, pi in zip(gold["sha256"], gold["pi_gold"], strict=True):
            assert pi == pytest.approx(float(inside[k, sha] / total[k]))
    assert seen == {0, 1, 2}


def test_a_top_up_refuses_more_earlier_files_than_the_group_takes():
    with pytest.raises(ValueError, match="holds 10 earlier files, 4 asked"):
        before = pools(_labelled(40, 30), "contested")
        first, _ = draw(before, 10, np.random.default_rng(1))
        earlier = Earlier("run-a", frozenset(first["sha256"]),
                          {s: g for g, pool in before.items() for s in pool["sha256"]})
        draw(before, 4, np.random.default_rng(2), earlier)


def test_an_earlier_file_missing_from_the_earlier_pools_is_refused():
    before = pools(_labelled(40, 30), "contested")
    first, _ = draw(before, 10, np.random.default_rng(1))
    with pytest.raises(ValueError, match="not in the earlier pools"):
        draw(before, 10, np.random.default_rng(2), Earlier("run-a", frozenset(first["sha256"]), {}))


def test_a_file_whose_group_changed_is_counted_with_the_pool_it_came_from():
    before = pools(_labelled(40, 30), "contested")
    first, _ = draw(before, 10, np.random.default_rng(1))
    earlier = Earlier("run-a", frozenset(first["sha256"]),
                      {s: g for g, pool in before.items() for s in pool["sha256"]})
    # Five files that stayed contested are relabelled: they sit in the other group's pool now.
    moved = before["stayed"]["sha256"].iloc[:5]
    frame = pd.concat(before.values())
    frame.loc[frame["sha256"].isin(moved), ["label", "reason"]] = [MAL, "grew"]
    now = pools(frame, "contested")
    gold, report = draw(now, 12, np.random.default_rng(4), earlier)
    cells = report["accrued"]["earlier_pools"]
    assert cells["stayed"]["in_pool"] == 5 and cells["accrued"]["in_pool"] == 40
    rows = gold[(gold["group"] == "accrued") & gold["sha256"].isin(moved)]
    p_new = report["accrued"]["pi_new"]
    p_kept = cells["stayed"]["carried"] / 5
    assert rows["pi_gold"].to_numpy() == pytest.approx(p_kept + (1 - p_kept) * p_new)


def _fold(sizes: Mapping[tuple[str, str], int]) -> pd.DataFrame:
    """A labelled fold: for each band at T and cheap label, that many trainable files."""
    cells = [cell for cell, n in sizes.items() for _ in range(n)]
    return pd.DataFrame({
        "sha256": [f"{i:064x}" for i in range(len(cells))],
        "label": [label for _, label in cells],
        "band_t": [band for band, _ in cells],
        "trainable": True,
    })


#: Five strata of unequal size: some hold fewer files than the tests below ask to record.
UNEQUAL = {("clean", BEN): 30, ("clean", MAL): 12, ("contested", UNW): 5, ("contested", BEN): 3,
           ("leaning_malicious", MAL): 9}


def _eligible(sizes: Mapping[tuple[str, str], int] = UNEQUAL) -> pd.DataFrame:
    """Every file of a labelled fold, with its side and its stratum: no earlier slice holds one."""
    return fold_eligible(_fold(sizes), {})[0]


def _rng(stream: int = 11) -> np.random.Generator:
    """The generator a fold draw is given: one seed, then the draw's own stream."""
    return np.random.default_rng(np.random.SeedSequence((7, stream)))


def test_a_fold_stratum_is_the_band_and_the_side_with_unwanted_on_the_positive_side():
    labelled = pd.DataFrame({"band_t": ["clean", "clean", "contested", "consensus_malicious"],
                             "label": [MAL, BEN, UNW, BEN]})
    assert fold_strata(labelled).tolist() == ["clean|positive", "clean|benign", "contested|positive",
                                              "consensus_malicious|benign"]
    eligible = _eligible({("contested", UNW): 2, ("contested", MAL): 1, ("contested", BEN): 1})
    assert eligible["side"].tolist() == ["positive", "positive", "positive", "benign"]
    assert eligible["gold_stratum"].tolist() == ["contested|positive"] * 3 + ["contested|benign"]
    with pytest.raises(ValueError, match="no band at T"):
        fold_strata(labelled.assign(band_t=["clean", None, "contested", "clean"]))


def test_a_small_fold_draw_is_this_queue():
    """The literal queue fixes the generator's calls: one permutation per stratum in name order,
    then one per round. A call more, a call fewer or a call in another place gives another queue,
    and so does a numpy whose stream for this seed is another one. A recorded slice could then
    not be recomputed."""
    eligible = _eligible({("clean", BEN): 5, ("clean", MAL): 2, ("contested", UNW): 3, ("contested", BEN): 4})
    drawn, queue, counts = fold_draw(eligible, _rng(), keep=3, rounds=3)
    assert [int(s, 16) for s in queue] == [9, 10, 6, 2, 8, 3, 13, 5, 7, 12, 4]
    assert counts == {"clean|benign": {"eligible": 5, "recorded": 3},
                      "clean|positive": {"eligible": 2, "recorded": 2},
                      "contested|benign": {"eligible": 4, "recorded": 3},
                      "contested|positive": {"eligible": 3, "recorded": 3}}
    rows = zip((int(s, 16) for s in drawn["sha256"]), drawn["gold_stratum"], drawn["order_in_stratum"],
               drawn["n_eligible"], drawn["queue_n"], drawn["round"], strict=True)
    assert list(rows) == [
        (9, "contested|positive", 0, 3, 1, 1), (10, "contested|benign", 0, 4, 2, 1),
        (6, "clean|positive", 0, 2, 3, 1), (2, "clean|benign", 0, 5, 4, 1),
        (8, "contested|positive", 1, 3, 5, 2), (3, "clean|benign", 1, 5, 6, 2),
        (13, "contested|benign", 1, 4, 7, 2), (5, "clean|positive", 1, 2, 8, 2),
        (7, "contested|positive", 2, 3, 9, 3), (12, "contested|benign", 2, 4, 10, 3),
        (4, "clean|benign", 2, 5, 11, 3),
    ]


def test_a_fold_draw_is_fixed_by_its_seed_and_stream_and_not_by_the_order_of_the_rows():
    eligible = _eligible()
    drawn, queue, counts = fold_draw(eligible, _rng(11), keep=6, rounds=4)
    again, again_queue, again_counts = fold_draw(eligible.sample(frac=1.0, random_state=0), _rng(11),
                                                 keep=6, rounds=4)
    pd.testing.assert_frame_equal(drawn, again)
    assert queue == again_queue and counts == again_counts
    _, other, _ = fold_draw(eligible, _rng(12), keep=6, rounds=4)
    assert other != queue


def test_any_prefix_of_the_queue_holds_the_first_files_of_each_stratum():
    drawn, queue, counts = fold_draw(_eligible(), _rng(), keep=10, rounds=8)
    queued = drawn[drawn["queue_n"] > 0]
    assert queued["sha256"].tolist() == queue
    assert queued["queue_n"].tolist() == list(range(1, len(queue) + 1))
    by_file = drawn.set_index("sha256")
    # A round is a run of the queue: one file of each stratum that still has one, its next in order.
    round_of, at = {}, 0
    for r in range(8):
        left = sorted(name for name, c in counts.items() if c["recorded"] > r)
        files = queue[at:at + len(left)]
        at += len(left)
        assert sorted(by_file.loc[files, "gold_stratum"]) == left
        assert (by_file.loc[files, "order_in_stratum"] == r).all()
        round_of.update(dict.fromkeys(files, r + 1))
    assert at == len(queue) == 8 + 8 + 5 + 3 + 8
    assert (queued["round"] == queued["sha256"].map(round_of)).all()
    # So a stratum's first k files are its files of rounds 1 to k, each with the chance k / n_eligible.
    for name, rows in drawn.groupby("gold_stratum"):
        for k in range(1, 9):
            first = set(rows.loc[rows["order_in_stratum"] < k, "sha256"])
            assert first == {s for s in rows["sha256"] if round_of.get(s, 99) <= k}
        assert (rows["n_eligible"] == counts[name]["eligible"]).all()
        assert sorted(rows["order_in_stratum"]) == list(range(counts[name]["recorded"]))


def test_each_file_of_a_stratum_is_recorded_as_often_as_any_other():
    """Over many streams a file is among its stratum's first k about k / n_eligible of the time."""
    eligible = _eligible({("clean", BEN): 5, ("contested", MAL): 4})
    times = pd.Series(0, index=eligible["sha256"])
    for stream in range(300):
        drawn, _, _ = fold_draw(eligible, _rng(stream), keep=2, rounds=2)
        times[drawn["sha256"]] += 1
    share = (times / 300).to_numpy()
    assert share[:5] == pytest.approx(2 / 5, abs=0.1)
    assert share[5:] == pytest.approx(2 / 4, abs=0.1)


def test_more_rounds_only_extend_the_queue():
    eligible = _eligible()
    short_rows, short, _ = fold_draw(eligible, _rng(), keep=10, rounds=4)
    long_rows, long, _ = fold_draw(eligible, _rng(), keep=10, rounds=8)
    assert len(long) > len(short) and long[:len(short)] == short
    key = ["gold_stratum", "order_in_stratum"]
    own = ["sha256", *key, "n_eligible", "round"]
    pd.testing.assert_frame_equal(short_rows.sort_values(key)[own].reset_index(drop=True),
                                  long_rows.sort_values(key)[own].reset_index(drop=True))
    was, now = short_rows.set_index("sha256")["queue_n"], long_rows.set_index("sha256")["queue_n"]
    queued = was[was > 0].index
    assert (now[queued] == was[queued]).all()                   # a queued file keeps its number
    later = now[was[was == 0].index]
    assert ((later == 0) | (later > len(short))).all()          # and a new one comes after them all


def test_a_larger_keep_changes_no_row_recorded_before():
    eligible = _eligible()
    few, few_queue, _ = fold_draw(eligible, _rng(), keep=4, rounds=3)
    many, many_queue, _ = fold_draw(eligible, _rng(), keep=9, rounds=3)
    assert many_queue == few_queue and len(many) > len(few)
    pd.testing.assert_frame_equal(many[many["order_in_stratum"] < 4].reset_index(drop=True), few)


def test_a_file_of_an_earlier_slice_is_never_drawn():
    fold = _fold(UNEQUAL)
    files = fold["sha256"].tolist()
    # The second slice continues the first, so they share files. One file is of no fold row.
    earlier = {"first": [*files[:6], "f" * 64], "second": files[3:10]}
    eligible, held = fold_eligible(fold, earlier)
    assert held == {"first": 6, "second": 7}                    # a file of both slices counts in both
    assert set(eligible["sha256"]) == set(files[10:])           # ten files leave the fold, not thirteen
    drawn, queue, counts = fold_draw(eligible, _rng(), keep=30, rounds=30)
    assert set(drawn["sha256"]) == set(queue) == set(files[10:])
    assert sum(c["eligible"] for c in counts.values()) == len(files) - 10


def test_a_draw_manifest_with_a_fold_is_of_a_slice_drawn_across_a_fold():
    assert is_fold_draw({"stage": "03b_gold_draw", "slice": "s", "fold": "test", "keep_per_stratum": 250})
    assert is_fold_draw({"fold": "test (date split)"})          # whatever it says of the fold
    assert not is_fold_draw({"stage": "03b_gold_draw", "band": "contested", "per_group": 100,
                             "continues": None})
    assert not is_fold_draw({})


def test_a_slice_drawn_across_a_fold_is_left_out_with_every_file_it_recorded():
    """Left out by its queue alone, the files it recorded below the queue would be eligible again,
    and a top-up of it, which reads further down its order, would share them with a later slice."""
    fold = _fold(UNEQUAL)
    first, queue, _ = fold_draw(fold_eligible(fold, {})[0], _rng(1), keep=4, rounds=2)
    below = set(first["sha256"]) - set(queue)
    assert (len(first), len(queue), len(below)) == (19, 10, 9)
    eligible, held = fold_eligible(fold, {"first": first["sha256"].tolist()})
    assert held == {"first": 19}
    # The later draw records every file left, since keep is above every stratum: none is the first's.
    second, _, _ = fold_draw(eligible, _rng(2), keep=30, rounds=2)
    assert len(second) == len(fold) - 19 and not set(second["sha256"]) & set(first["sha256"])
    by_queue, _ = fold_eligible(fold, {"first": queue})
    assert below <= set(by_queue["sha256"])


def test_a_stratum_smaller_than_keep_records_all_of_its_files():
    fold = _fold({("clean", BEN): 30, ("contested", UNW): 3})
    drawn, queue, counts = fold_draw(fold_eligible(fold, {})[0], _rng(), keep=10, rounds=10)
    assert counts == {"clean|benign": {"eligible": 30, "recorded": 10},
                      "contested|positive": {"eligible": 3, "recorded": 3}}
    small = drawn[drawn["gold_stratum"] == "contested|positive"]
    assert set(small["sha256"]) == set(fold["sha256"].iloc[30:])
    assert sorted(small["order_in_stratum"]) == [0, 1, 2] and (small["n_eligible"] == 3).all()
    assert len(queue) == 10 + 3 and (drawn["queue_n"] > 0).all()    # it leaves the queue after round 3


def test_a_fold_with_a_row_that_is_not_trainable_or_a_file_twice_is_refused():
    fold = _fold(UNEQUAL)
    with pytest.raises(ValueError, match="not trainable"):
        fold_eligible(fold.assign(trainable=[False, *[True] * (len(fold) - 1)]), {})
    with pytest.raises(ValueError, match="holds a file twice"):
        fold_eligible(pd.concat([fold, fold.iloc[:1]]), {})


@pytest.mark.parametrize(("keep", "rounds"), [(0, 0), (5, 0), (0, 1), (5, 6)])
def test_a_queue_of_no_round_or_of_more_rounds_than_files_recorded_is_refused(keep, rounds):
    with pytest.raises(ValueError, match=f"keep {keep}, rounds {rounds}"):
        fold_draw(_eligible(), _rng(), keep=keep, rounds=rounds)


def test_a_fold_draw_with_no_eligible_file_or_with_a_file_twice_is_refused():
    eligible = _eligible()
    with pytest.raises(ValueError, match="no file is eligible"):
        fold_draw(eligible.iloc[:0], _rng(), keep=3, rounds=3)
    with pytest.raises(ValueError, match="eligible twice"):
        fold_draw(pd.concat([eligible, eligible.iloc[:1]]), _rng(), keep=3, rounds=3)


def _drawn() -> pd.DataFrame:
    """A small fold draw: fifteen recorded rows of five strata, ten of them queued, and one
    column with a missing value."""
    drawn, _, _ = fold_draw(_eligible(), _rng(), keep=3, rounds=2)
    return drawn.assign(delta_m=[np.nan, *np.arange(14.0)])


def test_a_recomputed_draw_that_is_the_recorded_one_shows_no_difference():
    drawn = _drawn()
    assert draw_differences(drawn, drawn.copy()) == {
        "rows": [15, 15], "only_recorded": [], "only_recomputed": [], "columns": [], "rows_differing": 0,
        "dtypes": {}, "column_order": True, "same": True}       # two missing values are the same


def test_a_changed_value_is_counted_by_row_and_named_by_column():
    drawn = _drawn()
    other = drawn.copy()
    other.loc[[0, 2], "queue_n"] += 1
    other.loc[2, "round"] = 99
    found = draw_differences(drawn, other)
    assert not found["same"] and found["columns"] == ["queue_n", "round"] and found["rows_differing"] == 2
    other = drawn.copy()
    other.loc[0, "delta_m"] = 0.5
    assert draw_differences(drawn, other)["columns"] == ["delta_m"]     # a missing value is not a number
    swapped = drawn.iloc[[1, 0, *range(2, 15)]].reset_index(drop=True)
    assert draw_differences(drawn, swapped)["rows_differing"] == 2      # rows are compared in their order


def test_a_dtype_of_the_same_kind_is_no_difference_and_another_kind_is_one():
    drawn = _drawn()
    found = draw_differences(drawn, drawn.astype({"n_eligible": "int32", "sha256": object}))
    assert found["same"] and sorted(found["dtypes"]) == ["n_eligible", "sha256"]
    # An integer read as a float can lose digits, so the two kinds are never found equal.
    found = draw_differences(drawn, drawn.astype({"n_eligible": "float64"}))
    assert not found["same"] and found["columns"] == ["n_eligible"] and found["rows_differing"] == 15


def test_a_column_or_a_row_only_one_draw_holds_is_a_difference_and_the_order_of_columns_is_not():
    drawn = _drawn()
    found = draw_differences(drawn, drawn.drop(columns="round").assign(extra=1))
    assert (found["only_recorded"], found["only_recomputed"], found["same"]) == (["round"], ["extra"], False)
    found = draw_differences(drawn, drawn.iloc[:-1])
    assert (found["rows"], found["rows_differing"], found["same"]) == ([15, 14], 0, False)
    found = draw_differences(drawn, drawn[drawn.columns[::-1]])
    assert found["same"] and not found["column_order"]


def test_a_draw_recomputed_in_memory_has_the_hash_its_manifest_would_carry(tmp_path):
    drawn = _drawn().assign(scoring_moment=pd.Timestamp("2026-06-01 12:00:00"))
    write_snapshot(drawn, tmp_path / "draw.parquet", stage="03b_gold_draw")
    recorded, manifest = read_snapshot(tmp_path / "draw.parquet")
    written, content = as_written(drawn)
    assert content == manifest["content_sha256"]
    pd.testing.assert_frame_equal(written, recorded)
    assert draw_differences(recorded, written)["same"]
    assert as_written(drawn.assign(round=0))[1] != content
    assert sorted(p.name for p in tmp_path.iterdir()) == ["draw.manifest.json", "draw.parquet"]


def _table(n: int = 6) -> tuple[pd.DataFrame, list[str]]:
    """An adjudicator's table over a sheet of `n` files: two copies of one program, the rest single."""
    sheet = [f"{i:064x}" for i in range(n)]
    verdicts = ["malicious", "malicious", "unwanted", "undecidable", "benign", "undecidable"][:n]
    table = pd.DataFrame({
        "n": [str(i + 1) for i in range(n)], "sha256": sheet,
        "group": ["A (first form)", "A (second form)", "single", "single (tied to A)", "B", "single"][:n],
        "verdict": verdicts, "confidence": ["high"] * n, "what_it_is": ["a note"] * n,
    })
    return table, sheet


def test_the_verdict_table_becomes_grade_3_rows_in_sheet_order():
    table, sheet = _table()
    rows = verdict_rows(table.iloc[::-1], sheet)
    assert rows["sha256"].tolist() == sheet and rows["n"].tolist() == [1, 2, 3, 4, 5, 6]
    assert set(rows["grade"]) == {int(Grade.ADJUDICATED)}
    assert rows["label"].tolist() == table["verdict"].tolist()
    assert "what_it_is" not in rows.columns
    assert (rows["label_by_content"] == rows["label"]).all()


def test_copies_of_one_program_share_a_cluster_and_a_single_file_is_its_own():
    table, sheet = _table()
    rows = verdict_rows(table, sheet)
    assert rows["cluster"].tolist() == ["A", "A", "single:3", "single:4", "B", "single:6"]


@pytest.mark.parametrize("damage", [
    lambda t: t.iloc[:-1],                                           # a file of the sheet is missing
    lambda t: pd.concat([t, t.iloc[[0]]]),                           # a file twice
    lambda t: t.assign(sha256=[*t["sha256"][:-1], "f" * 64]),        # a file the sheet does not have
    lambda t: t.assign(n=[*t["n"][:-2], t["n"].iloc[-1], t["n"].iloc[-2]]),   # two files swap lines
    lambda t: t.assign(verdict=["malware", *t["verdict"][1:]]),      # a verdict that is not a label
    lambda t: t.assign(confidence=["certain", *t["confidence"][1:]]),
    lambda t: t.drop(columns="group"),
])
def test_a_table_that_is_not_the_sheet_is_refused(damage):
    table, sheet = _table()
    with pytest.raises(ValueError):
        verdict_rows(damage(table), sheet)


def test_a_content_label_is_kept_beside_the_verdict_of_a_file_that_cannot_start():
    table, sheet = _table()
    rows = verdict_rows(table, sheet, pd.DataFrame({"n": ["4", "6"], "label": ["malicious", "benign"]}))
    assert rows["label"].tolist() == table["verdict"].tolist()
    by_content = rows["label_by_content"].tolist()
    assert by_content == ["malicious", "malicious", "unwanted", "malicious", "benign", "benign"]


@pytest.mark.parametrize("content", [
    {"n": ["1"], "label": ["benign"]},        # the file's verdict is not undecidable
    {"n": ["9"], "label": ["benign"]},        # no such line
    {"n": ["4", "4"], "label": ["benign", "malicious"]},
    {"n": ["4"], "label": ["harmless"]},
])
def test_a_content_label_for_the_wrong_file_is_refused(content):
    table, sheet = _table()
    with pytest.raises(ValueError):
        verdict_rows(table, sheet, pd.DataFrame(content))


def _part(lines: list[int]) -> tuple[pd.DataFrame, list[str]]:
    """The table of a slice signed off in part: the rows of those sheet lines, and the whole sheet."""
    table, sheet = _table()
    return table[table["n"].astype(int).isin(lines)], sheet


def test_a_slice_signed_off_in_part_becomes_the_rows_of_its_lines_in_sheet_order():
    table, sheet = _part([2, 5, 6])
    rows = verdict_rows(table.iloc[::-1], sheet, lines={6, 2, 5})
    assert rows["n"].tolist() == [2, 5, 6]                      # the sheet's line, not the row's place
    assert rows["sha256"].tolist() == [sheet[1], sheet[4], sheet[5]]
    assert rows["label"].tolist() == ["malicious", "benign", "undecidable"]
    assert rows["cluster"].tolist() == ["A", "B", "single:6"]
    assert set(rows["grade"]) == {int(Grade.ADJUDICATED)}


def test_a_part_that_names_every_line_is_the_whole_sheet():
    table, sheet = _table()
    pd.testing.assert_frame_equal(verdict_rows(table, sheet, lines=range(1, 7)), verdict_rows(table, sheet))


@pytest.mark.parametrize(("lines", "message"), [
    ([], "names no line"),
    ([0, 2, 5], "outside the sheet's 6"),
    ([2, 5, 7], "outside the sheet's 6"),
    ([2, 2, 5], "names a line of the sheet twice"),
])
def test_a_part_with_no_line_or_a_line_twice_or_a_line_off_the_sheet_is_refused(lines, message):
    table, sheet = _part([2, 5])
    with pytest.raises(ValueError, match=message):
        verdict_rows(table, sheet, lines=lines)


@pytest.mark.parametrize(("held", "message"), [
    ([1, 2, 3, 4, 5, 6], "holds 6 files and the part 3 of the sheet's 6 lines"),   # the whole table
    ([2, 5], "holds 2 files and the part 3 of the sheet's 6 lines"),               # a file is missing
    ([2, 4, 5], "they are not the same files"),                                    # a file of another line
])
def test_a_table_that_is_not_exactly_the_lines_of_the_part_is_refused(held, message):
    table, sheet = _part(held)
    with pytest.raises(ValueError, match=message):
        verdict_rows(table, sheet, lines=[2, 5, 6])


@pytest.mark.parametrize("numbers", [
    ["1", "2", "3"],        # numbered by its own rows, not by the sheet
    ["5", "2", "6"],        # two files swap lines
])
def test_a_file_of_a_part_off_the_line_the_sheet_gave_it_is_refused(numbers):
    table, sheet = _part([2, 5, 6])
    with pytest.raises(ValueError, match="not on the line number the sheet gave it"):
        verdict_rows(table.assign(n=numbers), sheet, lines=[2, 5, 6])


def test_a_content_label_reaches_a_file_of_the_part_and_no_line_outside_it():
    table, sheet = _part([2, 5, 6])
    rows = verdict_rows(table, sheet, pd.DataFrame({"n": ["6"], "label": ["benign"]}), lines=[2, 5, 6])
    assert rows["label"].tolist() == ["malicious", "benign", "undecidable"]
    assert rows["label_by_content"].tolist() == ["malicious", "benign", "benign"]
    with pytest.raises(ValueError):
        verdict_rows(table, sheet, pd.DataFrame({"n": ["4"], "label": ["malicious"]}), lines=[2, 5, 6])


def test_without_the_two_optional_columns_every_label_rests_on_the_analyst():
    table, sheet = _table()
    rows = verdict_rows(table, sheet)
    assert set(rows["basis"]) == {"analyst"}
    assert rows["analyst_label"].tolist() == rows["label"].tolist()


def _signed() -> tuple[pd.DataFrame, list[str]]:
    """A table that says what each label rests on: line 2 is a copy no analyst read, line 4 cannot
    start and takes the label of its content, and a third reader settled line 5."""
    table, sheet = _table()
    table = table.assign(
        verdict=["malicious", "malicious", "unwanted", "malicious", "benign", "undecidable"],
        analyst_verdict=["malicious", "", "unwanted", "undecidable", "unwanted", "undecidable"],
        basis=["analyst", "copy", "analyst", "content", "tiebreak", "analyst"])
    return table, sheet


def test_the_basis_and_the_analysts_verdict_are_kept_beside_the_label_of_record():
    table, sheet = _signed()
    rows = verdict_rows(table, sheet)
    assert rows["label"].tolist() == table["verdict"].tolist()
    assert rows["basis"].tolist() == ["analyst", "copy", "analyst", "content", "tiebreak", "analyst"]
    assert rows["analyst_label"].isna().tolist() == [False, True, False, False, False, False]
    read = rows["analyst_label"].dropna().tolist()
    assert read == ["malicious", "unwanted", "undecidable", "unwanted", "undecidable"]
    assert (rows["label_by_content"] == rows["label"]).all()    # the content table alone moves that column


@pytest.mark.parametrize(("change", "message"), [
    ({"basis": "review"}, "basis outside"),
    ({"analyst_verdict": "malware"}, "analyst_verdict outside"),
    ({"analyst_verdict": "benign"}, "rests on the analyst, and the analyst's verdict is another"),
    ({"basis": "content"}, "rests on the content"),             # the analyst did decide
    ({"basis": "content", "analyst_verdict": "undecidable", "verdict": "undecidable"},
     "rests on the content"),                                   # and the content decides nothing
    ({"analyst_verdict": ""}, "empty on a basis other than copy"),
    ({"basis": "content", "analyst_verdict": ""}, "empty on a basis other than copy"),
    ({"basis": "tiebreak", "analyst_verdict": ""}, "empty on a basis other than copy"),
])
def test_a_basis_that_its_row_does_not_bear_out_is_refused(change, message):
    table, sheet = _signed()        # line 1: malicious, as the analyst concluded
    for column, value in change.items():
        table.loc[table.index[0], column] = value
    with pytest.raises(ValueError, match=message):
        verdict_rows(table, sheet)


def test_a_third_reader_may_side_with_the_analyst_or_against():
    table, sheet = _signed()
    columns = ["basis", "label", "analyst_label"]
    against = verdict_rows(table, sheet).iloc[4]                # line 5: the analyst concluded unwanted
    assert against[columns].tolist() == ["tiebreak", "benign", "unwanted"]
    table.loc[table.index[4], "analyst_verdict"] = "benign"
    beside = verdict_rows(table, sheet).iloc[4]
    assert beside[columns].tolist() == ["tiebreak", "benign", "benign"]


def test_with_a_basis_and_no_analysts_column_the_analysts_verdict_is_the_verdict():
    table, sheet = _signed()
    table = table.drop(columns="analyst_verdict")
    with pytest.raises(ValueError, match="rests on the content"):   # line 4 needs an analyst left undecided
        verdict_rows(table, sheet)
    table.loc[table.index[3], "basis"] = "tiebreak"
    rows = verdict_rows(table, sheet)
    assert rows["analyst_label"].tolist() == rows["label"].tolist()
    assert rows["basis"].tolist() == ["analyst", "copy", "analyst", "tiebreak", "tiebreak", "analyst"]


def test_an_analysts_verdict_with_no_basis_column_must_be_the_verdict():
    table, sheet = _table()
    rows = verdict_rows(table.assign(analyst_verdict=table["verdict"]), sheet)
    assert set(rows["basis"]) == {"analyst"}
    with pytest.raises(ValueError, match="rests on the analyst"):
        verdict_rows(table.assign(analyst_verdict=["benign", *table["verdict"][1:]]), sheet)


def _recorded(keep: int = 6, rounds: int = 4) -> tuple[pd.DataFrame, list[str]]:
    """A draw across a fold of five strata of unequal size, and its queue: nineteen files in four
    rounds, with files recorded below the queue. Every file was drawn into its run at 1 in 1."""
    drawn, queue, _ = fold_draw(_eligible(), _rng(), keep=keep, rounds=rounds)
    return drawn.assign(pi=1.0), queue


def _first(drawn: pd.DataFrame, depth: Mapping[str, int]) -> list[str]:
    """The first files of each stratum in the draw's order, as many as `depth` says."""
    return [s for name, k in depth.items()
            for s in drawn.loc[(drawn["gold_stratum"] == name) & (drawn["order_in_stratum"] < k), "sha256"]]


def test_the_queue_of_a_fold_draw_is_its_queued_files_in_queue_order():
    drawn, queue = _recorded()
    assert fold_queue(drawn) == queue == fold_queue(drawn.sample(frac=1.0, random_state=0))
    assert len(queue) == 19 < len(drawn)                        # files are recorded below the queue
    for damaged in (drawn.assign(queue_n=drawn["queue_n"].replace(2, 1)), drawn[drawn["queue_n"] != 1]):
        with pytest.raises(ValueError, match="do not run from 1"):
            fold_queue(damaged)
    with pytest.raises(ValueError, match="no column"):
        fold_queue(drawn.drop(columns="queue_n"))


def test_any_prefix_of_the_queue_is_a_part_and_each_stratum_gives_its_first_files():
    drawn, queue = _recorded()
    by_file = drawn.set_index("sha256")
    for p in range(len(queue) + 1):
        rows, strata = fold_part(drawn, queue[:p])
        assert list(rows.columns) == ["sha256", *FOLD_PART] and rows["sha256"].tolist() == queue[:p]
        depth = by_file.loc[queue[:p], "gold_stratum"].value_counts()
        assert {name: c["signed_off"] for name, c in strata.items()} == {
            name: int(depth.get(name, 0)) for name in drawn["gold_stratum"].unique()}
        assert (rows["k"] == rows["gold_stratum"].map(depth)).all()
        assert (rows["n_eligible"].to_numpy() == by_file.loc[queue[:p], "n_eligible"].to_numpy()).all()
        assert (rows["pi_gold"] == rows["k"] / rows["n_eligible"]).all()
    assert {name: c["eligible"] for name, c in strata.items()} == {
        "clean|benign": 30, "clean|positive": 12, "contested|benign": 3, "contested|positive": 5,
        "leaning_malicious|positive": 9}


def test_a_part_may_go_to_a_depth_of_its_own_in_each_stratum():
    drawn, queue = _recorded()
    depth = {"clean|benign": 4, "clean|positive": 1, "contested|benign": 0, "contested|positive": 3,
             "leaning_malicious|positive": 2}
    files = _first(drawn, depth)
    assert set(files) <= set(queue) and files != queue[:len(files)]     # no prefix of the queue
    rows, strata = fold_part(drawn, files[::-1])
    assert rows["sha256"].tolist() == files[::-1]                       # in the order given
    assert strata == {"clean|benign": {"eligible": 30, "signed_off": 4},
                      "clean|positive": {"eligible": 12, "signed_off": 1},
                      "contested|benign": {"eligible": 3, "signed_off": 0},     # counted, with no file
                      "contested|positive": {"eligible": 5, "signed_off": 3},
                      "leaning_malicious|positive": {"eligible": 9, "signed_off": 2}}
    chance = {name: group.unique().tolist() for name, group in rows.groupby("gold_stratum")["pi_gold"]}
    assert chance == {"clean|benign": [4 / 30], "clean|positive": [1 / 12], "contested|positive": [3 / 5],
                      "leaning_malicious|positive": [2 / 9]}


def test_a_part_that_passes_a_file_over_is_refused_and_names_no_file_and_no_stratum():
    drawn, queue = _recorded()
    part = queue[:12]                   # two rounds of five strata, and two files of the third
    # A file of the first round is left out, and the second round's file of its stratum is not.
    with pytest.raises(ValueError, match="in 1 of the 5 strata") as refused:
        fold_part(drawn, [s for s in part if s != queue[0]])
    said = str(refused.value)
    assert not any(s in said for s in drawn["sha256"])
    assert not any(name in said for name in drawn["gold_stratum"].unique())
    with pytest.raises(ValueError, match="in 2 of the 5 strata"):
        fold_part(drawn, [s for s in part if s not in queue[:2]])


def test_a_file_left_out_with_no_later_file_of_its_stratum_still_leaves_a_part():
    drawn, queue = _recorded()
    left_out = queue[6]                 # of the second round, and the part ends with that round
    rows, strata = fold_part(drawn, [s for s in queue[:10] if s != left_out])
    name = drawn.set_index("sha256").loc[left_out, "gold_stratum"]
    assert {c["signed_off"] for other, c in strata.items() if other != name} == {2}
    assert strata[name]["signed_off"] == 1 and len(rows) == 9


def test_a_part_with_a_file_twice_or_a_file_the_draw_does_not_hold_is_refused():
    drawn, queue = _recorded()
    with pytest.raises(ValueError, match="signed off twice"):
        fold_part(drawn, [queue[0], queue[1], queue[0]])
    with pytest.raises(ValueError, match="1 of the 2 signed-off files are not files of the draw"):
        fold_part(drawn, [queue[0], "f" * 64])


@pytest.mark.parametrize(("damage", "message"), [
    (lambda d: d.assign(order_in_stratum=0), "one order from 0 with one size"),     # one place, many files
    (lambda d: d[d["order_in_stratum"] != 0], "one order from 0 with one size"),    # no first file
    (lambda d: d.assign(n_eligible=np.arange(len(d)) + 50), "one order from 0 with one size"),
    (lambda d: d.assign(n_eligible=2), "one order from 0 with one size"),   # more recorded than it holds
    (lambda d: pd.concat([d, d.iloc[:1]]), "holds a file twice"),
    (lambda d: d.assign(gold_stratum=[None, *d["gold_stratum"][1:]]), "a file with no stratum"),
    (lambda d: d.drop(columns="order_in_stratum"), "the draw has no column"),
])
def test_a_draw_that_does_not_hold_each_stratum_as_one_order_is_refused(damage, message):
    drawn, queue = _recorded()
    with pytest.raises(ValueError, match=message):
        fold_part(damage(drawn), queue[5:10])       # the second round: files the damaged draws still hold


def test_a_file_weighs_one_over_its_chance_in_the_draw_times_its_chance_in_the_part():
    drawn, queue = _recorded()
    drawn["pi"] = np.where(drawn["gold_stratum"] == "clean|benign", 0.5, 1.0)
    imported, counted = fold_part(drawn, queue[:12])
    imported = imported.sample(frac=1.0, random_state=1).reset_index(drop=True)
    part, strata = fold_weights(drawn, imported.assign(label=MAL, n=np.arange(12)))
    assert strata == counted
    assert list(part.columns) == ["sha256", "gold_stratum", "side", "order_in_stratum", "n_eligible", "k",
                                  "pi", "pi_gold", "w"]
    assert part["sha256"].tolist() == imported["sha256"].tolist()       # in the order of the import
    assert (part["side"] == part["gold_stratum"].str.split("|").str[1]).all()
    by_file = part.set_index("sha256")
    # Two rounds and two files of a third: a stratum is 2 or 3 files deep.
    for name, rows in part.groupby("gold_stratum"):
        k = len(rows)
        assert k in (2, 3) and (rows["k"] == k).all() and sorted(rows["order_in_stratum"]) == list(range(k))
        pi = 0.5 if name == "clean|benign" else 1.0
        assert rows["w"].to_numpy() == pytest.approx(rows["n_eligible"].iloc[0] / (k * pi))
    assert (by_file["w"] == 1.0 / (by_file["pi"] * by_file["pi_gold"])).all()


@pytest.mark.parametrize(("damage", "message"), [
    (lambda rows: rows.assign(k=rows["k"] + 1), r"the import's \['k'\]"),
    (lambda rows: rows.assign(pi_gold=rows["pi_gold"] / 2), r"the import's \['pi_gold'\]"),
    (lambda rows: rows.assign(n_eligible=rows["n_eligible"] + 1), r"the import's \['n_eligible'\]"),
    (lambda rows: rows.assign(gold_stratum=rows["gold_stratum"].iloc[::-1].to_numpy()), "gold_stratum"),
    (lambda rows: rows.iloc[:-1], r"the import's \['k', 'pi_gold'\]"),   # k counts a file that has no row
    (lambda rows: rows.iloc[1:], "in 1 of the 5 strata"),                  # the files are no part
    (lambda rows: rows.drop(columns=["k", "pi_gold"]), "not imported as a part of a slice drawn across"),
    (lambda rows: rows.iloc[:0], "holds no file"),
])
def test_an_import_that_is_not_what_the_draw_gives_for_its_files_is_refused(damage, message):
    drawn, queue = _recorded()
    imported, _ = fold_part(drawn, queue[:12])
    with pytest.raises(ValueError, match=message):
        fold_weights(drawn, damage(imported))


@pytest.mark.parametrize("pi", [0.0, -1.0, float("nan")])
def test_a_file_with_no_chance_in_the_draw_has_no_weight(pi):
    drawn, queue = _recorded()
    imported, _ = fold_part(drawn, queue[:5])
    drawn.loc[drawn["sha256"] == queue[2], "pi"] = pi
    with pytest.raises(ValueError, match="no inclusion probability above 0"):
        fold_weights(drawn, imported)


def test_shares_are_weighted_and_sum_to_one():
    got = shares(np.array(["malicious", "benign", "benign", "unwanted"]), np.array([1.0, 1.0, 2.0, 4.0]))
    assert got == {"malicious": 0.125, "unwanted": 0.5, "undecidable": 0.0, "benign": 0.375}
    assert sum(got.values()) == pytest.approx(1.0)
    assert all(np.isnan(v) for v in shares(np.array([]), np.array([])).values())


def test_a_file_resample_keeps_each_stratum_its_size():
    strata = np.array(["a"] * 7 + ["b"] * 3)
    for rows in resamples(strata, np.arange(10), 50, np.random.default_rng(0), by="file"):
        assert len(rows) == 10 and (strata[rows] == "a").sum() == 7


def test_a_program_resample_takes_whole_clusters():
    clusters = np.array(["x", "x", "x", "y", "z", "z"])
    sizes = set()
    for rows in resamples(np.zeros(6), clusters, 200, np.random.default_rng(0), by="program"):
        taken = pd.Series(clusters[rows]).value_counts()
        assert taken.get("x", 0) % 3 == 0 and taken.get("z", 0) % 2 == 0
        sizes.add(len(rows))
    assert len(sizes) > 1      # three clusters are drawn each time, so the row count moves
    with pytest.raises(ValueError):
        next(resamples(np.zeros(6), clusters, 1, np.random.default_rng(0), by="row"))


def test_the_family_hold_out_joins_through_the_strings_a_gold_row_carries_and_no_other():
    program = pd.Series([0, 0, 1, 2, 3, 4, 5])
    family = pd.Series(["x", None, "x", "y", "y", "", "z"])
    groups = with_family(program, family, np.array([0]))        # the gold row: program 0, family x
    assert groups[0] == groups[1] == groups[2]                  # its program, and the program that shares x
    assert len({groups[0], *groups[3:]}) == 5                   # y names two programs and joins neither


def test_a_gold_row_with_no_family_string_holds_out_its_program_alone():
    groups = with_family(pd.Series([0, 0, 1, 2]), pd.Series([None, "x", "x", ""]), np.array([0]))
    assert groups[0] == groups[1] and len(set(groups)) == 3     # x is its neighbour's string, not its own


def test_an_interval_ignores_resamples_that_gave_no_number():
    lo, hi = interval([*np.linspace(0.0, 1.0, 101), float("nan")])
    assert (lo, hi) == pytest.approx((0.025, 0.975))
    assert all(np.isnan(x) for x in interval([0.5, float("nan")]))


def _slice() -> tuple[pd.DataFrame, dict[str, np.ndarray]]:
    """Seven adjudicated files: three drawn at 1 in 1 from the accrued group, four at 1 in 4 from stayed."""
    gold = pd.DataFrame({
        "group": ["accrued"] * 3 + ["stayed"] * 4,
        "gold": ["malicious", "malicious", "benign", "malicious", "benign", "unwanted", "undecidable"],
        "w": [1.0] * 3 + [4.0] * 4,
    })
    gold["gold_by_content"] = gold["gold"].where(gold["gold"] != "undecidable", "malicious")
    #            mal  mal  ben  mal  ben  unw  und
    scores = {"count": np.array([3.0, 3.0, 3.0, 3.0, 3.0, 3.0, 3.0]),
              "incumbent": np.array([0.9, 0.8, 0.1, 0.2, 0.3, 0.5, 0.5]),
              "b": np.array([0.9, 0.8, 0.1, 0.7, 0.3, 0.2, 0.6])}
    return gold, scores


def test_the_shares_of_the_reading_are_reweighted_within_the_group_and_over_the_band():
    gold, scores = _slice()
    got = measure(gold, scores, np.arange(len(gold)))
    assert got["share|accrued|malicious"] == pytest.approx(2 / 3)
    assert got["share|stayed|malicious"] == pytest.approx(4 / 16)
    assert got["share|stayed|unwanted"] == pytest.approx(4 / 16)
    assert got["band|malicious"] == pytest.approx((2 + 4) / 19)       # a stayed file stands for four
    assert got["band|benign"] == pytest.approx((1 + 4) / 19)
    assert got["caught|malicious|accrued"] == pytest.approx(2 / 6)
    assert got["caught|benign|stayed"] == pytest.approx(4 / 5)
    assert sum(v for k, v in got.items() if k.startswith("band|")) == pytest.approx(1.0)


def test_the_reading_that_decides_counts_unwanted_as_malicious():
    gold, _ = _slice()
    assert HEADLINE == "unwanted_with_malicious" == next(iter(READINGS))
    column, positive, negative = READINGS[HEADLINE]
    assert (column, set(positive), set(negative)) == ("gold", {"malicious", "unwanted"}, {"benign"})
    assert classes(gold, HEADLINE).tolist() == [1, 1, 0, 1, 0, 1, -1]


def test_with_unwanted_left_out_malicious_ranks_over_benign_and_the_other_verdicts_are_left_out():
    gold, scores = _slice()
    assert classes(gold, "unwanted_left_out").tolist() == [1, 1, 0, 1, 0, -1, -1]
    got = measure(gold, scores, np.arange(len(gold)))
    assert got["auc|unwanted_left_out|count"] == pytest.approx(0.5)   # one value for every file: no ranking
    assert got["auc|unwanted_left_out|b"] == pytest.approx(1.0)
    # The incumbent puts the stayed malicious file (weight 4) under the stayed benign one (weight 4):
    # 16 of the (1 + 1 + 4) x (1 + 4) = 30 weighted pairs are the wrong way round.
    assert got["auc|unwanted_left_out|incumbent"] == pytest.approx(1 - 16 / 30)
    assert got["gap_count|unwanted_left_out|b"] == pytest.approx(0.5)
    assert got["gap_incumbent|unwanted_left_out|b"] == pytest.approx(16 / 30)
    assert "gap_count|unwanted_left_out|count" not in got
    assert "gap_incumbent|unwanted_left_out|incumbent" not in got


def test_the_side_readings_move_only_the_rows_they_name():
    gold, scores = _slice()
    assert set(READINGS) == {"unwanted_with_malicious", "unwanted_with_malicious_by_content",
                             "unwanted_left_out", "unwanted_left_out_by_content", "unwanted_with_benign",
                             "malicious_vs_unwanted"}
    assert classes(gold, "unwanted_left_out_by_content").tolist() == [1, 1, 0, 1, 0, -1, 1]
    assert classes(gold, "unwanted_with_malicious_by_content").tolist() == [1, 1, 0, 1, 0, 1, 1]
    assert classes(gold, "unwanted_with_benign").tolist() == [1, 1, 0, 1, 0, 0, -1]
    assert classes(gold, "unwanted_with_malicious").tolist() == [1, 1, 0, 1, 0, 1, -1]
    assert classes(gold, "malicious_vs_unwanted").tolist() == [1, 1, -1, 1, -1, 0, -1]
    got = measure(gold, scores, np.arange(len(gold)))
    # (b) scores the unwanted file 0.2, under every malicious file and over one benign file.
    assert got["auc|unwanted_with_benign|b"] == pytest.approx(1.0)
    assert got["auc|malicious_vs_unwanted|b"] == pytest.approx(1.0)
    # With unwanted as a positive: its pair with the stayed benign file (0.2 < 0.3) is wrong, 16 of 50.
    assert got["auc|unwanted_with_malicious|b"] == pytest.approx(1 - 16 / 50)


def test_a_resample_is_measured_on_its_own_rows():
    gold, scores = _slice()
    got = measure(gold, scores, np.array([0, 0, 2, 4, 4]))
    assert got["share|accrued|malicious"] == pytest.approx(2 / 3)
    assert got["share|stayed|benign"] == pytest.approx(1.0)
    assert np.isnan(got["auc|malicious_vs_unwanted|b"])              # no unwanted row was drawn


def test_the_effective_size_of_a_weighted_sample_is_kishs():
    assert effective_n([2.0] * 5) == pytest.approx(5.0)
    assert effective_n([1.0, 1.0, 2.0]) == pytest.approx(16 / 6)
    assert effective_n([]) == 0.0


def test_the_bound_of_an_empty_cell_is_the_exact_one():
    # the largest share p that still shows none of n units 2.5% of the time: (1 - p) ** n = 0.025
    for n in (9, 24, 100):
        assert (1 - empty_cell(n)) ** n == pytest.approx(0.025)
    assert empty_cell(100) == pytest.approx(0.0362, abs=1e-4)
    assert np.isnan(empty_cell(0))


def test_an_empty_cell_gets_the_exact_bound_and_no_interval_read_the_other_way():
    gold = pd.DataFrame({
        "group": ["accrued"] * 4 + ["stayed"] * 4,
        "gold": ["malicious"] * 3 + ["unwanted"] + ["malicious", "benign", "benign", "unwanted"],
        "program": ["a", "a", "b", "c", "d", "e", "e", "f"],
        "w": [1.0, 1.0, 1.0, 3.0] + [4.0] * 4,
    })
    gold["gold_by_content"] = gold["gold"]
    scores = {"count": np.arange(8.0), "incumbent": np.arange(8.0)[::-1].copy()}
    point = measure(gold, scores, np.arange(len(gold)))
    assert point[f"share|accrued|{BEN}"] == 0.0 and point[f"caught|{BEN}|stayed"] == 1.0
    stuck = {k: (v, v) for k, v in point.items()}   # what a resample gives a cell it cannot fill
    by_file = exact_ends(point, stuck, gold, by="file")
    by_program = exact_ends(point, stuck, gold, by="program")
    # accrued: weights 1, 1, 1, 3 are 36 / 12 = 3 effective files; its files are 3 programs
    assert by_file[f"share|accrued|{BEN}"] == pytest.approx((0.0, 1 - 0.025 ** (1 / 3)))
    assert by_program[f"share|accrued|{BEN}"] == pytest.approx((0.0, 1 - 0.025 ** (1 / 3)))
    assert by_file["share|accrued|undecidable"][1] == pytest.approx(1 - 0.025 ** (1 / 3))
    assert by_program["band|undecidable"] == pytest.approx((0.0, 1 - 0.025 ** (1 / 6)))
    for key in (f"caught|{BEN}|accrued", f"caught|{BEN}|stayed"):
        assert all(np.isnan(by_file[key]))
    untouched = f"share|accrued|{MAL}"
    assert by_file[untouched] == stuck[untouched] and 0 < point[untouched] < 1


EIGHT = [f"{band}|{side}" for band in ("clean", "contested", "leaning_malicious", "consensus_malicious")
         for side in ("benign", "positive")]


def test_a_fold_slice_is_read_in_the_fold_each_band_and_the_two_middle_bands_together():
    scopes = fold_scopes(EIGHT[::-1])
    assert list(scopes) == ["fold", "clean", "contested", "leaning_malicious", "consensus_malicious",
                            "contested+leaning_malicious"]
    assert scopes["fold"] == tuple(sorted(EIGHT))
    assert scopes["contested"] == ("contested|benign", "contested|positive")
    assert scopes["contested+leaning_malicious"] == (
        "contested|benign", "contested|positive", "leaning_malicious|benign", "leaning_malicious|positive")
    assert sum(len(members) for band, members in scopes.items() if "+" not in band and band != "fold") == 8


def test_the_scopes_follow_the_strata_that_are_there():
    scopes = fold_scopes(["contested|positive", "clean|benign", "other|benign", "contested|positive"])
    assert scopes == {"fold": ("clean|benign", "contested|positive", "other|benign"),
                      "clean": ("clean|benign",), "contested": ("contested|positive",),
                      "other": ("other|benign",)}               # a band of its own name comes last
    assert list(scopes) == ["fold", "clean", "contested", "other"]      # and no scope of two bands
    assert fold_scopes([]) == {"fold": ()}


def _fold_gold() -> tuple[pd.DataFrame, dict[str, np.ndarray], dict[str, tuple[str, ...]]]:
    """Seven adjudicated files of a part in four strata, each stratum at a weight of its own, with
    their scores and the scopes: the fold and its two bands."""
    gold = pd.DataFrame({
        "gold_stratum": ["clean|benign"] * 2 + ["clean|positive"] + ["contested|benign"] * 2
                        + ["contested|positive"] * 2,
        "w": [10.0, 10.0, 3.0, 5.0, 5.0, 2.0, 2.0],
        "gold": ["benign", "malicious", "unwanted", "benign", "undecidable", "malicious", "benign"],
        "program": ["a", "a", "b", "c", "c", "d", "d"],
    })
    gold["side"] = gold["gold_stratum"].str.split("|").str[1]
    gold["gold_by_content"] = gold["gold"].where(gold["gold"] != "undecidable", "malicious")
    #                           ben  mal  unw  ben  und  mal  ben
    scores = {"count": np.array([0.0, 1.0, 5.0, 3.0, 2.0, 4.0, 6.0]),
              "incumbent": np.array([0.1, 0.2, 0.8, 0.6, 0.5, 0.3, 0.7]),
              "c": np.array([0.2, 0.9, 0.6, 0.1, 0.5, 0.8, 0.4])}
    return gold, scores, fold_scopes(gold["gold_stratum"])


def test_the_shares_of_a_fold_slice_are_within_the_stratum_and_reweighted_over_each_scope():
    gold, scores, scopes = _fold_gold()
    assert list(scopes) == ["fold", "clean", "contested"]
    got = measure_fold(gold, scores, np.arange(len(gold)), scopes)
    # within a stratum every file has the same weight
    assert got["share|clean|benign|malicious"] == got["share|clean|benign|benign"] == 0.5
    assert got["share|clean|positive|unwanted"] == 1.0 and got["share|clean|positive|benign"] == 0.0
    assert got["share|contested|benign|undecidable"] == 0.5
    assert got["share|contested|positive|malicious"] == 0.5
    # the fold: 37 files' worth of weight, of which a clean benign file stands for 10
    assert got["makeup|fold|malicious"] == pytest.approx((10 + 2) / 37)
    assert got["makeup|fold|unwanted"] == pytest.approx(3 / 37)
    assert got["makeup|fold|undecidable"] == pytest.approx(5 / 37)
    assert got["makeup|fold|benign"] == pytest.approx((10 + 5 + 2) / 37)
    assert got["makeup|clean|malicious"] == pytest.approx(10 / 23)
    assert got["makeup|clean|undecidable"] == 0.0
    assert got["makeup|contested|benign"] == pytest.approx((5 + 2) / 14)
    assert got["makeup|contested|unwanted"] == 0.0
    for scope in scopes:
        assert sum(v for k, v in got.items() if k.startswith(f"makeup|{scope}|")) == pytest.approx(1.0)


def test_read_the_other_way_a_verdict_splits_over_the_sides_of_the_cheap_label():
    gold, scores, scopes = _fold_gold()
    got = measure_fold(gold, scores, np.arange(len(gold)), scopes)
    # malicious: a clean benign file (weight 10) and a contested positive one (weight 2)
    assert got["caught|fold|malicious|positive"] == pytest.approx(2 / 12)
    assert got["caught|fold|malicious|benign"] == pytest.approx(10 / 12)
    assert got["caught|fold|benign|positive"] == pytest.approx(2 / 17)
    assert got["caught|clean|unwanted|positive"] == 1.0
    assert got["caught|contested|benign|benign"] == pytest.approx(5 / 7)
    assert np.isnan(got["caught|contested|unwanted|positive"])          # the scope holds no such file


def test_the_scorers_of_a_fold_slice_are_ranked_within_each_scope_under_the_weights():
    gold, scores, scopes = _fold_gold()
    got = measure_fold(gold, scores, np.arange(len(gold)), scopes)
    # The fold, unwanted with malicious: weights 10, 3 and 2 against 10, 5 and 2, 15 x 17 = 255 pairs.
    # The count has 175 of them the right way round, the incumbent 171, and (c) every one.
    assert got[f"auc|fold|{HEADLINE}|count"] == pytest.approx(175 / 255)
    assert got[f"auc|fold|{HEADLINE}|incumbent"] == pytest.approx(171 / 255)
    assert got[f"auc|fold|{HEADLINE}|c"] == pytest.approx(1.0)
    assert got[f"gap_count|fold|{HEADLINE}|c"] == pytest.approx(80 / 255)
    assert got[f"gap_incumbent|fold|{HEADLINE}|c"] == pytest.approx(84 / 255)
    assert got[f"gap_count|fold|{HEADLINE}|incumbent"] == pytest.approx(-4 / 255)
    assert f"gap_count|fold|{HEADLINE}|count" not in got
    assert f"gap_incumbent|fold|{HEADLINE}|incumbent" not in got
    # A band is ranked on its own files: one positive of weight 2 against negatives of 5 and 2.
    assert got[f"auc|contested|{HEADLINE}|count"] == pytest.approx(10 / 14)
    assert got[f"auc|contested|{HEADLINE}|incumbent"] == pytest.approx(0.0)
    assert got[f"auc|clean|{HEADLINE}|count"] == pytest.approx(1.0)
    # The side readings change the classes: unwanted left out, 12 x 17 = 204 pairs, 130 right.
    assert got["auc|fold|unwanted_left_out|count"] == pytest.approx(130 / 204)
    assert got["auc|clean|malicious_vs_unwanted|count"] == pytest.approx(0.0)
    assert np.isnan(got["auc|contested|malicious_vs_unwanted|count"])   # no unwanted file there
    # By content the undecidable file is malicious: a fourth positive, of weight 5, scored 2.
    assert got["auc|fold|unwanted_with_malicious_by_content|count"] == pytest.approx(225 / 340)
    assert {k.split("|")[2] for k in got if k.startswith("auc|fold|")} == set(READINGS)


def test_a_scope_is_measured_on_the_rows_of_a_resample_that_fall_in_it():
    gold, scores, scopes = _fold_gold()
    rows = np.array([0, 0, 1, 3, 5, 5, 6])
    got = measure_fold(gold, scores, rows, scopes)
    assert got["share|clean|benign|benign"] == pytest.approx(2 / 3)
    assert got["makeup|contested|malicious"] == pytest.approx((2 + 2) / (5 + 2 + 2 + 2))
    assert got["makeup|fold|benign"] == pytest.approx((10 + 10 + 5 + 2) / 41)
    assert np.isnan(got["share|clean|positive|unwanted"])       # the resample drew no file of the stratum
    # The same resample, cut to the band beforehand, gives the band the same numbers.
    in_band = rows[np.isin(gold["gold_stratum"].to_numpy()[rows], scopes["contested"])]
    alone = measure_fold(gold, scores, in_band, {"contested": scopes["contested"]})
    assert alone and all(got[k] == v or (np.isnan(got[k]) and np.isnan(v)) for k, v in alone.items())


def test_the_class_sizes_of_a_fold_slice_count_files_programs_and_effective_files():
    gold, _, scopes = _fold_gold()
    sizes = fold_classes(gold, scopes)
    assert set(sizes) == set(scopes) and set(sizes["fold"]) == set(READINGS)
    fold = sizes["fold"][HEADLINE]
    assert fold["positive"] == {"files": 3, "programs": 3, "effective_files": pytest.approx(15 ** 2 / 113)}
    assert fold["negative"] == {"files": 3, "programs": 3, "effective_files": pytest.approx(17 ** 2 / 129)}
    band = sizes["contested"][HEADLINE]
    assert band["positive"] == {"files": 1, "programs": 1, "effective_files": pytest.approx(1.0)}
    assert band["negative"] == {"files": 2, "programs": 2, "effective_files": pytest.approx(49 / 29)}
    assert sizes["contested"]["malicious_vs_unwanted"]["negative"] == {
        "files": 0, "programs": 0, "effective_files": 0.0}
    assert sizes["fold"]["unwanted_with_malicious_by_content"]["positive"]["files"] == 4


def test_a_share_of_0_or_1_in_a_fold_slice_gets_the_exact_bound_of_its_stratum_or_scope():
    gold, scores, scopes = _fold_gold()
    point = measure_fold(gold, scores, np.arange(len(gold)), scopes)
    stuck = {k: (v, v) for k, v in point.items()}   # what a resample gives a cell it cannot fill
    by_file = fold_exact_ends(point, stuck, gold, scopes, by="file")
    by_program = fold_exact_ends(point, stuck, gold, scopes, by="program")
    # clean|positive is one file in one program: a share of 1 there is bounded from below at 0.025
    assert by_file["share|clean|positive|unwanted"] == pytest.approx((0.025, 1.0))
    assert by_program["share|clean|positive|benign"] == pytest.approx((0.0, 0.975))
    # contested: weights 5, 5, 2, 2 are 196 / 58 effective files, in two programs
    assert by_file["makeup|contested|unwanted"] == pytest.approx((0.0, 1 - 0.025 ** (58 / 196)))
    assert by_program["makeup|contested|unwanted"] == pytest.approx((0.0, 1 - 0.025 ** (1 / 2)))
    # clean: weights 10, 10 and 3 are 529 / 209 effective files
    assert by_file["makeup|clean|undecidable"] == pytest.approx((0.0, 1 - 0.025 ** (209 / 529)))
    for ends in (by_file, by_program):
        assert all(np.isnan(ends["caught|clean|unwanted|positive"]))        # read the other way: none
        assert all(np.isnan(ends["caught|clean|unwanted|benign"]))
    for key in ("makeup|fold|malicious", f"auc|fold|{HEADLINE}|c", f"auc|contested|{HEADLINE}|incumbent"):
        assert by_file[key] == stuck[key]           # a share inside (0, 1), and an AUC of 1 or of 0


def _part_of_two_bands() -> tuple[pd.DataFrame, dict[str, np.ndarray], dict[str, tuple[str, ...]]]:
    """Twenty-four made-up files of a part in the four strata of two bands, six a stratum, in
    programs of two files or so, with the scopes: the fold and the two bands."""
    rng = np.random.default_rng(5)
    gold = pd.DataFrame({"gold_stratum": np.repeat(EIGHT[:4], 6), "w": np.repeat([40.0, 3.0, 9.0, 6.0], 6)})
    gold["side"] = gold["gold_stratum"].str.split("|").str[1]
    gold["gold"] = rng.choice([MAL, UNW, "undecidable", BEN], 24, p=[0.35, 0.15, 0.1, 0.4])
    gold["gold_by_content"] = gold["gold"]
    gold["program"] = rng.integers(0, 12, 24)
    scores = {s: rng.normal(size=24) for s in ("count", "incumbent", "c_refit")}
    return gold, scores, fold_scopes(EIGHT[:4])


def _same(a: Mapping, b: Mapping, keys) -> bool:
    """Whether two readings hold the same numbers under `keys`, a missing number being the same."""
    return all(np.array_equal(np.asarray(a[k], dtype=float), np.asarray(b[k], dtype=float), equal_nan=True)
               for k in keys)


def test_one_set_of_resamples_serves_every_scope_of_a_fold_slice():
    gold, scores, scopes = _part_of_two_bands()
    assert list(scopes) == ["fold", "clean", "contested"]
    point, ci = fold_reading(gold, scores, scopes, n=6, rng=np.random.default_rng(9))
    assert set(ci) == {"file", "program"} and set(ci["file"]) == set(point) == set(ci["program"])
    assert _same(point, measure_fold(gold, scores, np.arange(24), scopes), point)
    again, ci_again = fold_reading(gold, scores, scopes, n=6, rng=np.random.default_rng(9))
    assert _same(point, again, point) and all(_same(ci[by], ci_again[by], point) for by in ci)
    # Asked for one band alone, the reading draws the same resamples, so the band's numbers and
    # their intervals do not move: no scope has resamples of its own.
    band = {"contested": scopes["contested"]}
    alone, ci_alone = fold_reading(gold, scores, band, n=6, rng=np.random.default_rng(9))
    assert set(alone) < set(point) and any(k.startswith("auc|contested|") for k in alone)
    assert _same(point, alone, alone) and all(_same(ci[by], ci_alone[by], alone) for by in ci)
    other, ci_other = fold_reading(gold, scores, scopes, n=6, rng=np.random.default_rng(10))
    assert _same(point, other, point) and not _same(ci["file"], ci_other["file"], point)
    key = f"auc|fold|{HEADLINE}|c_refit"
    assert ci["file"][key][0] < ci["file"][key][1] and ci["file"][key] != ci["program"][key]


def _opened() -> tuple[pd.DataFrame, dict[str, np.ndarray]]:
    test = pd.DataFrame({"sha256": ["a", "b", "c", "d"], "family_in_train": [True, False, True, False],
                         "y": [1, 0, 1, 0]})
    return test, {"c": np.array([0.1, 0.2, 0.3, 0.4]), "c_refit": np.array([1.0, 2.0, 3.0, 4.0])}


def test_the_test_rows_of_a_slice_carry_the_score_each_model_gave_them():
    test, scores = _opened()
    got = rows_of_slice(test, scores, {"d", "b", "not a test row"}, keep=["family_in_train"])
    assert list(got.columns) == ["sha256", "family_in_train", "c", "c_refit"]   # no label leaves the fold
    assert got["sha256"].tolist() == ["b", "d"]
    assert got["c"].tolist() == [0.2, 0.4]
    assert got["c_refit"].tolist() == [2.0, 4.0]
    assert got["family_in_train"].tolist() == [False, False]


def test_the_scores_of_a_slice_come_back_in_the_order_of_its_files():
    test, scores = _opened()
    scored = rows_of_slice(test, scores, {"b", "d"})
    manifest = {"split_id": "s1", "draw_content_sha256": "h1", "models": ["c", "c_refit"]}
    got = scores_for_slice(scored, manifest, split_id="s1", draw_hash="h1", files=["d", "b"])
    assert got["sha256"].tolist() == ["d", "b"]
    assert got["c_refit"].tolist() == [4.0, 2.0]


@pytest.mark.parametrize(("change", "files", "message"), [
    ({"split_id": "s2"}, ["b", "d"], "written from split s2"),
    ({"draw_content_sha256": "h2"}, ["b", "d"], "another draw"),
    ({"models": []}, ["b", "d"], "names no model"),
    ({}, ["b", "d", "a"], "1 of the slice's 3 files have no score"),
])
def test_scores_of_another_split_or_draw_or_short_of_a_file_are_refused(change, files, message):
    test, scores = _opened()
    scored = rows_of_slice(test, scores, {"b", "d"})
    manifest = {"split_id": "s1", "draw_content_sha256": "h1", "models": ["c", "c_refit"]} | change
    with pytest.raises(ValueError, match=message):
        scores_for_slice(scored, manifest, split_id="s1", draw_hash="h1", files=files)


def test_a_file_scored_twice_is_refused():
    test, scores = _opened()
    scored = rows_of_slice(test, scores, {"b", "d"})
    twice = pd.concat([scored, scored.iloc[:1]], ignore_index=True)
    manifest = {"split_id": "s1", "draw_content_sha256": "h1", "models": ["c", "c_refit"]}
    with pytest.raises(ValueError, match="holds a file twice"):
        scores_for_slice(twice, manifest, split_id="s1", draw_hash="h1", files=["b", "d"])


def _kept() -> tuple[pd.DataFrame, dict]:
    """What an opening keeps of the fold: its own columns, the label among them, both family
    markers, the raw score of each model and the probability of the one with a calibrator."""
    test, scores = _opened()
    kept = test.assign(label=["malicious", "benign", "malicious", "benign"],
                       family_in_refit=[True, True, False, False], **scores, p_c_refit=[0.6, 0.7, 0.8, 0.9])
    return kept, {"split_id": "s1", "models": ["c", "c_refit"], "test_access": 2}


def test_a_slice_cut_from_the_kept_scores_is_the_one_an_opening_writes():
    test, scores = _opened()
    kept, manifest = _kept()
    got = slice_from_kept(kept, manifest, {"d", "b", "not a test row"})
    # no label and no probability leaves the kept scores
    assert list(got.columns) == ["sha256", "family_in_train", "family_in_refit", "c", "c_refit"]
    at_opening = rows_of_slice(test.assign(family_in_refit=kept["family_in_refit"]), scores, {"d", "b"},
                               keep=["family_in_train", "family_in_refit"])
    pd.testing.assert_frame_equal(got, at_opening)


def test_a_slice_cut_from_the_kept_scores_carries_the_markers_and_models_they_hold():
    kept, manifest = _kept()
    got = slice_from_kept(kept.drop(columns="family_in_refit"), manifest | {"models": ["c"]}, {"a"})
    assert list(got.columns) == ["sha256", "family_in_train", "c"]
    assert got["sha256"].tolist() == ["a"] and got["c"].tolist() == [0.1]


def test_a_slice_with_no_test_row_is_cut_to_no_row():
    kept, manifest = _kept()
    got = slice_from_kept(kept, manifest, {"x", "y"})
    assert len(got) == 0
    assert list(got.columns) == ["sha256", "family_in_train", "family_in_refit", "c", "c_refit"]


@pytest.mark.parametrize(("models", "message"), [
    ([], "names no model"),
    (None, "names no model"),
    (["c", "b_refit"], "has no column for the models"),
])
def test_kept_scores_that_name_no_model_or_lack_a_models_column_are_refused(models, message):
    kept, manifest = _kept()
    with pytest.raises(ValueError, match=message):
        slice_from_kept(kept, manifest | {"models": models}, {"b", "d"})


def test_a_part_is_read_from_the_scores_cut_for_its_whole_slice():
    kept, manifest = _kept()
    scored = slice_from_kept(kept, manifest, {"a", "b", "d"})          # the slice's test rows
    written = manifest | {"draw_content_sha256": "h1"}
    got = scores_for_slice(scored, written, split_id="s1", draw_hash="h1", files=["d", "a"])
    assert got["sha256"].tolist() == ["d", "a"] and got["c_refit"].tolist() == [4.0, 1.0]
    with pytest.raises(ValueError, match="1 of the slice's 2 files have no score"):
        scores_for_slice(scored, written, split_id="s1", draw_hash="h1", files=["d", "c"])
