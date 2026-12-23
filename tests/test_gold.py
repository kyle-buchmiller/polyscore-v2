"""Guards on the gold slice: its draw and the probability it records, the import of the verdicts,
and the shares and bootstrap resamples the reading uses."""

from __future__ import annotations

import itertools
from fractions import Fraction

import numpy as np
import pandas as pd
import pytest

from polyscore_v2.gold import (
    GROUPS,
    HEADLINE,
    READINGS,
    Earlier,
    classes,
    draw,
    effective_n,
    empty_cell,
    exact_ends,
    interval,
    measure,
    pools,
    resamples,
    rows_of_slice,
    scores_for_slice,
    shares,
    slice_from_kept,
    verdict_rows,
    with_family,
)
from polyscore_v2.labels import Grade, Label

MAL, BEN = str(Label.MALICIOUS), str(Label.BENIGN)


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
