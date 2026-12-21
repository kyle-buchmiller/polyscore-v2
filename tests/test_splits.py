"""Folds are cut by date, with a gap before the exam, and every row says whether train holds its
family; the random split is beside it."""
import datetime as dt

import numpy as np
import pandas as pd
import pytest

from polyscore_v2.splits import (family_in, family_in_train, grouping_key, horizon_gap, joined, prevalence,
                                 random_split, refit_rows, split_id, temporal)


def frame():
    t0 = dt.datetime(2026, 1, 1)
    rows = []
    for g, day, n in (("fam-a", 0, 4), ("fam-b", 10, 2), ("fam-c", 20, 2), ("fam-d", 60, 2)):
        for i in range(n):
            rows.append({"sha256": f"{g}-{i}", "group": g, "scoring_moment": t0 + dt.timedelta(days=day + i),
                         "y": i % 2, "pi": 0.5})
    return pd.DataFrame(rows)


def test_folds_are_cut_by_scoring_moment_at_the_fractions():
    df = frame().sample(frac=1, random_state=0)                 # row order must not matter
    fold, validate_from, test_from = temporal(df, train_frac=0.6, validate_frac=0.15)
    assert fold.value_counts().to_dict() == {"train": 6, "validate": 2, "test": 2}
    assert validate_from == dt.datetime(2026, 1, 21) and test_from == dt.datetime(2026, 3, 2)
    assert df.loc[fold == "train", "scoring_moment"].max() < validate_from
    assert df.loc[fold == "test", "scoring_moment"].min() == test_from


def test_rows_that_share_a_moment_share_a_fold():
    t0 = dt.datetime(2026, 1, 1)
    df = pd.DataFrame({"scoring_moment": [t0 + dt.timedelta(days=d) for d in (0, 1, 2, 3, 4, 5, 5, 5, 8, 9)]})
    fold, validate_from, _ = temporal(df, train_frac=0.6, validate_frac=0.15)
    assert validate_from == t0 + dt.timedelta(days=5)           # the sixth row is one of three at day 5
    assert fold.tolist() == ["train"] * 5 + ["validate"] * 3 + ["test"] * 2


def test_a_cut_no_row_reaches_leaves_its_fold_empty():
    fold, validate_from, test_from = temporal(frame(), train_frac=0.9, validate_frac=0.1)
    assert pd.notna(validate_from) and pd.isna(test_from)
    assert fold.value_counts().to_dict() == {"train": 9, "validate": 1}


def test_two_cuts_on_one_moment_leave_validate_empty():
    t0 = dt.datetime(2026, 1, 1)
    df = pd.DataFrame({"scoring_moment": [t0 + dt.timedelta(days=d) for d in (0, 1, 2, 3, 4, 5, 5, 5, 5, 5)]})
    fold, validate_from, test_from = temporal(df, train_frac=0.6, validate_frac=0.15)
    assert validate_from == test_from == t0 + dt.timedelta(days=5)
    assert fold.tolist() == ["train"] * 5 + ["test"] * 5


def test_a_row_with_no_scoring_moment_is_refused():
    df = frame()
    df.loc[3, "scoring_moment"] = pd.NaT                         # it would otherwise fall into train
    with pytest.raises(ValueError, match="1 rows have no scoring moment"):
        temporal(df, train_frac=0.6, validate_frac=0.15)


def test_horizon_gap_drops_test_rows_too_close_to_training():
    df = frame()
    fold, _, _ = temporal(df, train_frac=0.6, validate_frac=0.15)
    in_gap, train_end, gap_start = horizon_gap(df, fold, horizon_days=50)
    assert train_end == dt.datetime(2026, 1, 12) and gap_start == train_end + dt.timedelta(days=50)
    assert in_gap[df["sha256"] == "fam-d-0"].all()              # day 60, inside 50 days of train end
    assert not in_gap[df["sha256"] == "fam-d-1"].any()          # day 61, clear
    assert not in_gap[fold != "test"].any()                     # only test rows are dropped


def test_a_family_may_sit_in_two_folds_and_each_row_says_whether_train_holds_it():
    df = frame()
    df.loc[df["sha256"] == "fam-d-1", "group"] = "fam-a"        # a late file of the earliest family
    df.loc[df["sha256"] == "fam-d-0", "group"] = "fam-d-0"      # a file with no family is its own group
    fold, _, _ = temporal(df, train_frac=0.6, validate_frac=0.15)
    assert set(fold[df["group"] == "fam-a"]) == {"train", "test"}
    held = family_in_train(df, fold)
    assert held[fold == "train"].all()
    assert held[df["sha256"] == "fam-d-1"].all() and not held[df["sha256"] == "fam-d-0"].any()
    assert not held[df["group"] == "fam-c"].any()               # validate holds it, train does not


def test_random_split_accounts_for_every_row_and_is_seeded():
    df = frame()
    a = random_split(df, seed=1, train_frac=0.6, validate_frac=0.15)
    b = random_split(df, seed=1, train_frac=0.6, validate_frac=0.15)
    assert a.equals(b) and a.value_counts().to_dict() == {"train": 6, "validate": 2, "test": 2}
    assert not a.equals(random_split(df, seed=2, train_frac=0.6, validate_frac=0.15))


def test_the_split_id_names_the_folds_as_dealt_whatever_the_row_order():
    df = frame()
    df["fold"], _, _ = temporal(df, train_frac=0.6, validate_frac=0.15)
    df["fold_random"] = random_split(df, seed=1, train_frac=0.6, validate_frac=0.15)
    one = split_id(df)
    assert len(one) == 16 and one == split_id(df.sample(frac=1, random_state=3))
    moved = df.copy()
    moved.loc[0, "fold"] = "validate"                            # one row dealt to another fold
    assert split_id(moved) != one
    reseeded = df.assign(fold_random=random_split(df, seed=2, train_frac=0.6, validate_frac=0.15))
    assert split_id(reseeded) != one                              # the random split is part of it


def test_grouping_key_falls_back_down_the_chain():
    df = pd.DataFrame({"sha256": ["x", "y", "z"], "modal_family": ["emotet", "", None]})
    assert grouping_key(df).tolist() == ["emotet", "y", "z"]
    df["tlsh_cluster"] = ["c1", None, "c2"]
    assert grouping_key(df).tolist() == ["c1", "y", "c2"]


def test_prevalence_raw_and_reweighted():
    df = pd.DataFrame({"y": [1, 0, 0, 0], "pi": [1.0, 0.25, 0.25, 0.25]})
    p = prevalence(df)
    assert p["raw"] == 0.25 and p["reweighted"] == pytest.approx(1 / 13, abs=1e-4)   # 1 / (1 + 3*4)


def test_rows_that_share_any_key_are_one_group_and_a_missing_key_joins_nothing():
    program = pd.Series(["p1", "p1", "p2", None, None, "p3"])
    header = pd.Series(["h1", "h2", "h2", "h3", None, None])
    groups = joined([program, header])
    # rows 0 and 1 share a program, rows 1 and 2 a header: one group through row 1
    assert groups[0] == groups[1] == groups[2]
    assert len({groups[0], groups[3], groups[4], groups[5]}) == 4
    assert len(joined([pd.Series([None, None, None])])) == 3
    assert len(set(joined([pd.Series([np.nan, np.nan])]))) == 2


def test_the_refit_rows_are_train_and_the_validate_rows_a_horizon_before_the_test_fold():
    df = frame()                                                # validate is days 20 and 21, test 60 and 61
    fold, _, _ = temporal(df, train_frac=0.6, validate_frac=0.15)
    rows, until = refit_rows(df, fold, horizon_days=30)
    assert until == dt.datetime(2026, 1, 31)                    # 30 days before the first test row
    assert rows[fold != "test"].all() and not rows[fold == "test"].any()
    rows, until = refit_rows(df, fold, horizon_days=40)         # the cut falls on the first validate row
    assert until == dt.datetime(2026, 1, 21)
    assert rows[df["sha256"] == "fam-c-0"].all() and not rows[df["sha256"] == "fam-c-1"].any()
    assert rows[fold == "train"].all()                          # the train fold is never trimmed


def test_with_no_test_fold_every_validate_row_is_a_refit_row():
    df = frame()
    fold, _, test_from = temporal(df, train_frac=0.9, validate_frac=0.1)
    rows, until = refit_rows(df, fold, horizon_days=30)
    assert pd.isna(test_from) and pd.isna(until) and rows.all()


def test_a_family_first_seen_in_validate_is_in_the_refit_and_not_in_train():
    df = frame()
    df.loc[df["sha256"] == "fam-d-0", "group"] = "fam-c"        # a test file of the validate family
    fold, _, _ = temporal(df, train_frac=0.6, validate_frac=0.15)
    rows, _ = refit_rows(df, fold, horizon_days=30)
    late = df["sha256"] == "fam-d-0"
    assert not family_in_train(df, fold)[late].any() and family_in(df, rows)[late].all()
    assert not family_in(df, rows)[df["sha256"] == "fam-d-1"].any()   # its family is in neither
    rows, _ = refit_rows(df, fold, horizon_days=41)             # no validate row is early enough now
    assert not family_in(df, rows)[late].any()
