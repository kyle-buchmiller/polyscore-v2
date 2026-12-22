"""A metric that cannot be computed says NaN; the sliced table carries the SS1 slice."""
import math

import numpy as np
import pandas as pd
import pytest

from polyscore_v2.metrics import (
    auc,
    by_gap,
    by_month,
    differences,
    fmt_by_gap,
    fmt_by_month,
    fmt_gaps,
    gap_bucket,
    metrics_table,
    paired_gap_by_band,
    prob_metrics,
)


def test_auc_is_nan_with_one_class_and_exact_when_separable():
    assert math.isnan(auc(np.array([1, 1, 1]), np.array([0.2, 0.5, 0.9])))
    assert auc(np.array([0, 0, 1, 1]), np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    assert auc(np.array([0, 1]), np.array([0.9, 0.1])) == 0.0


def test_metrics_table_slices_by_provenance_and_stratum():
    df = pd.DataFrame({"y": [0, 1, 0, 1], "pi": [1, 1, 0.5, 0.5],
                       "provenance": ["customer", "customer", "feed", "feed"],
                       "stratum": ["contested", "contested", "consensus_clean", "consensus_clean"]})
    m = metrics_table(df, np.array([0.1, 0.9, 0.2, 0.8]))
    assert m["pooled_raw"] == 1.0 and m["s1_raw"] == 1.0 and m["s1_n"] == 2
    assert set(m["per_stratum"]) == {"contested", "consensus_clean"} and set(m["per_provenance"]) == {"customer", "feed"}
    none = metrics_table(df.assign(provenance="feed"), np.array([0.1, 0.9, 0.2, 0.8]))
    assert math.isnan(none["s1_raw"]) and none["s1_n"] == 0


def test_metrics_table_reads_per_band_when_the_frame_carries_it():
    df = pd.DataFrame({"y": [0, 1, 0, 1, 0, 1], "pi": [1.0] * 6, "provenance": ["feed"] * 6,
                       "stratum": ["contested"] * 6,
                       "band_t": ["clean", "clean", "contested", "contested", "contested", "contested"]})
    s = np.array([0.1, 0.9, 0.2, 0.8, 0.3, 0.7])
    m = metrics_table(df, s)
    assert list(m["per_band"]) == ["clean", "contested"]        # band order, not alphabetical
    assert m["per_band"]["contested"] == {"auc": 1.0, "auc_reweighted": 1.0, "n": 4, "positives": 2}
    assert "per_band" not in metrics_table(df.drop(columns="band_t"), s)


def test_prob_metrics_reports_the_base_rate_it_must_beat():
    df = pd.DataFrame({"y": [1, 0, 0, 0], "pi": [1.0, 1.0, 1.0, 1.0]})
    m = prob_metrics(df, np.array([0.25, 0.25, 0.25, 0.25]))
    assert m["prevalence_reweighted"] == 0.25
    assert m["brier"] == pytest.approx(m["brier_base_rate"])      # predicting the base rate IS the base-rate Brier
    assert m["brier_base_rate"] == pytest.approx(0.25 * 0.75)


def test_gap_buckets_begin_at_their_edges():
    days = pd.Series([30.0, 89.9, 90.0, 179.9, 180.0, 364.9, 365.0, 729.9, 730.0, 1434.0, np.nan])
    assert gap_bucket(days).tolist()[:10] == ["0-89", "0-89", "90-179", "90-179", "180-364", "180-364",
                                              "365-729", "365-729", "730+", "730+"]
    assert pd.isna(gap_bucket(days).iloc[10])                      # no gap, no bucket


def test_by_gap_counts_both_folds_and_scores_validate_only():
    train = pd.DataFrame({"band_t": ["contested"] * 4 + ["clean"] * 2,
                          "horizon_days": [40, 100, 400, 800, 35, 36], "y": [0, 1, 1, 1, 0, 0]})
    val = pd.DataFrame({"band_t": ["contested"] * 6, "horizon_days": [40, 45, 50, 55, 200, 210],
                        "y": [0, 1, 0, 1, 1, 1]})
    scores = {"count": np.array([1.0, 2, 1, 3, 5, 5]), "b": np.array([0.9, 0.1, 0.8, 0.2, 0.5, 0.5])}
    table = by_gap(train, val, scores)
    assert list(table) == ["clean", "contested"]                     # band order
    assert list(table["contested"]) == ["0-89", "90-179", "180-364", "365-729", "730+"]
    short = table["contested"]["0-89"]
    assert short["train"] == {"n": 1, "positives": 0} and short["validate"] == {"n": 4, "positives": 2}
    assert short["auc"] == {"count": 1.0, "b": 0.0}
    assert math.isnan(table["contested"]["180-364"]["auc"]["b"])     # one class in the bucket
    assert table["clean"]["0-89"]["validate"]["n"] == 0 and math.isnan(table["clean"]["0-89"]["auc"]["count"])
    lines = fmt_by_gap(table)
    assert len(lines) == 1 + 6 and lines[0].split()[-2:] == ["count", "b"]
    assert lines[1].split() == ["clean", "0-89", "2", "0.0", "0", "n/a", "n/a", "n/a"]   # an empty fold
    assert lines[2].split() == ["contested", "0-89", "1", "0.0", "4", "50.0", "1.000", "0.000"]
    assert lines[3].split()[0] == "90-179"                          # a band is named on its first row
    assert fmt_by_gap({}) == ["  no rows"]


def test_by_month_reads_each_band_in_each_calendar_month():
    days = ["2026-04-05", "2026-04-30", "2026-05-01", "2026-05-02", "2026-05-03", "2026-07-01", "2026-04-06",
            "2026-04-07"]
    df = pd.DataFrame({"band_t": ["contested"] * 6 + ["clean"] * 2, "y": [0, 1, 0, 1, 1, 1, 0, 1],
                       "scoring_moment": pd.to_datetime(days)})
    scores = {"count": np.array([1.0, 2, 3, 1, 2, 5, 0, 1]),
              "c": np.array([0.1, 0.9, 0.2, 0.8, 0.7, 0.5, 0.9, 0.1])}
    table = by_month(df, scores)
    assert list(table) == ["clean", "contested"]                  # band order, and no band without rows
    assert list(table["contested"]) == ["2026-04", "2026-05", "2026-07"]   # no row in June, no line
    may = table["contested"]["2026-05"]
    assert (may["n"], may["positives"]) == (3, 2) and may["auc"] == {"count": 0.0, "c": 1.0}
    assert math.isnan(table["contested"]["2026-07"]["auc"]["c"])   # one class, no number
    assert table["clean"]["2026-04"]["auc"]["c"] == 0.0
    lines = fmt_by_month(table)
    assert len(lines) == 1 + 4 and lines[0].split()[-2:] == ["count", "c"]
    assert fmt_by_month({}) == ["  no rows"]


def test_the_paired_gap_is_the_difference_of_the_two_aucs_with_an_interval_around_it():
    rng = np.random.default_rng(3)
    n = 600
    y = rng.integers(0, 2, n)
    df = pd.DataFrame({"band_t": np.where(np.arange(n) < 400, "contested", "clean"), "y": y})
    df.loc[df["band_t"] == "clean", "y"] = 0                      # one class in the band: no gap there
    better, worse = y + rng.normal(0, 0.5, n), y + rng.normal(0, 2.0, n)
    gaps = paired_gap_by_band(df, better, worse, n_boot=200, seed=1)
    c = gaps["contested"]
    in_band = (df["band_t"] == "contested").to_numpy()
    assert c["gap"] == pytest.approx(auc(y[in_band], better[in_band]) - auc(y[in_band], worse[in_band]))
    assert 0 < c["low"] < c["gap"] < c["high"] and c["n"] == 400
    assert math.isnan(gaps["clean"]["gap"]) and math.isnan(gaps["clean"]["low"])
    assert paired_gap_by_band(df, better, worse, n_boot=200, seed=1)["contested"] == c   # seeded
    same = paired_gap_by_band(df, better, better, n_boot=50, seed=1)["contested"]
    assert same["gap"] == same["low"] == same["high"] == 0.0      # a scorer against itself
    assert fmt_gaps(gaps).startswith("clean n/a (n=200), contested +0.")


def test_two_reports_differ_where_a_shared_value_does_and_where_one_lacks_a_key():
    earlier = {"models": {"c": {"auc": 0.7, "per_band": [0.5, math.nan]}}, "test_accesses": 1}
    same = {"models": {"c": {"auc": 0.7, "per_band": [0.5, math.nan]}}, "test_accesses": 1}
    assert differences(earlier, same) == {"differ": [], "in_one_only": []}
    later = {"models": {"c": {"auc": 0.71, "per_band": [0.5, 0.6]}, "d": {}}, "test_accesses": 2}
    found = differences(earlier, later)
    assert found["differ"] == ["models.c.auc", "models.c.per_band[1]", "test_accesses"]
    assert found["in_one_only"] == ["models.d"]
    assert differences({"a": [1, 2]}, {"a": [1, 2, 3]})["differ"] == ["a"]
