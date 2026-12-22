"""Band weights on a fit: each band counts for its estimand-SS9 share, and a weighted fit is
the fit on the rows repeated that often. See specs/13-rescan-pool.md."""
import numpy as np
import pandas as pd
import pytest

from polyscore_v2.config import STRATUM_TARGETS
from polyscore_v2.modelling import (
    DETERMINISTIC,
    LEAF_BOUNDS,
    design,
    fit_b,
    fit_c,
    oof_scores,
    raw_score,
    training_weights,
)

COLUMNS = ["x1", "x2"]
TREES = {"num_leaves": 7, "n_estimators": 20, "learning_rate": 0.05, "min_child_samples": 5, "verbose": -1}


def rows_of(counts: dict[str, int]) -> pd.DataFrame:
    return pd.DataFrame({"stratum": [band for band, n in counts.items() for _ in range(n)]})


def two_bands(n: int = 400) -> pd.DataFrame:
    """A fifth of the rows contested, answering to x2; the rest consensus clean, answering to x1."""
    rng = np.random.default_rng(7)
    x1, x2 = rng.normal(size=n), rng.normal(size=n)
    contested = rng.random(n) < 0.2
    y = np.where(contested, x2 > 0, x1 > 0).astype(int)
    return pd.DataFrame({"x1": x1, "x2": x2, "y": y, "group": np.arange(n) // 2,
                         "stratum": np.where(contested, "contested", "consensus_clean")})


def test_no_scheme_means_no_weights():
    assert training_weights(rows_of({"contested": 3}), "none") is None


def test_design_weights_give_each_band_its_share_and_average_one():
    rows = rows_of({"contested": 10, "leaning_clean": 5, "consensus_malicious": 85})
    w = training_weights(rows, "design")
    assert w.mean() == pytest.approx(1.0)
    got = pd.Series(w).groupby(rows["stratum"]).sum() / w.sum()
    held = sum(STRATUM_TARGETS[band] for band in got.index)
    for band, share in got.items():
        assert share == pytest.approx(STRATUM_TARGETS[band] / held)
    assert w[0] > w[-1]     # a contested row counts for more than a consensus row


def test_a_band_without_a_share_and_an_unknown_scheme_are_refused():
    with pytest.raises(ValueError, match="no SS9 share"):
        training_weights(rows_of({"contested": 2, "somewhere_else": 1}), "design")
    with pytest.raises(ValueError, match="no SS9 share"):
        training_weights(pd.DataFrame({"stratum": ["contested", None]}), "design")
    with pytest.raises(ValueError, match="band weights are one of"):
        training_weights(rows_of({"contested": 2}), "balanced")


def test_a_weighted_logistic_fit_is_the_fit_on_repeated_rows():
    df = two_bands()
    times = np.where(df["stratum"] == "contested", 3, 1)
    X = design(df, COLUMNS, impute=True)
    weighted = raw_score(fit_b(df, COLUMNS, 1.0, times.astype("float64")), X)
    repeated = raw_score(fit_b(df.loc[df.index.repeat(times)], COLUMNS, 1.0), X)
    plain = raw_score(fit_b(df, COLUMNS, 1.0), X)
    assert np.abs(weighted - repeated).max() < 1e-2      # the scaler and the regression both took the weights
    assert np.abs(weighted - plain).max() > 0.1


def test_the_trees_and_the_out_of_fold_refits_take_the_weights():
    df = two_bands()
    X = design(df, COLUMNS, impute=False)
    w = training_weights(df, "design")
    weighted_trees, plain_trees = fit_c(df, COLUMNS, TREES, 1, w), fit_c(df, COLUMNS, TREES, 1)
    assert not np.allclose(raw_score(weighted_trees, X), raw_score(plain_trees, X))
    plain, _ = oof_scores(df, COLUMNS, {"C": 1.0}, TREES, n_splits=3, seed=1)
    weighted, fold = oof_scores(df, COLUMNS, {"C": 1.0}, TREES, n_splits=3, seed=1, band_weights="design")
    assert set(fold) == {0, 1, 2}
    for model in ("b", "c"):
        assert np.isfinite(weighted[model]).all() and not np.allclose(weighted[model], plain[model])


def test_out_of_fold_scores_for_one_model_are_those_of_the_same_folds():
    df = two_bands()
    both, fold = oof_scores(df, COLUMNS, {"C": 1.0}, TREES, n_splits=3, seed=1)
    alone, fold_alone = oof_scores(df, COLUMNS, {}, TREES, n_splits=3, seed=1, models=("c",))
    assert set(alone) == {"c"} and (fold_alone == fold).all()
    assert np.array_equal(alone["c"], both["c"])
    with pytest.raises(ValueError, match="not"):
        oof_scores(df, COLUMNS, {}, TREES, n_splits=3, seed=1, models=("a",))


def test_a_valid_signature_never_raises_the_tree_score():
    rng = np.random.default_rng(3)
    signed = (rng.random(600) < 0.5).astype(float)
    x1 = rng.normal(size=600)
    # the data says a valid signature goes with malicious; the lock keeps the trees from learning it
    y = ((x1 > 0) | (signed == 1)).astype(int)
    df = pd.DataFrame({"x1": x1, "sg_verified": signed, "x2": signed, "y": y})

    def lift(columns: list[str]) -> np.ndarray:
        model = fit_c(df, columns, TREES, 1)
        on, off = (design(df.assign(**{columns[1]: v}), columns, impute=False) for v in (1.0, 0.0))
        return raw_score(model, on) - raw_score(model, off)

    assert lift(["x1", "sg_verified"]).max() <= 1e-9
    assert lift(["x1", "x2"]).max() > 0.05      # the same column under another name is learned freely


def largest_leaf(model) -> float:
    nodes = model.booster_.trees_to_dataframe()
    return float(nodes.loc[nodes["left_child"].isna(), "value"].abs().max())


def test_every_tree_fit_bounds_its_leaves_unless_the_caller_says_otherwise():
    df = two_bands()
    bounded = fit_c(df, COLUMNS, TREES, 1)
    assert {k: bounded.get_params()[k] for k in LEAF_BOUNDS} == LEAF_BOUNDS
    loose = fit_c(df, COLUMNS, {**TREES, "min_child_weight": 1e-3, "reg_lambda": 0.0}, 1)
    assert (loose.get_params()["min_child_weight"], loose.get_params()["reg_lambda"]) == (1e-3, 0.0)
    assert largest_leaf(bounded) < largest_leaf(loose)


def test_two_tree_fits_of_one_seed_are_the_same_model():
    df = two_bands()
    X = design(df, COLUMNS, impute=False)
    first, second = fit_c(df, COLUMNS, TREES, 1), fit_c(df, COLUMNS, TREES, 1)
    assert {k: first.get_params()[k] for k in DETERMINISTIC} == DETERMINISTIC
    assert np.array_equal(raw_score(first, X), raw_score(second, X))


def test_the_first_trees_of_a_longer_fit_are_the_shorter_fit():
    # stage 07 sizes the trees on this: one fit per shape, read at every smaller tree count
    df = two_bands()
    X = design(df, COLUMNS, impute=False)
    sampled = {**TREES, "colsample_bytree": 0.5, "subsample": 0.7, "subsample_freq": 1}
    longer, shorter = (fit_c(df, COLUMNS, {**sampled, "n_estimators": n}, 1) for n in (20, 8))
    assert np.array_equal(longer.predict_proba(X, num_iteration=8), shorter.predict_proba(X))
    assert not np.array_equal(longer.predict_proba(X), shorter.predict_proba(X))
