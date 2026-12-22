"""The model side of stages 06-09: the design matrix, the raw score and the out-of-fold refit.

Metrics live in metrics.py; this module is what turns a frame into model input and a
model into a score, and nothing else.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .config import STRATUM_TARGETS
from .features import BOOKKEEPING_NOT_FEATURES, FORBIDDEN_AS_FEATURES

#: The models refit per fold: (b) logistic regression and (c) LightGBM, on the two-column encoding.
REFIT = ("b", "c")

#: Stage 07d fits the same two again on the refit rows; each is saved under its key with this
#: ending, beside the tuned model. see specs/04-pipeline.md § Stage contracts
REFIT_SUFFIX = "_refit"

#: What a fit may be weighted by. see specs/13-rescan-pool.md § The cohort
BAND_WEIGHTS = ("none", "design")

#: Columns the trees read one way only: at -1 the score never rises as the column does.
#: see specs/04-pipeline.md § Stage contracts
MONOTONE = {"sg_verified": -1}

#: Bounds on every tree leaf: the least summed curvature a leaf may hold, and the L2 penalty on
#: its value. Without them a leaf of rows the model is already sure of takes an unbounded value.
#: see specs/04-pipeline.md § Stage contracts
LEAF_BOUNDS = {"min_child_weight": 1.0, "reg_lambda": 1.0}

#: Pins LightGBM's threading layout and summation order. Left to itself the library picks the
#: layout by a timing test, and two fits of one seed differ in the last digits.
#: see specs/04-pipeline.md § Stage contracts
DETERMINISTIC = {"deterministic": True, "force_row_wise": True}


def design(df: pd.DataFrame, columns: list[str], *, impute: bool) -> pd.DataFrame:
    """The feature matrix for a model. Refuses bookkeeping and forbidden columns by name.
    `impute` fills NaN with 0 for models that cannot take NaN (logistic regression);
    gradient-boosted trees take NaN as a branch and get it as-is."""
    bad = sorted((set(columns) & (BOOKKEEPING_NOT_FEATURES | FORBIDDEN_AS_FEATURES)))
    if bad:
        raise ValueError(f"not features: {bad}")
    X = df[columns].astype("float64")
    return X.fillna(0.0) if impute else X


def raw_score(model, X: pd.DataFrame) -> np.ndarray:
    """The base model's raw output -- log-odds for logistic regression, raw leaf sums for
    LightGBM. Ranking happens on this; calibration maps it to a probability."""
    if hasattr(model, "decision_function"):
        return np.asarray(model.decision_function(X), dtype="float64")
    return np.asarray(model.predict(X, raw_score=True), dtype="float64")


def training_weights(rows: pd.DataFrame, scheme: str) -> np.ndarray | None:
    """A weight per row for a fit, from the row's band (`stratum`); None when every row
    counts once.

    `design` makes each band's rows together count for the band's estimand-SS9 share,
    renormalised over the bands present, as if the rows had been drawn at those shares.
    The weights average one. see specs/13-rescan-pool.md § The cohort
    """
    if scheme == "none":
        return None
    if scheme != "design":
        raise ValueError(f"band weights are one of {BAND_WEIGHTS}, not {scheme!r}")
    counts = rows["stratum"].value_counts(dropna=False)
    unknown = sorted(str(b) for b in counts.index if b not in STRATUM_TARGETS)
    if unknown:
        raise ValueError(f"no SS9 share for the bands {unknown}")
    held = sum(STRATUM_TARGETS[b] for b in counts.index)
    per_band = {b: (STRATUM_TARGETS[b] / held) / (n / len(rows)) for b, n in counts.items()}
    return rows["stratum"].map(per_band).to_numpy(dtype="float64")


def fit_b(train: pd.DataFrame, columns: list[str], C: float, weights: np.ndarray | None = None):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    # Standardised: the bid columns sit near 1e15 NCT base units beside 0/1 indicators,
    # and an unscaled L2 fit over them collapses every coefficient toward zero.
    m = make_pipeline(StandardScaler(), LogisticRegression(C=C, max_iter=5000))  # no class_weight
    X, y = design(train, columns, impute=True), train["y"].to_numpy()
    if weights is None:
        return m.fit(X, y)
    return m.fit(X, y, standardscaler__sample_weight=weights, logisticregression__sample_weight=weights)


def fit_c(train: pd.DataFrame, columns: list[str], params: dict, seed: int,
          weights: np.ndarray | None = None):
    import lightgbm as lgb
    p = {**DETERMINISTIC, **LEAF_BOUNDS, **params, "random_state": seed}
    if any(c in MONOTONE for c in columns):
        p["monotone_constraints"] = [MONOTONE.get(c, 0) for c in columns]
    return lgb.LGBMClassifier(**p).fit(design(train, columns, impute=False), train["y"].to_numpy(),
                                       sample_weight=weights)


def oof_scores(df: pd.DataFrame, columns: list[str], params_b: dict, params_c: dict, *,
               n_splits: int, seed: int, band_weights: str = "none",
               models: tuple[str, ...] = REFIT) -> tuple[dict[str, np.ndarray], np.ndarray]:
    """Out-of-fold raw scores for (b) and (c), and each row's fold. Folds keep a `group` whole
    and are stratified on `y`. `band_weights` is the scheme stage 07 fitted with: each refit
    weights its own training rows the same way. `models` names the ones to fit: the folds are
    the same whichever are asked for, and the parameters of a model left out are not read."""
    from sklearn.model_selection import StratifiedGroupKFold
    strange = sorted(set(models) - set(REFIT))
    if strange:
        raise ValueError(f"out-of-fold scores are for {REFIT}, not {strange}")
    cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    y, groups = df["y"].to_numpy(), df["group"].to_numpy()
    out = {m: np.full(len(df), np.nan) for m in models}
    fold = np.full(len(df), -1)
    for k, (tr, te) in enumerate(cv.split(df, y, groups)):
        a, b = df.iloc[tr], df.iloc[te]
        w = training_weights(a, band_weights)
        if "b" in models:
            out["b"][te] = raw_score(fit_b(a, columns, params_b["C"], w), design(b, columns, impute=True))
        if "c" in models:
            out["c"][te] = raw_score(fit_c(a, columns, params_c, seed, w), design(b, columns, impute=False))
        fold[te] = k
    return out, fold
