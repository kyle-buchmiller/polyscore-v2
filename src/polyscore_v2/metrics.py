"""Metrics, the sliced metric table, and the reliability diagram. See specs/05-evaluation.md.

No metric is ever quoted without its baselines. Accuracy is never the headline -- the
2023 model reported 0.9628 while answering "malicious" every time scored 0.9666.

THE INVARIANT: a metric is reported RAW and REWEIGHTED by 1/pi, pooled and on the SS1
slice, and the headline is the sliced reweighted one.
"""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss, log_loss, roc_auc_score

from .labels import BANDS_AT_T

CUSTOMER = "customer"

#: Where the label-gap buckets begin, in days from the scoring moment to the label scan.
GAP_EDGES_DAYS = (0, 90, 180, 365, 730)


def auc(y: np.ndarray, s: np.ndarray, w: np.ndarray | None = None) -> float:
    """ROC-AUC, or NaN when it is undefined (fewer than two rows, or one class)."""
    y = np.asarray(y)
    if len(y) < 2 or len(np.unique(y)) < 2:
        return math.nan
    return float(roc_auc_score(y, s, sample_weight=w))


def weighted_mean(x: np.ndarray, w: np.ndarray) -> float:
    return float(np.sum(w * x) / np.sum(w))


def metrics_table(df: pd.DataFrame, score: np.ndarray, y_col: str = "y") -> dict:
    """AUC pooled and on the SS1 slice, each raw and x 1/pi, plus per stratum and per
    provenance -- and per band at T when the frame carries `band_t`, the SS6 headline."""
    y = df[y_col].to_numpy(); w = (1.0 / df["pi"]).to_numpy()
    out = {"pooled_raw": auc(y, score), "pooled_reweighted": auc(y, score, w)}
    cust = (df["provenance"] == CUSTOMER).to_numpy()
    out["s1_raw"] = auc(y[cust], score[cust]) if cust.any() else math.nan
    out["s1_reweighted"] = auc(y[cust], score[cust], w[cust]) if cust.any() else math.nan
    out["s1_n"] = int(cust.sum())
    out["per_stratum"] = {s: auc(y[m], score[m]) for s, m in
                          ((s, (df["stratum"] == s).to_numpy()) for s in sorted(df["stratum"].unique()))}
    out["per_provenance"] = {p: auc(y[m], score[m]) for p, m in
                             ((p, (df["provenance"] == p).to_numpy()) for p in sorted(df["provenance"].unique()))}
    if "band_t" in df.columns:
        out["per_band"] = {}
        for b in [b for b in BANDS_AT_T if (df["band_t"] == b).any()]:
            m = (df["band_t"] == b).to_numpy()
            out["per_band"][b] = {"auc": auc(y[m], score[m]), "auc_reweighted": auc(y[m], score[m], w[m]),
                                  "n": int(m.sum()), "positives": int(y[m].sum())}
    return out


def fmt_bands(per_band: dict | None, key: str = "auc") -> str:
    """One line of per-band numbers: `contested 0.584 (n=912, pos=131)`, in band order."""
    if not per_band:
        return "no band_t column"
    return ", ".join(f"{b} {fmt(v[key]).strip()} (n={v['n']}, pos={v['positives']})"
                     for b, v in per_band.items())


def gap_bucket(days: pd.Series) -> pd.Series:
    """The label-gap bucket of each row, named by its days: `0-89`, `90-179`, ... `730+`.
    A row with no gap has none."""
    names = [f"{lo}-{hi - 1}" for lo, hi in zip(GAP_EDGES_DAYS, GAP_EDGES_DAYS[1:], strict=False)]
    names.append(f"{GAP_EDGES_DAYS[-1]}+")
    return pd.cut(days, bins=[*GAP_EDGES_DAYS, math.inf], labels=names, right=False).astype(object)


def by_gap(train: pd.DataFrame, validate: pd.DataFrame, scores: dict[str, np.ndarray],
           y_col: str = "y") -> dict:
    """Per band at T and label-gap bucket: the rows and positives of each fold, and each scorer's
    AUC on validate. `scores` are aligned to validate's rows; the gap is `horizon_days`. A bucket
    no row of the band falls in is left out. see specs/04-pipeline.md § Stage contracts (07)"""
    gap_t, gap_v = gap_bucket(train["horizon_days"]), gap_bucket(validate["horizon_days"])
    y_t, y_v = train[y_col].to_numpy(), validate[y_col].to_numpy()
    out: dict = {}
    for band in BANDS_AT_T:
        for name in pd.unique(gap_bucket(pd.Series(GAP_EDGES_DAYS, dtype="float64"))):
            t = ((train["band_t"] == band) & (gap_t == name)).to_numpy()
            v = ((validate["band_t"] == band) & (gap_v == name)).to_numpy()
            if not (t.any() or v.any()):
                continue
            out.setdefault(band, {})[name] = {
                "train": {"n": int(t.sum()), "positives": int(y_t[t].sum())},
                "validate": {"n": int(v.sum()), "positives": int(y_v[v].sum())},
                "auc": {key: auc(y_v[v], s[v]) for key, s in scores.items()}}
    return out


def fmt_by_gap(table: dict) -> list[str]:
    """The by-gap table as lines: a row per band and bucket, a column per scorer."""
    if not table:
        return ["  no rows"]
    scorers = list(next(iter(next(iter(table.values())).values()))["auc"])

    def share(cell: dict) -> str:
        if not cell["n"]:
            return f"{0:>9d}   n/a"
        return f"{cell['n']:>9d} {100 * cell['positives'] / cell['n']:5.1f}"
    head = f"  {'band at T':20s}{'gap, days':>10s} {'train n':>9s} {'mal%':>5s} {'valid n':>9s} {'mal%':>5s}"
    lines = [head + "  " + " ".join(f"{k:>10s}" for k in scorers)]
    for band, buckets in table.items():
        for i, (name, cell) in enumerate(buckets.items()):
            folds = f"{share(cell['train'])} {share(cell['validate'])}"
            row = f"  {band if i == 0 else '':20s}{name:>10s} {folds}"
            lines.append(row + "  " + " ".join(f"{fmt(cell['auc'][k]):>10s}" for k in scorers))
    return lines


def by_month(df: pd.DataFrame, scores: dict[str, np.ndarray], y_col: str = "y") -> dict:
    """Per band at T and calendar month of the scoring moment: the rows, the positives and each
    scorer's AUC. `scores` are aligned to the frame's rows. A month no row of the band falls in
    is left out. see specs/04-pipeline.md § Stage contracts (09)"""
    month = pd.to_datetime(df["scoring_moment"]).dt.strftime("%Y-%m").to_numpy()
    y = df[y_col].to_numpy()
    out: dict = {}
    for band in BANDS_AT_T:
        in_band = (df["band_t"] == band).to_numpy()
        for name in sorted(set(month[in_band])):
            m = in_band & (month == name)
            out.setdefault(band, {})[name] = {"n": int(m.sum()), "positives": int(y[m].sum()),
                                              "auc": {key: auc(y[m], s[m]) for key, s in scores.items()}}
    return out


def fmt_by_month(table: dict) -> list[str]:
    """The by-month table as lines: a row per band and month, a column per scorer."""
    if not table:
        return ["  no rows"]
    scorers = list(next(iter(next(iter(table.values())).values()))["auc"])
    lines = [f"  {'band at T':20s}{'month':>8s} {'n':>8s} {'mal%':>5s}  "
             + " ".join(f"{k:>10s}" for k in scorers)]
    for band, months in table.items():
        for i, (name, cell) in enumerate(months.items()):
            share = f"{100 * cell['positives'] / cell['n']:5.1f}"
            lines.append(f"  {band if i == 0 else '':20s}{name:>8s} {cell['n']:>8d} {share}  "
                         + " ".join(f"{fmt(cell['auc'][k]):>10s}" for k in scorers))
    return lines


def paired_gap_by_band(df: pd.DataFrame, score: np.ndarray, other: np.ndarray, *, n_boot: int = 500,
                       seed: int = 0, y_col: str = "y") -> dict:
    """Per band at T: the AUC of `score` less that of `other` on the same rows, with a 95%
    percentile interval over rows resampled within the band, both scorers on each resample.
    A band with one class has no gap."""
    rng = np.random.default_rng(seed)
    y = df[y_col].to_numpy()
    out: dict = {}
    for band in [b for b in BANDS_AT_T if (df["band_t"] == b).any()]:
        m = (df["band_t"] == band).to_numpy()
        yb, a, b = y[m], score[m], other[m]
        entry = {"n": int(m.sum()), "positives": int(yb.sum()), "gap": auc(yb, a) - auc(yb, b),
                 "low": math.nan, "high": math.nan}
        if not math.isnan(entry["gap"]):
            draws = []
            for _ in range(n_boot):
                i = rng.integers(0, len(yb), len(yb))
                draws.append(auc(yb[i], a[i]) - auc(yb[i], b[i]))
            entry["low"], entry["high"] = (float(q) for q in np.nanquantile(draws, [0.025, 0.975]))
        out[band] = entry
    return out


def fmt_gaps(per_band: dict) -> str:
    """One line of per-band gaps: `contested +0.021 [+0.012, +0.030] (n=912)`, in band order."""
    def cell(v: dict) -> str:
        if math.isnan(v["gap"]):
            return "n/a"
        return f"{v['gap']:+.3f} [{v['low']:+.3f}, {v['high']:+.3f}]"
    return ", ".join(f"{b} {cell(v)} (n={v['n']})" for b, v in per_band.items())


def prob_metrics(df: pd.DataFrame, prob: np.ndarray, y_col: str = "y") -> dict:
    """Brier and log loss, reweighted, beside the base-rate Brier they must beat."""
    y = df[y_col].to_numpy(); w = (1.0 / df["pi"]).to_numpy()
    base_rate = weighted_mean(y.astype(float), w)
    out = {"brier": float(brier_score_loss(y, prob, sample_weight=w)),
           "brier_base_rate": float(brier_score_loss(y, np.full(len(y), base_rate), sample_weight=w)),
           "prevalence_reweighted": base_rate}
    if len(np.unique(y)) > 1:
        out["log_loss"] = float(log_loss(y, prob, sample_weight=w))
    return out


def fmt(x) -> str:
    return "  n/a " if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:6.3f}"


def differences(earlier, later, path: str = "") -> dict[str, list[str]]:
    """Where two reports part, as dotted paths: `differ` holds the values both carry that are
    not the same, `in_one_only` the keys one report lacks. Two NaN are the same value.
    see specs/05-evaluation.md § The look-once rule"""
    out: dict[str, list[str]] = {"differ": [], "in_one_only": []}
    if isinstance(earlier, dict) and isinstance(later, dict):
        for k in sorted(set(earlier) | set(later), key=str):
            here = f"{path}.{k}" if path else str(k)
            if k not in earlier or k not in later:
                out["in_one_only"].append(here)
                continue
            for kind, found in differences(earlier[k], later[k], here).items():
                out[kind] += found
    elif isinstance(earlier, list) and isinstance(later, list) and len(earlier) == len(later):
        for i, (x, y) in enumerate(zip(earlier, later, strict=True)):
            for kind, found in differences(x, y, f"{path}[{i}]").items():
                out[kind] += found
    elif not (earlier == later or all(isinstance(v, float) and math.isnan(v) for v in (earlier, later))):
        out["differ"].append(path)
    return out


def reliability(y, p, w, path: Path, n_bins: int = 10, n_boot: int = 200, seed: int = 0) -> dict:
    """The reliability diagram with a bootstrap band, written to `path`. The band's width is
    the finding: it is what sizes the adjudication budget (specs/05-evaluation.md)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    rng = np.random.default_rng(seed)
    y, p, w = np.asarray(y, dtype="float64"), np.asarray(p, dtype="float64"), np.asarray(w, dtype="float64")
    n_bins = max(2, min(n_bins, len(y) // 5)) if len(y) >= 10 else 2
    edges = np.quantile(p, np.linspace(0, 1, n_bins + 1)); edges[0], edges[-1] = 0, 1
    idx = np.clip(np.searchsorted(edges, p, side="right") - 1, 0, n_bins - 1)

    def curve(sel):
        xs, ys = [], []
        for b in range(n_bins):
            m = (idx[sel] == b)
            if m.any():
                ww = w[sel][m]
                xs.append(np.sum(ww * p[sel][m]) / ww.sum()); ys.append(np.sum(ww * y[sel][m]) / ww.sum())
        return np.array(xs), np.array(ys)

    x0, y0 = curve(np.arange(len(y)))
    boots = [curve(rng.integers(0, len(y), len(y)))[1] for _ in range(n_boot)]
    k = min((len(b) for b in boots), default=0)
    band = np.array([b[:k] for b in boots]) if k else np.empty((0, 0))
    lo = np.quantile(band, 0.05, axis=0) if k else []; hi = np.quantile(band, 0.95, axis=0) if k else []
    fig, ax = plt.subplots(figsize=(5, 5))
    ax.plot([0, 1], [0, 1], "--", color="grey", lw=1)
    if k:
        ax.fill_between(x0[:k], lo, hi, alpha=0.2, label="90% bootstrap band")
    ax.plot(x0, y0, "o-", label="observed")
    ax.set_xlabel("predicted probability"); ax.set_ylabel("observed frequency (x 1/pi)")
    ax.set_title("reliability -- provisional (grade-1 labels)"); ax.legend(loc="upper left")
    fig.tight_layout(); fig.savefig(path, dpi=120); plt.close(fig)
    return {"bins": int(n_bins), "band_width_mean": float(np.mean(hi - lo)) if k else math.nan}
