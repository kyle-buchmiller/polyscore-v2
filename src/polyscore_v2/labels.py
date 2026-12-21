"""Label construction at the horizon. See specs/03-labels.md.

THE INVARIANT: the answer must come from somewhere the inputs did not. Grade 0 -- a
threshold on the same scan's verdicts -- is what destroyed the 2023 model and is banned.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum

import pandas as pd

from .config import (
    CONSENSUS_MALICIOUS,
    CONTESTED_LOWER,
    CONTESTED_UPPER,
    LABEL_CLEAN_MAX,
    LABEL_CLEAN_MIN_DEFINITE,
    LABEL_GROWTH,
    LABEL_MIN_BOTH,
    LABEL_MIN_DEFINITE,
    LABEL_SANDBOX_SCORE,
)


class Grade(IntEnum):
    """Label independence. Determines what a label may be used for."""

    DERIVED_SAME_SCAN = 0   # banned outright
    TIME_SEPARATED = 1      # may train, may never calibrate  <- the pilot's label
    DIFFERENT_MODALITY = 2  # may train, partial calibration
    ADJUDICATED = 3         # the only grade that may calibrate or test


class Label(StrEnum):
    """The pilot's four labels (estimand SS3). Deliberately fewer than the problem has.

    A seven-label taxonomy was specified first and collapsed for the pilot -- see
    PILOT_COLLAPSE below and decisions/0007. Nothing here is a claim that the world has
    four categories; it is a claim about how many a 10k cohort can populate.
    """

    MALICIOUS = "malicious"
    BENIGN = "benign"
    UNWANTED = "unwanted"
    UNDECIDABLE = "undecidable"


#: Trained on. Unwanted software counts as malicious (decisions/0020). Everything else
#: is excluded from both classes and reported as a rate.
POSITIVE = {Label.MALICIOUS, Label.UNWANTED}
NEGATIVE = {Label.BENIGN}

#: Excluded from training, reported as a rate. Never silently folded into either class:
#: how large this is decides whether the exclusion is a footnote or the dominant fact
#: about what the score means.
RATE_REPORTED = {Label.UNDECIDABLE}


def is_positive(label: pd.Series) -> pd.Series:
    """The training target: True where the label belongs to the positive class."""
    return label.isin([str(x) for x in POSITIVE])


#: The finer taxonomy this collapsed from, kept so the fold is reversible rather than
#: forgotten. Re-expanding is a new estimand version, not a code change.
#:
#: What each fold costs, and where the information went instead:
#:
#: - ``known_good`` -> BENIGN. The attestation is not lost: positively-attested
#:   negatives (NSRL, valid signature from a known publisher, distro package) are
#:   Grade.DIFFERENT_MODALITY, while adjudicated-benign is ADJUDICATED and
#:   engine-derived benign is TIME_SEPARATED. The grade already carried the
#:   distinction, so a separate label was duplicating it.
#: - ``dual_use`` -> UNWANTED. Both are excluded from training and reported as a rate,
#:   so the fold changes no behaviour -- but it does blur the rate, which is why stage
#:   03 records a reason per row and the rate is reported decomposed.
#: - ``excluded`` -> not a label at all. EICAR, test files and non-scannable artifacts
#:   are not in the cohort; dropping them at stage 01 with a reported count is honest,
#:   whereas labelling them pretends they were candidates.
PILOT_COLLAPSE: dict[str, Label | None] = {
    "known_good": Label.BENIGN,
    "dual_use": Label.UNWANTED,
    "excluded": None,  # filtered at extraction, never labelled
}


def assert_pilot_labels(labels: pd.Series) -> None:
    """Refuse any label outside the pilot's four.

    Guards the fold: if a finer label is ever produced again, it must be collapsed
    deliberately via PILOT_COLLAPSE rather than reaching a training split by accident,
    where it would silently join a class it was never meant to be in.
    """
    valid = {str(v) for v in Label}
    stray = sorted(set(labels.astype(str).unique()) - valid)
    if stray:
        folds = {k: (v.value if v else "dropped at stage 01") for k, v in PILOT_COLLAPSE.items()}
        raise ValueError(
            f"labels outside the pilot taxonomy: {stray}. Valid: {sorted(valid)}. "
            f"If these are the pre-collapse taxonomy, fold them explicitly: {folds}. "
            f"See specs/03-labels.md and decisions/0007."
        )


@dataclass(frozen=True)
class LabelResult:
    """One artifact's label, how independent it is, and why it landed there.

    ``reason`` is what keeps a collapsed rate decomposable: an UNWANTED row folded from
    the old ``dual_use`` reads "dual_use", so the reported rate can be split back into
    its parts without re-running the labelling.
    """

    label: Label
    grade: Grade
    reason: str | None = None
    evidence: dict = field(default_factory=dict)


#: PROVISIONAL family-string classes (decisions/0011, Proposed). A family string is
#: `specific` when it carries a token that is not a category word; `generic` when every
#: token is one -- "Trojan.Generic", "Gen:Variant", "Artemis!..", "a variant of Win32/Agent".
#: `pup` and `dual_use` route to UNWANTED with that reason. These are heuristics standing
#: in for the engine-cluster map and the specificity model the spec asks for; they are
#: here so the pipeline runs end to end, and they are the first thing to replace.
_GENERIC_TOKENS = frozenset("""
generic gen heur heuristic heuristics suspicious suspect unsafe malware malicious malicious_confidence
agent variant artemis unknown w32 win32 win64 w64 pe trojan trj virus worm packed packer pack
crypt cryptor obfuscated obfus score ml ai behavior behaveslike behaves like exe dll file high
medium low confidence detection downloader dropper backdoor ransom ransomware stealer spy
spyware injector rootkit exploit adload bundle multi msil win html script js vbs macro
""".split())
_PUP_TOKENS = frozenset("pup pua adware riskware unwanted grayware greyware potentially bundler toolbar optional".split())
_DUAL_USE_TOKENS = frozenset("hacktool hktl remoteadmin remote admintool pentest mimikatz psexec netcat nmap metasploit cobaltstrike cobalt".split())
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def family_class(family: str | None) -> str:
    """One of `none`, `pup`, `dual_use`, `specific`, `generic` for an engine's family string."""
    if family is None or (isinstance(family, float) and pd.isna(family)) or not str(family).strip():
        return "none"
    tokens = _TOKEN_RE.findall(str(family).lower())
    if any(t in _PUP_TOKENS for t in tokens):
        return "pup"
    if any(t in _DUAL_USE_TOKENS for t in tokens):
        return "dual_use"
    # A specific family is a word: variant ids ("A1B2C3", "12345") and category words are not.
    if any(len(t) >= 4 and t.isalpha() and t not in _GENERIC_TOKENS for t in tokens):
        return "specific"
    return "generic"


#: The bands at T the metric and the gate are read in (estimand SS6, SS8; decisions/0016).
#: The edges are SS9's; `clean` takes consensus-clean with it, `consensus_malicious` is
#: reported and never gated, and the pooled number comes after the bands.
BANDS_AT_T = ("clean", "contested", "leaning_malicious", "consensus_malicious")
GATED_BANDS = ("clean", "contested", "leaning_malicious")

#: A negative the horizon could not confirm: the file neither grew nor cleared. The T+90
#: and T+180 panel confirms or revises it, and the reason column is how it is found again.
PROVISIONAL_REASONS = frozenset({"stayed_contested"})


def band_at_t(m_t: float | None) -> str | None:
    """The band a file's malicious share at T falls in; None when nothing was definite."""
    if m_t is None or (isinstance(m_t, float) and math.isnan(m_t)):
        return None
    if m_t < CONTESTED_LOWER:
        return "clean"
    if m_t < CONTESTED_UPPER:
        return "contested"
    if m_t < CONSENSUS_MALICIOUS:
        return "leaning_malicious"
    return "consensus_malicious"


def _verdicts(history: pd.DataFrame, role: str) -> dict[str, bool | None]:
    """Engine address -> True / False / None (answered "unknown"); absent means silent."""
    part = history[history["scan_role"] == role]
    return {a: (None if pd.isna(v) else bool(v))
            for a, v in zip(part["author"], part["verdict"], strict=True)}


def _share(verdicts) -> tuple[float, int]:
    definite = [v for v in verdicts if v is not None]
    return (sum(definite) / len(definite) if definite else math.nan), len(definite)


def label_by_movement(
    history: pd.DataFrame,
    *,
    min_definite: int = LABEL_MIN_DEFINITE,
    min_both: int = LABEL_MIN_BOTH,
    growth: float = LABEL_GROWTH,
    clean_max: float = LABEL_CLEAN_MAX,
    clean_min_definite: int = LABEL_CLEAN_MIN_DEFINITE,
    consensus: float = CONSENSUS_MALICIOUS,
) -> LabelResult:
    """The pilot's label from one artifact's verdicts at T and at the label scan: the
    answer column reads movement, not the level (estimand SS3, decisions/0016).

    `history` holds the artifact's assertions at both moments: columns `scan_role`
    ('feature' = T, 'label' = the horizon scan), `author`, `verdict`, `malware_family`.

    With m_L the malicious share over the definite verdicts at the label scan and dm the
    change in that share over the engines definite at BOTH scans, so that turnover cannot
    pass for revision:

      malicious    m_L >= consensus (which is where a crossing of 0.5 lands), or
                   dm >= growth; a PUP or dual-use family consensus routes to UNWANTED
      benign       no growth: `fell` (dm <= -growth), `stayed_clean` (m_L <= clean_max on
                   at least clean_min_definite verdicts), else `stayed_contested` -- the
                   PROVISIONAL negative the T+90 and T+180 panel confirms or revises
      undecidable  `below_floor` (fewer than min_definite definite at the label scan, or
                   fewer than min_both definite at both), or `thin_clean` (a clean reading
                   on fewer than clean_min_definite verdicts)

    The grade is 1, time-separated, whatever the reason.
    """
    at_t, at_l = _verdicts(history, "feature"), _verdicts(history, "label")
    change = decompose_change(at_t, at_l)
    m_t, n_definite_t = _share(at_t.values())
    m_l, n_definite_l = _share(at_l.values())
    both = [a for a, v in at_t.items() if v is not None and at_l.get(a) is not None]
    m_t_both, _ = _share(at_t[a] for a in both)
    m_l_both, _ = _share(at_l[a] for a in both)
    delta = (m_l_both - m_t_both) if both else math.nan
    lab = history[history["scan_role"] == "label"]
    classes = [family_class(f) for f in lab.loc[lab["verdict"] == True, "malware_family"]]  # noqa: E712 -- nullable boolean
    evidence = {
        "n_definite": n_definite_l, "n_malicious": sum(1 for v in at_l.values() if v is True), "m": m_l,
        "n_definite_t": n_definite_t, "n_malicious_t": sum(1 for v in at_t.values() if v is True), "m_t": m_t,
        "band_t": band_at_t(m_t),
        "n_both": len(both), "m_t_both": m_t_both, "m_l_both": m_l_both, "delta_m": delta,
        "n_specific": classes.count("specific"), "n_generic": classes.count("generic") + classes.count("none"),
        "n_pup": classes.count("pup"), "n_dual_use": classes.count("dual_use"),
        "flips": change.flips, "retractions": change.retractions,
        "joined": change.joined, "left": change.left, "stable": change.stable,
    }
    grade = Grade.TIME_SEPARATED
    if n_definite_l < min_definite or len(both) < min_both:
        return LabelResult(Label.UNDECIDABLE, grade, "below_floor", evidence)
    if m_l >= consensus or delta >= growth:
        if evidence["n_pup"] >= 2 and evidence["n_pup"] >= evidence["n_specific"]:
            return LabelResult(Label.UNWANTED, grade, "pup_family", evidence)
        if evidence["n_dual_use"] >= 2 and evidence["n_dual_use"] >= evidence["n_specific"]:
            return LabelResult(Label.UNWANTED, grade, "dual_use", evidence)
        return LabelResult(Label.MALICIOUS, grade, "consensus" if m_l >= consensus else "grew", evidence)
    if delta <= -growth:
        return LabelResult(Label.BENIGN, grade, "fell", evidence)
    if m_l <= clean_max:
        if n_definite_l >= clean_min_definite:
            return LabelResult(Label.BENIGN, grade, "stayed_clean", evidence)
        return LabelResult(Label.UNDECIDABLE, grade, "thin_clean", evidence)
    return LabelResult(Label.BENIGN, grade, "stayed_contested", evidence)


def label_rows(artifacts: Iterable[str], pieces: Iterable[pd.DataFrame]) -> list[dict]:
    """One label row per artifact, in the order given, from assertions read a frame at a
    time with each artifact's rows whole in one frame (`runs.assertion_pieces`). An artifact
    with no label-scan assertions is UNDECIDABLE, reason `no_label_scan_assertions`."""
    order = list(artifacts)
    wanted = set(order)
    found: dict[str, dict] = {}
    for piece in pieces:
        history = piece[piece["sha256"].isin(wanted)]
        for sha, h in history.groupby("sha256", sort=False):
            if not (h["scan_role"] == "label").any():
                continue
            r = label_by_movement(h)
            found[sha] = {"sha256": sha, "label": str(r.label), "grade": int(r.grade), "reason": r.reason,
                          **r.evidence}
    no_scan = {"label": str(Label.UNDECIDABLE), "grade": int(Grade.TIME_SEPARATED),
               "reason": "no_label_scan_assertions"}
    return [found.get(sha) or {"sha256": sha, **no_scan} for sha in order]


#: What a label reads as its reason and its source when the sandbox raised it.
SANDBOX_REASON = "sandbox"


def raise_by_sandbox(labels: pd.DataFrame, findings: pd.DataFrame, *,
                     strong: int = LABEL_SANDBOX_SCORE) -> pd.DataFrame:
    """The label table with the sandbox as a second source of the answer, one way only
    (estimand SS3, decisions/0023).

    A file whose report scores `strong` or more is MALICIOUS at grade 2, a different
    modality, unless the movement rule already put it in the positive class. A lower
    score changes nothing, and neither does the absence of a report: a quiet detonation
    is not evidence of a clean file. A file with no band at T stays as it was, because
    every reading is per band.

    `findings` holds `sha256` and `sandbox_score`, one row per file. The result keeps
    what the movement rule said in `movement_label` and `movement_reason`, carries
    `sandbox_score`, and a raised row reads reason and source `sandbox`.
    """
    out = labels.merge(findings[["sha256", "sandbox_score"]], on="sha256", how="left", validate="one_to_one")
    out["movement_label"], out["movement_reason"] = out["label"], out["reason"]
    if "source" not in out:
        out["source"] = "label_scan"
    banded = out["band_t"].notna() if "band_t" in out else pd.Series(False, index=out.index)
    raised = (out["sandbox_score"] >= strong) & ~is_positive(out["label"]) & banded
    out.loc[raised, "label"] = str(Label.MALICIOUS)
    out.loc[raised, "grade"] = int(Grade.DIFFERENT_MODALITY)
    out.loc[raised, ["reason", "source"]] = SANDBOX_REASON
    return out


@dataclass(frozen=True)
class ChangeDecomposition:
    """How much of a T -> label move was opinion, and how much was attendance.

    Two mechanisms shift `m` between the scoring moment and the horizon, and they do
    not mean the same thing:

      flips    an engine present at BOTH moments answered differently. Genuine
               revision -- this is what the horizon is supposed to capture, and
               retractions (flips True -> False) are the strongest negatives we have.
      joined   an engine that was absent at T answered by the horizon. Nobody
               revised anything; the sample filled in.
      left     an engine present at T was absent at the horizon.

    Measured on six stage artifacts 2026-09-30: 5 flips, 10 joined, 4 left -- so both
    are real and unevenly spread. One artifact moved from 2/7 to 7/14 malicious with
    ZERO flips: its T scan had caught only 7 of a typical 16 engines, and the arrivals
    skewed malicious. Read naively that looks like a dramatic late detection; it is
    attendance.

    Consequence: the label may use everyone (more engines is a better assessment), but
    any statement ABOUT change -- churn, retraction rate, "how much did verdicts move"
    -- must be computed over `both` only, with turnover reported beside it rather than
    folded in.
    """

    flips: int           # present at both, verdict differs
    retractions: int     # of those, True -> False specifically
    joined: int          # absent at T, present at the horizon
    left: int            # present at T, absent at the horizon
    stable: int          # present at both, verdict identical

    @property
    def both(self) -> int:
        """Engines present at both moments -- the only comparable population."""
        return self.flips + self.stable

    @property
    def turnover_rate(self) -> float:
        """Share of the engine union that is attendance rather than opinion."""
        union = self.both + self.joined + self.left
        return (self.joined + self.left) / union if union else 0.0


def decompose_change(
    at_t: dict[str, bool | None], at_label: dict[str, bool | None]
) -> ChangeDecomposition:
    """Split a T -> label move into revision and turnover.

    Both arguments map engine ADDRESS (never a display name -- see specs/02-data.md) to
    that engine's verdict: True, False, or None for an explicit "unknown". An engine
    that never responded is simply absent from the mapping, which is the fourth state.

    A flip requires presence at both moments. Appearing or disappearing is turnover and
    is never counted as a changed opinion.
    """
    both = set(at_t) & set(at_label)
    flips = [a for a in both if at_t[a] != at_label[a]]
    return ChangeDecomposition(
        flips=len(flips),
        retractions=sum(1 for a in flips if at_t[a] is True and at_label[a] is False),
        joined=len(set(at_label) - set(at_t)),
        left=len(set(at_t) - set(at_label)),
        stable=len(both) - len(flips),
    )


def assert_calibration_eligible(grades: pd.Series) -> None:
    """Refuse to fit a calibrator on anything below grade 3.

    Fitting on delayed engine consensus produces a system that passes its own
    reliability gates while remaining definitionally uncalibrated. This check is what
    stops that happening by accident.
    """
    bad = sorted(set(grades[grades < Grade.ADJUDICATED].unique()))
    if bad:
        raise ValueError(
            f"calibration requires grade {int(Grade.ADJUDICATED)} labels; found grades {bad}. "
            f"See specs/03-labels.md."
        )
