# 0031 — There is no combiner, and the score is the calibrated output of the model

- **Status:** Accepted
- **Date:** 2026-12-21, recorded 2026-12-23
- **Affects:** `specs/06-signals.md` (the combiner contract), `specs/00-overview.md` (The
  two-stage shape), `specs/04-pipeline.md` (08 · calibrate, 09 · evaluate),
  `specs/07-requests.md` (R3, R5), `specs/08-future-work.md` (F9),
  `specs/99-open-questions.md`, `README.md`, `AGENTS.md` (Specs index, invariant 4)
- **Supersedes:** [0005](./0005-composite-polyscore-via-a-fitted-combiner.md)

## Context

[0005](./0005-composite-polyscore-via-a-fitted-combiner.md) made the score a composite on
2026-09-23. The model's calibrated probability was the base score. A small fitted combiner
over signals came after it, so that other factors could push the score. Signature state and
sandbox behaviour were the worked examples.

Three things have changed since:

- **Signature and static metadata are inputs of the model itself**
  ([0021](./0021-signature-and-static-metadata-are-model-inputs.md)). They are 157 of the
  model's 222 columns.
- **A strong sandbox finding raises the label**
  ([0023](./0023-a-strong-sandbox-finding-raises-the-label.md)).
- **The model that ships leaves as a bundle**
  ([0028](./0028-the-model-that-ships-is-fitted-on-every-fold.md),
  [0029](./0029-the-model-leaves-as-a-bundle.md)). The bundle holds a model and its
  calibrators, and no combiner.

The combiner was never fitted. Stage 08 writes provisional weights to `combiner.json`, an
empty set by default. Stage 09 loads the file and passes each probability through the
combiner with no signals, so no weight is applied. The signals it was meant to weigh now
reach the model another way: signature state as an input, a sandbox finding through the
label it is trained on.

The project owner decided on 2026-12-21 to drop the combiner.

## Decision

There is no combiner. The score is the calibrated output of the model, and nothing
re-weights it after inference. A signal that should move the score enters as a model input,
where it is tested like every other input, or as a label rule.

Rules applied when a score is served are not decided here. A list of known-good files and
trust bands for signed vendors are later work, and neither is part of the score this repo
produces.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Keep the combiner for signals the model cannot read yet | no such signal is fitted, and a second stage makes the number harder to explain and to calibrate. It can be revisited only for a signal that cannot be a model input |
| Keep describing it as optional design | a design nobody builds misleads whoever reads the specs |

## Consequences

- **0005 is superseded.** Its record keeps its reasoning, and only its status line changes.
- **The combiner contract in [06](../specs/06-signals.md) no longer describes the design.**
  The specs and the README keep their text and point here from where they describe the
  combiner. Invariant 4 of `AGENTS.md` now states this decision.
- **The combiner's code is still in the repo.** Stage 08 still writes `combiner.json`, and
  `src/polyscore_v2/calibration.py` still holds the `Combiner` class. Stage 09 still loads
  the file and applies no weight from it. Removing them is a clean-up left open
  ([99](../specs/99-open-questions.md#Blocking-a-real-model)).
