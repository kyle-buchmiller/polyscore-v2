# 0028 — The model that ships is fitted on every fold, after the test fold's reading is kept

- **Status:** Accepted
- **Date:** 2026-12-21
- **Affects:** `specs/01-estimand.md` (§5, version 13), `specs/04-pipeline.md` (Invariants,
  10 · final fit, 09 · evaluate), `specs/05-evaluation.md` (The look-once rule),
  `specs/13-rescan-pool.md` (Pool runs), `pipeline/10_final_fit.py`,
  `pipeline/09_evaluate.py`, `src/polyscore_v2/modelling.py`, `src/polyscore_v2/config.py`

## Context

The test fold is read on the refit, the model as it would have stood on the fold's first
day ([0025](./0025-the-test-fold-is-read-on-the-refit.md)). On run `pool-e` that model
holds 910,794 files through 2026-03-06, and the fold runs from April to November 2026. A
model released after the reading is not released on the fold's first day. Released as it
is, the refit would be eight months behind the newest labelled file, and would never have
seen the 320,319 files of the fold, the latest quarter of the pool.

The fold itself measured what later rows are worth. The refit holds three and a half
months more than the model fitted on the train fold alone, and on the fold it leads that
model by 0.022 in the clean band, 0.029 in the contested band and 0.023 in the
leaning-malicious band, each interval clear of zero. The pool's mix also moves: the train
fold is 76.9% positive and the test fold 25.1%.

A model fitted on the fold cannot be read on it. So the question is which loss to take: a
released model nobody has measured, or a measured model that is stale.

## Decision

1. **Stage 10 fits the model that ships.** Model (c), at the parameters stage 07 tuned, on
   every trainable row of the train, validate and test folds. It is saved as `(c_final)`.
   Nothing is tuned and nothing is chosen from what an opening of the fold printed: the
   recipe is the one fixed before the first opening.
2. **The fold's reading comes first, and is kept.** The stage stops unless stage 09 has
   written the score of every test row
   ([0027](./0027-every-test-row-leaves-the-opening-with-its-score.md)) from this split.
   After the stage the fold holds no row this model has not seen.
3. **What is quoted for the released model is the refit's reading.** It is a reading of the
   recipe, on a model with fewer and earlier rows. The released model itself stays
   unmeasured until files scored after it was fitted have their labels.
4. **Two readings stand in for a held-out check,** per band at T. One K-fold over every
   row at the same parameters, families kept whole, read on the rows of each fold of the
   date split. And on the test rows, that out-of-fold score beside the score (c_refit)
   gave the same rows at the opening, read from the kept scores.
5. **Its calibrator is a stand-in,** fitted on the out-of-fold scores of the latest fold's
   rows and marked provisional, as every calibrator is until adjudicated labels exist.
6. **It is kept apart from the models the fold is read on.** The stage writes under
   `final/`, not `models/`, and stage 09 refuses a model that says it was fitted on the
   test fold.

## Alternatives considered

- **Release the refit, the model that was measured.** The measured artefact and the
  released one would be the same file. It would also be eight months stale on its first
  day, in a pool where three and a half months of rows moved the hard bands by 0.02 to
  0.03.
- **Hold the last months back as a new test fold for the released model.** The released
  model would then lack those months, which is the staleness this record removes, and the
  new fold would be a few thousand rows a band. The next check comes from files scored
  after release, which no fit has seen.
- **Keep a horizon's gap before the end of the pool.** The gap of estimand §5 keeps a
  model from training on labels that had not come in when it was put to use. Every pool
  row already carries its label.
- **Tune again, with the test fold as the fold that chooses.** That spends the fold on a
  choice, which is the use the look-once rule exists to prevent.
- **Fit (b) as well.** It is a comparison model and is not released.

## Consequences

- **The released model has no held-out number of its own.** Every figure quoted for it is
  the refit's, and says so. The out-of-fold readings can show a broken fit and cannot size
  a sound one (0025).
- **The fold is spent for this model and stays open to the frozen ones.** Stage 09 can
  still read the tuned models and the refits on it, and must reproduce the earlier opening.
- **The next measurement needs new files.** Scores stored for files first scanned after
  the pool ends, read once their labels come in, are the first held-out reading of the
  released model. Until then a regression in it could only be seen out of fold.
- **A refit schedule follows from the same reasoning.** Each release repeats this stage on
  a later pool, after that pool's own fold has been read on its refit.
- **Rehearsed on a stand-in.** On run `pool-e-rehearsal` the stage fitted 960,957 rows in
  under ten minutes. On a run with no kept scores it stopped before reading a fold, and
  stage 09's dry check refused a copy of the model placed among the models it reads.
- **On `pool-e` the model holds 1,281,276 files.** It was fitted on 2026-12-22, at the
  parameters and on the columns of the tuned (c). Out of fold it reads the test rows 0.013
  to 0.076 above the refit, band by band, which shows a sound fit and no more. The files of
  the tested models were not touched. The readings are in
  [13](../specs/13-rescan-pool.md#Pool-runs).
