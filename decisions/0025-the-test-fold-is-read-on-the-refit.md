# 0025 — The test fold is read on the model refitted through the validate window

- **Status:** Proposed
- **Date:** 2026-12-21
- **Affects:** `specs/01-estimand.md` (§5, version 12), `specs/04-pipeline.md` (05, 07d, 08
  and 09), `specs/05-evaluation.md`, `specs/13-rescan-pool.md` (Pool runs),
  `pipeline/07d_refit.py`, `pipeline/05_split.py`, `pipeline/08_calibrate.py`,
  `pipeline/09_evaluate.py`

## Context

The folds are cut by date ([0019](./0019-the-split-is-by-date-alone.md)). Stage 07 fits on
the earliest files and chooses its settings on the next, and stage 09 was to read that
model on the latest. On run `pool-e` the train fold ends on 2025-11-21 and the test fold
begins on 2026-04-05, so the model the fold would be opened for has seen nothing of the
four and a half months before it. No model is put to use that way. On the day it ships it
has been fitted on every file whose label has come in.

Two readings say the missing months matter on the pool.

**A model that has seen the window reads it better.** `pool-e`'s validate rows read 0.706
in the contested band from the model fitted on train, and 0.777 out of fold, from models
that saw those months but not the row's family.

**The pool changes during 2025, and the train fold holds little of what follows.** Over
the train and validate folds, by first scan:

| First scanned | Files | Positive | Clean at T | In train | In validate |
|---|---|---|---|---|---|
| 2023 and 2024 | 566,605 | 83.4% | 6.5% | 566,605 | 0 |
| January to April 2025 | 88,893 | 83.0% | 12.4% | 88,893 | 0 |
| May to September 2025 | 51,399 | 49.3% | 43.4% | 51,399 | 0 |
| October 2025 to April 2026 | 254,060 | 30.2% | 62.6% | 61,869 | 192,191 |

The test fold is 25.1% positive. Of the 254,060 files that look like it, the train fold
holds a quarter.

A refit meets four questions the tuned model never did, because validate answered each of
them: which rows it may be fitted on, what checks it, what its calibrator is fitted on, and
what "a family not in train" means for a model that has seen more families.

## Decision

1. **Stage 07d fits the models again through the validate window.** Models (b) and (c), at
   the settings stage 07 tuned, on the *refit rows*: the train fold and the validate rows at
   least the label horizon before the first test row. Nothing is tuned again. They are
   saved as `b_refit` and `c_refit` beside the tuned models, which stay.
2. **The gap of estimand §5 stands.** The horizon is the time a label takes to come in, so
   a model shipped on the test fold's first day holds labelled rows up to a horizon before
   that day and none later. The refit is that model.
3. **Stage 05 names the rows.** It writes `in_refit` and `family_in_refit` to the fold
   files of the date split, and the rule and its counts to the split manifest. `split_id`
   does not change, so the models already fitted on a split still belong to it.
4. **The refit's calibrator is fitted on scores its rows got out of fold.** Stage 07d
   scores every refit row once, by a model of the same settings that saw neither the row
   nor its family (five folds, families kept whole). Stage 08 fits the calibrator on those
   scores, for the validate rows among them.
5. **Stage 09 reads both models in one opening, and the verdict is the refit's.** Each
   refit is read beside the tuned model it repeats, with its AUC less the tuned model's per
   band at T and a 95% interval over resampled rows. The refit's second reading is on the
   rows whose family has no row among the refit rows. The model the fold is opened for is
   (c_refit). That is fixed in code before the opening (`09_evaluate.HEADLINE`) and is not
   chosen from the two numbers after it.
6. **Two readings stand in for a held-out check.** A refit has seen validate, so validate
   cannot check it. Stage 07d reports the validate rows the refit holds, out of fold,
   beside the tuned model's reading of the same rows. And it reports the *gap rows*, the
   validate rows inside the horizon: the refit never saw them and they are later than every
   row it did, so both models are read on them with the paired difference.
7. **Two dry runs come before the opening.** `09_evaluate.py --check` makes every check
   and loads every file the stage needs, prints what would be read, and opens nothing. And
   the chain from the split on is rehearsed on a copy of the run cut off where its test
   fold begins, so the rehearsal's own test fold is made of files the real run trains and
   tunes on.

## Alternatives considered

- **Read the fold on the tuned model alone.** It is a model four and a half months stale on
  the fold's first day, and the pool changed in the months it lacks. Its number would say
  as much about the age of the fit as about the method. It stays in the report beside the
  refit's, which is what tells the two apart.
- **Refit through all of validate, with no gap.** It reads a model that could not have
  existed on the fold's first day. The rehearsal put a price on the gap: about 0.02 in the
  clean, contested and leaning-malicious bands (below).
- **Keep every validate row and drop the first month of the test fold instead.** The test
  fold is the one thing held fixed and unread since 0019, and the gold slice's files sit in
  it. The fit moves, not the fold.
- **Tune again on the larger set.** No fold is left to choose on, since validate is inside
  the fit. The settings validate chose are kept. Whether a fit this much larger wants more
  trees is open.
- **Give the refit the tuned model's calibrator.** A calibrator maps one model's raw
  scores. The refit rows are 69.6% positive where the train fold is 76.9%, so the refit's
  raw scores sit on another scale.
- **Hold back the latest refit rows for the calibrator.** They are the rows the refit
  exists to learn from.
- **Calibrate on forward scores:** fit through each month in turn and score the next. It
  is the calibration set nearest to use, at one more fit of the trees per month. It is not
  built, and it is the open question this record leaves.
- **Refit the comparison models too.** Models (a), (b_random) and (b_verdicts) are each
  read against the tuned (b), like for like. Only the two models that go forward are
  refitted, and each refit is compared with its own tuned fit and with the baselines that
  are not fitted at all.

## Consequences

**The rehearsal ran clean.** Run `pool-e-rehearsal` is `pool-e` cut off at the first moment
of its test fold: the 960,957 files of its train and validate folds, split again by date.
Its own test fold is the 240,239 files first scanned from 2025-10-16 on. Stage 07 chose 31
leaves by 1000 trees on it, stage 07d refitted through 2025-09-16, and every stage and
every check passed. On its test fold, per band at T:

| Band at T | Files | Count | (c) fitted on train | (c_refit) | Refit less tuned | Refit with no gap |
|---|---|---|---|---|---|---|
| Clean | 150,971 | 0.517 | 0.834 | 0.840 | +0.006 [+0.004, +0.008] | 0.858 |
| Contested | 19,395 | 0.545 | 0.635 | 0.660 | +0.025 [+0.020, +0.029] | 0.677 |
| Leaning malicious | 10,995 | 0.563 | 0.692 | 0.733 | +0.041 [+0.035, +0.047] | 0.755 |
| Consensus malicious | 58,878 | 0.908 | 0.937 | 0.940 | +0.003 [+0.002, +0.004] | 0.945 |

- **The refit reads later files better in the bands that are hard.** Beside the count it
  leads by 0.115 [0.104, 0.127] in the contested band, and by 0.153 [0.127, 0.181] on the
  4,124 contested rows whose family it had not seen.
- **A fit ages.** In the contested band the refit led the tuned model by 0.079 in the
  fold's first calendar month, by about 0.04 in each of the next three, and by nothing from
  the fifth on. A served model will need refitting on a schedule, and this is the first
  reading of how often.
- **The gap costs about 0.02 in the three bands under consensus,** and 0.005 in the
  consensus band. The one month inside the horizon adds between half and three times what
  the eight months before it add. That is the price of reading the model that could have
  existed on the fold's first day.
- **The probabilities hold.** The refit's calibrator was fitted on rows 70.9% positive and
  read on a fold 30.0% positive. It predicted 0.310 on average where 0.300 was observed,
  and 0.056, 0.243, 0.457 and 0.955 in the four bands where 0.041, 0.256, 0.451 and 0.950
  were observed. The tuned model's calibrator, fitted on later files that model had not
  seen, did no better: over the fold the two score alike, a log loss of 0.1917 for the
  tuned model and 0.1901 for the refit, and a Brier score of 0.0567 for both.
- **The stand-in checks are weak witnesses.** On the rehearsal's gap rows the refit led by
  0.060 and 0.091 in the contested and leaning-malicious bands, about twice what the fold
  then showed, and trailed by 0.054 in the clean band, where the fold showed +0.006. The
  out-of-fold reading flatters more: 0.917 in the clean band, against 0.840 on the fold.
  They can show a broken refit. They cannot size a sound one.
- **The rehearsal flatters the refit.** The pool's change falls inside the rehearsal's
  validate window, so its refit learns the change and its tuned model does not, where the
  real train fold already holds seven months of it. Its tuned model is nine months stale
  on the fold's first day, where the real one is four and a half. And its test fold is not
  unseen by the method: the settings of
  [0024](./0024-bounded-leaves-and-a-wider-tree-search.md) were chosen on the real validate
  fold, which is most of it.
- **An interval speaks for the rows read, not for the next month.** The rows are resampled
  as if each were drawn alone, and files arrive in families and batches. In the clean band
  the refit trailed by 0.054 [0.037, 0.073] on the gap rows, and in no month of the fold
  did it lead or trail by more than 0.022.

**On the real run the refit is fitted and the fold is still closed.** `pool-e`'s refit holds
910,794 files through 2026-03-06, 69.6% of them positive, and leaves 50,163 gap rows. On
the gap rows, per band at T:

| Band at T | Files | Count | (c) fitted on train | (c_refit) | Refit less tuned |
|---|---|---|---|---|---|
| Clean | 31,520 | 0.519 | 0.849 | 0.879 | +0.030 [+0.027, +0.033] |
| Contested | 5,389 | 0.532 | 0.745 | 0.789 | +0.044 [+0.034, +0.055] |
| Leaning malicious | 2,901 | 0.522 | 0.772 | 0.804 | +0.032 [+0.022, +0.042] |
| Consensus malicious | 10,353 | 0.896 | 0.938 | 0.958 | +0.020 [+0.017, +0.024] |

- **The refit leads in every band there.** It is one month of rows, which the rehearsal
  says to read as a sign and not as a size.
- **The split is the one the models were fitted on.** Stage 05 gave `pool-e` the same
  `split_id` with the two columns added, the tuned models and their calibrators are
  unchanged, and the dry check of stage 09 passes. No access to the fold is logged.
- **The verdict is the refit's whichever way it falls.** If the fold reads the refit under
  the tuned model, that is the finding: the report prints both numbers and their
  difference.
- **The costs are small.** Stage 07d takes 11 minutes on the pool, and stage 09 took two
  on the rehearsal.
- **Not built: the gold slice inside the opening.** Its files are test rows of a pool run,
  so stage 07c stops on them, and stage 09 does not read verdicts.
