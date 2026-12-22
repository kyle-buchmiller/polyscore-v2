# 0027 — Every test row leaves the opening with its score, and the fold is opened once more for it

- **Status:** Accepted
- **Date:** 2026-12-21
- **Affects:** `specs/04-pipeline.md` (09 · evaluate), `specs/05-evaluation.md` (The
  look-once rule, What to produce), `specs/13-rescan-pool.md` (Pool runs),
  `pipeline/09_evaluate.py`, `src/polyscore_v2/runs.py`, `src/polyscore_v2/metrics.py`.
  Amends [0026](./0026-a-gold-slice-inside-the-test-fold.md).

## Context

Stage 09 opened the test fold of run `pool-e` once, on 2026-12-21. The opening printed the
area under the ROC curve per band at T and kept the scores of one gold slice's 200 files
([0026](./0026-a-gold-slice-inside-the-test-fold.md)). Every other row's score was dropped
when the stage ended.

Two needs cannot be met from what was kept.

**The numbers a release is judged on.** The curve itself, precision, recall, accuracy and
the confusion matrix at the product's cut-offs are functions of every row's score. The
report holds areas.

**The next adjudicated slice.** The blind `pool-a` draw has 52 files inside the fold
([99](../specs/99-open-questions.md)). Their scores were not kept, so grading them would
take another opening, and so would any slice or reading after that.

0026 weighed keeping every row's score and turned it down, because readings of such a file
would happen unlogged. The objection is to the missing log, not to the file.

## Decision

1. **Stage 09 can keep the score of every test row** (`--keep-scores`). At the opening it
   writes `reports/test_scores.parquet`: one row per test row, with the raw score of every
   model read on the temporal fold, the probability of each model that has a calibrator, and
   the fold's own columns a metric is read against (`09_evaluate.KEPT`, the label among
   them).
2. **Every read of that file is logged.** `runs.kept_test_scores` is the one way to read
   it. It appends the reader to `reports/test_scores_access.log` and checks the file
   against its manifest. Any other read is a bug, as a read of the fold outside stage 09 is.
3. **The fold is opened a second time, once, to write the file.** The models and their
   calibrators are the files the first opening read. Nothing is fitted, tuned or chosen
   from what an opening prints.
4. **A later opening must give the numbers of the earlier one.** The stage keeps the
   earlier report as `evaluation.opening<k>.json`, compares every value the two reports
   share, and prints whether they agree. A second opening that changes a number has read
   other models or other rows, and says so.
5. **What is read from the kept scores is fixed here, before that opening.** For the count
   at T, the incumbent PolyScore and (c_refit), per band at T and over the fold:

   - the ROC curve and its area, the precision-recall curve and the average precision;
   - recall at a false-positive rate of at most 1%, 5% and 10%;
   - the confusion matrix with precision, recall, specificity, accuracy, F1, balanced
     accuracy and the share flagged: for the incumbent and for (c_refit)'s probability at
     the portal's two colour lines, 0.2 and 0.7, and at 0.5, and for the count at each
     number of engines;
   - the same for (c_refit) at the cut-off that flags as many files as the incumbent flags
     at each colour line, which does not rest on the calibration;
   - the Brier score and the log loss beside the base rate's, and a ten-bin reliability
     table;
   - the share of files in each colour zone under the incumbent and under (c_refit), the
     positive rate of each zone, and the moves between zones;
   - the area by calendar month.

   Intervals are 95% over families resampled whole (`group`). The curve and cut-off
   numbers are also read on the 200 adjudicated files of `forced-c`, from the scores stage
   07c kept at the first opening, under 07c's readings and its two bootstraps. The reading
   that counts `unwanted` as malicious is shown first there, as the training target has it
   ([0020](./0020-unwanted-counts-as-malicious.md)); 07c's own first reading stays beside
   it. A reading thought of later is added as a dated side reading.

## Alternatives considered

- **Open the fold again each time a number is wanted.** Each opening is the exposure the
  rule guards against. One more opening that makes further ones unnecessary is the smaller
  cost.
- **Keep the scores without the labels,** as the slice file of 0026 does. A metric needs
  the label, so every reader would join it from the fold, which is a read of the fold by a
  script other than stage 09.
- **Read the cut-off numbers on validate, out of fold.** Out-of-fold readings flatter: 0.917
  in the clean band against 0.840 on the fold, on the rehearsal of
  [0025](./0025-the-test-fold-is-read-on-the-refit.md).
- **Wait for fresh files.** The fold is the only held-out set there is, and the numbers are
  asked for now. Files scored after the fold ends will be the next check.

## Consequences

- **The rule has one recorded exception.** `reports/test_access.log` of `pool-e` holds two
  lines. The stage prints the count beside the metric from the third on. Nothing the kept
  file can answer is a reason for a third.
- **The risk moves from the fold to the file.** A number can now be chosen from many
  readings of the kept scores without an opening. The list above and the read log are the
  control: a report built on the file names its reader, and a reading outside the list is
  dated.
- **The cut-off numbers of (c_refit) are provisional.** Its probability comes from the
  stand-in calibrator of stage 08. The matched-volume cut-offs and every curve do not
  depend on it.
- **0026's refusal is withdrawn.** Its slice file is still written, so stage 07c reads as
  before.
- **Rehearsed on a stand-in.** On run `pool-e-rehearsal` the dry check passed with the
  flag, and a third opening gave every number the second gave and kept 240,239 rows for six
  models.
- **On `pool-e` the second opening gave every number of the first.** It kept 320,319 rows
  on 2026-12-22. The model and calibrator files had the same hashes before and after, none
  of them modified since before the first opening, and the gold slice's score file was
  written again with the same content hash. The readings are in
  [13](../specs/13-rescan-pool.md#Pool-runs).
