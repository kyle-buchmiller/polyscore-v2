# 05. Evaluation

**Scope**

What testing means here, which numbers to produce, and the rules that make them worth
anything.

**Invariants**

- **The test split is opened once.**
- No metric is ever quoted without its baselines.
- Accuracy is never the headline.

## What "testing" means

Not unit tests. It means: run the frozen model over files it has never seen and compare
its answers to the truth. The test split exists for exactly this and has been untouched
by every prior stage — which is the only reason its verdict means anything.

## The look-once rule

Check the test result, change something, check again, and that split has quietly become
a tuning set. After twenty such looks the number carries the optimism of a
best-of-twenty draw — easily 0.02–0.05 AUC, which is the entire margin this project
cares about.

Enforcement is physical, not procedural:

- `05_split.py` writes the test split to `data/splits/test.parquet`;
- **nothing in `pipeline/` loads it except `09_evaluate.py`**; 07b and 07c read its
  `sha256` column alone, to leave its rows out of their folds, 03b reads that column alone
  when it draws a gold slice across the fold
  ([`0033`](../decisions/0033-a-gold-slice-drawn-across-the-test-fold.md)), and
  `10_final_fit.py` takes it as training rows for the model that ships, once its reading is
  kept ([`0028`](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md));
- every access is appended to `data/reports/test_access.log` with a timestamp;
- if the count exceeds two, `09_evaluate.py` prints that count next to the metric.

Treat any code outside stage 09 that reads the test split as a bug.

One opening gives two readings (estimand §5): every row, and the rows whose family has no
row in the train fold. Stage 09 computes both in the same run, so the second is not a
second look.

**The scores can leave the fold, so that the fold stays shut**
([`0027`](../decisions/0027-every-test-row-leaves-the-opening-with-its-score.md)). An
opening made with `--keep-scores` writes every row's score beside the fold's labels. A
metric wanted later is read from that file through `runs.kept_test_scores`, which logs the
read to `reports/test_scores_access.log`, and is not a reason to open the fold. What is read
from the file is listed in 0027 before the opening that wrote it, and a reading outside the
list is a dated side reading. An opening after the first must reproduce it: stage 09
compares its report with the earlier one's and prints the outcome.

**The model that ships is not the model the fold was read on**
([`0028`](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md)). After the reading is kept, stage 10 fits the same recipe on every fold,
the test fold among them. That model has no held-out row, and every number quoted for it is
the refit's. The frozen models can still be read on the fold, and a later opening must
reproduce the earlier one. The first held-out reading of the released model comes from
files scored after it was fitted.

**The fold is read on the refit** (estimand §5,
[`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md)). Validate chooses the
settings, and stage 07d then fits the model again through the validate window, a horizon
short of the fold. That model's reading is the one the fold is opened for. The model fitted
on the train fold alone is read beside it in the same opening, and the difference is
printed with its interval, so what the later months added is measured and not assumed. The
refit's second reading is on the rows whose family has no row among the rows it was fitted
on. Which model carries the verdict is fixed before the opening and is not chosen from the
two numbers after it.

**Two dry runs come before the opening.** `09_evaluate.py --check` makes every check the
stage makes before it opens the fold, loads every model and calibrator, prints what would
be read, and stops. And the whole chain from the split on is rehearsed on a run cut off
where the test fold begins, whose own test fold is made of files the real run trains and
tunes on ([`13`](./13-rescan-pool.md#Pool-runs)). Neither reads a row of the real fold.

Note: stage 08 (calibrate) deliberately fits on **validate**, not test — a stage that
both fits and measures cannot honour the rule above. A refit has seen validate, so its
calibrator is fitted on the validate rows as scored out of fold by stage 07d.

## Reading the gold slice

The gold slice measures how wrong the cheap label is
([`03-labels.md`](./03-labels.md#Why-the-gold-slice-matters-more-than-its-size-suggests)).
Stage 07c reads it, under rules that are fixed before a verdict is first joined to anything
the pipeline holds:

- **The verdicts close first.** The adjudicator signs the table off and stage 03c imports
  it. After that a verdict changes only through a dated revision recorded with the run.
- **A slice can be signed off in part**
  ([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). Stage 03c then
  imports the signed-off files alone, stage 07c reads those, and the other files stay
  blind: no verdict of theirs is imported or read. The reading speaks for the signed-off
  files, and not for the slice or for the band. Within a group of the draw the chance of a
  file being drawn is unchanged, so the weights stand: a part chosen without looking at a
  verdict, such as the files that are test rows of one run, is a random draw of the files
  of each group that the same choice would take.
- **The numbers are named in advance.** The three numbers, their weights, their error bars
  and the side readings are the stage's contract
  ([`04-pipeline.md`](./04-pipeline.md#Stage-contracts), 07c). A reading thought of after
  the first look is added as a dated side reading and never replaces one of the three.
- **Unwanted counts as malicious.** The reading that decides ranks adjudicated `malicious`
  and `unwanted` together over adjudicated `benign`, the score's own classes
  ([`0030`](../decisions/0030-the-gold-reading-counts-unwanted-as-malicious.md)). Until
  2026-12-22 it left `unwanted` out, and that reading is still printed beside it.
- **Two kinds of error bar.** Files resampled within their group answer for the files of
  this window. Whole programs resampled answer for programs not seen, and that interval is
  the one to quote when the result is carried to another window: copies of one program
  share a verdict, so they are one observation there.
- **What it supports.** The cheap label's error in each group and the band's make-up are
  shares estimated from 100 files a group. The AUC against gold rests on its smaller class,
  the adjudicated `benign` files, and its interval is the finding: it can show whether a
  lead over the count survives adjudicated labels, not rank two models.
- **What it does not.** A calibration curve. Two hundred files, of which only the
  `malicious` and `benign` ones enter, cannot fill the bins of one, so stage 08 stays
  provisional until a larger adjudicated set exists.
- **Every look is logged** to `reports/gold_access.log`, as the test split's are. A slice
  drawn across a fold has its log beside its draw.
- **A slice inside the test fold is read with it.** Its files' scores leave stage 09 at the
  one opening, and stage 07c reads the slice from them, on the models the fold was opened
  for ([`0026`](../decisions/0026-a-gold-slice-inside-the-test-fold.md)). The look is logged with the slice like any other. Until the fold
  is opened, that run cannot read the slice.
- **A slice inside a fold that is already open is cut from the kept scores**
  ([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). When the slice
  is named after the opening, stage 09 writes the scores of its files from the scores it
  kept for every test row (`--from-kept`), and the fold is not opened again. That read is
  logged beside the kept scores, in `reports/test_scores_access.log`, and the look at the
  verdicts is logged with the slice like any other. The reading is outside the list that
  [`0027`](../decisions/0027-every-test-row-leaves-the-opening-with-its-score.md) fixed, so
  it is dated: 2026-12-23.
- **A slice drawn across a fold is read by itself, in scopes**
  ([`0034`](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md)). Its part is
  the files signed off so far, in every stratum the first `k` of the draw's order, and
  stage 03c fixes the weights when it imports them: a file weighs `1 / (pi x pi_gold)` with
  `pi_gold = k / n_eligible`. Stage 07c gives the three numbers for the fold, for each band,
  and for the contested and leaning-malicious bands together, from the scores of the test
  read. A number speaks for the eligible files of the strata its scope reads: the rows of
  the fold less the files of the slices the draw left out, and less any stratum with no
  signed-off file. The reading that decides and the two kinds of error bar are the same,
  with files resampled within their stratum, and one set of resamples serves every scope.
  A number for the whole fold leans on few files, because the weights are far from equal,
  so the report prints the effective number of files beside every class. The looks are
  logged beside the draw, in `data/gold/<slice>/gold_access.log`. No number pools two
  slices: this slice is set beside the slices of one band and is never added to them. The
  reading was fixed before any verdict of such a slice was joined to a stratum or a score.
  It gives no calibration curve and no number that rests on a probability
  ([`99`](./99-open-questions.md#Blocking-a-real-model)).
- **A side run decides nothing.** Another run's refits read against this slice, and the
  same reading with each gold file's family held out of its training folds, are dated side
  runs of stage 07c. They are written beside the reading and logged with the slice. A wider
  run read this way shows how a model trained on more files reads against checked answers.
  It cannot rank two models, for the reason above.

## What to produce

| Output | Answers | How to read it |
|---|---|---|
| Baseline table | what does trivial look like? | printed first, always |
| ROC-AUC | does it rank bad above good? | compare to baseline 3, **not** to 0.5 |
| **ROC-AUC per band at T** | does it rank where the count cannot? | **the headline (§6, 0016)**: clean, contested, leaning malicious, each beside baseline 3 in that band; the contested band decides; pooled after them, quoted nowhere |
| **The test fold read twice** | how much rests on families the model has seen? | every row, then the rows whose family is not in train, per band at T, each beside its baselines (§5, 0019) |
| **The refit beside the tuned model** | what do the months before the test fold add? | the refit's AUC less the tuned model's, per band at T, with a 95% interval over resampled rows (0025) |
| By calendar month | how does a fit age over the fold? | per band at T, each scorer beside the count; a month's band can be a few hundred rows |
| Temporal vs random split | what does scoring later files cost? | the gap is the finding |
| Curves and cut-offs | what would a reader of the score see at the colour lines? | from the kept scores (0027), per band at T: the ROC and precision-recall curves, and the confusion matrix with precision, recall and accuracy at 0.2, 0.5 and 0.7; a model's cut-offs are provisional while its calibrator is, so it is also read at the cut-off that flags as many files as the incumbent does |
| Reliability diagram | do the numbers mean what they say? | dots on the diagonal; a rehearsal at pilot scale |
| Brier score | ranking and honesty together | report against the base-rate Brier |
| **ROC-AUC on the §1 slice** | does it work *where it is deployed*? | **this is the headline number, not the pooled one** |
| Per-slice metrics | does it work everywhere? | packed/unpacked, signed/unsigned, has-sandbox/no-sandbox, **feed/customer**, §9 stratum |

Aggregate metrics routinely hide two large errors pointing in opposite directions, which
is why the per-slice row is not optional.

Note: **The §1 slice is the headline, because training is broader than the reference
population.** Estimand §10 lets the model learn from the whole store, feeds included;
§1 is the narrow frame the probability actually speaks about. A pooled metric mixes
them, and feed artifacts are easy — ingested largely because they are already known
malware — so pooling inflates the number with exactly the rows we are not trying to be
good at. A model that is excellent on feeds and mediocre on customer submissions must
not be able to report a good score, and only the sliced metric stops it.

Note: Quote pooled AUC nowhere. If a single number is needed, it is the one computed on §1's
population, reweighted by `1/π_i` — and, since
[`0016`](../decisions/0016-convergence-label-and-within-band-gate.md), inside the contested
band at T: pooled, the two consensus bands own the number under any sane label.

## Process stability — the seed-reshuffle noise band, made operational

§8 proceeds only when the model beats baseline 3 by more than the seed-reshuffle noise
band. §11 makes that a measured number rather than a phrase:

1. Run the runbook **`stability_runs` times with different seeds**, each a fresh run draw
   from the **same base snapshot**. The base does not change; only the draw does.
2. Evaluate every resulting model on the **one shared forced validation set**.
3. Report the spread: of AUC, of per-artifact score (mean absolute difference, pairwise),
   and of rank order (Spearman, pairwise). For logistic regression, coefficient
   correlation across runs as well.

That spread is the noise floor of the **process**, and it is the denominator for every
comparison in this repo. A reported improvement smaller than it is not a result. A spread
that is itself large is a finding about the draw — too few artifacts in a band, or a band
whose membership is unstable — and is fixed in §9, not by picking the best seed.

**Determinism is a separate check:** two runs with the **same** seed and base must produce
byte-identical cohorts and models. Any difference is a pipeline bug.

**On a base that is its own cohort** — the forced rescans of
[`12`](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach), every row drawn with `π = 1` — step 1 cannot vary: a new
seed draws the same cohort and the temporal split is deterministic. Stage `07b_noise_band.py`
is the same measurement in the form that base allows: `stability_runs` repeats of a
family-grouped, label-stratified K-fold over every trainable row outside the test fold, the
models refit per fold with 07's parameters, every number read **per band at T** on the
out-of-fold scores (§6). The spread of a model's per-repeat AUC is its noise band; the
fold-level swing is what a single validate fold inherits; a model clears the band when its
mean gap over baseline 3 is wider than that spread and its worst repeat still beats the
count. The per-artifact agreement across repeats (Spearman, mean absolute difference) is
reported as step 3 asks. The stand-in measures partition noise, not draw noise: when a base
larger than its cohort exists, the designed form runs and this one is retired.

## Three standing controls

Cheap, and each catches a whole class of bug that is otherwise invisible.

**Shuffled-label control.** Randomly shuffle the answer column and re-run. Must score
≈0.5 AUC. Anything above ~0.55 means information is leaking through the plumbing.

**Seed reshuffle.** Re-run with several seeds and look at the spread. That spread is the
noise band, and it is how you learn that a 0.02 difference between two models is nothing.

**Row-count assertions** at every stage boundary. Catches silent drops and the
label-fabrication bug where unlabelled rows quietly become "benign".

## What success looks like

Not a high number — a **defensible** one: baseline 3 in a plausible range, a model that
beats it by more than the noise band, a second reading of the test fold quoted beside the
first, an honest gap between the temporal and random splits, and a reliability diagram
whose error bars tell you how many adjudicated labels the real thing will need.

Finding baseline 3 at 0.98 instead is also a success. It means the labels are circular,
discovered in two weeks for the price of a query rather than in two years and a
whitepaper.
