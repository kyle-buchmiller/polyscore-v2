# 13. The rescan pool — runs from files that already have a later scan

**Scope**

How a run is built from files the platform has already scanned twice: what the pool is, how a
row becomes the base's row and its assertions, the frame rule, the cohort that rations
nothing, and the deviations this source forces. Stage `pipeline/00d_pool.py`, module
`src/polyscore_v2/pool.py`. The forced-rescan source
([12](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach))
stays the pilot's; this one is what a run of a million files is built from.

**Invariants**

- **The pool is read and never written.** A run is rebuilt from the same day files and the
  same byte records; the stage keeps no state of its own between runs.
- **T is the first scan.** Only the first scan's assertions become `feature` rows. The label
  scan and every field the index regenerates are never read as features.
- **A file is in a run only when its bytes showed that it stays.** A file that was not
  examined, or whose bytes could not be had, is left out and counted. It is never assumed
  to be a file as built.
- **Nothing is back-filled, and every file left out is counted by its reason,** per band,
  in the manifests and the run report.
- **`pi` is on every row.** It is 1 when nothing is rationed, and that is written down
  instead of left to be inferred.
- **No hash, build id or engine name of the pool is written into a tracked file.**

## What the pool is

The pool is an export of the public community's metadata index, made with the firehose
exporter's training export (schema `ps-firehose.training.v1`): one zstd-compressed JSONL file
per first-scan day under `days/<year>/`, and `run.json` beside them with the pull's own
settings. The stage copies the filter, the community, the gap and the exporter's commit from
`run.json` into the base manifest, so a base says which pull it came from.

The pull keeps a file when the index holds an import hash for it, its first scan drew at
least one definite verdict, and its latest scan is 30 days or more after the first-scan day.
A row holds both scans: instance, moment, PolyScore, and the assertions as a JSON map from
engine display name to verdict and family.

It exists because the pilot's reason for forcing rescans
([0014](../decisions/0014-forced-rescans-for-the-training-arm.md)) was a narrow window: one
month of first scans held too few natural rescans for 10,000 files. Over 2023 to 2026 the
index holds enough, so the label is the natural rescan decision
[0010](../decisions/0010-natural-rescans-for-training-forced-for-validation.md) meant the
training arm to use, and no rescan is submitted.

| Measured 2026-12-12 | Files |
|---|---|
| Pool rows, 1,410 day files from 2023-01-01 | 1,700,504 |
| Latest scan less than 30 days after the first, to the second | 17,507 |
| Fewer than 10 definite verdicts at T, so in no band | 47,780 |
| Contested | 149,027 |
| Leaning malicious | 88,001 |
| Leaning clean | 41,409 |
| Consensus malicious | 899,953 |
| Consensus clean | 456,827 |

## From a row to the tables

`pool.read_day` reads one day file and `00d_pool.py` writes what the rest of the pipeline
reads: a base and its assertions in 01a's shape and the run cohort in 01b's, so 02 → 09
run unchanged ([04 § Stage contracts](./04-pipeline.md#Stage-contracts)).

| Table column | From the row |
|---|---|
| `instance_number`, `scoring_moment` | the first scan |
| `label_instance_number`, `label_moment` | the latest scan |
| `label_gap` | the time between them, never capped unless `--max-gap-days` is given |
| `n_definite`, `n_malicious`, `n_responded` | counted from the first scan's assertion map |
| `incumbent_polyscore`, `label_polyscore` | the PolyScore of the first and of the latest scan |
| `provenance` | `unknown` |
| assertions, `scan_role = feature` | the first scan's map, one row per engine |
| assertions, `scan_role = label` | the latest scan's map |
| `author` | the engine's display name as a key: lowercase, every other run of characters `_` |
| `author_name` | the display name |
| `verdict` | true, false, or null for an engine that answered unknown |

The counts at T come from the assertion map and not from the index's own counter, which is
short of the map for about one file in nine. The map is the full reveal: on the 7,529 files
this source shares with the forced run of spec 12, the first scan's instance, counts and
every one of 121,116 engine verdicts equal the full renders that run fetched.

The stage exits when two display names fall on one key. The assertions are written a day
file at a time, so a run of a million files does not hold them in memory, and the label and
feature stages read them back a piece at a time ([04](./04-pipeline.md#Shape)).

## Deviations

Each is written into the base and cohort manifests.

- **T is the index's first scan and the label is its latest scan at pull time.** The SQL path
  takes the nearest later scan inside a bound
  ([09](./09-extraction-runbook.md#Extraction-runbook)). Here the gap is whatever it is: in the
  three middle bands its median is about 250 days, a tenth of the files are past 610 days
  and the longest is 1,434. A longer gap gives the engines longer to converge, so labels at
  different gaps are not the same measurement
  ([99](./99-open-questions.md#Open-questions), the label-gap tolerance). The gap is on every
  row, so a later stage can cap it or model it. `--max-gap-days` caps it in the frame. The
  pool runs set no cap and keep every file. Stage 07 reads each fold by gap instead
  ([04](./04-pipeline.md#Stage-contracts)): rows, malicious share and validate AUC per band at
  T and gap bucket, so that a fit leaning on old labels shows.
- **Engines are keyed by display name.** The export's map is by name
  ([02](./02-data.md#Data)), so two engines registered under one name are one column and the
  export kept one of their verdicts. A model trained on these columns scores live scans by
  name too.
- **No bid, mask or scanner version.** The export holds none, so the bid aggregates are
  absent from the feature matrix.
- **Provenance is unknown for every row.** No feed-or-customer probe and no calibration from
  this base, as in spec 12.
- **The frame is the pull's filter.** A PE file the index holds no import hash for is not in
  the pool.
- **Many label scans come from one bulk rescan.** A rescan of old files in November and
  December 2026 supplies a large share of the latest scans, so the label gap of a file says
  as much about when it was first seen as about the file.

## The frame rule

Memory images are out of frame, by the rule and the reader of
[12 § Memory images are out of frame](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach).
`--bytes` names the byte reader's records, one JSON line per file: `sha256`, `status`, the
sha256 of the reader's source as `reader`, and the `facts` that `image_bytes.read` found.
A record by another version of the reader is not read. A file's last settled record wins;
settled means `ok`, `not_found`, `withheld`, `too_large` or `reader_error`, the last being a
file the reader raised on. Every status but `ok` is `no_bytes`, and the file is out.

`pool.screen` judges every examined file with `image_bytes.verdicts`, over all records at
once, because two of the tells compare files. Both compare only files of one build, so the
records are judged one shard of builds at a time and the verdicts are the ones a single call
would give. Memory then holds one shard and not a million files' facts.

A pool file with no settled record was not examined. It is out of the run and counted as
`not_examined` in its band. The stage exits when a band it draws from holds such files,
unless `--allow-unexamined` is given; the count then goes into the manifests as a deviation,
because the run stands for the examined files only.

Note: The records are written by a reader that is not yet a stage of this repo. It calls
`image_bytes.read` on bytes fetched through the download route and keeps nothing else, so a
record has the shape of a line of stage 00b's `bytes.jsonl`.

## The cohort

`pool.take_all` puts every base file above the floor in the cohort with `pi = 1`:
`n_available = n_draw`, the band's files in frame. The §9 shares
([01](./01-estimand.md#The-estimand)) rationed files because each label cost a rescan. Here
every label already exists, so leaving a file out buys nothing. The cohort then keeps the
pool's own band shares, in which the two consensus bands are most of the files, and what
the model is shown per band becomes a matter for training and not for the draw.
`--cohort-size` draws at the §9 shares with `draw.stratified_draw` instead.

Training can have the §9 shares back as weights. With `POLYSCORE_BAND_WEIGHTS=design`,
`modelling.training_weights` gives each row of a fit the weight that makes its band count
for the band's §9 share: the share, renormalised over the bands the fit holds, divided by
the band's share of the fit's rows. The weights average one, and the fit is the one a
draw at the §9 shares would have had, with no file left out. Only fits are weighted: the
logistic regressions with their scalers and the trees in stage 07, and the per-fold refits
of 07b and 07c, which take the scheme from 07's manifest. Selection on validate, every
per-band metric and stage 08's calibration read the folds as they are, which is the pool's
own mix because every `pi` is 1. The default is `none`, every row counting once, and it is
what a cohort drawn at the §9 shares uses. Which of the two a pool model is trained with is
settled by training both and reading them band by band.

`frame.parquet` holds every pool row: its band at T, its status in the run and what its
bytes showed. `collect.report.txt` holds the counts per band and the label gap per band.

## Pool runs

| Measured 2026-12-12, the three middle bands | Contested | Leaning malicious | Leaning clean |
|---|---|---|---|
| In the pool, inside the gap | 149,027 | 88,001 | 41,409 |
| Not examined | 3,874 | 2,432 | 1,037 |
| Bytes could not be had | 13 | 0 | 62 |
| Memory image | 28,713 | 27,111 | 4,608 |
| In frame | 116,427 | 58,458 | 35,702 |

The files not examined are the ones whose natural rescan gives no trainable label. Their
bytes were not requested, so the rates of the unwanted and undecidable labels cannot be read
from a run until they are. The two consensus bands were still being read when this was
written.

**The pool runs read against the pilot's gold slice, 2026-12-17.** Stage 07c's side runs
([04](./04-pipeline.md#Stage-contracts)) read three pool runs against the 200 adjudicated
files of `forced-c`. Every one of them is a contested-band row of the pool, at the pilot's
scoring moment and with the pilot's count and cheap label. The refits are stage 07's, five
repeats of five folds over every trainable row: equal weights on `pool-a` and `pool-b-flat`,
the §9 band weights on `pool-b`. A gold file's folds keep its program out: the pilot's
program table, the header build ids of the pool's frame and of the pilot's byte records, and
the adjudicator's group. The second row of each run also keeps out every row that shares a
family string with a gold file. The reading is adjudicated `malicious` (77 files) against
adjudicated `benign` (19), reweighted by `1/π`, each model as its mean over the repeats. On
these files the count at T reads 0.701 and the incumbent PolyScore 0.563, as in the pilot's
own reading ([12](./12-api-slice-pilot.md#Runs)), where (b) read 0.331 and (c) 0.436.

| Run | Rows fitted | Held out with a gold file | (b) | (c) | (c) less the count, 95% by file |
|---|---|---|---|---|---|
| `pool-a`, the three middle bands | 210,587 | 7,476 | 0.542 | 0.562 | −0.145 [−0.316, +0.035] |
| the same, family held out | 210,587 | 100,271 | 0.621 | 0.640 | −0.065 [−0.255, +0.126] |
| `pool-b-flat`, every band, equal weights | 1,266,600 | 12,205 | 0.551 | 0.565 | −0.130 [−0.310, +0.051] |
| the same, family held out | 1,266,600 | 500,529 | 0.629 | 0.639 | −0.059 [−0.257, +0.145] |
| `pool-b`, every band, §9 band weights | 1,266,600 | 12,205 | 0.542 | 0.552 | −0.141 [−0.314, +0.036] |
| the same, family held out | 1,266,600 | 500,529 | 0.632 | 0.654 | −0.048 [−0.230, +0.138] |

- **A pool model reads about 0.55 against checked answers.** That is above the pilot month's
  own models, level with the incumbent, and below the count. Every interval of (c) against
  the count includes zero. (b)'s excludes it in the three plain runs when files are
  resampled, and in one of them, by 0.001, when whole programs are.
- **Six times the files do not move it:** (c) reads 0.562 on the middle bands and 0.565 on
  every band.
- **The two weightings cannot be told apart.** (c)'s repeats span 0.543 to 0.600 with equal
  weights and 0.504 to 0.621 with band weights. The pool runs go forward with equal weights,
  the simpler of the two (chosen 2026-12-15). This reading was a check on that choice and
  not the tie-break: 96 files cannot rank two models
  ([05](./05-evaluation.md#Evaluation)).
- **Holding the families out raises every number, by 0.07 to 0.10.** In each run every
  repeat of the second row lies above every repeat of the first, so the rise is more than
  the folds being dealt anew. The file-resampled intervals of the two rows still overlap,
  and no interval was taken on the difference. The plain reading therefore does not rest on
  copies the program keys miss. One explanation, not tested here: the cheap label is wrong
  for whole families, and a model that has seen a gold file's family learned that label.
- **What the slice is.** 200 files of one month and one band, with 19 `benign` files in 9
  programs. These are looks 11 to 16 at its verdicts.
- **The refits saw every row of the pool,** the rows after the date cuts included, so they
  are one more reason the test fold of a pool run split by date is not unseen
  ([0019](../decisions/0019-the-split-is-by-date-alone.md)).

**The pool split by date, with the sandbox raising labels, 2026-12-20.** Run `pool-e` is
the pool under estimand version 11: 1,281,276 trainable files, the engine columns beside
the 157 signature and static columns, every row counting once, and the folds cut by first
scan alone ([0019](../decisions/0019-the-split-is-by-date-alone.md)). Train holds 768,766
files, 76.9% of them positive, validate 192,191 at 29.9%, and the test fold 320,319, which
was opened once, on 2026-12-21 (below). The trees are the ones stage 07's search chose, 31 leaves by
1500 trees ([0024](../decisions/0024-bounded-leaves-and-a-wider-tree-search.md)). The
out-of-fold rows are 07b's, five repeats of five folds over train and validate together
with families held out.

| AUC | Rows | Count at T | (b) | (c) |
|---|---|---|---|---|
| Validate, clean | 120,245 | 0.516 | 0.698 | 0.868 |
| Validate, contested | 16,859 | 0.547 | 0.644 | 0.706 |
| Validate, leaning malicious | 9,687 | 0.562 | 0.693 | 0.764 |
| Validate, contested, family not in train | 2,831 | 0.525 | 0.605 | 0.715 |
| Validate, leaning malicious, family not in train | 823 | 0.512 | 0.639 | 0.706 |
| Out of fold, clean | 229,401 | 0.575 | 0.777 | 0.913 |
| Out of fold, contested | 89,478 | 0.569 | 0.705 | 0.825 |
| Out of fold, leaning malicious | 42,289 | 0.576 | 0.734 | 0.821 |

- **Every gated band clears the noise band,** and the repeats rank the files alike: (c)'s
  contested reading spans 0.823 to 0.825, and its scores agree between repeats at a
  Spearman of 0.992.
- **The recent months read lower, and a model that has learned from them reads them
  better.** The validate rows are the files first scanned from late November 2025 to early
  April 2026. Out of fold, from models that saw those months but not the row's family, the
  same rows read 0.777 in the contested band, 0.909 in the clean band and 0.801 in the
  leaning-malicious band. The refit of stage 07d is the model fitted through that window
  (below), and the test fold begins where the window ends.
- **Validate chose the settings.** The tree search read it at about eighty settings, so the
  validate rows are a little flattering. The test fold gives the unbiased number.
- **These are not checked answers.** Every number here grades the models against the
  movement rule with the sandbox raise
  ([0023](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)). The gold
  slice's files are test rows of this run and are read with the test fold.

**The refit, and the test read rehearsed, 2026-12-21.** The test fold is read on the trees
fitted again through the validate window, a label horizon short of the fold
([0025](../decisions/0025-the-test-fold-is-read-on-the-refit.md)). On `pool-e` the refit
holds 910,794 files: the train fold and the 142,028 validate files first scanned up to
2026-03-06. The 50,163 validate files after that are the gap rows. The refit never saw
them, and they are the only files later than its last row that are read before the fold
is opened.

| AUC on the gap rows of `pool-e` | Rows | Count at T | (c) fitted on train | (c_refit) | Refit less tuned |
|---|---|---|---|---|---|
| Clean | 31,520 | 0.519 | 0.849 | 0.879 | +0.030 [+0.027, +0.033] |
| Contested | 5,389 | 0.532 | 0.745 | 0.789 | +0.044 [+0.034, +0.055] |
| Leaning malicious | 2,901 | 0.522 | 0.772 | 0.804 | +0.032 [+0.022, +0.042] |
| Consensus malicious | 10,353 | 0.896 | 0.938 | 0.958 | +0.020 [+0.017, +0.024] |

The refit leads in every band. The gap rows are one month of files, and on the rehearsal
one month overstated the lead twofold in two bands and had the clean band's sign wrong, so
this is read as a sign and not as a size. Stage 09's dry check passed on `pool-e` before
its test fold was opened.

The whole chain from the split on was first run on `pool-e-rehearsal`, which is `pool-e`
cut off at the first moment of its test fold and split again by date: train to 2025-01-12,
validate to 2025-10-16, and a test fold of 240,239 files that the real run trains and
tunes on. Stage 07 chose 31 leaves by 1000 trees there, and the refit ends on 2025-09-16.

| AUC on the rehearsal's test fold | Rows | Count at T | (c) fitted on train | (c_refit) | Refit less tuned | Refit with no gap |
|---|---|---|---|---|---|---|
| Clean | 150,971 | 0.517 | 0.834 | 0.840 | +0.006 [+0.004, +0.008] | 0.858 |
| Contested | 19,395 | 0.545 | 0.635 | 0.660 | +0.025 [+0.020, +0.029] | 0.677 |
| Leaning malicious | 10,995 | 0.563 | 0.692 | 0.733 | +0.041 [+0.035, +0.047] | 0.755 |
| Consensus malicious | 58,878 | 0.908 | 0.937 | 0.940 | +0.003 [+0.002, +0.004] | 0.945 |

- **Every stage ran and every check passed,** the dry check of stage 09 among them, and the
  rehearsal's fold was opened once.
- **The refit's lead fades with the months.** In the contested band it is 0.079 in the
  fold's first calendar month, about 0.04 in each of the next three, and nothing from the
  fifth on.
- **The horizon gap costs about 0.02** in the clean, contested and leaning-malicious bands
  on the rehearsal: the last column is the same trees fitted through all of validate.
- **The probabilities hold across a change of mix.** The refit's calibrator was fitted on
  rows 70.9% positive, scored out of fold, and read on a fold 30.0% positive. It predicted
  0.310 on average where 0.300 was observed.
- **The rehearsal flatters the refit.** The pool's change in 2025 falls inside its validate
  window, its tuned model is nine months stale on the fold's first day where the real one
  is four and a half, and its test fold is most of the fold that chose the settings.
- **The gold reading was rehearsed on a stand-in.** The 200 adjudicated files are test rows
  of `pool-e`, so they are read with the fold ([0026](../decisions/0026-a-gold-slice-inside-the-test-fold.md)). On the rehearsal, 200
  contested files of its test fold were given made-up verdicts, stage 09 wrote their scores
  at a second opening, which reproduced the first to the digit, and stage 07c read the slice
  from them. The stand-in was then removed. On `pool-e` the dry check counts all 200 files
  of `forced-c`'s slice among the test rows.

**The test fold read, 2026-12-21.** `pool-e`'s test fold was opened once, with every model,
calibrator and the combiner frozen: 320,319 files first scanned from 2026-04-05 on. The
verdict is the refit's ([0025](../decisions/0025-the-test-fold-is-read-on-the-refit.md)), as fixed before the opening. Against the movement
rule with the sandbox raise, per band at T:

| AUC on the test fold | Rows | Count at T | Incumbent | (b) | (c) | (c_refit) | (c_refit) less the count |
|---|---|---|---|---|---|---|---|
| Clean | 221,197 | 0.538 | 0.534 | 0.699 | 0.800 | 0.822 | +0.284 [+0.280, +0.288] |
| Contested | 28,024 | 0.525 | 0.590 | 0.627 | 0.692 | 0.721 | +0.196 [+0.187, +0.204] |
| Leaning malicious | 16,715 | 0.531 | 0.603 | 0.668 | 0.710 | 0.734 | +0.202 [+0.190, +0.213] |
| Consensus malicious | 54,383 | 0.853 | 0.857 | 0.896 | 0.910 | 0.918 | +0.064 [+0.060, +0.068] |

| The second reading: family not in the refit | Rows | Count at T | Incumbent | (c_refit) | (c_refit) less the count |
|---|---|---|---|---|---|
| Clean | 216,835 | 0.519 | 0.515 | 0.819 | +0.300 [+0.296, +0.304] |
| Contested | 5,160 | 0.547 | 0.610 | 0.732 | +0.185 [+0.162, +0.207] |
| Leaning malicious | 1,328 | 0.520 | 0.598 | 0.751 | +0.230 [+0.192, +0.271] |
| Consensus malicious | 2,458 | 0.752 | 0.761 | 0.823 | +0.072 [+0.047, +0.094] |

- **The decision rule says proceed** ([01 § 8](./01-estimand.md#The-estimand)). In the
  contested band the count reads 0.525, inside 0.5 to 0.8, and the refit beats it by 0.196,
  where (c)'s repeats in stage 07b span 0.002. The clean and leaning-malicious bands read
  the same way. No band's count passes 0.9, and with the labels shuffled (b) reads 0.499.
- **The refit added about what the rehearsal said.** Over the tuned trees it leads by
  +0.022 [+0.020, +0.023] in the clean band, +0.029 [+0.025, +0.034] in the contested band,
  +0.023 [+0.020, +0.027] in the leaning-malicious band and +0.008 in the consensus band.
- **Families the refit had not seen read no lower.** The contested band reads 0.732 on
  those 5,160 rows and 0.721 on all of them.
- **The reading held over the fold's months.** In the contested band the refit reads
  between 0.700 and 0.759 in every month from April to October 2026, and the fading lead
  of the rehearsal did not repeat. The leaning-malicious band falls from 0.778 in April to
  0.691 in September.
- **The probabilities sit on the diagonal.** The refit's Brier score is 0.067 where the
  base rate's is 0.188, and the reliability bands are 0.004 wide. The calibration stays
  provisional, since the labels are grade 1.
- **Scoring later files costs (b) 0.054 pooled:** 0.927 on the date split, 0.980 on the
  random one.

**The gold slice read with the fold, 2026-12-21.** The 200 adjudicated files of `forced-c`
are test rows of `pool-e`, and stage 07c read them from the scores of that one opening
([0026](../decisions/0026-a-gold-slice-inside-the-test-fold.md)). It is the slice's nineteenth look. Adjudicated `malicious` (77 files, 31
programs) against adjudicated `benign` (19 files, 9 programs), reweighted by `1/π`, with
95% intervals over files resampled within their group and over whole programs:

| AUC against gold | Reading | Over files | Over programs |
|---|---|---|---|
| Count at T | 0.701 | 0.568 to 0.814 | 0.442 to 0.843 |
| Incumbent | 0.563 | 0.413 to 0.702 | 0.261 to 0.748 |
| (b) | 0.765 | 0.630 to 0.876 | 0.487 to 0.884 |
| (b_refit) | 0.778 | 0.651 to 0.886 | 0.529 to 0.897 |
| (c) | 0.862 | 0.760 to 0.939 | 0.679 to 0.934 |
| (c_refit) | 0.844 | 0.736 to 0.927 | 0.625 to 0.951 |

| (c_refit) less | Gap | Over files | Over programs |
|---|---|---|---|
| the count | +0.143 | −0.004 to +0.294 | −0.075 to +0.422 |
| the incumbent | +0.281 | +0.118 to +0.448 | +0.074 to +0.590 |

- **A model leads the count on adjudicated files for the first time, and the lead is not
  settled.** Both of its intervals reach zero: 19 `benign` files in 9 programs cannot carry
  a gap of 0.14. The lead over the incumbent stands under both.
- **The count and the incumbent read as on every earlier look,** 0.701 and 0.563. The
  files, their T scans and their weights are the same, so the two are the fixed points
  beside the reading of 2026-12-17 above.
- **It is not that reading.** There each gold file's program was kept out of the model
  that scored it, and the refits had seen the slice's own month. Here the model is the one
  the fold was opened for. Its last row is six months older than the slice's first file,
  and 114 of the 200 files have a family in the train fold, 144 among the refit rows.
- **The slice is not unseen by the method.** The sandbox raise
  ([0023](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)) was chosen on the
  evidence of these files, and the feature comparison of 2026-12-18 was read on them. The
  reading is flattered by an amount this slice cannot give, and a second slice settles it.
- **Tuned and refitted trees cannot be told apart here:** 0.862 and 0.844 on 96 files.
- **The side readings agree on the order and not on the size.** With `unwanted` counted as
  `malicious`, which is the training target
  ([0020](../decisions/0020-unwanted-counts-as-malicious.md)), the refit reads 0.846 where
  the count reads 0.742. With `unwanted` counted as `benign` it reads 0.628 against 0.521,
  and on `malicious` against `unwanted` alone 0.518 against 0.430: no scorer tells those
  two apart.

**Every test row's score kept at a second opening, 2026-12-22.** The first opening kept the
scores of the gold slice's 200 files and dropped the rest, so nothing but the areas it
printed could be read from it. The test fold of `pool-e` was opened once more, with
`--keep-scores`, to write every row's score beside the fold's labels
([0027](../decisions/0027-every-test-row-leaves-the-opening-with-its-score.md)). The models
and the calibrators were the files of the first opening, none modified since before it, and
stage 09 found every number of the two reports the same. The readings below are taken from
the kept scores, as 0027 listed them before the opening. They are readings of `(c_refit)`,
and its probability is the provisional calibrator's.

| AUC on the test fold | (c_refit) | Over families | Less the incumbent | Less the count |
|---|---|---|---|---|
| Clean | 0.822 | 0.817 to 0.826 | +0.288 [+0.279, +0.296] | +0.284 [+0.274, +0.292] |
| Contested | 0.721 | 0.702 to 0.751 | +0.131 [+0.107, +0.168] | +0.196 [+0.163, +0.222] |
| Leaning malicious | 0.734 | 0.714 to 0.772 | +0.131 [+0.104, +0.171] | +0.202 [+0.172, +0.236] |
| Consensus malicious | 0.918 | 0.874 to 0.952 | +0.061 [+0.036, +0.080] | +0.064 [+0.040, +0.087] |

| Over the whole fold | Flagged | Precision | Recall | Specificity | Accuracy |
|---|---|---|---|---|---|
| Incumbent at 0.7 | 31.1% | 0.680 | 0.844 | 0.867 | 0.862 |
| (c_refit) at 0.7 | 17.3% | 0.950 | 0.656 | 0.988 | 0.905 |
| (c_refit) at the incumbent's volume | 31.1% | 0.704 | 0.874 | 0.877 | 0.876 |
| Incumbent at 0.2 | 100.0% | 0.251 | 1.000 | 0.000 | 0.251 |
| (c_refit) at 0.2 | 30.7% | 0.711 | 0.870 | 0.882 | 0.879 |

| Zone, by the portal's lines | Incumbent: files | Positive | (c_refit): files | Positive |
|---|---|---|---|---|
| Green, under 0.2 | 0 | none | 222,058 | 4.7% |
| Amber, 0.2 to under 0.7 | 220,666 | 5.7% | 42,802 | 40.2% |
| Red, 0.7 and over | 99,653 | 68.0% | 55,459 | 95.0% |

- **The intervals are over families resampled whole, and the leads stand.** Files of one
  family share a fate, so these are wider than the intervals over rows above. The lead over
  the incumbent and over the count is clear of zero in every band.
- **At the incumbent's red line the model flags about half as many files and is right far
  more often.** It marks 17.3% of the fold at a precision of 0.950, where the incumbent
  marks 31.1% at 0.680. It finds fewer of the positives: 0.656 against 0.844.
- **At the same volume it is a little better on both counts.** Marking the 31.1% of files it
  scores highest, it reads a precision of 0.704 and a recall of 0.874: +0.024 [+0.017,
  +0.034] and +0.030 [+0.024, +0.039] over the incumbent. This reading does not rest on the
  calibration.
- **The incumbent has no green.** No file of the fold scores under 0.2 with it. The 207,516
  files no engine flags all receive one value, 0.335, though 5.2% of them are positive.
  `(c_refit)` orders those files at 0.821. The reading on those files is a side reading of
  the kept scores, dated 2026-12-22: it is not on the list of 0027.
- **Accuracy says little here.** Answering benign for every file scores 0.749.

**The same readings on the gold slice, its twentieth look.** With `unwanted` counted as
malicious, the training target, reweighted by `1/π`, with intervals over files and over
programs:

| AUC against gold | Reading, over files, over programs |
|---|---|
| Count at T | 0.742 [0.634, 0.834] [0.502, 0.849] |
| Incumbent | 0.645 [0.531, 0.753] [0.356, 0.801] |
| (c_refit) | 0.846 [0.756, 0.917] [0.668, 0.934] |
| (c_refit) less the incumbent | +0.201 [+0.071, +0.334] [+0.047, +0.462] |
| (c_refit) less the count | +0.104 [−0.020, +0.232] [−0.041, +0.318] |

- **The lead over the incumbent stands and the lead over the count is not settled,** as on
  the reading above with `unwanted` left out.
- **The provisional probability reads far too low against adjudicated files.** Over the 200
  files it averages 0.20, where 0.83 of the decided files are malicious or unwanted. 83 of
  the 200 fall under 0.2, 52 of them malicious or unwanted, 115 between 0.2 and 0.7 and 2
  above. All 19 benign files are under 0.2.
- **The incumbent errs the other way.** 180 of the 200 score 0.7 or over, 16 of the 19
  benign files among them.
- **The order is right and the scale is not.** The calibrator was fitted on the movement
  label, which calls benign most of the contested files that adjudication calls malicious or
  unwanted. A cut-off on the model's scale means little in this band until a calibrator is
  fitted on adjudicated files from every band ([99](./99-open-questions.md#Open-questions)).

**The model that ships, 2026-12-22.** Stage 10 fitted (c) once more at the tuned parameters
on every fold of `pool-e`: 1,281,276 files, the 320,319 of the test fold among them
([0028](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md)). It is saved as
`(c_final)` under `final/`. No row is left that it has not seen, so it has no number of its
own: what is quoted for it is the reading of `(c_refit)` above. The stage ran after the
second opening, and stops on a run whose test scores were not kept. Its out-of-fold reading,
five folds with families kept whole, per band at T, with intervals over rows:

| AUC | Count, test rows | (c_refit) at the opening | (c_final) out of fold, test rows | Less (c_refit) | Validate rows | Train rows |
|---|---|---|---|---|---|---|
| Clean | 0.538 | 0.822 | 0.888 | +0.066 [+0.063, +0.068] | 0.911 | 0.917 |
| Contested | 0.525 | 0.721 | 0.797 | +0.076 [+0.071, +0.082] | 0.779 | 0.832 |
| Leaning malicious | 0.531 | 0.734 | 0.793 | +0.059 [+0.054, +0.065] | 0.792 | 0.820 |
| Consensus malicious | 0.853 | 0.918 | 0.930 | +0.013 [+0.011, +0.014] | 0.951 | 0.978 |

- **The fit is not broken, and that is all this says.** Out of fold the recipe reads the
  test rows above the refit in every band. An out-of-fold reading flatters, because each
  fold is fitted on rows of the same months as the rows it scores, later ones among them.
  On the rehearsal it stood 0.07 to 0.11 above the refit's held-out reading in the three
  bands under consensus, and how much of such a gap is real cannot be told from it.
- **Its calibrator is a stand-in:** Platt scaling on the out-of-fold scores of the 320,319
  test rows, the latest the pool holds, a = +1.067, b = +0.037, marked provisional.
- **The first held-out reading of this model will come from files scored after it was
  fitted,** once their labels are in.

**What the model could say of an ELF file, on a stand-in, 2026-12-22.** The pool holds PE
files alone. An ELF file has no PE header and no Authenticode signature, so 157 of the
model's 222 columns would arrive empty. No labelled ELF set exists, so PE files with those
columns hidden stand in: the 192,191 validate rows of `pool-e`, read by the tuned (c). It is
a scratch run outside the pipeline, and the test fold was not read.

| AUC on validate | Clean | Contested | Leaning malicious | Consensus malicious |
|---|---|---|---|---|
| Count at T | 0.516 | 0.547 | 0.562 | 0.899 |
| Incumbent | 0.515 | 0.606 | 0.608 | 0.898 |
| The recipe on the engine columns alone | 0.597 | 0.586 | 0.685 | 0.940 |
| (c), the PE-only columns missing | 0.570 | 0.550 | 0.688 | 0.935 |
| (c), the PE-only columns zero | 0.547 | 0.551 | 0.639 | 0.934 |
| (c), every column | 0.868 | 0.706 | 0.764 | 0.942 |

- **Blanks are worse than a model made for the case.** With the columns missing, (c) trails
  the fit on the engine columns alone by 0.027 [0.018, 0.036] in the clean band and 0.036
  [0.026, 0.047] in the contested band. In the consensus band it trails by 0.005, and in the
  leaning-malicious band the two are level. The trees read a missing value as zero in the 54
  of those columns that were never missing in training, so the file is read as a PE with no
  sections and no size.
- **The lead in the hard bands comes from the PE-only columns.** Every column against the
  engine columns alone: +0.271 in the clean band, +0.120 in the contested band, +0.079 in
  the leaning-malicious band.
- **The engines-only fit does not beat the incumbent where it matters.** It leads the count
  in every band, and trails the incumbent in the contested band by 0.020 [0.007, 0.033].
- **So the model does not score ELF files.** A score for them needs labelled ELF files and
  static columns of their own. The stand-in cannot say which engines answer on an ELF file,
  or how well.

**The gold reading that decides, from 2026-12-22.** Wherever the gold slice is read,
`unwanted` now counts as malicious, as it has in the training target since
[0020](../decisions/0020-unwanted-counts-as-malicious.md)
([0030](../decisions/0030-the-gold-reading-counts-unwanted-as-malicious.md)). Nothing was
read to make the change. Stage 07c has written this reading at every look, and these are the
figures of the nineteenth, the look of 2026-12-21 above: adjudicated `malicious` and
`unwanted` (146 files, 48 programs) against adjudicated `benign` (19 files, 9 programs),
with the weights and the intervals of that look.

| AUC against gold | Reading | Over files | Over programs |
|---|---|---|---|
| Count at T | 0.742 | 0.626 to 0.837 | 0.512 to 0.854 |
| Incumbent | 0.645 | 0.521 to 0.753 | 0.357 to 0.798 |
| (b) | 0.813 | 0.708 to 0.898 | 0.553 to 0.907 |
| (b_refit) | 0.825 | 0.726 to 0.905 | 0.593 to 0.914 |
| (c) | 0.830 | 0.730 to 0.910 | 0.644 to 0.905 |
| (c_refit) | 0.846 | 0.752 to 0.917 | 0.643 to 0.933 |

| (c_refit) less | Gap | Over files | Over programs |
|---|---|---|---|
| the count | +0.104 | −0.017 to +0.231 | −0.062 to +0.305 |
| the incumbent | +0.201 | +0.072 to +0.336 | +0.044 to +0.461 |

- **The model reads the same and its leads are smaller.** `(c_refit)` reads 0.846 where it
  read 0.844 with `unwanted` left out. The count rises from 0.701 to 0.742 and the incumbent
  from 0.563 to 0.645, so the lead over the count falls from +0.143 to +0.104 and the lead
  over the incumbent from +0.281 to +0.201.
- **What the leads support has not changed.** The lead over the incumbent is clear of zero
  under both kinds of interval. The lead over the count is not: both of its intervals reach
  zero, as they did with `unwanted` left out.
- **The choice was made with both readings in view.** Which of the two is quoted was decided
  after both had been printed at two looks, and the one adopted shows the smaller leads.
- **The tables above keep their figures.** The table of 2026-12-21 is the reading with
  `unwanted` left out, a side reading from this date under the key `unwanted_left_out`. The
  table of the twentieth look is this reading on three scorers, with intervals from a
  resampling of its own, which differ from these in the third decimal.

**The model as a bundle, 2026-12-22.** Stage 11 wrote `(c_final)` as the bundle
`pool-e.c_final.20261222` ([0029](../decisions/0029-the-model-leaves-as-a-bundle.md),
[14](./14-bundle.md#The-bundle-a-model-as-files-a-scorer-reads)): 1,500 trees over 222
columns, 50 of them for 25 engines, 15 summary, 20 signature and 137 static, with the
stand-in calibrator, 5.8 MB in six files beside the manifest. It is under `data/bundles/`
and in no commit. The stage fitted nothing and read no label.

| Check of the export | Result |
|---|---|
| Rows rebuilt one file at a time, against their rows of the matrix | 2,000 rows of 222 columns, some of every signature and metadata state: 0 values differ |
| Files of that sample without a signature record | 0 |
| The value that stands for no rich header, fitted from the day files | the empty string; the column it gives equals the stored one on all 1,306,266 rows |
| The stored text model against the fitted one, on the 217 golden rows | largest difference 0 |
| Golden cases replayed through the written files | 17 of made-up evidence and 200 input rows, all inside the tolerance |

- **A scorer that equals `bundle.input_row` equals the training matrix,** on evidence shaped
  as the pool's. That is what the comparison shows, and all it shows.
- **It does not show that production's evidence gives the same row.** Seven signature
  columns and one static column rest on two facts the stored parser result does not hold,
  and three more differences are listed in
  [14](./14-bundle.md#What-a-scorer-has-to-settle). None is measured.
- **The 200 golden input rows are rows of training files.** They carry the columns' values
  and the scores, and no hash, label or content of a file.

**The part of the second slice inside the fold, 2026-12-23.** The slice of run `pool-a` was
drawn across the pool's dates, and 52 of its 200 files are test rows of `pool-e`. They were
signed off as a part under the four rules of
[0032](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md): 35 `malicious`, 10
`benign`, 4 `unwanted` and 3 `undecidable`, with 6 labels resting on content, 3 on a twin
and 1 on a third reader. Stage 07c read the part once, from the scores the second opening
kept, with no opening of the fold. The reading that decides sets `malicious` and `unwanted`
(39 files, 32 programs) against `benign` (10 files, 10 programs). A program is the
adjudicator's group here, the only key these files have.

| AUC against gold | Reading | Over files | Over programs |
|---|---|---|---|
| Count at T | 0.543 | 0.300 to 0.781 | 0.299 to 0.782 |
| Incumbent | 0.535 | 0.279 to 0.793 | 0.276 to 0.787 |
| (b) | 0.833 | 0.679 to 0.959 | 0.647 to 0.957 |
| (b_refit) | 0.835 | 0.666 to 0.968 | 0.645 to 0.965 |
| (c) | 0.792 | 0.632 to 0.926 | 0.610 to 0.930 |
| (c_refit) | 0.785 | 0.631 to 0.918 | 0.620 to 0.912 |

| (c_refit) less | Gap | Over files | Over programs |
|---|---|---|---|
| the count | +0.242 | +0.029 to +0.470 | +0.014 to +0.476 |
| the incumbent | +0.250 | +0.015 to +0.486 | +0.009 to +0.491 |

- **Both leads are clear of zero, on ten benign files.** The count and the incumbent read
  near a coin's toss on this part, and every model reads above them. The intervals are
  wide: 49 files decide the reading.
- **A part speaks for its own files.** It is not a reading of the slice, nor of the band it
  was drawn from, and it is not pooled with the first slice
  ([0034](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md)).

**The first slice under the content rule, 2026-12-23.** The rule that a file holding
malicious code is `malicious` whether or not the code can run went onto the slice of
`forced-c` as a dated revision
([0035](../decisions/0035-the-content-rule-goes-onto-the-first-slice.md)). Of its 35
`undecidable` files, 29 hold code their reports read as malicious and are now `malicious`.
The slice holds 106 `malicious`, 69 `unwanted`, 19 `benign` and 6 `undecidable` files. These
are the figures of its twenty-second look, of 2026-12-24: adjudicated `malicious` and
`unwanted` (175 files, 51 programs) against adjudicated `benign` (19 files, 9 programs), on
the scores of the second opening, with programs joined by the three keys of the nineteenth
look.

| AUC against gold | Reading | Over files | Over programs |
|---|---|---|---|
| Count at T | 0.756 | 0.647 to 0.847 | 0.531 to 0.858 |
| Incumbent | 0.685 | 0.568 to 0.786 | 0.401 to 0.827 |
| (b) | 0.835 | 0.741 to 0.912 | 0.565 to 0.923 |
| (b_refit) | 0.847 | 0.760 to 0.919 | 0.619 to 0.931 |
| (c) | 0.839 | 0.741 to 0.913 | 0.642 to 0.909 |
| (c_refit) | 0.841 | 0.754 to 0.910 | 0.643 to 0.923 |

| (c_refit) less | Gap | Over files | Over programs |
|---|---|---|---|
| the count | +0.085 | −0.029 to +0.210 | −0.076 to +0.276 |
| the incumbent | +0.156 | +0.034 to +0.289 | +0.008 to +0.412 |

- **The revision moved the reading little, and against the models.** `(c_refit)` reads 0.841
  where it read 0.846. The count rises from 0.742 to 0.756 and the incumbent from 0.645 to
  0.685, so the lead over the count falls from +0.104 to +0.085 and the lead over the
  incumbent from +0.201 to +0.156.
- **What the leads support has not changed.** The lead over the incumbent is clear of zero
  under both kinds of interval, by 0.008 over programs. The lead over the count is not:
  both of its intervals reach zero.
- **The side readings moved the same way.** With `unwanted` left out, 106 files against 19,
  `(c_refit)` reads 0.837 where the count reads 0.733 and the incumbent 0.643. With
  `unwanted` counted as `benign` it reads 0.630 against 0.549, and on `malicious` against
  `unwanted` alone 0.525 against 0.455.
- **The twenty-first look is not quoted.** It read the revised labels on 2026-12-23 without
  the source of the header build ids, and joined 67 programs by two keys. Its readings and
  its intervals over files are the ones above, and its intervals over programs are set
  aside.
- **The tables above keep their figures.** They are readings of the labels as they were
  signed off on 2026-12-01.
