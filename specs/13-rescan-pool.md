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
files, 76.9% of them positive, validate 192,191 at 29.9%, and the test fold 320,319, on
which no model has been read. The trees are the ones stage 07's search chose, 31 leaves by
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
this is read as a sign and not as a size. Stage 09's dry check passes on `pool-e`, and its
test fold has not been read.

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
