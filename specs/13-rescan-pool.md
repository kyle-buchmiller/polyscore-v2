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
  row, so a later stage can cap it or model it. `--max-gap-days` caps it in the frame.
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
