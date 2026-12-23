# 04. Pipeline

**Scope**

The stages, what each reads and writes, and the contract between them.

**Invariants**

- Each stage does one job, reads the previous stage's output, and writes its own.
- A stage can be re-run without redoing the ones before it.
- Only stage 09 reads the test split as a test. Stage 10 takes its rows as training rows, and
  only after stage 09 has kept the fold's reading.
- Stage 08 **fits**; stage 09 **measures**. Nothing fits and measures.

**Rendered as a diagram**

[**Build and Serve**](https://claude.ai/artifact/EHDK37N6ZgJ8EjpHaa5wKZ) draws these stages top to bottom — each row showing the
process, the library that performs it, and the file it writes — alongside a *slot table*
naming what technology currently fills each replaceable component. Use it to place a new
tool against the incumbent.

That page is a **rendering of this spec, not a second source of truth.** If they disagree,
this file wins and the diagram is stale. Link is internal and privately shared.

## Shape

Stages are **numbered scripts under `pipeline/`, not a package**, because they are run
in order by a human watching the output. Shared logic lives in `src/polyscore_v2/` so
the stages stay thin — a stage that grows real logic should push it down and keep only
the orchestration.

Outputs go to `data/` (gitignored). Parquet throughout, never CSV: it keeps column
types and will not silently turn a hash into a number.

| Stage | Reads | Writes | Libraries |
|---|---|---|---|
| `00_api_slice.py` | public API (`/v3/search/metadata/query`) | `data/api_slice/<start>_<end>_<prefix>.parquet` + manifest, raw pages under `data/api_slice/.cache/`, `data/reports/api_slice_<key>.txt` | urllib, pandas, pyarrow |
| `00b_force_rescan.py` | API slices (`static`, `bytes`, `draw`), the public API (`static`, `bytes`, `submit`, `collect`) | `data/forced/<run_id>/{static.jsonl, static.parquet, bytes.jsonl, screen.parquet, draw.parquet, rescans.jsonl, renders.jsonl, collect.report.txt}`; then `data/base/forced_<run_id>.parquet` (+ `.assertions.parquet`, manifest) and `data/runs/<run_id>/cohort.parquet` (+ manifest), in 01a's and 01b's shapes | urllib, pandas, pyarrow |
| `00c_inject_known_good.py` | the public API (`draw`, `confirm`), VirusTotal (`confirm`) | `data/injected/<run_id>/{draw.parquet, renders.jsonl, confirm.jsonl, confirm.parquet, collect.report.txt}`; then `data/base/injected_<run_id>.parquet` (+ `.assertions.parquet`, manifest) and `data/runs/<run_id>/injected.parquet` (+ manifest), the injection arm in 01a's and 01b's shapes | urllib, pandas, pyarrow |
| `00d_pool.py` | the rescan pool's day files and `run.json`, the byte reader's records | `data/pool/<run_id>/{frame.parquet, collect.report.txt}`; then `data/base/pool_<run_id>.parquet` (+ `.assertions.parquet`, manifest) and `data/runs/<run_id>/cohort.parquet` (+ manifest), in 01a's and 01b's shapes | pandas, pyarrow |
| `01_extract.py` (01a) | Postgres | `data/base/<window>.parquet`, `.assertions.parquet`, `.control.parquet` (pending) + manifest | sqlalchemy, psycopg, pandas, pyarrow |
| `01b_draw.py` | base | `data/runs/<run_id>/cohort.parquet` + manifest | pandas, pyarrow |
| `02_compose.py` | base (+ one run's cohort) | `data/reports/composition_<window>[_<run_id>].txt` | pandas |
| `03a_sandbox_findings.py` | run cohort, the pool's day files | `data/runs/<run_id>/sandbox_findings.parquet` (+ manifest) | pandas, the `zstd` CLI |
| `03_label.py` | run cohort + the base's assertions (+ 03a's sandbox findings) | `data/runs/<run_id>/labels.parquet`, `labels.report.txt` | pandas |
| `03b_gold_draw.py` | run cohort + labels; with `--continues`, the earlier run's and its gold draw; with `--fold test`, the `sha256` column of **test** and no other, the columns of the labels and the cohort that the draw records, the manifests of the labels and of the split, and of each excluded slice its draw manifest and its `hashes.txt`, or the `sha256` column of its recorded draw when that slice was itself drawn across a fold (+ with `--verify`, the slice's recorded draw, its manifest and its `hashes.txt`) | `data/gold/<run_id>/draw.parquet` (+ manifest), `review.csv`, `hashes.txt`; with `--continues`, `new_hashes.txt`; with `--fold test`, the same three files under `data/gold/<slice>/`, and with `--verify` nothing | pandas |
| `03c_gold_import.py` | the adjudicator's verdict table + the gold draw's sheet (+ for a slice signed off in part, the list of its sheet lines); with `--slice`, the recorded draw of a slice drawn across a fold and its queue | `data/gold/<run_id>/verdicts.parquet` (+ manifest); with `--slice`, the same file under `data/gold/<slice>/` | pandas |
| `03d_static_block.py` | run cohort, the pool's day files, the local signature read's records, optionally the resources pull's day files | `data/runs/<run_id>/static_block.parquet` (manifest carries the column vocabulary) | pandas, numpy, the `zstd` CLI |
| `04_features.py` | run cohort + assertions (+ 03d's static block) | `data/runs/<run_id>/features.parquet` (manifest carries the column groups) | pandas, numpy |
| `05_split.py` | features + labels | `data/runs/<run_id>/splits/{train,validate,test}.parquet` (+ `*_random.parquet`), `splits.manifest.json` | pandas |
| `06_baselines.py` | splits (not test) | `data/runs/<run_id>/reports/baselines.txt` (+ `.json`) | scikit-learn |
| `07_train.py` | train + validate (+ random) | `data/runs/<run_id>/models/{a,b,c,b_random,b_verdicts}.joblib`, `models.manifest.json` | scikit-learn, lightgbm |
| `07b_noise_band.py` | features + labels (minus the test fold's rows) + 07's parameters | `data/runs/<run_id>/reports/noise_band.txt` (+ `.json`) | scikit-learn, lightgbm |
| `07c_gold.py` | the gold draw + its verdicts, features + labels, 07's parameters (+ a program table, 00b's `bytes.jsonl` or 00d's `frame.parquet`; for a slice inside the test fold, the scores 09 wrote for it); for a slice drawn across a fold, its draw, the imported part, three columns of the features, the `sha256` column of **test** and the scores 09 wrote for the slice, and neither the labels nor 07's parameters | `data/runs/<run_id>/reports/gold.txt` (+ `.json`), `gold_scores.parquet`; `gold_access.log` of the run the slice was drawn from; for a slice drawn across a fold, `reports/gold_<slice>_test.txt` (+ `.json`), `gold_<slice>_test_scores.parquet` and `data/gold/<slice>/gold_access.log` | scikit-learn, lightgbm |
| `07d_refit.py` | train + validate, 07's models and parameters | `data/runs/<run_id>/models/{b,c}_refit.joblib`, `refit_oof.parquet`, `refit.manifest.json`, `reports/refit.txt` | scikit-learn, lightgbm |
| `08_calibrate.py` | validate + models (+ 07d's out-of-fold scores) | `data/runs/<run_id>/models/calibrator_<key>.joblib`, `combiner.json`, `calibration.manifest.json` | scikit-learn |
| `09_evaluate.py` | models + calibrators + combiner + **test** (+ the `sha256` column of a gold draw); with `--from-kept`, the scores it kept and that column, and neither the models nor the fold | `data/runs/<run_id>/reports/evaluation.txt` (+ `.json`), `reliability.png`, `test_access.log`, `test_scores_<slice>.parquet` for a gold slice inside the fold, `test_scores.parquet` with `--keep-scores`, `evaluation.opening<k>.json` (+ `.txt`) at a later opening; with `--from-kept`, `test_scores_<slice>.parquet` and a line in `test_scores_access.log`, and nothing else | scikit-learn, matplotlib |
| `10_final_fit.py` | train + validate + **test** as training rows, 07's model (c) and its parameters, the scores 09 kept | `data/runs/<run_id>/final/{c_final.joblib, calibrator_c_final.joblib, final_oof.parquet, final.manifest.json}`, `reports/final.txt` | lightgbm, scikit-learn |
| `11_bundle.py` | the final model and its calibrator (or a model under `models/`), the static block's manifest, features, the pool's day files and the signature read's records | `data/bundles/<bundle_version>/{manifest.json, model.txt, columns.json, vocabulary.json, calibrators.json, golden/}`, `data/runs/<run_id>/reports/bundle_<bundle_version>.txt` | lightgbm, pandas, the `zstd` CLI |

Every stage from 03 on reads through `runs.load_run`, which verifies the run's cohort
against its base by content hash, and writes once (`--overwrite` is the deliberate
exception). Where a stage needs an input that does not exist yet, it uses the stand-in
named in [`decisions/0011`](../decisions/0011-provisional-pilot-rules.md) and says so in
its output.

`load_run` does not read the base's assertions. Stages 03 and 04 take them from
`runs.assertion_pieces` a piece at a time, so the memory a stage needs does not grow with
the cohort. Stage 02's composition report still reads the file whole and is left out of a
run on a pool-sized base. A piece is a set of the file's row groups of about
`POLYSCORE_PIECE_ROWS` rows, a million unless set. Row groups that hold rows of one file
always fall in the same piece, however the file was written, so no file's verdicts are
split between two pieces. Each piece carries the dtypes one read of the whole file gives:
pandas types a column by whether any row is null, and a piece without nulls would
otherwise differ. A file whose row groups carry no null counts is read as one piece.

No output depends on the piece size. A file's label reads that file's rows alone. The
feature matrix takes its engine columns from a first pass over every piece, the engines
that answered at T for any file of the cohort, and builds on a second pass; a file with no
assertion at all is built beside the first piece and gets the row of zeros one read gives
it. `tests/test_runs.py` and the piece tests in `tests/test_features.py` and
`tests/test_label_rule.py` hold both stages to the output of a single read.

## Stage contracts

**00 · API slice — the pilot's source while the replica is out of reach**
([`0013`](../decisions/0013-pilot-data-from-the-public-api.md)). A sha256-prefix sample of the
public metadata index over a first-scan window, with `π = 16^-k` recorded, plus the survey
that sizes the prefix for a 10k cohort. It stands in for 01a's base until the exporter
(DN-8712) ships; the deviations it forces — the index's first scan as T, the latest scan as
the label, engines by display name, no provenance and so no calibration — are the contract
of [`12-api-slice-pilot.md`](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach).

**00b · forced rescans** ([`0014`](../decisions/0014-forced-rescans-for-the-training-arm.md)).
Five resumable phases over API slices of a month already `horizon_days` old. `static` is a
survey the draw does not read: each frame file's layout fields from the index, one cached
JSONL line per file, written as `static.parquet`. `bytes` reads the bytes of every file the
draw needs, from a directory of samples outside the repo (`--samples`) or else through the
API's download route, and caches what `image_bytes.read` finds in them, one JSONL line per
file: memory images are not training material
([`0017`](../decisions/0017-memory-images-are-not-training-material.md)) and only a file's
bytes say whether it is one
([`0018`](../decisions/0018-memory-images-are-told-from-the-bytes.md)). `draw` bands every
scanned-first file at T, leaves out files over the rescan route's size cap
(`--max-size-bytes`, decided by the index's `artifact.size`), and reads each band's fixed
order from the top, passing over the memory images (and the files on `--reviewed`, a list
of files a person found to be memory images) until the band's target is met; it exits when
it needs a file `bytes` has not read, and writes `screen.parquet`, the verdict of every
examined file, beside the cohort (`pi_draw` beside the slices' `pi_base`; the product is
`pi`). `--top-up-slice` adds a slice that is read only after the others, for the bands they
could not fill. `submit` POSTs one rescan per
file through `/v3/consumer/submission/<community>/rescan/sha256/<hash>` in a seeded random
order, one JSONL line per file, so a run cut short is a random subsample and a killed run
resumes; `collect` reads the forced and the T instances back as full renders
(`GET /v3/instance?id=`, cached as JSONL), accepts a forced scan once its window has closed,
and writes a base + assertions in 01a's shape and the run cohort in 01b's, so 02 → 09 run
unchanged. The files it drops are counted by status (`not_submitted`, `missing_render`,
`failed`, `pending`, `no_assertions`) and never back-filled by `collect`; because the draw is
the head of a fixed per-band permutation, re-running `draw` after a frame rule tightens
keeps every file still in frame and appends the next in order, and `submit` and `collect`
resume over the same logs. `draw --continues <run>` makes that top-up a new run: it exits
unless every file the earlier run drew and that is still in frame is drawn again in its
band, and it seeds the new run's `rescans.jsonl` and `renders.jsonl` with the earlier run's
records of those files, so the earlier run's outputs stand and only the new files are
rescanned. Contract and deviations: [`12`](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach) § Forced rescans and
§ Memory images are out of frame.

**00c · the injection arm** ([`0015`](../decisions/0015-injection-arm-from-the-index-authenticode-and-virustotal.md)).
Three resumable phases that fill §9's 5% known-good arm from files the platform already
holds: `draw` queries the index for scanned-first PE files under the prefixes whose first
scan has verdicts and whose lief tags say `verified` with signer organization Microsoft
Corporation, and keeps `--candidates` of them, the files an engine flagged at T first and
the rest in a seeded permutation; `confirm` fetches each candidate's first-scan render
(the features, and the embedded certificate chain) and VirusTotal's file object, one JSONL
line per file, paced for the key's hourly quota and capped per run by `--limit` (the daily
one); `collect` admits a file on both attestations — VirusTotal's `Signed` with a
`Microsoft Root` trust anchor, and ours: `verified`, not `chain-broken`, a Microsoft signer
and a pinned Microsoft CA in the chain, pinned once seen in `--pin-min-files` confirmed
chains — and writes the arm's base + assertions (feature role only; there is no label scan)
and cohort (`stratum` and `provenance` `injected_known_good`, `pi` NaN). Every other
candidate is counted by status (`chain_unpinned`, `ours_failed`, `vt_not_signed`,
`vt_other_root`, `vt_unknown`, `render_missing`, `not_confirmed`) with its evidence in
`confirm.parquet`. The arm is **not merged into the run cohort** by this stage: 02 → 09
weight rows by `1/pi`, and admitting the arm is the change recorded in
[`99`](./99-open-questions.md#Open-questions). Contract: [`12`](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach) § The injection arm.

**00d · the rescan pool** ([`0010`](../decisions/0010-natural-rescans-for-training-forced-for-validation.md)).
One pass with no network over an export of the metadata index that holds, for every file, its
first scan and its latest one, 30 days apart or more: the first scan is T, the latest is the
label scan, and nothing is submitted. The stage judges every file the byte reader examined
with `image_bytes.verdicts`, all records at once and one shard of builds at a time, and
leaves out the memory images, the files whose bytes could not be had and the files that
were not examined, each counted per band. It writes the files in frame as a base +
assertions in 01a's shape and the run cohort in 01b's, so 02 → 09 run unchanged. The
cohort takes every file in frame above the floor with `pi = 1`; `--cohort-size` draws at the
§9 shares instead, and `--max-gap-days` caps the label gap, which is otherwise recorded per
file and left alone. It exits when a band it draws from holds files that were not examined,
unless `--allow-unexamined` is given, and when two engine display names fall on one column
key. Contract and deviations: [`13`](./13-rescan-pool.md#The-rescan-pool-runs-from-files-that-already-have-a-later-scan).

**01 · extract — two tiers** ([`0010`](../decisions/0010-natural-rescans-for-training-forced-for-validation.md)).

*01a · base pull.* Every eligible PE artifact in the date window — estimand **§10**'s
population, feeds included — **that already has a natural later scan** inside
`[horizon_days, horizon_max_days]`, with both scans' assertions. **No sampling**:
`π_base = 1`. This is the reproducibility unit; it runs rarely. `engine_metadata` is
**projected** to `malware_family` plus a fixed short list, never pulled whole — at 1M
artifacts the full JSONB is tens of gigabytes.

**It is chunked, because the one-statement form does not scale** (measured on stage
2026-10-05: a 30-minute statement timeout, then a 78-minute port-forward, on 1.2M
artifacts). Three kinds of small statement, each resumable from `data/base/.cache/`:
the **frame** (`02a_frame_chunk.sql`, one statement per week of `created`, which is
indexed where `completed` is not; an anti-join finds the first-ever reveal), the
**labels** (`02b_label_chunk.sql`, one statement per 5,000 frame rows carried in as
`unnest()` arrays: the nearest later scan in bound and the verdict counts at T), and the
**assertions** (`03_assertions_pull.sql`, as before). The PE gate is applied to the frame
before the label chunks. The manifest's `query_sha256` covers the three files and the
variables, and `01b_draw` refuses a base that was pulled by different ones.

*The survey is a mode of the same script.* `--sample-pct 10 --survey` walks the frame and
label chunks over a deterministic 10% of artifacts (`hashtext(sha256)`), prints the band
histogram, gaps, coverage and the §1 share, writes the sampled frame, and stops before any
assertion is pulled. `01_survey.sql` is retired in its favour: shares and percentiles are
as good from a sample, and one extraction code path cannot disagree with itself.

*01a also sets aside the control sample.* A seeded `POLYSCORE_CONTROL_SIZE` (default 10k)
of frame artifacts that have **no** natural later scan in bound, with the T scan's
assertions only and no label, written beside the base as `<window>.control.parquet` with
its own manifest (`control_pi` = the fraction of unlabellable rows it took). It exists for
stage 06's rescan probe and the optional propensity weight (estimand §4) and never enters
a run draw.

*01b · run draw.* From the base Parquet, **locally**, draw `cohort_size` artifacts
stratified per §9 with `random_seed`, recording `π_draw` per row. Never touches the
database. Writes under `data/runs/<run_id>/`. This is what makes scaling a variable
change, retraining quick, and concurrent runs free — and it is the only form under which
"same base, same seed, same cohort" is a true sentence. Before drawing it **verifies the
base against the query on disk**: the manifest's `query_sha256` is the hash of
the three extraction SQL files plus the base's recorded variables, so a base pulled by
older ones is refused with the reason unless `POLYSCORE_ALLOW_STALE_BASE=1`. The stage
rehearsal base predated decision 0010 and drew without complaint, which is why.

*01c · validation tranche.* Separately and once: draw `validation_size` artifacts **blind
to rescan history**, enqueue daily forced tranches, harvest after the horizon. The gap is
≈30 by construction and the selection is ours. This set is never trained on.

Everything below about the query applies to 01a. **Not §1**: §1 is the reference frame the calibrator is
fitted on in stage 08, and drawing training data from it forfeits the contested band.
Every row carries its `provenance`, which is what lets stage 08 select the §1 subset back
out. **Draw stratified per estimand
§9, and write `stratum`, `pi` (the inclusion probability) and `provenance` as columns on
every row.** `pi` is the one value that cannot be reconstructed after the fact — a draw
missing it is not correctable by any later step, so the stage refuses to write a snapshot
without it.

**Non-candidates are dropped here, not labelled.** EICAR, test files, and artifacts the
PE parser rejected were never in the running, so they are filtered at extraction with
**the count reported** — `excluded` is a cohort filter, not a label ([`03-labels.md`](./03-labels.md#Labels)).
An unreported filter is silent shrinkage, which is the same failure as an unreported
`undecidable` rate arriving two stages later. Write one parquet plus a
manifest recording the query, the window, the row count and a content hash. *The
snapshot, not the query, is the unit of reproducibility* — re-running a query against a
live database tomorrow returns different rows and silently invalidates everything
downstream.

**02 · compose.** Every count in the composition table, to stdout and to a file, plus
**realized stratum shares against their §9 targets** and the count below the coverage
floor. A band that under-fills is reported as a shortfall; it is never back-filled from a
neighbouring band, which would silently change the draw. No modelling. **Read it before continuing:** if distinct family clusters come back at 200,
the real sample size is 200 and treating 10,000 as meaningful is a mistake that will
propagate into every confidence interval.

**03a · sandbox findings.** Read, for each cohort file the pool holds a scored detonation
report for, what the sandbox found ([`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)): the
score, whether a family was named, the report's day and the analyzer's version. One row
per file, and a file reported twice stops the stage. The manifest counts the reports by
score, by year and by version. The table feeds stage 03 and nothing else: stage 04 does
not read it, because the sandbox is an answer in such a run and never an input. The reader
is `src/polyscore_v2/sandbox.py`.

**03 · label.** Apply the [`03-labels.md`](./03-labels.md#Labels) rules at the label scan:
`labels.label_by_movement`, the movement rule of estimand §3
([`0016`](../decisions/0016-convergence-label-and-within-band-gate.md)), which
`labels.label_rows` applies file by file to the assertions a piece at a time
([Shape](./04-pipeline.md#Shape)). Write one of the
**four** pilot labels per file with its grade, reason, source and horizon;
`assert_pilot_labels` refuses anything outside them, so a pre-collapse label cannot reach
a split and silently join a class. The reason vocabulary is the rule's: `consensus` and
`grew` for a positive (`pup_family` and `dual_use` when the family routing sends it to
`unwanted`), `stayed_clean`, `fell` and `stayed_contested` for a negative, `below_floor`
and `thin_clean` for `undecidable`, `no_label_scan_assertions` when the base holds no
label scan. A `provisional` flag marks the `stayed_contested` negatives, and **`band_t`**
— the band the file's malicious share at T falls in: `clean`, `contested`,
`leaning_malicious`, `consensus_malicious` — is written beside the label, because §6's
metric and §8's gate are read per band. Keep `undecidable` rows in the file
but flagged, so they are excluded from training and still counted in the report, which
also tabulates the labels by band. With `--sandbox-findings`, stage 03a's table,
`labels.raise_by_sandbox` then applies [`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md):
a file whose report scores `LABEL_SANDBOX_SCORE` or more becomes `malicious` at grade 2
with reason and source `sandbox`, unless it is already in the positive class or has no
band at T. The row keeps `movement_label`, `movement_reason` and `sandbox_score`, and the
report says how many files were raised, from which label and in which band.

**Report the change decomposition**, via `labels.decompose_change`: flips, retractions,
joined, left, and the turnover rate. The churn rate (§4) and the retraction signal are
both computed over **engines present at both moments only** — an engine that merely showed
up late is not a revised opinion, and counting it as one would overstate both. Report
turnover beside them, never folded in.

**Emit each rate-only label three ways** — raw over the drawn cohort, reweighted by
`1/π_i`, and split per §9 stratum. They answer different questions and the first two
genuinely differ: the contested band is over-weighted by design and `undecidable`
concentrates there, so the raw rate **overstates** the population rate. Quote the
reweighted one as a ceiling; quote the raw one when correcting the cohort's effective
size. The per-stratum split is the cheap check that labelling tracks difficulty at all —
`undecidable` spread evenly across bands means the rule is wrong.

**03b · gold draw.** The 200-file gold slice of
[`0004`](../decisions/0004-labels-time-separated-for-the-pilot.md) and
[`03-labels.md`](./03-labels.md#Labels): drawn **at random** from the contested band at T, never
by a model's score, in two equal groups — files whose detections accrued (`malicious`,
reason `grew` or `consensus`) and files that stayed contested (the provisional negatives)
— so both outcomes of the cheap label get checked. Every row's inclusion probability is
recorded at draw time, the gold draw's own and its product with the cohort's `π`, because
R3's rule is that an unrecorded one cannot be added later. Two outputs, kept apart on
purpose: `draw.parquet` holds the group, the cheap label and the movement, for the import
step; `review.csv` is the adjudicator's sheet — hash, portal link, empty verdict columns,
shuffled, no group — so the judgement is blind to what the pipeline thinks. The verdicts
come back as grade-3 rows beside the grade-1 ones, through stage 03c.

**A gold slice is topped up, not redrawn.** When files of a slice leave the frame,
`03b --continues <run>` under the next run keeps the files of that run's slice that are
still eligible, each in the group its label gives it now, and fills every group back up at
random from the rest of its pool: a top-up on counts, never on performance
([`01-estimand.md` § Augmentation](./01-estimand.md#Augmentation)). A file reaches such a
slice two ways and `pi_gold` counts both: `p_kept + (1 − p_kept) × p_new`. `p_kept` is
`k / M`: of the `M` files of today's pool that were in the file's earlier pool, `k` were in
the earlier slice, and given `k` they are a random `k` of the `M`. `p_new` is the group's
new files over the files of today's pool that were not kept. A file new to the pool has
`p_kept` 0, so the rows of one group no longer share one `pi_gold`. `carried_from` names
the earlier run on a kept row, the manifest records `continues` and each group's counts,
and `new_hashes.txt` lists the files that were not in the earlier slice. The adjudicator's
sheet holds all the files, reshuffled. Only a plain draw is continued, and only while the
earlier run's labels are the ones its draw read: the earlier pools are rebuilt from them
and checked against the sizes that draw recorded. The draw itself is
`src/polyscore_v2/gold.py`.

**A slice can also be drawn across a fold, every band**
([`0033`](../decisions/0033-a-gold-slice-drawn-across-the-test-fold.md)). `03b --fold test`
draws from the test fold of the run, the one fold it accepts. The slice takes a name of its
own, `--slice`, and is written under `data/gold/<slice>/`. The name is one that no run has:
`data/gold/<run_id>/` belongs to the slice that run draws from one band, so the stage
refuses a name for which `data/runs/<name>/` exists. A run that later takes the name of
such a slice draws no band slice there, with `--overwrite` or without: the stage stops at
the recorded draw. The eligible files are the rows of the fold that are in no slice
`--excludes` names. A slice drawn from one band is excluded by its
sheet: a file is out when the `hashes.txt` of that slice lists it. A slice that was itself
drawn across a fold is excluded with every file it recorded, queued or not, because a top-up
of it reads further down the recorded order. The draw manifest of the excluded slice tells
the two apart. When it carries a `fold` key, the stage reads the `sha256` column of that
slice's `draw.parquet` and no other column of it. The stage stops when an excluded slice has
no draw manifest. The stage reads the `sha256` column of `splits/test.parquet` and no other
column of the fold. It joins those files one to one to the run's labels and cohort, and it
stops unless every row of the fold is trainable. It reads no score and no model. The strata
are the band at T crossed with the side of the cheap label. The side is `positive` for
`malicious` or `unwanted`, the positive class of the training target
([`0020`](../decisions/0020-unwanted-counts-as-malicious.md)), and `benign` otherwise. A
stratum is written `<band_t>|<side>` in the column `gold_stratum`. In this mode the stage
reads the columns it needs and never the run's base, so it does not read through
`runs.load_run`.

**Each stratum is put in one random order, and the analysts read a queue.** The files of a
stratum are sorted by `sha256` and permuted once. The first `--keep` files of that order are
recorded, 250 unless set, each with `order_in_stratum` from 0 and with `n_eligible`, the
size of its stratum. A smaller stratum records all of its files. The queue has `--rounds`
rounds, 60 unless set. A round takes one file from every stratum, with the strata in a
fresh random order, and a stratum gives its file number `r` in round `r` for as long as it
has one recorded. `queue_n` is the place of a file in the queue from 1, and 0 for a file
that is recorded and not queued. `round` is `order_in_stratum + 1`. A file's number in the
queue therefore says nothing about its stratum. The first `k` files of a stratum are a
simple random sample of it, each file with the inclusion probability `k / n_eligible`, so
any prefix of the queue is a stratified random sample of the eligible files. That is what
the order is for. The slice can be signed off as far as the analysts got, and it is topped
up by reading further down the same order, never by a redraw. The generator is
`numpy.random.default_rng` over `SeedSequence((seed, stream))`: the seed every stage shares,
`POLYSCORE_RANDOM_SEED`, then `--stream`, the draw's own number, so that two slices of one
fold do not share an order. It is called once per stratum in name order, and then once per
round. The number of those calls and their order fix the draw, and a change to either draws
other files.

**A draw across a fold is made once, and it can be recomputed.** `draw.parquet` holds the
recorded rows with their labels, strata and sizes, sorted by `queue_n`, stratum and order.
Its manifest records the run, the slice, the fold, both numbers of the seed, the files
recorded per stratum, the rounds queued, the eligible and recorded counts of each stratum,
the rows of the fold, the eligible rows, the hash that the manifest of the labels carries
and the id of the split. It also records how many files of the fold each excluded slice
holds. A file that two of those slices hold counts in both, so these counts can sum to more
than the files excluded. `hashes.txt` lists the queued files in queue order, and
`review.csv` is the analysts' sheet in the same order: hash, portal link and empty verdict
columns. The stage needs `--slice` and `--stream`. It stops when the slice already has a
draw, and it refuses `--band`, `--per-group`, `--continues` and `--overwrite`. `--verify`
recomputes the draw from the inputs and compares it with the recorded `draw.parquet`, every
column of every row in order, and with `hashes.txt` line for line. A dtype may differ only
within one kind, where the values still compare exactly. It writes nothing. It prints
whether the recorded draw is reproduced, or how many rows differ and in which columns, and
it exits non-zero on any difference. It also says whether the recomputed draw has the
content hash that the recorded manifest carries. A hash that differs while every value is
the same is reported with the dtype or the column order behind it, and is not a failure.

**The draw is blind until the sign-off.** The sheet carries no stratum. In every mode the
stage prints counts per stratum and never the stratum, side, label, reason or band of a
file, and nobody reads any of those for a drawn file before its verdict is signed off. The
weights of such a slice exist only once a part of it is signed off. Stage 03c fixes them at
the import, and stage 07c reads the part
([`0034`](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md)).
The draw itself is `src/polyscore_v2/gold.py`.

**03c · gold import.** The adjudicator's table becomes grade-3 rows. The stage reads a
tab-separated table with one row per file of the sheet (`n`, `sha256`, `group`, `verdict`,
`confidence`; the adjudicator's notes are not kept) and refuses it unless it holds every
file of `hashes.txt` once and no other, each on the line number the sheet gave it, with a
verdict among the four labels. `--content` names a second table (`n`, `label`) for files
recorded `undecidable` because they cannot start: the label their content would carry,
kept beside the verdict as `label_by_content` for a side reading and equal to the verdict
on every other row. Output: `verdicts.parquet` with the label, grade 3, the confidence, the
adjudicator's group and, in the manifest, the hash of the table it read and who signed it
off (`--signed-off`). A group names a program: `A (first form)` and `A (second form)` are
program `A`, and a row whose group begins with `single` stands alone. The table stays under `data/`, as
every list of sample hashes does. The checks are `src/polyscore_v2/gold.py`.

**A slice can be signed off in part**
([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). `--lines` names a
text file of sheet line numbers, separated by white space: the lines of `hashes.txt` whose
files are signed off. The table must then hold exactly the files on those lines, once each,
each on the line number the sheet gave it. The stage refuses a list that names no line,
names a line twice or names a line the sheet does not have, and a table that is not exactly
those lines. `verdicts.parquet` holds those rows alone, with `n` the sheet's line, and the
manifest records the part as `part`: how many lines of how many, the path of the list and
its hash. For a whole sheet `part` is null. A file outside the part has no row, so the
gold reading of stage 07c cannot read it.

**The table can say what each label rests on.** Two more columns are optional. `basis` is
one of `analyst`, `content`, `copy` and `tiebreak`: the analyst's own verdict, the label of
the file's content where the analyst recorded `undecidable`, the verdict of an analysed
twin, or a third reader's verdict
([`03-labels.md`](./03-labels.md#How-the-gold-slice-is-adjudicated)). `analyst_verdict` is
what the analyst's report concluded, and is empty for a copy no analyst read. Without the
columns every label rests on the analyst and the analyst's verdict is the verdict. The stage
refuses a value outside those sets, a row on `analyst` whose two verdicts differ, a row on
`content` unless the analyst's verdict is `undecidable` and the label is not, and an empty
analyst's verdict on any basis but `copy`. The rows carry the two as `basis` and
`analyst_label`, and the manifest counts the rows on each basis (`by_basis`). No reading
uses either column. They record how a label of record came about, since a rule of the
sign-off changes the label and never the analyst's report.

**A slice drawn across a fold is imported by its name, under the run it was drawn from**
([`0034`](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md)). A slice is one
drawn across a fold when its draw manifest carries a `fold` key, whatever its value. The
stage asks that manifest for the `run_id`, the `fold` and the hash of the draw, and for no
other key, because a draw that a script recorded lacks the others. `--slice` names the
slice, and its files are under `data/gold/<slice>/`. The stage stops when such a slice is
reached without `--slice`, and when the run at hand, `POLYSCORE_RUN_ID`, is not the run the
manifest names. The sheet is the queue: `hashes.txt` must list the files of `draw.parquet`
whose `queue_n` is above 0, in that order, and the stage stops otherwise. The part is the
lines that `--lines` names, or the whole queue without it, and the table is checked against
the part as for any slice. `--slice` with a slice that was not drawn across a fold is
refused unless it names the run at hand, and such a slice is imported exactly as before.

**Within every stratum the signed-off files must be its first `k`.** The order is the
draw's `order_in_stratum`, and `k` may be 0 and may differ between strata. The first `k`
files of a stratum are a simple random sample of it, so a part that meets the check is a
stratified random sample of the eligible files, whether or not it is a prefix of the queue.
A part that passes a file over and holds a later file of the same stratum is refused. The
message says in how many strata that is so. It names no file and no stratum, because either
would say which stratum a file of the sheet is in. A file that is passed over with no later
file of its stratum in the part passes the check, and its stratum ends before it. The check
cannot see why a stratum ends where it does. The part is a random sample when the depth of
a stratum was not chosen by what its files turned out to be: a queue cut where the reading
stopped is one, and a stratum cut short because its next file was hard is not, since the
files before it then hold too few hard files. The stage also stops when the draw does not
hold each stratum as one order from 0 with one size, and when a signed-off file is not a
file of the draw.

**The weights of the part are fixed at the import.** A file's inclusion probability within
the slice is `pi_gold = k / n_eligible`, for the `k` signed-off files of its stratum and the
stratum's size. `verdicts.parquet` carries four more columns for such a slice:
`gold_stratum`, `k`, `n_eligible` and `pi_gold`. The manifest records the `slice`, the
`fold` as the draw names it and `strata`, which gives every stratum of the draw its
`eligible` and its `signed_off` files. A stratum with no signed-off file is in the manifest
with 0 and is named in the output, since a reading of the part speaks for the fold without
it. A longer part is a new import, made with `--overwrite`, and it changes `k` and so the
weight of every file of the stratum. As for any slice, `--overwrite` removes the earlier
import before the table is checked, so an import that is then refused leaves none. The
stage prints the eligible and signed-off counts of each stratum and the counts of the
verdicts, and never the stratum of a file. A round holds one file of each stratum, so the
counts of a part that ends inside a round still show which strata the rest of that round is
in, and the stratum of its last file when one is left. A part of whole rounds shows nothing
of a file that is not signed off. The checks are `fold_queue` and `fold_part` in
`src/polyscore_v2/gold.py`.

**03d · static block.** Build one row per cohort file of signature and static-metadata
columns for stage 04 ([`0021`](../decisions/0021-signature-and-static-metadata-are-model-inputs.md)). It reads the pool's day files, which carry the analyzers'
stored metadata, and the local signature read's records, which hold the Authenticode
parse of every file with verification flags that ignore the day of the read. The `sg_*`
columns state the signature **as of the scoring moment**: valid means it matches the file
and was either timestamped or inside its leaf certificate's window at that moment, so a
certificate that lapsed later tells the model nothing it could not have known. The chain
columns say whether the embedded links verify; nothing anchors a chain to a root store.
The `st_*` columns are size and layout, section entropy and shape, file-type description
tokens, header traits, import counts and capability groups, imported libraries, version
information with vendor-claim cross-checks, and debug traces. With `--pool-resources` the
block also carries the `rs_*` columns ([`0022`](../decisions/0022-resource-columns-join-the-static-block.md)), read from a pull of the pefile analyzer's
resource table: how many resources a file holds and how much of the file they are, the
densest of them, programs and archives stored as resources, icons, version and manifest
entries, raw-data resources, and the main language. The index keeps no empty table, so a
file the pull holds with no table has no resources and reads zero, provided its section
list shows the analyzer parsed it; any other row without a table is null. One-column-per-item
vocabularies are fit on the run's rows without labels and written to the manifest, and with
them the one value that stands for no rich header, the commonest among the run's rows
([`0029`](../decisions/0029-the-model-leaves-as-a-bundle.md)); `--vocabulary` reuses
another run's so two runs share columns. A row with no signature read keeps nulls in every
`sg_*` column. A row with no analyzer metadata keeps nulls too, except in thirteen columns
the code reads as 0 there: the eight version-information presence columns, the two PDB
columns, the warning count, and the counts of oddly named sections and of sections empty on
disk. No signer or vendor name is a column. Output: `static_block.parquet` with `sha256`,
`pe_as_of` (the row's scoring moment) and the columns as float32. The checks are
`src/polyscore_v2/static_block.py`.

**04 · features.** Build the ~120 numeric columns from [`02-data.md`](./02-data.md#Data).
The engine-verdict columns pivot from the base's assertions Parquet, a piece at a time
(`features.build_matrix_in_pieces`, [Shape](./04-pipeline.md#Shape)). The signature
and static-metadata block is stage 03d's `static_block.parquet`, given as
`--static-block` and joined by `sha256`; its columns form their own column group.
**The as-of rule is enforced here**, mechanically — every field carries a timestamp and
the builder refuses anything stamped later than the scoring moment.

**05 · split.** Cut by scoring moment alone at the estimand's percentages, and enforce
the horizon gap: a test row inside the horizon after the last train row is dropped.
Validate begins at the scoring moment of the first row past the train fraction and test
at the first past both, so rows that share a moment share a fold. A family may sit in more
than one fold (§5, [`0019`](../decisions/0019-the-split-is-by-date-alone.md)), so every
row carries `family_in_train`: true when its family group has a row in the train fold. A
row with no family is its own group, and outside the train fold it is false. The manifest
holds the two cuts, the rows of validate and of test whose family is not in train, and the
test fold's count of them per band at T. It also holds `split_id`, a hash over every row's
`sha256` and the fold it was dealt in both splits: 07 and 08 copy it into their manifests,
and 09 compares the three, so a model is never read on the test fold of a split it was not
fitted on. The stage refuses a row with no scoring moment.

Every row also carries `in_refit` and `family_in_refit`
([`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md)). The refit rows are the
train fold and the validate rows at least the horizon before the first test row, so the gap
§5 keeps between the end of training and the start of testing stands for the refit too.
`family_in_refit` is true when the row's family group has a row among them. The manifest
holds the moment the refit rows end at, their count, the validate rows left out, and the
test fold's rows whose family is not in the refit, per band at T. With no test fold every
validate row is a refit row.

Also write the random-split
variant, clearly named as the optimistic one; its files carry none of the three markers. Every fold carries 03's
`band_t` and `provisional` columns, and the stage refuses a run where 03's band disagrees
with 04's `m` on a trainable row: both come from the same T assertions, so a disagreement
means the two stages read different bases.

Note: **The forced validation tranche is not a split of the training draw.** It is drawn
separately, blind to rescan history, and labelled by forced rescan — so it is the one
set whose selection and gap are ours. The train/validate/test split here is *within*
the natural-rescan draw; the forced set sits outside it and is what §8's decision and
§11's stability measurement are judged on.

Note: **Split first, rebalance second — and only the training fold.** The validate and test
folds keep natural prevalence, reconstructed by `1/π_i` weights from §9. Rebalancing
before the split contaminates calibration and test invisibly: the reliability diagram
comes out beautiful and means nothing, because it was measured against a prevalence we
manufactured. The injection arm is training-fold-only for the same reason, and is
excluded from every prevalence estimate.

**06 · baselines.** The four baselines from estimand §7, before any model exists. **The
most informative half hour in the project**: baseline 3 tells you immediately whether
the labels are a tautology, and it costs no model at all. **Read per band at T** (§6,
[`0016`](../decisions/0016-convergence-label-and-within-band-gate.md)): the table gives
each band's n, positives and the AUC of baselines 3, 3b and 4, the pooled table comes
after it and is quoted nowhere. The baselines are not fitted, so the §8 reading uses
**train + validate**, the largest frame the stage may see; the validate-only number is
printed beside it because that is the frame 07 compares the models on, and a fold of a
few hundred rows can sit far from the larger number (measured on `forced-a`, split by
family under estimand version 8: the contested band's count reads 0.577 on 3,480 train +
validate rows and 0.362 on validate's 751, where three families hold more than half the
rows). The verdict
is per gated band — `clean`, `contested`, `leaning_malicious`; `consensus_malicious` is
reported, not gated — and the contested band decides.

**Plus the provenance probe**, which is a gate rather than a report: a classifier trained
to predict `provenance` from the *feature set*. It runs **twice**, and both are blocking
above **~0.6 AUC**:

| Probe | What a failure means |
|---|---|
| injected known-good vs organic | the negative class is poisoned — the model can identify the upload batch rather than the file |
| **feed vs customer** | §10's breadth is unsafe — provenance is a near-perfect proxy for the label once feeds are in, so the model would learn the ingestion path |
| **coverage, per band** (a report, not a gate) | who answered at T — the per-engine `_responded` columns and the coverage aggregates, verdicts ignored — predicts the label inside the band above ~0.75 (§8): the features identify the file's source. The band is named `HELD OUT`; 07's `(b_verdicts)` is the model without those columns and the band's number is read from it |

A failure is fixed in the **feature set**, never by raising the threshold. If it cannot be
fixed, the fallback is narrowing the training frame back toward §1 and accepting a thinner
contested band — a real cost, and the reason the probe exists rather than a blanket ban.

**Plus the rescan probe**, which is a report rather than a gate: a classifier predicting
*was-rescanned* from the feature set, the cohort against the control sample stage 01a sets
aside (estimand §4). It answers how far the natural-rescan selection is visible in the
features — near 0.5, the labellable subset looks random; high, covariate shift, which
conditioning handles — and reports per-band coverage so a thin region is known before
training. Its propensity is written to `data/reports/rescan_propensity.parquet` as an
optional inverse-probability weight for stages 07–08; nothing consumes it by default. It
cannot detect selection on outcome given features; the validation set in stage 09 is the
only check for that.

**07 · train.** Exactly three comparisons — (a) logistic regression on the *old*
one-column encoding, (b) the same model on the *new* two-column encoding, (c)
gradient-boosted trees on the new encoding. Tune on validate only, against log loss or
Brier — never a threshold metric like F1. Two more fits ride along for the measurements
that need them: `(b_random)`, (b) on the random split, which 09 reads the temporal split
against, and `(b_verdicts)`, (b) without the coverage features (`features.coverage_columns`),
the model §8 quotes in a band 06's coverage probe held out. The logistic fits
standardise their inputs: the bid columns sit near 10^15 NCT base units beside 0/1
indicators, and an unscaled L2 fit over them collapses every coefficient toward zero
(measured on `forced-a`: a coefficient norm of 3 × 10^-15, the model a constant with a
residual ranking). The trees read `sg_verified` one way only: with every other column
equal, a file whose signature is valid never scores above the same file without one
(`modelling.MONOTONE`, [`0021`](../decisions/0021-signature-and-static-metadata-are-model-inputs.md)). Every validate AUC is printed per band at T beside the count at T,
and a second time on the validate rows whose family has no row in train, the reading 09
takes on the test fold.
**Validate is read by label gap as well.** The gap is the days from the scoring moment to
the label scan, in buckets that begin at 0, 90, 180, 365 and 730 days. Per band at T and
bucket, the report and the manifest give the rows and the malicious share of the train and
validate folds, and the validate AUC of the count and of each model fitted on the temporal
split (`metrics.by_gap`). A cohort that keeps every gap
([13](./13-rescan-pool.md#Deviations)) shows there whether the label moves with the gap, and
whether a model's lead over the count does. A split whose folds carry no `band_t` or no
`horizon_days` gets no table, and the report says so.
The fits are `modelling.fit_b` and `modelling.fit_c`, the ones 07b and 07c refit with. A
cohort that kept every file can be fitted with the §9 band shares as weights
(`POLYSCORE_BAND_WEIGHTS`, [13](./13-rescan-pool.md#The-cohort)); selection on validate is
never weighted by band, and the manifest records the scheme and each band's weight.
**The trees are sized by a search, and their leaves are bounded**
([`0024`](../decisions/0024-bounded-leaves-and-a-wider-tree-search.md)). The logistic fits
try four penalties. The trees share a rate of 0.05, and each tree is grown on half the
columns and 70% of the rows, drawn afresh (`07_train.TREE_SHAPE`). They are tried at 7 to
127 leaves a tree, at 100 to 3000 trees, and with leaves of at least 20 or 100 rows
(`TREE_LEAVES`, `TREE_COUNTS`, `TREE_LEAF_ROWS`). One fit per shape at the most trees is
read on validate at every smaller count too, because the first trees of a boosted model
are the model fitted with that many trees; the winner is refitted at its own size. The
report names what each fit was tuned to, and says so loudly when a value sits at an end of
the values tried, where the best may lie beyond. Every tree fit bounds its leaves
(`modelling.LEAF_BOUNDS`): a leaf holds a summed curvature of at least 1 and its value
carries an L2 penalty of 1. Without the bounds a leaf of rows the model is already sure of
takes a value in the thousands, so the report prints each model's raw score range on
validate, where a runaway shows. Every tree fit also pins the library's threading layout
and summation order (`modelling.DETERMINISTIC`), so that two fits of one seed are the same
model; left to itself LightGBM picks the layout by a timing test, and the fits differ in
the last digits.

Note: Prediction worth recording before the run: (b) will land close to (c), and the gap
between (a) and (b) — an *encoding* change, not a model change — will dwarf both. If
so, the pilot has taught the most useful lesson available: representation beats
algorithm.

Drop `class_weight` entirely rather than replacing it, and use **no synthetic
oversampling** (SMOTE and relatives): interpolating between sparse binary engine responses
invents combinations that have never occurred and destroys calibration.

Neither is a ban on class balance — it is a ban on reaching balance *irreversibly*. The
§9 draw already supplies it, and supplies it both ways: the raw stratified fold is the
balanced view, `1/π_i` weights recover the natural-prevalence view, and the two come from
one draw. What balance costs must then be paid back explicitly:

- **Logistic regression.** Sampling on the outcome biases only the intercept — the slopes
  stay consistent — so the correction is exact: add `logit(π_p)`, where `π_p` is the
  reference population's true prevalence. At 2% prevalence that shift is **−3.89**, which
  turns a balanced-model coin flip into 2.0%. Omit it and every number is inflated by
  roughly that much.
- **Gradient-boosted trees.** No such result holds. The sampling ratio changes which
  splits are chosen, so the structure itself differs and no closed form repairs it. Trees
  must be recalibrated empirically against a natural-prevalence held-out fold in stage 08.

Both corrections need `π_p`, and a deliberately composed training set cannot measure it —
that estimate comes from a separately drawn adjudicated sample (R3). Balancing does not
avoid the label problem; it raises R3's priority.

**07b · noise band.** The seed-reshuffle noise band of estimand §11 and
[`05-evaluation.md`](./05-evaluation.md#Evaluation) § Process stability, in the form the base allows.
The designed form — `stability_runs` run draws with different seeds, every model scored on
the shared validation set — needs a base larger than its cohort; on a base that *is* its
cohort (the forced rescans, every row drawn with `π = 1`) a new seed draws the same cohort
and the temporal split is deterministic, so the spread would measure only LightGBM's own
randomness. The stage therefore repeats a **family-grouped, label-stratified K-fold**
`stability_runs` times over every trainable row outside the test fold, refits (b) and (c)
per fold with 07's tuned parameters, and reads every number **per band at T on the
out-of-fold scores**: the per-repeat AUC's mean, sd, min and max for the count at T and
each model; the fold-level swing, which is what a single validate fold inherits; the gap
over the count; and the per-artifact agreement of the scores across repeats (pairwise
Spearman and mean absolute difference), as §11 asks. The count is not fitted, so it has one
number per band and a swing. **A model clears the band** when its mean gap over the count
is wider than its own min..max across repeats and its worst repeat still beats the count —
§8's "beats baseline 3 by more than the noise band", made a test. A run with a larger base
than its cohort runs the designed form instead; this stage is its stand-in and says so in
its header.

**07c · gold.** The cheap label and the scorers, read against the adjudicated verdicts of
the gold slice. The rules of the reading are [`05-evaluation.md`](./05-evaluation.md#Evaluation)
§ Reading the gold slice; this is what the stage computes. Three numbers, each raw on the
slice and reweighted by `1/π` with the draw's recorded `pi_overall`:

1. **The cheap label against gold.** Within each group of the draw, the files whose
   detections accrued and the files that stayed contested, the share of each of the four
   verdicts.
2. **The band's make-up.** The share of each verdict over both groups together, which is
   the part of the band at T the draw speaks for. How many of the band's files lie outside
   both groups is printed beside it.
3. **The scorers against gold.** ROC-AUC of the count at T, the incumbent PolyScore, (b)
   and (c), with adjudicated `malicious` and `unwanted` together as the positive class and
   adjudicated `benign` as the negative, the classes of estimand §3
   ([`0030`](../decisions/0030-the-gold-reading-counts-unwanted-as-malicious.md)).
   `undecidable` rows are left out.
   (b) and (c) are refit as in 07b: `stability_runs` repeats of a label-stratified K-fold
   over every trainable row outside the test fold, 07's parameters, the cheap label as the
   target, and every gold file scored out of fold.

The folds keep a **program** whole, so no gold file is scored by a model that trained on a
copy of it. Files are one program when they share the program key the run was given
(`--programs`, a table of `sha256` and `program`), the byte reader's header build id (00b's
`bytes.jsonl`, or 00d's `frame.parquet` for a pool run), or, among the gold files, the
adjudicator's group. The family string is not in that union: joined to the other keys it
chains half the cohort into one group. A row of the program table that the run does not
hold still joins the rows it shares a key with.

Error bars are 95% percentile intervals over 2,000 bootstrap resamples, drawn two ways:
files resampled within their group, which speaks for the files of this window, and whole
programs resampled, which speaks for programs not seen. The same union defines a program
here. A model's number is its mean over the repeats; its interval and its gaps over the
count and the incumbent are taken on the mean of its out-of-fold ranks, whose own AUC is
printed beside them.

A cell that holds no file cannot gain one in a resample, so a percentile interval of its
share would have no width. Its interval is the exact bound instead: from zero to the
largest share that would still show none of the group's units 2.5% of the time, the units
being the group's files at their effective number under the weights, or its programs. The
same cell read the other way has no interval, and the report prints `n/a` for it.

Side readings are printed beside that reading and decide nothing. Four were fixed with the
stage: `unwanted` left out of both classes, that reading with the files that cannot start
labelled by their content (`label_by_content`), `unwanted` counted with `benign`, and
`malicious` against `unwanted` alone. Until 2026-12-22 the first of them was the reading
that decided, under the name `primary`, and `unwanted` counted with `malicious` was a side
reading. A fifth is dated 2026-12-22: the deciding reading with the files that cannot start
labelled by their content.

Every reading appends a line to `reports/gold_access.log` of the run the slice was drawn
from, once its inputs have passed every check and before the first refit. A run that stops
on its inputs reads nothing and is not counted. The report prints the count once it passes
two. `gold_scores.parquet` holds one row per
gold file, with its group, verdict, program, weight and scores, so that every number of the
report can be recomputed.

Two side runs, dated 2026-12-16, decide nothing. Each writes its three files beside the
reading, as `gold_<slice>`, `gold_family` or `gold_<slice>_family` in place of `gold`, and
never over it.

- **`--slice <run>`** reads another run's slice with the refits of the run at hand: a wider
  run that holds the slice's files, read against verdicts it has none of. Only the third
  number is printed, because the first two belong to the slice and its draw. The stage stops
  when a gold file stands at another scoring moment in the run at hand: the draw's weights
  and band speak for the file as it stood at the draw's. Header build ids are read from
  every file `--bytes` names, and two files that give one file two ids stop the stage. The
  look is logged with the slice, so one log counts every look at a set of verdicts.
- **`--hold-family`** also keeps out of a gold file's training folds every row that shares
  its family string at T. The program union is unchanged and still defines a program for
  the intervals. Only the fold groups grow: programs are joined through the strings the gold
  files carry, and through no other string. It shows how much of a number rests on copies
  the program keys do not recognise. Larger groups deal every fold anew, so a difference
  from the reading means something only beyond the spread over the repeats, which both
  reports print.

**A slice inside the test fold is read with the fold**
([`0026`](../decisions/0026-a-gold-slice-inside-the-test-fold.md)). When every gold file is a test row of the run at hand, nothing is refit.
A scorer's number is taken on the score the model gave the file when stage 09 opened the
fold with `--gold <slice>`: (b) and (c) as 07 fitted them and as 07d refitted them, beside
the count and the incumbent. For a slice named after the opening, stage 09 writes the same
scores from the ones that opening kept (`--from-kept`), and the report says so. The stage
stops, and logs no look, until those scores exist,
and when they were written from another split or another draw or lack a file of the slice.
No repeat stands behind a number here, so the line over the repeats is not printed, and the
intervals are the two bootstraps as before. A model may have trained on an earlier file of
a gold file's program, as it would in use, and the report counts the files whose family the
train fold and the refit rows hold. `--hold-family` has no folds to act on and is refused.
The three files are written as `gold_<slice>_test`. A slice with files on both sides of the
test cut stops the stage, since no one reading holds both.

**A slice signed off in part is read on the files that were imported**
([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). When the manifest
of the verdicts carries a `part`, the stage keeps the drawn rows whose files stage 03c
imported and reads those. Every number is computed as it is defined above, on fewer files,
with the `pi_overall` the draw recorded. Within a group of the draw each file kept its
chance of being drawn, so the weights stand, and the numbers speak for the files of the
part ([`05-evaluation.md`](./05-evaluation.md#Evaluation) § Reading the gold slice). The
header of the report, its JSON (`part`) and the line in the access log say how many of the
slice's files were read. A part whose files are all test rows of the run at hand is read
from the test read's scores, exactly as a whole slice inside the fold is, and a part with
files on both sides of the test cut stops the stage. Without a `part` in the manifest the
stage stops unless every drawn file has a verdict.

**A slice drawn across a fold has a reading of its own**
([`0034`](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md)). `--slice` names
the slice, and the stage takes this path when the draw manifest carries a `fold` key. The
reading of a slice of one band, above, is unchanged. The slice belongs to the run its draw
manifest names, and the stage stops under any other run. It reads the part stage 03c
imported. The other files of the slice have no verdict, and the stage uses nothing of them
but their stratum and their place in its order, to check the part. Every file of the part
must be a test row of the run, and the scores are the ones stage 09 wrote for the slice,
`reports/test_scores_<slice>.parquet`, checked as for a slice inside the test fold. Nothing
is refit, so `--hold-family` is refused, and the labels and 07's parameters are not read.
Of the features the stage reads three columns, the file, the count at T and the incumbent
PolyScore: the frame of a pool-sized run is not read whole, and its content hash is not
checked on this path. The stage recomputes the part from the draw and the imported files.
It stops unless the four columns of the import and the `strata` of its manifest are what it
finds: the `k` of a stratum is the number of its imported rows, and those rows are the
stratum's first `k`. It also stops when the verdicts were imported against another draw,
when the draw records another split than the one under `splits/`, and when a file of the
part has no row in the features.

**A file weighs `1 / (pi x pi_gold)`, and every number is given per scope.** `pi` is the
cohort's inclusion probability as the draw recorded it, and `pi_gold` is the import's. A
scope is a set of strata. `fold` holds every stratum, each band holds its two, and
`contested+leaning_malicious` holds the strata of those two bands together. The scopes
follow from the bands the draw holds. A stratum with no signed-off file is in no scope. The
scope then speaks for the eligible files of its other strata, and the report names the
strata left out. A scope left with no stratum is not read, and the report lists it.

**The numbers of a scope are the three of the stage.** The make-up is the weighted share of
each verdict over the scope. The cheap label against gold is given within each stratum, as
the share of each verdict with the files and the programs of every cell, and it is read the
other way per scope: of the files of a verdict, the weighted share on each side of the
cheap label. The scorers against gold are ROC-AUC, raw and reweighted, of the count at T,
the incumbent PolyScore and each of (b), (c) and their refits that the scores hold, with
the gaps over the count and the incumbent. Every reading of the stage is computed for every
scope. The reading that decides is the same as for any slice, and the others are side
readings. For every scope and reading both classes are given as files, as programs and as
effective files, Kish's number under the weights. The text report prints the reading that
decides for every scope and the side readings for `fold` alone, and the JSON holds every
reading for every scope.

**One set of resamples serves every scope.** The intervals are 95% percentile intervals
over `--resamples` resamples, drawn the same two ways: files resampled within their
stratum, and whole programs resampled. Each resample is of the whole part, and a scope's
number on it is computed from the resampled rows of the scope's strata, so the resamples do
not depend on the scopes read. A share of exactly 0 or 1, within a stratum or in a make-up,
gets the exact bound at the effective files of that stratum or scope, or at its programs,
and the same share read the other way has no interval. A stratum that holds one signed-off
file cannot vary when files are resampled within their stratum, and the report says how
many strata do. A program is the same union of keys as above: the program table, the header
build id and the adjudicator's group.

**The look at such a slice is logged beside its draw.** The slice is named after no run, so
its log is `data/gold/<slice>/gold_access.log`, and the stage makes no folder for the slice
under `data/runs/`. The line is written after the last check of the inputs. It names the
run, says that the reading is from the test read, and gives the files of the part out of
the queue and the start of the verdicts' hash. The three files are written under the run,
as `gold_<slice>_test`: the report, its JSON, and one row per file with its stratum,
verdicts, program, weights, scores and family markers. The header of the report gives the
slice, the run and the fold, the part with each stratum's `k` of its eligible files, how
the weights follow, the keys of a program, where the scores come from and the family
markers. Slices are read apart: no number of this stage pools two slices. The reading is
`read_fold` in the stage, over `fold_weights`, `fold_scopes`, `measure_fold` and
`fold_reading` in `src/polyscore_v2/gold.py`.

**07d · refit.** Fit (b) and (c) again, at the parameters 07 tuned, on the refit rows 05
marked, and save each beside the tuned model, as `(b_refit)` and `(c_refit)`
([`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md)). 07's models learn from
the train fold alone, so the validate window, the months just before the test fold, teaches
them nothing. The refit is the model as it would be put to use. The stage fits and never
reads the test fold: its rows come from the train and validate files, and it stops when
they are not the rows 05 counted, or when 07's manifest names another `split_id`. Nothing
is tuned here, and (a), `(b_random)` and `(b_verdicts)` are not fitted again.

A refit has seen validate, so validate can neither check it nor calibrate it. Two readings
stand in, both per band at T, in `reports/refit.txt` and the manifest:

- **Out of fold.** One family-grouped, label-stratified K-fold over the refit rows at the
  same parameters, dealt as 07b deals its folds (`modelling.oof_scores`).
  `refit_oof.parquet` holds each refit row's out-of-fold score, and 08 fits the refit's
  calibrator on the validate rows among them. The report prints them beside the tuned
  models on the same rows.
- **The gap rows.** The validate rows inside the horizon before the test fold, which the
  refit is not fitted on. The report reads the tuned and the refit models on them, later
  files at the shortest lag, and gives the refit's AUC less the tuned model's with a 95%
  interval over resampled rows.

A refit's bundle names the tuned model it repeats (`refit_of`) and the family marker its
second reading uses (`family_seen`).

**08 · calibrate.** Fit two artefacts on **held-out** data — and on the **§1 subset of
it**, reweighted by `1/π_i`, never the full training frame. Stage 01 drew broadly per §10;
this is the stage that narrows back, and it is the line that keeps feeds out of the base
rate. Filter on `provenance` before fitting anything here. The *calibrator* (base score →
probability, Platt or beta — **not isotonic** at pilot volumes, where it fits the
calibration set exactly and looks wonderful for the wrong reason) and the *combiner*
(the small fitted model over base score plus signal indicators, per
[`06-signals.md`](./06-signals.md#Signals-and-the-combiner)). Both are versioned separately from the base model
because they refit on a different cadence.

Note: The combiner was dropped on 2026-12-21
([`0031`](../decisions/0031-there-is-no-combiner.md)). Of the two artefacts, the design
keeps the calibrator alone.

Note: **Why this is not part of stage 09.** This stage *fits* — it changes the model. Stage 09
*measures* under a look-once rule. A stage that does both cannot honour that rule: look
at the reliability diagram, refit the calibrator, and the test set has been spent
without anyone noticing. Separating them is what makes the rule enforceable.

Until grade-3 labels exist the combiner cannot be fitted; per decision 0005 its
coefficients are expert-set **in log-odds** and the score carries
`calibration: provisional`.

Note: No combiner will be fitted, and decision 0005 is superseded
([`0031`](../decisions/0031-there-is-no-combiner.md)). The stage still writes
`combiner.json`, and no weight in it is applied to a score.

The stage stops when 07's manifest, or 07d's, names another `split_id` than the split
holds: a calibrator fitted on a validate fold the models trained on would look better than
it is. Its own manifest records the id.

A refit cannot score the validate rows it was fitted on. Its calibrator is fitted on the
same calibration rows with 07d's out-of-fold scores, the rows that carry one
(`calibration.out_of_fold`). The manifest says of each calibrator whether its scores came
from the model or from out of fold.

**09 · evaluate.** Load the frozen models *and* the frozen calibrator and combiner, score
the test split, print the primary metric beside all four baselines — per band at T first
(§6), the pooled number after — and draw the reliability diagram with bootstrap
confidence bands. **The test fold is read twice** (§5): every model and baseline on every
row, then on the rows whose `family_in_train` is false, per band at T, the second printed
under the first. One opening gives both readings. `(b_random)` is read on the random
split's own test file and gets no second reading. **Fits nothing.** The width of the
confidence bands is the finding.

Note: The combiner was dropped on 2026-12-21
([`0031`](../decisions/0031-there-is-no-combiner.md)). The stage still loads `combiner.json`
and passes each probability through it with no signals, so no weight is applied.

**The refits are read beside the tuned models**
([`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md)). A refit's second
reading is on the rows whose `family_in_refit` is false, and the baselines are read on
those rows as well, so each second reading stands beside its baselines. Each refit's AUC
less its tuned model's is printed per band at T, with a 95% interval over rows resampled
within the band, both scorers on each resample (`metrics.paired_gap_by_band`). The
reliability diagram is drawn for `(c_refit)` when it has a calibrator, else for (c), and
that model's AUC less the count's is printed with the same interval, on every row and on
its second reading. Every scorer on the temporal fold is also read by calendar month of the
scoring moment, per band at T (`metrics.by_month`): how a fit ages over the fold.

**Every check comes before the opening.** The stage exits before it opens the fold when
the split carries no `family_in_train` column or no `split_id`, or when 07's or 08's
manifest names another `split_id`. With a refit present it also exits when the split
carries no `family_in_refit`, or when 07d's manifest names another `split_id` or another
end of the refit rows than 05's. It exits when 08's manifest does not name every model,
since a model written after 08 ran would be read without a calibrator. Every model, every
calibrator and the combiner are loaded before the fold as well, so the one opening cannot
stop on a missing file. `--check` runs all of this, prints what would be read, and stops:
the fold is not opened and no access is logged.

**A gold slice inside the fold leaves with its scores** ([`0026`](../decisions/0026-a-gold-slice-inside-the-test-fold.md)). `--gold <run>`
names a slice whose files are test rows. Before the opening the stage counts the slice's
files among the test rows, on the `sha256` column of the draw and of the test file and
nothing else, and exits when none is one. At the opening it writes
`reports/test_scores_<slice>.parquet`: one row per file of the slice in the fold, with its
family markers and the raw score of every model read on the temporal fold. No label and no
verdict is in it. Stage 07c reads the slice from that file, so one opening serves both
readings.

**Every row can leave with its score**
([`0027`](../decisions/0027-every-test-row-leaves-the-opening-with-its-score.md)). With
`--keep-scores` the stage writes `reports/test_scores.parquet` at the opening: one row per
test row, with the raw score of every model read on the temporal fold, the probability of
each model that has a calibrator (`p_<key>`), the family markers, and the fold's own columns
a metric is read against: the scoring moment, the band and the stratum, the label and its
grade, `y`, the family key, the engines that answered, the count and the incumbent. The
stage exits before the opening when the fold lacks one of them. The file holds the fold's
labels, so it is read through `runs.kept_test_scores` and no other way. That function checks
the file against its manifest and appends the reader to `reports/test_scores_access.log`.

**A slice named after the opening is cut from the kept scores**
([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). `--from-kept`,
given with `--gold <run>`, writes `reports/test_scores_<slice>.parquet` for each named
slice and does not open the fold: it reads no row of `splits/test.parquet` and appends
nothing to `test_access.log`. The scores come from `reports/test_scores.parquet`, read once
through `runs.kept_test_scores`, so the read is logged beside the kept scores with the
slices it was made for. Before that read the stage checks that the kept scores were written
from this split, that each slice has a draw, and that no score file of a slice is there
already. The flag is refused without `--gold`, and together with `--keep-scores`, `--check`
or `--compare-runs`. The file has the shape an opening gives it: one row per file of the
slice among the test rows, with the family markers the kept rows carry and the raw score of
every model the kept scores name. No label, no verdict and no probability is in it. Its
manifest names the opening that kept the scores (`test_access`) and says where they came
from (`from_kept`). The stage prints how many of each slice's files are test rows. When a
slice has none it stops and writes nothing, and that read of the kept scores stays logged.

**A later opening must give the numbers of the earlier one.** The models are frozen and the
stage fits nothing. When `reports/evaluation.json` is there from an earlier opening of the
same split, the stage keeps it as `evaluation.opening<k>.json` (and `.txt`), compares every
value the two reports share (`metrics.differences`), and prints whether they agree. The
count of openings and what each opening was asked to write are left out of the comparison.
Each line of `test_access.log` names the flags of its opening.

**10 · final fit.** Fit (c) once more, at the parameters 07 tuned, on every trainable row of
the train, validate and test folds, and save it as `(c_final)`
([`0028`](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md)). This is the model that ships. The refit is the model as it would have
stood on the test fold's first day. A model released after the fold was read is later than
that, and it learns from the fold's rows too. Nothing is tuned here, and nothing is chosen
from what an opening printed.

**The fold's reading comes first.** The stage exits before it reads a row unless 09 has kept
the score of every test row of this split (`reports/test_scores.parquet`, with `(c_refit)`
among its models), and when 07's manifest names another `split_id`. It stops when a fold
file does not hold the rows 05 counted. Its outputs go under `final/`, apart from `models/`,
and its bundle names the folds it was fitted on (`fitted_on`). Stage 09 exits before the
opening when a model under `models/` carries that key.

**The released model has no held-out row.** What is quoted for it is `(c_refit)`'s reading of
the test fold. Two readings stand in, per band at T, in `reports/final.txt` and the
manifest:

- **Out of fold.** One family-grouped, label-stratified K-fold over every row at the same
  parameters (`modelling.oof_scores`, for (c) alone), read on the rows of each fold of the
  date split beside the count. `final_oof.parquet` holds each row's score.
- **Beside the refit.** On the test rows, that out-of-fold score less the score `(c_refit)`
  gave the same rows at the opening, with a 95% interval over resampled rows. The frozen
  scores come from the kept file, and the read is logged like any other.

**Its calibrator is a stand-in:** Platt scaling on the out-of-fold scores of the test fold's
rows, the latest the pool holds, saved beside the model and marked provisional.

**11 · bundle.** Write a run's model as a folder a scorer outside this repo reads
([`0029`](../decisions/0029-the-model-leaves-as-a-bundle.md)). The layout, what a reader
checks and how one file becomes the model's input row are
[`14-bundle.md`](./14-bundle.md#The-bundle-a-model-as-files-a-scorer-reads); this is what
the stage does. It takes the model named by `--model`, `(c_final)` unless told otherwise,
from `final/` or `models/`, with its calibrator and the vocabulary in the static block's
manifest, and writes `data/bundles/<bundle_version>/`. It fits nothing and reads no label.

**The one-file path is compared with the matrix before anything is written.** Given
`--pool-days` and `--records`, the stage draws `--parity` rows of `features.parquet`, some
of every state its signature and metadata columns show and the rest at random, rebuilds
each from the pool row and the signature record through `bundle.input_row`, and exits when
one value differs. The first `--golden-rows` of them become golden input rows. Without the
two sources the comparison is not run and the manifest says so. A static block whose
manifest lacks the value that stands for no rich header needs them: the stage fits the
value from the day files and exits unless the column it gives equals the stored one on
every row.

**What it refuses.** A model that is not LightGBM's, a model without a calibrator, a bundle
folder that exists, and a tree with uncommitted changes unless `--allow-dirty` records it.
`--fixture <folder>` writes the fixture bundle instead and reads no run.

## Running

Every stage is a `make` target (`make help` lists them with the run's settings). The
extraction targets — `pe-gate`, `survey`, `base` — need the Postgres tunnel and
`kubectl`; `make pool` builds a run from the rescan pool and needs neither (`POOL_BYTES`
names the byte reader's records); the run targets — `draw`, `compose`, `label`, `features`, `split`,
`baselines`, `train`, `noise-band`, `refit`, `calibrate` — read only local files, and
`make all` runs them in order from an existing base. `make rehearsal` is the stage run of 2026-10-05 start to
finish. Both deliberately stop before stage 09: `make evaluate` is invoked by hand, once,
after the model, calibrator and combiner are all frozen — see
[`05-evaluation.md`](./05-evaluation.md#Evaluation). `make evaluate-check` is the same stage
with `--check`: it opens nothing, and is run before that. `EVALUATE_FLAGS=--gold <run>` names a
gold slice inside the test fold for both, and `--keep-scores` keeps every test row's score.
With `EVALUATE_FLAGS="--gold <run> --from-kept"`, `make evaluate` opens nothing either: it
cuts that slice's scores from the kept ones, and `make evaluate-check` refuses the flag.
`make final` is run by hand after an opening that kept the scores, and is not part of
`make all`. `make bundle` is by hand too: `BUNDLE_FLAGS` names the pool's day files and the
signature read's records, and `make fixture-bundle FIXTURE=<folder>` writes the fixture.
The run is named by `POLYSCORE_RUN_ID`,
`POLYSCORE_COHORT_SIZE`, `POLYSCORE_RANDOM_SEED` and `POLYSCORE_BASE_SNAPSHOT`;
`BASELINES_FLAGS`, `CALIBRATE_FLAGS` and `OVERWRITE` carry the flags the stages explain.
Measured 2026-10-06: a second run id from the same base reproduces the first byte for
byte, which is the §11 determinism check through the other front door. The README's
*Running the pipeline* has the variable table. `make gold-import` and `make gold` are run by
hand once the adjudicator has closed the verdict table, and are not part of `make all`.
