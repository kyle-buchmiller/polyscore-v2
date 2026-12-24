# 99. Open questions

Known follow-ups — decisions **we** owe. Move an item into a spec once it is decided, and
record the decision in `decisions/`.

Asks on **other teams** live in [`07-requests.md`](./07-requests.md#Requests). If an item needs
somebody else to build something, it belongs there, not here. Work that only becomes
*possible* once the retrain succeeds lives in [`08-future-work.md`](./08-future-work.md#Future-work) —
this file is what blocks us now.

## Blocking the pilot

- **Cohort volume.** Does the estimand §1 population (customer-submitted PE, feeds
  excluded, post-2026-09-08) actually yield 10,000 files in a sensible window? If not,
  which compromise — widen the window, or admit feed rows and record the skew?
- **Gold slice ownership.** Who adjudicates the 200 files, against what written rubric,
  and where do the labels live? Nothing in this repo produces grade-3 labels today. **Partly
  decided 2026-11-12:** Kyle Buchmiller leads the adjudication; the 200 are drawn
  (`03b_gold_draw.py`, [12 § Forced rescans](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)). **Answered
  2026-12-01:** the conventions that apply the rubric are written
  ([03 § How the gold slice is adjudicated](./03-labels.md#How-the-gold-slice-is-adjudicated)),
  stage 03c imports the signed-off table as grade-3 rows, and stage 07c reads it. Still
  open: a second adjudicator for the inter-analyst agreement below.
- **Engine clustering.** The label rules require counting *independent clusters*, not
  engines. The similarity work exists in `polyscore-pipeline` but is orphaned; it needs
  porting or replacing.
- **The label-gap tolerance (`horizon_max_days`) — now known to be load-bearing.**
  Measured on stage 2026-09-29 over a 2024–2026 window: the nearest scan at or after T+30
  had a **median gap of 92 days for contested artifacts and 218 days for consensus-clean
  ones, with a maximum of 518 days.** So "nearest scan after the horizon" is routinely
  *hundreds* of days out, and an unbounded rule would have produced a column mixing T+31
  and T+518 labels. The bound is not theoretical.
  **And the gap correlates with the band** — contested artifacts are rescanned far sooner
  than clean ones, presumably because they are more interesting. That is the correlation
  §4 warns about, observed. Whether it holds at prod volume is the thing to check.
- **The label-gap tolerance (`horizon_max_days`).** T+30 is a target, not a floor, so the
  draw bounds how far past the horizon a label may be taken. The bound is provisionally 90
  days and is meant to be set from the gap distribution stage 02 reports. Two outcomes
  change the plan rather than the parameter: a p90 far beyond the horizon means most labels
  are not T+30 labels, and gaps that are systematically longer for contested artifacts than
  for consensus ones mean the heterogeneity tracks difficulty. The rescan pool keeps every
  gap ([13](./13-rescan-pool.md#Deviations)): no cap, chosen 2026-12-15, with stage 07's
  by-gap table as the check. Under the split by date the folds differ in gap by
  construction, since the oldest files carry the longest gaps, so the table is read with
  that in mind.
- <del>**The §9 band thresholds, and the answering-engine floor.**</del> — **revised 2026-11-03,
  by judgement** ([`0012`](../decisions/0012-band-edges-halved.md)): the edges are halved
  to `0.1` / `0.4` with consensus malicious at `m ≥ 0.5`, because nothing on this roster
  reaches `m = 1` at normal coverage; the floor is provisionally 10. What is still owed is
  the measurement that confirms or moves them: the per-band **T+30 flip rate** on the
  prod base, the realized shares against the targets, and the answer-count distribution
  that sets the floor properly. The 45% contested share remains an assertion.
- **Where the known-good arm is actually sourced.** [`0006`](../decisions/0006-stratified-sampling-with-recorded-inclusion-probabilities.md)
  fixes the containment rules and the value ordering — hard negatives over signed
  commodity binaries — but names no owner and no corpus. R9 is the ask; this is the plan
  that has to sit behind it.
- **How the signature bands are applied.** Leadership requires three pinned outputs on
  signature state — 0.0 trusted source, 0.1 vendor-signed, nothing unsigned below 0.33
  ([06 § 8](./06-signals.md#Signals-and-the-combiner)). A rule layer after the combiner is the proposed shape. Owed:
  the definition of *valid signature* in DN-8374's terms (weak digest? expired but
  countersigned?); the trusted-source list and its owner (R9); whether known-good rows move
  from NULL (R4) to 0.0; how a pinned value is shown in `components` when it has no logit;
  and the reliability report that checks 0.0 and 0.1 against T+30 outcomes.

Note: The combiner was dropped on 2026-12-21
([`0031`](../decisions/0031-there-is-no-combiner.md)). The bands in the last item are later
work, and that decision does not settle them.

## Blocking the composite

The platform capabilities the composite depends on have moved to
[`07-requests.md`](./07-requests.md#Requests) — they are asks on other teams rather than decisions
we owe. Specifically R1 (random detonation arm), R5 (bulk sandbox reports), R7
(certificate reputation) and R8 (engine independence clusters).

What remains ours to decide:

- **Who sets the provisional combiner coefficients**, who reviews them, and what marks a
  score `calibration: provisional` in the API. Decision 0005 fixes the posture but not
  the owner.
- **One combiner or one per coverage tier.** Deliberately left data-driven: fit one, report
  calibration per tier, split if the curves diverge. Somebody has to actually look.

Note: The combiner was dropped on 2026-12-21
([`0031`](../decisions/0031-there-is-no-combiner.md)), so there are no combiner coefficients
to set and no combiner to split by tier.

## Verify against prod before stage 01 runs

Cheap `SELECT`s that each decide a filter. None needs a model, a label or a decision —
only access.

- **`SELECT name FROM scan_configs;`** — the four names are a seed, and the table is
  mutable. The feed filter rests on this list being exhaustive.
- **`extended_type` distribution** for `mimetype = 'application/x-dosexec'` — decides
  whether a `LIKE 'PE32%'` pre-filter has acceptable recall, and whether 64-bit `PE32+`
  and `.NET` variants are described as expected. Affects recall only; ES is the real gate.
- **The prod `AKM_API_KEY`** — needed to exclude internal re-submissions by `api_key`.
  Without it, some `ai instance rescan` traffic stays in the cohort.
- **ClickHouse `hash_searches` retention** — no `TTL` in the migration, so the window is
  unknown. Gates F11.
- **Which community polyfeeder submits into** — a per-sink DB config, not a static value.
  If feeds land in a private community the `_public` filter already excludes them and the
  `scan_config` filter is belt-and-braces; if not, both are load-bearing.
- <del>**`any_detections`**</del> — **settled 2026-09-29 on stage.** The column is `NOT NULL
  DEFAULT false`, so it is non-null on every row *by default* and never set true (519/519
  non-null, 0 true). Both code reads were partly right: it is defaulted, not assigned. It
  carries no information — use the `detections` JSONB.

## Surfaced by the Datadog counter, 2026-10-05

- **Who is `plan:other`?** It is ~90% of all rescans (in ~500/day batches) and ~97% of
  customer `default` submissions, including a **180,281-row spike on Oct 4**. `other` means
  "not in `metrics._KNOWN_PLANS`" — a legacy or custom plan, an internal account that does
  not use the AKM key, or an integration. Until it is identified, the §1 "customer"
  population and the natural-rescan training arm are both mostly *this one account*, and
  the reference population's meaning depends on what it is. AKM / billing can answer from
  the account number; the counter cannot.
  **Start with the two names the code already knows about.** The comment on
  `_KNOWN_PLANS` in `artifact-index/src/artifact_index/metrics.py` says real AKM responses
  carry plan names absent from `settings.AccountPlans` — it names **`'Polyswarm Internal'`**
  and **`'Free Trial'`** — and those are exactly what collapse to `other`. A ~500/day batch
  rescanner and a 180k single-day dump both read as *internal tooling on a non-AKM-key
  account* far more than as a trial user. If that is what it is, the §1 "customer"
  population is largely us, and `actor_tag` needs a second internal marker beyond the one
  API key.
- **The Oct 4 spike.** 180k `default` submissions in one day against a ~3k baseline. Bulk
  upload or a job. If it recurs, the §1 window's composition is dominated by such events
  and §9's draw should stratify on submission-day volume as well.
- **Why zero `actor:internal`.** No `ai instance rescan` or `process-backlog.py` traffic in
  six days is plausible, but worth confirming the AKM key comparison in `actor_tag` is
  actually matching in prod — if it is not, internal rescans are being counted as `user`
  and the "organic" numbers above are inflated.

## Surfaced on stage, 2026-10-05

- **Closed the same day — the base pull is chunked** (`02a_frame_chunk.sql` per week of
  `created`, `02b_label_chunk.sql` per 5,000 artifacts via `unnest()`, resumable from a
  cache; the survey is `01_extract.py --sample-pct N --survey`). What was found:
  **The monolithic base pull does not scale, and the survey only does because it samples.**
  The feeds-in survey over the stage window (1.22M revealed-with-assertions artifacts) blew
  a 30-minute statement timeout. `EXPLAIN` says why: `first_ever` is a second full
  sequential scan of `artifactinstance` hash-joined to all of `scoped`, aggregated through
  an 8-partition disk spill, and every downstream CTE (label scan, verdict counts) is a
  per-artifact index nested loop — cost scales with the whole population. The survey now
  takes `survey_sample_pct` (deterministic by `hashtext(sha256)`), which is legitimate for
  shares and percentiles. **The base pull cannot sample** — `π` needs every labellable row —
  so `02_base_pull.sql` as one statement is the step that will fail first on prod, where
  `artifactinstance` is tens of times larger. The restructure is the pattern the assertions
  pull already uses: one scan statement (`scoped` + `first_ever` → sha256, T, scan\_config,
  to the client), then **chunked per-artifact statements** keyed `= ANY(array)` for the
  label scan and the verdict counts, then the assertions chunks. Bounded statement time,
  resumable by chunk, and no single statement anywhere near a timeout. On prod, `first_ever`
  over *all time* also needs either an index that serves `(sha256, completed)` or a bounded
  lookback — and a lookback is a semantic change to "first sighting" that must be written
  down before it is coded.
- **Stage cannot speak to §1 at all — and barely to §10.** Its `default` traffic is 1.13M
  never-completed instances over 68k artifacts with 2,681 ever revealed — the same test
  hashes stored over and over — and its feeds are scanned once and never again: the full
  chunked pull found **32 labellable artifacts in 679,053** (19 customer, 13 feed). Stage
  rehearses every mechanical step of the pipeline, which it now has (01a → 09 on that
  base, 2026-10-05), and nothing about the customer population, calibration, the
  validation arm's selection question, or any number worth quoting. The first real
  numbers are prod's.
- **A rehearsal base can be stale in a way nothing flags.** The 25-row stage base predated
  decision 0010 and carried `pe_gate: skipped-REHEARSAL`; the draw, the stability runs and
  `02_compose` all ran happily on it. **Closed the same day:** `sql.base_query_drift`
  re-renders the query on disk with the base's own recorded variables and compares hashes;
  `01b_draw.py` refuses a drifted base unless `POLYSCORE_ALLOW_STALE_BASE=1`, and says why.

## Blocking a real model

- **Admitting the injection arm into a run.** Stage 00c writes the arm beside the cohort
  ([12 § The injection arm](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach), [0015](../decisions/0015-injection-arm-from-the-index-authenticode-and-virustotal.md))
  and nothing downstream reads it yet. Owed, in one change: 03 labels an
  `injected_known_good` row `benign` at grade 2 by attestation instead of `undecidable /
  no_label_scan_assertions`; 06 fits the injected-vs-organic probe it reports as `n/a`
  today (the §9 gate at 0.6 AUC); and every `1/pi` weight in 02, 05, 06, 07, 08 and 09
  reads the arm's NaN as zero, so it trains and never counts in a prevalence or a
  reweighted metric — one helper, six call sites. Whether the arm's clean rows should be
  capped so they do not swamp the few flagged ones is the same decision.

- **The provisional label restates the T band (measured 2026-11-10 on the forced
  cohort, [12 § Forced rescans](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)).** Baseline 3 scores 0.999 AUC
  on validate, estimand §8's stop. Under [0011](../decisions/0011-provisional-pilot-rules.md)
  benign means no malicious verdict at the label scan and malicious means a specific-family
  consensus, so the band at T decides the label almost everywhere: 896 of 920 benign were
  below 0.1 at T, 34 of 4,798 malicious were. At a 54-day gap the engines rarely resolve a
  contested file (3,890 of 4,573 stay contested; 133 go clean), so the rule leaves 3,664
  files undecidable, the very files a score is for. Open, in order of cost: a benign
  definition that reads retraction and a malicious one that reads convergence rather than
  the level at the label scan; a longer horizon (does the contested band resolve at 90 or
  180 days?); gold labels for the contested band (the 200-file slice above). Until one of
  these lands, no model trained on this run measures anything, and the incumbent cannot be
  compared either. **Decided 2026-11-10 by [0016](../decisions/0016-convergence-label-and-within-band-gate.md)**:
  the answer column reads movement between the scans (growth is malicious, no growth is
  benign, `stayed_contested` provisional) and the gate is scored within band — measured at
  0.58 for the count and 0.84 for a model on engine identities in the contested band.
  Implemented and rerun 2026-11-12 ([12 § Forced rescans](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)): the
  count reads 0.577 in the contested band on train + validate and the models 0.73 on
  validate; the noise band measured the same day (5 × 5 family-grouped folds) puts the
  model's lead at +0.12 for (b) and +0.28 for (c) with the worst repeat still ahead, so
  §8's proceed condition holds. The panel confirms the provisional negatives. **Read
  against gold 2026-12-02:** it holds on the cheap label only, and the provisional
  negatives are mostly not benign (the next item).
- **The cheap label of the contested band does not stand for malice (read against gold
  2026-12-02, [12 § Runs](./12-api-slice-pilot.md#Runs)).** A file whose detections grew
  is never `benign` in the gold slice and `malicious` for fewer than two in five; a
  provisional negative is `benign` for about one in six and `malicious` for more than two
  in five, and 0.85 of the band's `malicious` files carry it. On adjudicated labels
  neither model beats the count, so §8's proceed condition is not met there. Open, in
  order of cost: a rule that keeps more of what the two scans hold (the count at the later
  scan reads 0.88 against gold where the count at T reads 0.70, a side reading found after
  the first look); a provisional negative that is left unlabelled rather than trained as
  `benign`; the T+90 and T+180 panel; a second kind of evidence at grade 2. Whatever is
  chosen is written down before it is scored, and it is scored on gold files that have not
  been looked at: the 200 have. A new draw is cheapest before 2026-12-07, when the
  window's first files leave the frame.
- **What the score says about an `unwanted` file.** 0.274 of the contested band is
  `unwanted` by the gold slice, and no scorer separates `unwanted` from `malicious` there
  (the count 0.430, the incumbent 0.322, (b) 0.483, (c) 0.398). Estimand §3 reports the
  class as a rate and trains on neither side of it. At this rate the choice between
  scoring it as `malicious`, as `benign`, or as a class of its own decides what the score
  means in the band.
- **Files that cannot start.** 34 of the 200 gold files, 0.167 of the band, are pieces cut
  from larger files or truncated programs, `undecidable` by the rubric. The byte reader
  calls 30 of them undecided and keeps them, so they train today under the cheap label.
  Since the revision of 2026-12-23 the gold table labels 29 of them `malicious` by their
  content ([`0035`](../decisions/0035-the-content-rule-goes-onto-the-first-slice.md)).
  Open: whether the frame keeps them, and which label they carry if it does.
- **Files or programs as the unit.** Two programs hold 72 of the 100 gold files whose
  detections grew, and three programs carry the size of the models' deficit against gold.
  Counting files lets a few bulk programs define the label and the metric. The
  program-level numbers are in [12 § Runs](./12-api-slice-pilot.md#Runs); the unit of the
  wider-window run is not decided.
- **The program key of the gold reading.** Stage 07c is given its program table
  (`--programs`), built outside the pipeline. The table and the header build id do not
  recognise every copy: five adjudicated programs span two to six keys each, so a copy of
  theirs that is not a gold file is not held out with them. Dropping every row that shares
  a family string with a gold file leaves the direction unchanged. A pool run that reads
  the pilot's slice (`--slice`) has the table for the pilot's files alone: a copy elsewhere
  in the pool is held out only when it shares a header build id with a file of the gold
  file's program. `--hold-family` is the check on what that leaves. Three guards are also
  owed and change nothing today: the header ids are read last line wins with no check of
  the reader's version, the labels are not checked against the hash the draw recorded, and
  (c)'s fold-seed spread is printed but is in no interval.
- **A one-month window has no temporal test fold.** SS5's 30-day gap pushes
  `test_not_before` past the window's end (1,671 rows dropped in the gap, test n = 0); only
  the random split has one. Either the frame spans three months or more (an earlier
  slice month, rescanned under the same rule, with its longer gap recorded) or the split's
  gap and fractions are set for the window as a recorded deviation. Planned (Kyle,
  2026-11-18): once this pilot is through, the whole process is repeated on a wider window
  and the two are compared. The split by date alone
  ([0019](../decisions/0019-the-split-is-by-date-alone.md)) does not change this: the gap
  passes a one-month window's end under any forward split.
- **A gold slice with files on both sides of a date cut.** A slice that lies inside the
  test fold is read with the fold ([`0026`](../decisions/0026-a-gold-slice-inside-the-test-fold.md)). A slice drawn across the pool's dates,
  the blind `pool-a` draw included, has files on both sides of the cut, and stage 07c stops
  on it. Open: read its two parts apart, the test rows from the test read and the rest out
  of fold, as two numbers that are not pooled, or draw later slices from one side of the
  cut. Since the second opening the slice's test rows can be read from the kept scores
  ([`0027`](../decisions/0027-every-test-row-leaves-the-opening-with-its-score.md)) with no
  further opening; the rows before the cut are still unread. **Answered in part
  2026-12-23** ([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)): of
  the `pool-a` slice, the 52 files that are test rows of `pool-e` were signed off as a
  part, and stage 07c can read that part from the scores stage 09 kept. The other 148 files
  are not signed off, and how the rows before the cut are read is still open.
- **The content rule and the first slice.** From 2026-12-23 a file that holds intact
  malicious code is `malicious` whether or not it starts
  ([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). The slice of
  `forced-c` was signed off on 2026-12-01 under the convention before it, its 34 files that
  cannot start recorded `undecidable`. **Answered 2026-12-23**
  ([`0035`](../decisions/0035-the-content-rule-goes-onto-the-first-slice.md)): the rule is
  applied to that slice as a dated revision, 29 of its files became `malicious`, and the two
  slices carry the same label rule. The rule also covers a file that starts a clean program
  and carries malicious code no path reaches.
- **A file altered without malicious code.** The content rule makes a file `malicious` when
  it holds malicious code, reached or not. It does not say what a file is that was altered
  and holds nothing malicious: a vendor program with other vendor programs joined after it,
  or with a block of unreadable bytes that no code reaches. Seventeen such files were signed
  off `benign` on the first two slices
  ([`0035`](../decisions/0035-the-content-rule-goes-onto-the-first-slice.md)). The question
  was whether they stay `benign`, or leave it because a clean file has not been tampered
  with. **Answered 2026-12-24**
  ([`0036`](../decisions/0036-an-altered-file-with-nothing-malicious-stays-benign.md)):
  they stay `benign`. Alteration alone moves no label.
- **Two slices in one reading.** Each slice, and each part of one, is read by itself, with
  its own draw, its own weights and its own log. **Answered 2026-12-23**
  ([`0034`](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md)): slices are
  set side by side and never pooled. The draws come from different populations, one band of
  one run or every band of a fold, each with its own chances of being drawn, and the
  weights of a slice drawn across a fold would swamp the others.
- **The import and the reading of a slice drawn across the fold.** **Answered 2026-12-23**
  ([`0034`](../decisions/0034-the-import-and-the-reading-of-a-fold-slice.md),
  [`04`](./04-pipeline.md#Stage-contracts)): stage 03c imports a signed-off part of such a
  slice and fixes its weights, stage 07c reads the part in scopes, and the looks are logged
  beside the draw. Still open: the first reading of `test-a`, which waits for the sign-off
  of a part of it, and until then nothing of that slice is imported or read; whether a part
  of the slice serves as the calibration set, and with it every number that rests on a
  probability, under the item on the probability against adjudicated files in this
  section; and the top-up of the queue, the next item.
- **Topping up a slice drawn across the fold.** The order is made for it: more rounds only
  extend the queue, and a larger `--keep` changes no row recorded before
  ([`04`](./04-pipeline.md#Stage-contracts)). It is not built. Stage 03b stops when the
  slice has a draw, so nothing writes the rounds after the recorded ones, and nothing
  checks that the longer queue begins with the recorded one. A top-up past the files
  recorded per stratum is another matter: a later slice across the same fold excluded only
  the files recorded then.
- **The family key of the second reading.** Stage 09 reads the test fold a second time on
  the rows whose family is not in train
  ([0019](../decisions/0019-the-split-is-by-date-alone.md)), and the family is the modal
  family string at T ([0011](../decisions/0011-provisional-pilot-rules.md)). A name engines
  give to many programs counts as seen, and a file no engine named counts as not seen. A
  TLSH cluster or a program key would make the reading mean what it says. The key is one
  column for the whole frame (`splits.grouping_key`): once any row has a TLSH cluster, a
  row without one is its own family, and does not fall back to its `imphash` as §5 words it.
- **The random split draws from every row.** It holds rows of the temporal test fold in
  its train and validate files, so stage 07 fits `(b_random)` on them and prints its validate
  numbers before stage 09 opens the test fold. The look-once rule counts openings of
  `test.parquet` and does not see this. Open: draw the random split from the rows outside
  the temporal test fold, or fit `(b_random)` inside stage 09.
- **`--compare-runs` across runs that share files.** Stage 09 scores another run's model
  (b) on this run's test fold. Two pool runs hold the same files under different cuts, so
  the other run's train fold can hold this fold's rows, and nothing checks it.
- **What PolyScore v2 says about a memory image.**
  [0017](../decisions/0017-memory-images-are-not-training-material.md) takes memory images
  out of the training population (§10) and leaves the reference population (§1) alone, and
  a customer can submit one. The choices: score it like any other file, withhold the score,
  or give it a rule of its own. Each needs the image told from a file as built at analysis
  time, which is DN-8811's tag.
- **The gold slice after the memory-image rule.** 140 of the 200 files of `forced-a`'s gold
  slice are memory images by their bytes and are out of the training population; 60 remain.
  Answered 2026-11-23 (Kyle): the slice is topped up from `forced-c`'s contested band, the
  60 kept and 140 drawn with no rescan ([12 § Runs](./12-api-slice-pilot.md#Runs)), and the
  memory images are not adjudicated. How copies are judged, answered 2026-12-01: one
  verdict per program, each copy's own bytes checked against it
  ([03 § How the gold slice is adjudicated](./03-labels.md#How-the-gold-slice-is-adjudicated)).
  By the adjudicator's groups and the program keys together the 200 files are 66 programs.
- **What the byte rule cannot see.** A capture taken before the loader ran and written back
  into file layout at its link-time base has every field a file as built has, and so has a
  managed assembly rebuilt into file layout. 524 of `forced-c`'s 9,500 files show no
  evidence either way, 238 of them in the contested band: packed files, and files with no
  import table a reader can follow ([12 § Bytes decide](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)). Two
  independent reviews each found memory images the rules of the day had missed, so a third
  may too. Narrowing it further needs a signal outside the file's structure: the sandbox's
  own record of which artifacts it dumped, or DN-8811's tag once the upstream submitter is
  known. A re-draw after such a change is cheapest before 2026-12-07, when the window's
  first files turn 90 days old and start leaving the frame.
- **Undecided files in the training population.** The frame rule takes out what it calls a
  memory image and keeps the rest. By the one-file label 1,315 of `forced-c`'s 9,500 files
  are undecided, most of them with an overlay alone or no evidence
  ([12 § What one file can say](./12-api-slice-pilot.md#What-one-file-can-say)). Measured
  2026-11-23: without them the contested band reads count 0.705, (b) 0.852 and (c) 0.893,
  the same lead ([12 § Runs](./12-api-slice-pilot.md#Runs)), and the pilot trains on the
  cohort as drawn (Kyle, 2026-11-23). Open for the wider-window run: whether its draw
  keeps them.
- **Rebuilt captures and the frame.** A file presented to be executed or re-executed is a
  file as built, a rebuilt capture included (Kyle, 2026-11-21), and the one-file label
  follows that. The frame rule still takes every capture out: 339 examined files show a
  rebuilt import table and are out of frame, 292 of them as built by the one-file label.
  Open: whether the next draw keeps them, and whether a rebuilt capture that a sandbox
  wrote (161 of the 292 carry CAPE's section) counts like one a person made.
- **The presumption and the reviewed list.** Decision
  [0018](../decisions/0018-memory-images-are-told-from-the-bytes.md) is Proposed: it takes
  a 32-bit EXE off its link-time base for a memory image without a trace (33 examined files
  rest on that alone) and removes nine files by name on a person's reading. Both are Kyle's
  to accept or strike.
- **Inter-analyst agreement in the 0.3–0.7 band.** Never measured. It is the ceiling on
  calibration in the only region where a calibrated probability beats what exists today.
  A 200-file dual-adjudication pilot answers it cheaply and should precede any headcount
  request.
- **Randomised audit arm.** Calibration requires a probability sample of the deployment
  population with inclusion probabilities recorded *at draw time*. An unrecorded
  sampling probability cannot be reconstructed later. Estimand §9 now fixes this for the
  *training* draw; the audit arm is the same discipline applied to the **deployment**
  population, and it still has no owner.
- **The clock question — answered on stage, still open on prod.** Measured 2026-09-29
  against `us-stage-blue`: session `TimeZone = UTC`, median `completed - created` =
  **31.7s**, min **30.1s**, and **zero rows with `completed < created`**. So `created`
  (Postgres `now()`) and `completed` (Python UTC) are on the same clock there, and the lag
  matches `bounty_duration`. **Re-run on prod** — it is a server setting, not a code fact.
- **`delete_at` is written by nothing in `artifact-index`**, so whether another service or
  a retention job physically removes `artifactinstance` rows is unknown — confirm before
  relying on "history is never destroyed." Estimand B depends on the answer.
- **Reference-population remeasurement.** Measured 2026-11-09 through the API slice
  ([12 § Measured](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)): the pre-fix index held the *scanned* files,
  and about 35% of stored public PE files are ever scanned, so "37% indexed" was the
  scanned share, not a sampling loss. The §1 caveat should say so. Still open: stored-only
  files carry no PolyScore, so they fall outside §1 by construction; say that explicitly.
- **Natural rescans are too rare to label a 10k training cohort** (measured 2026-11-09,
  [12 § Measured](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)): about 10⁻⁴ of scanned public PE files get a
  later scan 30+ days after T. **Decided the same day by [0014](../decisions/0014-forced-rescans-for-the-training-arm.md)**:
  the training arm is labelled by forced rescans too. The *standing* source of
  time-separated labels at scale is DN-8721 (the label rescanner in artifact-index),
  delivered through the exporter DN-8712.
- **Arbitration as the label source.** The marketplace's own T + 14 d second look
  ([12 § Arbitration](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)) would be the free rescanner, but as deployed
  its ground truth is ClamAV's T verdict restated (983 of 983 agree), one arbiter never
  answers and one never votes. Open: fix and broaden the arbiter roster (engines whose
  knowledge moves in two weeks) versus the budgeted rescanner of DN-8721, or both.
- **PolyScore's input set is the reveal-time view, not the eventual assertions.** Measured
  2026-11-10 ([12 § deviation 5](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach)): artifact-index computes
  `detections` and the PolyScore once, in `post_reveal_tasks`, from the assertions the read
  replica showed when the reveal task ran; an assertion landing later reaches the assertions
  table only. On the cohort's T scans the column is short on 27% of files (by 1–2); on the
  pilot's forced rescans, submitted at one a second, on 67% (median 2, up to 12). Open:
  whether v2's T features are the reveal-time set (what the same hook would hand a deployed
  v2, and the only like-for-like comparison against `incumbent_polyscore`) or the eventual
  set, which needs the hook to move (score once the window's assertions are in, or re-score
  on a late one). Either way the forced scans' `label_polyscore` was computed on a thin set
  and is not an "incumbent at label time" baseline. Filed for the artifact-index team as
  DN-8723.
- **The sandbox label has only been checked on the slice that chose it.** A report scoring 8
  or more raises a label ([`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)), on the
  evidence of run `forced-c`'s hand-checked files, 19 of them benign. Open: the same
  comparison on the second slice once its verdicts are signed off; the second sandbox's
  reports, never compared with hand verdicts; the 874 pool files that score 8 or more and
  have no band at T; whether older reports, which find less, should be run again; and
  where a raised row sits in a later gold draw, whose two groups are the movement rule's.
- **What the refit leaves open.** The test fold is read on the model refitted through the
  validate window ([`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md)).
  Open: its calibrator is fitted on scores from models that did not see the row's family,
  where scores from models fitted before the row's date would be nearer to use, at a fit
  of the trees per month; the settings are the ones validate chose for a fit of 768,766
  rows on run `pool-e`, where the refit has 910,794, and whether it wants more trees is
  unchecked; and the label horizon is kept as a gap, although the pool's labels came in months
  after it, and on `pool-e` that leaves the 50,163 latest rows out of the fit.
- **One fit or several.** Three fits of the trees averaged beat any one of them
  ([`0024`](../decisions/0024-bounded-leaves-and-a-wider-tree-search.md)). Open: whether
  the served model is an average, which every stage that loads a model would then load.
- **The model that ships has no held-out reading.** It is fitted on every fold
  ([`0028`](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md)), so its
  number is the refit's. Open: the first reading on files scored after its fit, how many
  such files a band needs, and how long their labels take to come in; until then a fault in
  it could only show out of fold.
- **The probability against adjudicated files.** On the contested band's gold files the
  provisional probability averages 0.20 where 0.83 of the decided files are malicious or
  unwanted ([`13`](./13-rescan-pool.md#Pool-runs)). The order is right and the scale is not,
  so a colour line on the model's scale means little yet. Open: a calibration set of
  adjudicated files from every band, drawn with recorded odds, and its size. A slice drawn
  across the test fold holds files of every band, and the odds of each follow from what its
  draw records ([`0033`](../decisions/0033-a-gold-slice-drawn-across-the-test-fold.md)).
  Open with it: whether part of that slice serves as this calibration set. Any set of whole
  rounds of its queue is itself a stratified sample, so rounds named before a verdict is
  read can be split between calibration and reading without bias.
- **A score for ELF files.** The model is fitted on PE files. With the PE-only columns
  missing it trails a fit on the engine columns alone, and that fit does not beat the
  incumbent in the contested band, on a PE stand-in ([`13`](./13-rescan-pool.md#Pool-runs)).
  Open: labelled ELF files, static columns for them, and which engines answer on them.
- **A row built in production against the row the model learned from.** On training
  evidence the bundle's one-file path equals the training matrix, cell for cell
  ([`14`](./14-bundle.md#What-the-export-checks)). Production's evidence is not that
  evidence in four places: the two date-free signature facts are not stored, a stored import
  list can be shorter than the one training counted, three lief values came from another
  read than the rest, and a scan can hold two answers under one engine name
  ([`14`](./14-bundle.md#What-a-scorer-has-to-settle)). Open: each of the four measured by
  scoring the same files both ways, and how many files' scores move.
- **The engines of the fit are the engines of the row.** An engine with no column is left
  out of the row, counts included, and an engine that has stopped answering reads 0 in both
  of its columns ([`14`](./14-bundle.md#The-input-row)). Open: how fast the engines that
  answer drift from the 25 of run `pool-e`, what share of scans holds an engine outside
  them, and at what drift the model is refitted.
- **Thirteen static columns read 0 where their tool result is missing.** A missing
  exiftool or pefile result leaves every other static column empty. The model of run
  `pool-e` learned from rows built that way, so column rules 1 keep it
  ([`14`](./14-bundle.md#The-input-row)). Open: whether the next fit leaves those thirteen
  empty too, which is a new version of the column rules and never an edit under version 1.
- **A file outside the frame the model saw.** The manifest names the frame: PE files with
  at least 10 definite verdicts at first scan, memory images left out
  ([`14`](./14-bundle.md#The-manifest)). The bundle scores any row it is given. Open: what
  a file outside the frame gets, which is the scorer's rule and has to be recorded with
  the score.
- **The combiner's code is still in the repo.** The combiner was dropped
  ([`0031`](../decisions/0031-there-is-no-combiner.md)). Stage 08 still writes
  `combiner.json`, and stage 09 still loads it and passes each probability through
  `calibration.Combiner` with no signals, so no weight is applied. Open: one change that
  removes the file, the class, its tests and both stages' use of them. The pass takes each
  probability to log-odds and back and holds it a millionth away from 0 and from 1, so
  removing it can move a last digit, and a later opening is compared with the earlier one
  value for value.

## Deferred by decision

- **Real-time scoring moment** (submission + 15 min) — a different and harder problem.
- **Per-file-type subscore models** — share the ranker, split the calibrator; needs a
  typing-stability measurement first.
- **"System One" classifiers** for classification-string features — belongs after a
  valid score exists, not before.
