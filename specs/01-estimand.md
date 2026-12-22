# 01. The estimand

**Scope**

The eleven decisions that define what the number means. **Frozen.** Changing any of
them invalidates every result produced under the old version; bump the version at the
bottom and record the change in `decisions/`.

**Invariants**

- Written **before** any code, and not revised to suit a result.
- Every metric, gate and support answer elsewhere in this repo is defined relative to this file.
- A result quoted without naming the estimand version it was produced under is not a result.

## 1. Reference population

**Which files is this number a probability about?**

Windows PE files submitted to the **public community by customers — not by bulk feeds
— in a fixed, closed date window.** Feed rows carry `scan_config = 'feed'` and are
excluded.

*Why.* A probability is always a probability for a group; change the group and the same
model is wrong, structurally rather than approximately. The score's job is to answer
"should I care about this file somebody handed us." Bulk malware feeds are a different
question and they dominate volume, so leaving them in makes the base rate mostly a
measure of how many feeds are switched on — the 29:1 imbalance that broke the 2023
model.

*If volume falls short*, widen it — and record here that you did, and that the base rate
is inflated as a result.

*Counting rule.* **Per artifact, deduplicated on sha256 — never per scoring event.** A
file a thousand customers look up counts once. Per-event weighting would make the base
rate a function of who happened to be querying that month: a threat hunter bulk-checking
corporate software and a blue-team analyst working an incident pull it in opposite
directions, and nothing distinguishes them. It is also the weighting that makes 0001's
sentence literally true — the promise is "X% of *files* like this," not "X% of lookups
like this."

Note: **Known gap — files customers hold but never submitted.** A customer who finds a file
on their network hash-searches first, and uploads only if the search misses, *and*
policy permits, *and* they still choose to. Submissions are therefore approximately
`novel ∩ suspicious-enough-to-justify-the-paperwork`, and any file already in PolySwarm
is invisible to this frame even while sitting on a customer's disk — yet we serve a
score for it on every hash lookup. The frame describes what we *store*, not what we
*answer for*.

Note: This does not bind on the pilot. Per [`0004`](../decisions/0004-labels-time-separated-for-the-pilot.md)
the pilot's labels are grade 1 and may never calibrate, and the reference population is
the denominator for *calibration*. Settle it before calibration is real, not before
training is. The candidate fix — membership by lookup-or-submission, counted once, the
log answering "did anyone ask about this file" and never "how often" — is recorded in
[`08-future-work.md`](./08-future-work.md#Future-work).

### How this is enforced

**Not by the training frame.** §10 trains deliberately broader, so nothing about §1 is
enforced there. It is enforced in exactly one place: **stage 08 fits the calibrator on
the §1 subset of held-out data**, reweighted by `1/π_i`. The calibrator is two fitted
floats, and those two floats *are* this population's base rate — so §1 lives in the
serving path as a parameter, nowhere else.

Today that is prose plus a config flag (`reference_excludes_feeds`), not a guard. Unlike
the as-of rule, the label grades and the sampling bookkeeping, **nothing raises if the
calibrator is fitted on the wrong rows** — it would run clean, produce a healthy-looking
reliability diagram, and be wrong by a constant. Worth closing.

### One population is a choice, not a limit

Because the calibrator is a separate 1-in-1-out artifact, **several can exist over one
model with no retraining** — each is two more floats. That makes per-file-type, per
coverage tier, per-population and even **per-customer** calibration reachable
([`08-future-work.md`](./08-future-work.md#Future-work) F3, F4), tailoring what the number means to
the population a given consumer actually sees.

Three things bound it:

- **Labels, not compute.** Each calibrator needs its own held-out *adjudicated* set. The
  200-file gold slice split six ways is ~33 files and one or two positives per cell —
  unfittable. The real ceiling is R3's budget.
- **Routing must be stable and knowable at scoring time.** A file that moves between
  calibrators gets a different number with no evidence having changed.
- **Per-customer calibration trades away a property we have otherwise held.** Two
  customers would see two numbers for the same artifact. That is a defensible product
  decision — their populations genuinely differ — but it is in direct tension with
  "the score should not depend on who is looking," and it should be taken deliberately
  rather than arrived at. It is also only valid under *label* shift; if tenants differ
  in file-type mix rather than just base rate, a prior shift repairs the aggregate while
  making per-band calibration worse (F4).

The cheap first move is not to split at all: fit one calibrator, **report reliability per
group anyway**, and split only where the curves visibly diverge. That keeps it a
measurement rather than an architectural guess.

*This section describes how §1 is enforced and does not change what §1 decides, so it
carries no version bump.*

Note: **Date caveat.** Until early September 2026 an artifact only reached the metadata
index if something *came back* about it. A cohort drawn from the historical index
over-represents successfully-analysed files, which is the opposite of what the
negative class needs. Prefer a window after **2026-09-08**, or state the skew here.

## 2. Scoring moment

**At what instant is the evidence frozen?**

**Bounty reveal** — the instant the assertion window closes.

*Why.* It is the moment production already computes PolyScore, so results are directly
comparable to the incumbent, and engine evidence is naturally complete. A real-time
variant (submission + 15 min) is a genuinely different and harder prediction problem;
it is deferred, not dismissed.

## 3. Label definition

**What does "malicious" mean?**

An artifact is **malicious** if, run as intended in a typical environment, it does
things a fully-informed owner of that machine would not agree to, for someone else's
benefit — assessed as of a stated date.

Four labels, not two: `malicious`, `benign`, `unwanted`, `undecidable`. The positive
class is `malicious` and `unwanted` together, the negative class is `benign`
([`0020`](../decisions/0020-unwanted-counts-as-malicious.md)), and `undecidable` is reported as a rate.

*Why four and not seven.* A finer taxonomy was specified first — separating attested
`known_good` from adjudicated `benign`, `dual_use` from `unwanted`, and carving out
`excluded` — and was **collapsed for the pilot** ([`0007`](../decisions/0007-four-labels-for-the-pilot.md)).
Four is a claim about how many categories a 10,000-file cohort can populate, not about
how many the world has: at realistic prevalence the finer classes hold tens of files
each, which is too few to train on, too few to measure a rate from, and enough to make
every count look more precise than it is. Nothing was discarded — the attestation moved
to the **grade**, `dual_use` to a **reason field**, and `excluded` to the **cohort
filter**, where it belonged.

*Why `unwanted` is folded into the positive class and `undecidable` is not.* The fold
waited until its size was measured: `unwanted` is about 1% of the first pool run, and
against hand verdicts no scorer tells `malicious` from `unwanted`. A score consumer who
blocks on the number wants both caught ([`0020`](../decisions/0020-unwanted-counts-as-malicious.md)). `undecidable` stays out of both classes.
Excluding it from training does **not** exclude it from production — the model scores
those files anyway, having never seen one — so the rate is how that blind spot is sized.
Re-expanding the taxonomy is a new estimand version, not a code change.

### The pilot's answer column reads movement

Engines accrue detections and almost never retract them — on run `forced-a` 5.6% of the
verdicts present at both scans flipped, 276 of 11,226 flips toward benign — so a label
that reads the *level* at the horizon restates the level at T: the count of malicious
engines at T scored 0.999 AUC against it. The pilot's label therefore reads **movement**
([`0016`](../decisions/0016-convergence-label-and-within-band-gate.md)), over the engines
that gave a definite verdict at both scans so that turnover cannot pass for revision
([`03-labels.md`](./03-labels.md#Labels) § What actually changes). With `m_L` the malicious share
over the definite verdicts at the label scan and `Δm` the change in that share over the
engines present at both:

- **malicious** — consensus at the horizon (`m_L ≥ 0.5`), or growth: `Δm ≥ +0.15` (about
  two engines at the median coverage of 15), or `m` across 0.5 from below. The family
  routing of [`0011`](../decisions/0011-provisional-pilot-rules.md) still applies: a PUP or
  dual-use family consensus is `unwanted`.
- **benign** — no growth, and one of: stayed clean (`m_L ≤ 0.1` with at least ten
  definite verdicts; reason `stayed_clean`), fell (`Δm ≤ −0.15`; `fell`), or stayed
  contested (`stayed_contested`) — the last a **provisional** negative, the claim a rescan
  at this horizon can support, and the one the T+90 and T+180 panel passes and the gold
  slice revise.
- **undecidable** — below the floor: fewer than `LABEL_MIN_DEFINITE` definite verdicts at
  the label scan, or fewer than five engines present at both (`below_floor`); or a clean
  reading (`m_L ≤ 0.1`) on fewer than ten definite verdicts (`thin_clean`), which is not
  "stayed clean" and is not growth either.

The positive class is unchanged for a file that reaches consensus. What changes is the
negative class in the contested region, from "went clean", which does not happen within
the horizon, to "did not converge", which the horizon can show. The grade stays 1.

### A sandbox report can raise the label

Where the platform detonated a file, its report is evidence of a different kind: what the
file did, not what an engine said of it. The label reads that report **one way**
([`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)). A report that scores
`LABEL_SANDBOX_SCORE` or more, which is 8 on the sandbox's scale of 1 to 10, makes the
file `malicious` at grade 2 with reason `sandbox`, unless the movement rule already put
it in the positive class. A lower score changes nothing and neither does the absence of a
report: on the hand-checked slice every decided file that scored 8 or more was malicious
or unwanted, and so were four in five of the files that scored lower. A file with no band
at T stays as it was.

The sandbox is an answer here and never an input. A run labelled this way carries no
column read from a detonation report, so §3's answer still comes from somewhere the
inputs did not.

Full taxonomy, the fold map and the rate denominators in
[`03-labels.md`](./03-labels.md#Labels).

## 4. Horizon

**Malicious as of when?**

**T+30 days** from first sighting, with a **T+180** re-check on a subsample. Served by
**two arms with different label sources** — see below.

*Why 30.* Thirty days captures most detection accrual while still fitting inside a pilot.
The 180-day re-check yields the **churn rate** — the fraction of files called benign at
30 days that turn malicious later — which is a hard floor on the lowest score that can
honestly be emitted, and settles whether a true zero is reachable at all.

*T+30 is a target with a tolerance, not a floor.* No scan lands exactly on the horizon,
so the label comes from the **nearest scan at or after it** — but "at or after" cannot mean
*any* later scan. Detection accrual is roughly monotone, so a label taken at T+400 reflects
an order of magnitude more accrual than one at T+31; mixing them puts two different
measurements in one column. What matters is **homogeneity** — that every row's label is
the same measurement — not the integer 30. Exactly 30 is neither achievable nor required:
even a forced rescan is enqueued, queued, and runs a bounty window before it reveals.

### Two arms

The label serves two purposes, and they want different things
([`0010`](../decisions/0010-natural-rescans-for-training-forced-for-validation.md)):

| Arm | Label source | Gap | Selection | Size | Waits |
|---|---|---|---|---|---|
| **Training** | **natural rescans**, prod as-is | `[30, horizon_max_days]`, recorded per row | present — accepted and **measured** | 1M+ | none |
| **Validation** | **forced tranche rescans** | ≈30 | none — drawn blind to rescan history | 1–2k | 30 days, once |

**Why natural rescans can train.** The model learns `P(Y | X)` from the features at T.
Selection that operates through things visible at T — the band, the submitter, lookup
activity — is covariate shift, and conditioning on the features handles it. The dangerous
case is selection on *outcome given features*: someone rescanned because they already knew
it was bad in a way the T-features do not show. That cannot be reweighted away, because it
cannot be seen. It can only be **bounded empirically**, which is the validation arm's job.

Note: **Measured 2026-10-05, prod, six days:** ~360 natural rescans/day, **~90% from a single
`plan:other` account in ~500-per-day batches**, with enterprise contributing a steady
~23/day underneath. So "natural rescans" is, today, mostly one actor's job — its criteria
for what to rescan *are* the training arm's selection. The provenance probe should
predict `plan` as well as `provenance`; and identifying that account is on
[`99-open-questions.md`](./99-open-questions.md#Open-questions).

**What the base does and does not contain.** The base pull keeps only artifacts that
*have* a natural label scan in bound (`01_extract.py` keeps only frame rows the label chunk labelled), so §9's
`π` is the draw's inclusion probability *within the labellable population* — it undoes our
stratification, not the rescanner's selection. Un-rescanned artifacts appear in two places
only: the survey (`01_extract.py --survey`) counts them (frame against labellable, the coarse
per-stratum rescan rate), and a seeded **control sample** of them — T scan and assertions,
no label, sized by `POLYSCORE_CONTROL_SIZE` (default 10k), written by stage 01a beside the
base as `<window>.control.parquet` — is set aside for the probe below and never enters
training. Reweighting a labellable-population estimate to the full population needs a
second factor, `1 / P(rescanned | X)`, which is what that probe estimates.

**The rescan probe** (stage 06; a report, not a gate): a classifier predicting
*was-rescanned* from the T feature set, cohort against control. Near 0.5 AUC means the
rescanned subset looks random in feature space; high AUC is covariate shift — expected,
and handled by conditioning — and the probe's job is then to say *where* coverage is thin
(contested files are rescanned sooner, consensus-clean files hardly ever). Its fitted
propensity is available as an optional inverse-probability weight. It cannot see selection
on outcome given features; only the validation arm can.

**Why validation must be forced.** A forced rescan does not remove variance — it removes
**correlated** variance. Natural gaps are set by when somebody chose to look at a file
again, which correlates with how interesting it is, and therefore with the outcome.
Scheduled gaps are set by us and correlate with nothing about the artifact. A ±7-day spread
we created is harmless; a ±7-day spread that selected on interest is not. So the one place
the label must be unselected and homogeneous — the set we judge the model on — is the one
place we still force.

Schedule the validation rescans as **daily tranches**, each day's submissions rescanned 30
days later: ≈30-day gaps for every row at any size. The one-batch form at `max(T) + 30`
yields gaps spanning the freeze window and is the fallback when a scheduled job is not
available.

**What the two arms are honestly measuring.** Training is "state at T+[30, bound]";
validation is "state at ≈T+30". If performance holds across both, the heterogeneity and
the selection were benign. If it does not, that gap *is* the finding — and it was found on
two thousand artifacts and one 30-day wait, not in production.

### The bound, and the diagnostic it needs

The pipeline **records the realized gap per row** and bounds it above with
`horizon_max_days`. The bound is set from the gap distribution stage 02 reports, not
guessed — measured on stage, natural gaps ran 92 days median for contested artifacts and
218 for consensus-clean, so the bound is doing real work. And if gaps are systematically
longer for contested artifacts than consensus ones, the heterogeneity is correlated with
difficulty — the worst available shape for it, and a reason to stop.

The T+180 re-check is a **separate** measurement rather than a wider window: churn is the
thing being measured, so it cannot also be absorbed into the label. It is computed over
**engines present at both moments only** — an engine that merely showed up late is not a
revised opinion ([`03-labels.md`](./03-labels.md#Labels)).

Note: **This horizon is what constrains A to recent artifacts**, and it is not repairable by
choosing a different T. An artifact first seen five years ago, rescanned today, yields a
T+1825 label; and two scans thirty days apart in its third year give a clean gap and a
near-worthless label, because accrual is front-loaded and by then the verdicts have
stopped moving. The alternative — a **stability-based** label criterion that can use aged
artifacts — is drafted as [Estimand B](./10-estimand-b-settled-state.md#Estimand-B-settled-state-labels-over-a-decade) and run as an
explicit comparison ([`0009`](../decisions/0009-a-second-estimand-for-aged-artifacts.md)),
not as a replacement. A's churn rate is what should set B's convergence parameters, so
**A runs first.**

*Practical note.* The training arm needs no rescan — it draws from scans that already
happened. The validation arm uses `ai instance rescan <start> <end>` with start/end as
**timestamps**, one tranche per day, and harvests after the horizon.

## 5. Split policy

**How is the data divided so the test is honest?**

Forward in time, by scoring moment alone. Earliest ~60% train, next ~15% validate,
last ~25% test, with a gap of at least the label horizon between the end of training
and the start of testing. A cut is a moment, so rows that share one share a fold.

A family may sit on both sides of a cut
([`0019`](../decisions/0019-the-split-is-by-date-alone.md)). Production scores tomorrow's
files of the families it learned from yesterday, and the test fold keeps that. What a model
owes to having seen a family is measured and not designed out: **the test fold is read
twice**, on every row and on the rows whose family has no row in the train fold. The two
readings are quoted together, each beside its baselines. Family key: TLSH cluster, falling
back to `imphash`; a row with neither is a family of its own.

**The test fold is read on the model as it would be put to use**
([`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md)). Validate chooses the
settings. The model is then fitted again at those settings on the train fold and the
validate rows at least the label horizon before the first test row, so the gap above still
stands between the end of its training and the start of testing. The test fold's verdict
is that model's. The model fitted on the train fold alone is read beside it, and the
difference is reported. For the refitted model the second reading is on the rows whose
family has no row among the rows it was fitted on.

**The model that ships is fitted once more, on every fold**
([`0028`](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md)). The reading above is of the recipe as it stood on the test fold's first
day. A model released later is fitted at the same settings on the train, validate and test
folds together, once the test fold's reading has been kept. It has no held-out row of its
own. What is quoted for it is the refitted model's reading, and it is measured only when
files scored after it was fitted have their labels.

The naive random split is **also computed and reported, clearly labelled optimistic**.
The gap between it and the temporal split is a deliverable: it is what the model loses on
files later than everything it learned from.

## 6. Primary metric

**Which single number decides whether this worked?**

**ROC-AUC**, always quoted next to the baselines in §7, and **per band at T** — clean
(`m < 0.1`), contested (`0.1 ≤ m < 0.4`), leaning malicious (`0.4 ≤ m < 0.5`). The pooled
number is owned by the two consensus bands, where a hash lookup had already answered, and
sits near 1 under any sane label; it is reported after the bands, never as the headline
([`0016`](../decisions/0016-convergence-label-and-within-band-gate.md)).

Brier score and a reliability diagram are produced as well, but for the pilot they are
a **process demonstration, not a result** — with derived labels, a calibration number
measures agreement with our own label rule, not calibration.

**Accuracy is never the headline.** The 2023 model reported 0.9628; answering
"malicious" every time scored 0.9666 on the same data.

## 7. Baselines

**What must the number beat to mean anything?**

Printed first, always, so the model's number never appears alone.

| # | Baseline | What it tells you |
|---|---|---|
| 1 | Constant (always the majority class) | the absolute floor |
| 2 | Prevalence-random | confirms the plumbing is not inverted |
| 3 | **Count of engines asserting malicious at T** | **the one that matters** — the dumbest thing that could work |
| 4 | The incumbent PolyScore (stored per scan) | what we are replacing |

## 8. Decision rule

**What result makes us proceed, and what makes us stop?**

Decided **per band at T** (§6), the contested band deciding
([`0016`](../decisions/0016-convergence-label-and-within-band-gate.md)):

- **Proceed** if, in the contested band, baseline 3 lands in **0.5–0.8 AUC** — the count
  carries little where the count is similar by construction — **and** the trained model
  beats it by more than the seed-reshuffle noise band. The clean and leaning-malicious
  bands are reported the same way.
- **Stop and fix the labels** if baseline 3 exceeds **~0.9** in any band the model is
  trained on. The answer column is restating the input column inside the region where it
  should not be able to.
- **Stop and check the plumbing** if the model is near **0.5** in every band. Something is
  disconnected.
- **Hold out the coverage features** in a band where a model on the response pattern
  alone — which engines answered at T, verdicts ignored — exceeds **~0.75**: the model is
  identifying the file's source, not the file (§9's probe in its within-band form). That
  band's number is not quoted until the probe passes.

A model that merely *ties* baseline 3 within band is a real and useful result: it says the
rebuild's value lives in calibration and abstention rather than in ranking. The first
rule, pooled and with the stop at 0.97, fired on run `forced-a` at 0.999; the measurement
that replaced it is in 0016.

## 9. Sampling design

**How is the cohort drawn from the training population (§10)?**

Note: Not from §1. §1 is the *reference* population — the denominator that makes the
probability mean something — and it is deliberately narrow. What the model may **learn
from** is a different and broader question, answered in §10. Conflating them was a
defect in version 3 of this file.

**Stratified on engine agreement at the scoring moment, with every artifact's inclusion
probability `π_i` recorded at draw time.**

Let `m` = malicious assertions ÷ engines that **gave a definite verdict** (malicious or
benign), evaluated at the scoring moment. Engines that answered `unknown` (`verdict IS
NULL`) and engines that never responded (no row) are **excluded from the denominator**,
not counted as benign — collapsing either into `0` is the 2023 model's error.

Note: This matches the stored `detections` JSONB (`{benign, malicious, total}`, where
`total = benign + malicious`), so `m = malicious / total` — but **compute it from the
assertion rows, not from that column**: `detections` is recomputed by admin backfills
with nothing recording when, so it can be far younger than its own scan.

| Stratum | Rule | Target share |
|---|---|---|
| **Contested** | `0.1 < m < 0.4` | **45%** |
| Leaning malicious | `0.4 ≤ m < 0.5` | 15% |
| Leaning clean | `0 < m ≤ 0.1` | 15% |
| Consensus malicious | `m ≥ 0.5` | 10% |
| Consensus clean | `m = 0` | 10% |
| Injected known-good | not drawn — see below | 5% |

Shares are **targets for the draw, not claims about the world.** They are provisional
until stage 02 reports how many artifacts each band actually holds. A band that cannot
fill its share is *reported*, never quietly back-filled from another.

*Why consensus starts at half, not at unanimity.* On this roster a benign verdict is
mostly the absence of a signature — an engine with no coverage for the family, or none
for PE at all, answers benign — so `m` has a ceiling set by the roster, not by the file.
Nothing in the stage window reaches `m = 1` at normal coverage; the highest is 13 of 15,
and a file hand-verified as a covert miner sits at 7 of 13 definite verdicts, 40 of 69
on VirusTotal. The edges above are the first set divided by two, **set by judgement
rather than measurement** — they encode one engineer's perception of where consensus
ends on this roster, and the per-band T+30 flip rate on the prod base is what confirms
or moves them ([`0012`](../decisions/0012-band-edges-halved.md)). At the median
coverage of 15 they read as hit counts: 0 / 1 / 2–5 / 6–7 / 8 or more.

*Why stratify at all.* A flat draw at realistic prevalence yields too few positives to
fit anything, and gives no control over how many hard cases are present.

*Why on agreement rather than on the label.* There are no labels at draw time — that is
the entire difficulty. Agreement is visible at reveal, costs nothing, and correlates with
the label without being it.

*Why the contested band is over-represented.* It is the only region where a hash lookup
has not already answered the question, so it is where the score earns its keep. Drawing
the confident ends instead — "most-definitely-bad" and "most-definitely-good" — deletes
the middle, and a model that has never seen a hard case must extrapolate into exactly the
region where it is deployed. `P(Y|X)` survives such a draw; usable data in the deployment
region does not, and calibration there becomes unverifiable. This is the 2023 frame's
failure on a different axis: it filtered to malicious assertions before labelling and so
contained no artifact that nobody had detected.

*Why `π_i` is recorded.* **Reversibility.** One draw then serves both views — weight by
`1/π_i` for the natural-prevalence view that calibration and every rate metric require,
or take the raw stratified draw for the balanced view that training wants. This is
strictly better than `class_weight` or synthetic oversampling, which reach the same
balance irreversibly. **A draw made without `π_i` cannot be corrected afterwards by any
means**, which makes this the one decision here that is unrecoverable if skipped.

*Minimum answering engines.* `m` is meaningless when two engines answered — one verdict
moves it by 0.5. Artifacts below a floor of answering engines form their own stratum,
reported separately and never folded into a band by a noisy ratio.

Note: **Make the floor relative, not absolute.** Measured on six stage artifacts 2026-09-30:
typical coverage was **15–16 answering engines**, and the one artifact whose T scan
caught only **7** produced the sample's largest apparent change — `m` moved 2/7 → 7/14
with **zero engines changing their verdict**. The entire move was the engine sample
filling in, and the newcomers skewed malicious (5/7) against the originals (2/7).

Note: A flat floor of 5 would have admitted that artifact. A floor expressed as a *fraction of
typical coverage* would not. The floor is **provisionally 10** — two thirds of the
observed median of 15 — until the prod survey reports the answer-count distribution;
it is specified relative to that distribution, never as a bare count
([`0012`](../decisions/0012-band-edges-halved.md)).

Note: This is a *different* axis from the **coverage tier** in [`06-signals.md`](./06-signals.md#Signals-and-the-combiner),
which counts available *signal families* (signature, sandbox, static) rather than engine
responses. Both are routing keys and neither is a feature, but they partition the data
differently and must not be conflated.

### The injection arm

The 5% known-good slice is **not selected by PolySwarm's engines.** Its attestation is
external — NSRL joins against artifacts already held, a code-signing chain to a trusted
root confirmed by a second validator ([0015](../decisions/0015-injection-arm-from-the-index-authenticode-and-virustotal.md)),
vendor retractions, commodity package corpora, internal build artifacts — to cover a
negative class the platform's own verdicts cannot supply (R9). The files themselves may be
ones the platform already holds and scanned once; what makes a row "injected" is where its
label comes from, never a later scan. Three rules contain it:

1. **It never participates in prevalence estimation or `1/π_i` reweighting.** Its
   inclusion probability is undefined by construction. It anchors the feature space; it
   does not describe the population.
2. **It carries a provenance column, excluded from features.** If injected known-good
   arrives as a batch while malicious arrives organically, then tenant, timestamp,
   `scan_config` and coverage patterns separate the classes perfectly and the model
   learns the upload instead of the file.
3. **A provenance probe gates the run.** Train a classifier to predict injected-vs-organic
   from the *feature set*; above ~0.6 AUC the negatives are poisoned and the draw is
   rejected. The same probe answers the feed-vs-customer question.

*Value ordering inside the arm.* A negative's worth is inversely proportional to how
obviously benign it is. Unsigned internal build artifacts and vendor retractions are worth
more than signed Microsoft binaries, which anchor the bottom of the scale and teach little
else.

### Augmentation

Strata may be topped up as the draw proceeds. **Augment on counts, never on performance.**
"This stratum is below its target N" is a sampling decision. "The model does badly here"
is a result, and feeding it back into the draw spends the test set without anyone
noticing. The look-once rule in [`05-evaluation.md`](./05-evaluation.md#Evaluation) extends to
sampling decisions.

## 10. Training population

**Which files may the model learn from?**

**Every PE artifact PolySwarm holds inside the window that is a file as built — feeds
included, memory images excluded — plus §9's injection arm.** Deliberately broader than §1.

*Why memory images are out.* A memory image is a PE written out of a running process, not
a file anyone built or shipped, and a sandbox submits one per process and per run. Half of
run `forced-a` was copies of a handful of builds, and a model scored on them was scored on
recognising a program it had already seen
([`0017`](../decisions/0017-memory-images-are-not-training-material.md)). A near-identical
variant of a program that was submitted as a file stays, as a row of its own. How the two
are told apart is [`12`](./12-api-slice-pilot.md#The-API-slice-the-pilot-s-source-while-the-replica-is-out-of-reach) § Memory images are out of frame; whether
§1's number is offered for a memory image at all is open
([`99`](./99-open-questions.md#Open-questions)).

*Why it is a separate decision.* §1 answers *what the number is about*; this answers
*what the model may see*. They are different objects and forcing them to coincide buys
nothing: the reference population must stay narrow so the base rate describes files a
customer would recognise, while the model needs coverage of the feature space — above all
the contested region, which the customer-submitted frame is far too thin to supply. Feeds
are abundant and carry labels.

*Why this is statistically safe.* Selection that depends on the **features** rather than
on the outcome preserves `P(Y|X)`, so a model trained on a broader frame estimates the
same conditional. What broadening costs is coverage in the deployment region and the
ability to verify it — which is exactly what the guards below are for. Selection on the
**outcome** is a different matter and is handled by §9's recorded `π_i`.

*Why §9 is what makes this safe.* Without stratification, feeds would swamp the cohort:
they are ingested largely because they are known malware, so they arrive at near-unanimous
consensus and would pile into one band. §9 caps `consensus malicious` at 10% and holds
`contested` at 45%, so a broader frame fills the bands it can and the hard region keeps
its share. The two decisions are complements, not independent choices.

### Three guards, and the line they protect

1. **Feature hygiene.** No provenance-bearing column may become a feature — not
   `scan_config`, tenant, submission timing, ingestion path, `stratum` or `provenance`.
   Enforced by `FORBIDDEN_AS_FEATURES` and `BOOKKEEPING_NOT_FEATURES` in
   [`features.py`](../src/polyscore_v2/features.py). Without this the model learns
   *where a row came from*, and feed-provenance is a near-perfect proxy for the label.
2. **The provenance probe** (stage 06) extends to **feed-vs-customer**, not only
   injected-vs-organic. Above ~0.6 AUC the frames are separable from the features alone
   and training broad is not safe — fix the features or narrow the frame.
3. **The headline metric is computed on the §1 slice**, never pooled. A model that is
   excellent on feeds and mediocre on customer submissions must not be able to report a
   good number, and pooled metrics let it.

**The line: training may be broad, calibration may not.** Stage 08 fits the calibrator on
§1's population, reweighted by `1/π_i`. The model learns from everything; the probability
speaks about something specific. That separation is what keeps feeds out of the base rate
— so switching on a new feed contract changes what the model has *seen* and never what
the number *claims*, which was the whole objection to a store-wide reference population.

## 11. Scale and reproducibility

**How big, how often, and how do we know two runs are the same?**

**Cohort size is an environment variable. Extraction is two-tier. Every run is isolated
and comparable.** ([`0010`](../decisions/0010-natural-rescans-for-training-forced-for-validation.md))

### Two tiers

| Tier | What | Sampling | Cost | Frequency |
|---|---|---|---|---|
| **Base pull** | every eligible artifact in a date window, with its natural label scan and both scans' assertions | **none** — `π_base = 1` | one heavy query on the replica | rare; this is the reproducibility unit |
| **Run draw** | a §9-stratified cohort of `POLYSCORE_COHORT_SIZE` artifacts, drawn **locally** from the base Parquet with `POLYSCORE_RANDOM_SEED` | `π_run = π_draw`, recorded | seconds, no database | as often as wanted, **concurrently** |

The split is what makes the requirements true at once. Scaling from 10k to 1M is a change
to one variable, because the base already holds everything and the draw just takes more
of it. Retraining is quick because it never touches the database. Concurrent runs are free
because they read one immutable file. And "same runbook, same seed, same model" is only a
true sentence when the thing being sampled is a file that does not change — the database
returns different rows tomorrow.

### Isolation

Every artifact a run produces lives under `data/runs/<run_id>/`. The manifest carries the
**base snapshot's content hash**, the seed, the cohort size, the estimand version, and the
resolved `horizon_max_days`. Two runs that share a base and a seed must produce
**byte-identical** files; the manifest is how that is checked, and a mismatch is a bug in
the pipeline, never in the data.

### Process stability

§8 proceeds only when the model beats baseline 3 "by more than the seed-reshuffle noise
band". That band is now an operational number: run the runbook **N times with different
seeds**, evaluate every model on the one shared validation set, and report the spread —
of AUC, of per-artifact score, of rank order. That spread is the noise floor of the
*process*. A reported improvement smaller than it is not a result.

Two runs with the **same** seed are the determinism check and must agree exactly.

### What scale does not buy

**A million grade-1 labels are not a hundred times better than ten thousand.** Volume
tightens intervals, fills the contested band, and makes per-type and per-era splits
possible. It does not move the calibration wall, which is a property of label *grade* and
still waits on R3. Scale is worth having and must not be mistaken for progress on the thing
that actually limits the model.

### Two things that break at a million

`engine_metadata` is JSONB and can run to kilobytes per row; 30M assertion rows of it is
tens of gigabytes. The snapshot carries a **fixed projection** — `malware_family` and a
short named list — never the document. And 30M rows is past what pandas handles
comfortably: stage 04 pivots with arrow in artifact-keyed chunks rather than loading the
matrix whole.

**Estimand version:** `13` · frozen 2026-12-21 · unsigned

| Version | Change |
|---|---|
| 1 (2026-09-22) | §1–§8 established |
| 2 (2026-09-24) | §9 sampling design; per-artifact counting rule in §1 — [`0006`](../decisions/0006-stratified-sampling-with-recorded-inclusion-probabilities.md) |
| 3 (2026-09-24) | §3 collapsed to four labels for the pilot — [`0007`](../decisions/0007-four-labels-for-the-pilot.md) |
| 4 (2026-09-24) | §10 training population, separated from §1's reference population — [`0008`](../decisions/0008-training-population-is-broader-than-the-reference-population.md) |
| 5 (2026-10-01) | §4 split into a natural-rescan training arm and a forced validation arm; §11 scale and reproducibility — [`0010`](../decisions/0010-natural-rescans-for-training-forced-for-validation.md) |
| 6 (2026-11-03) | §9 band edges halved, consensus malicious at `m ≥ 0.5`; answering floor provisionally 10 — [`0012`](../decisions/0012-band-edges-halved.md) |
| 7 (2026-11-10) | §3 the answer column reads movement, not the level at the horizon; §6 AUC per band at T; §8 the gate per band, with the coverage hold-out — [`0016`](../decisions/0016-convergence-label-and-within-band-gate.md) |
| 8 (2026-11-18) | §10 memory images are out of the training population; on-disk variants of one program stay — [`0017`](../decisions/0017-memory-images-are-not-training-material.md) |
| 9 (2026-12-16) | §5 the split is by scoring moment alone; a family may sit in more than one fold, and the test fold is read twice — [`0019`](../decisions/0019-the-split-is-by-date-alone.md) |
| 10 (2026-12-18) | §3 `unwanted` counts as malicious in the training target; `undecidable` stays rate-only — [`0020`](../decisions/0020-unwanted-counts-as-malicious.md) |
| 11 (2026-12-20) | §3 a sandbox report scoring 8 or more makes the file malicious; a lower score changes nothing — [`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md) |
| 12 (2026-12-21) | §5 the test fold is read on the model refitted through the validate window, the horizon gap kept; its second reading is on families it was not fitted on — [`0025`](../decisions/0025-the-test-fold-is-read-on-the-refit.md) |
| 13 (2026-12-21) | §5 the model that ships is fitted on every fold once the test fold's reading is kept, and is quoted by the refit's reading — [`0028`](../decisions/0028-the-model-that-ships-is-fitted-on-every-fold.md) |

**Results exist under version 12.** Stage 09 opened the test fold of run `pool-e` on
2026-12-21 ([`13`](./13-rescan-pool.md#Pool-runs)). Version 13 changes nothing that reading
rests on: it says what becomes of the fold afterwards. A later bump must say which results
it leaves standing.

Record the signatory here when agreed. Any change to §1–§11 requires a version bump and
a record in `decisions/`.
