# 03. Labels

**Scope**

The label taxonomy, the independence grades, and how the pilot's labels are produced.

**Invariants**

- **The answer must come from somewhere the inputs did not.**
- Grade 0 is banned. Grade 1 may train and may never calibrate.
- The calibration and test sets take grade 3 only.

## The failure being avoided

The 2023 model's answer column was built by counting how many engines called a file
malicious and thresholding at three — using the very verdicts that are the model's
inputs. A model that perfectly reproduced the vote count would have scored flawlessly
and known nothing. Every metric that pipeline ever produced is uninterpretable for that
one reason.

Notably, the 2022 whitepaper **explicitly rejects** this method by name, listing
"combine malice labels from multiple anti-malware vendors" among approaches it
considered and discarded.

## Independence grades

| Grade | Where the answer comes from | May train | May calibrate / test |
|---|---|---|---|
| **0 — fatal** | a threshold on the same scan's verdicts | no | no |
| **1 — usable** | the *same* engines, read *30 days later* | **yes** | no |
| **2 — better** | a different modality: detonation behaviour, code-signing, curated known-good | yes | partially |
| **3 — gold** | a human adjudicating against §3 of the estimand | yes | **yes — only this** |

Grade 1 is the pilot's training label. It breaks the fatal circularity because the label
carries information the features do not — but it is still engine-derived, so it can
never validate a calibration curve.

Note: **Third-party aggregators sit at grade 1, not above it.** VirusTotal and its equivalents
look like a cheap way to make labels ascertainable, and they are not: their engine
rosters overlap ours heavily, so the same vendors supply our *features* and their
*consensus*, and the label becomes partly a copy of the input. A model trained that way
learns to predict what the overlapping engines said — something it already has — and
estimand §8's `>0.97` stop rule fires, correctly.

Note: The ceiling is structural, not incidental: **grade measures independence from engine
opinion**, so anything built out of aggregated engine opinion is capped at 1 however
mature the system producing it. It therefore cannot touch the actual bottleneck, which
is grade 3 — while the grade-1 path below already exists and costs nothing. Commercial
and contractual exposure is discussed in [`0006`](../decisions/0006-stratified-sampling-with-recorded-inclusion-probabilities.md);
the methodological objection stands on its own without it.

Note: Only two things raise the grade, and both are internal: **detonation** (grade 2) and
**adjudication** (grade 3, gated on R3). Detonation is read in one direction today: a
strong finding raises a label ([below](./03-labels.md#A-strong-sandbox-finding-raises-the-label)). A detonation that clears a file
stays gated on R1.

## Taxonomy

**Four labels for the pilot.** A seven-label taxonomy was specified first and collapsed;
what was folded, and why nothing was lost, is recorded below and in
[`0007`](../decisions/0007-four-labels-for-the-pilot.md).

| Label | Definition | Used for |
|---|---|---|
| `malicious` | meets the consent test in estimand §3 | **positive class** |
| `benign` | not harmful — whether positively attested or adjudicated | **negative class** |
| `unwanted` | PUP, adware, bundleware, disclosed miners, and legitimate tools frequently abused | **positive class**, with `malicious` ([`0020`](../decisions/0020-unwanted-counts-as-malicious.md)) |
| `undecidable` | evidence genuinely conflicts, or dual review disagreed | rate only |

Train on `malicious` and `unwanted` together vs `benign` ([`0020`](../decisions/0020-unwanted-counts-as-malicious.md)). Exclude `undecidable` from both classes
and **report their rates**, `unwanted` as a share of the positive class — the `undecidable` rate in particular is a finding, not a
nuisance: it measures how much of the problem is intrinsically ambiguous and therefore
caps how good any model can get.

### What was folded, and where the information went

Four labels is a claim about **how many categories a 10,000-file cohort can populate**,
not a claim that the world has four. Each fold either moved the distinction somewhere
better or removed something that was never a label:

| Was | Now | What happened to the distinction |
|---|---|---|
| `known_good` | `benign` | **Moved to the grade.** Positively-attested negatives (NSRL, valid signature from a known publisher, distro package) are grade 2; adjudicated-benign is grade 3; engine-derived benign is grade 1. The grade already carried "how good is this evidence," so a second label was duplicating it — and duplicated state drifts. |
| `dual_use` | `unwanted` | **Moved to a reason field.** Both are trained as malicious ([`0020`](../decisions/0020-unwanted-counts-as-malicious.md)), so the fold changes no behaviour. It does blur the rate, so stage 03 records a reason per row and the rate is reported decomposed. |
| `excluded` | *not a label* | **Moved to the cohort filter.** EICAR, test files and non-scannable artifacts were never candidates; stage 01 drops them and reports the count. Labelling them pretended they were in the running. |

`Label` in [`labels.py`](../src/polyscore_v2/labels.py) has exactly these four, and
`assert_pilot_labels` refuses anything else — so a pre-collapse label cannot reach a
training split by accident and silently join a class it was never meant to be in. The
fold map is kept in `PILOT_COLLAPSE` so re-expanding later is deliberate rather than
archaeological. **Re-expanding is a new estimand version, not a code change.**

### Reporting the rates

"Report their rates" needs a denominator, and the §9 stratified draw means there is more
than one honest answer. Report **three** numbers per rate-only label:

| Number | Denominator | Answers |
|---|---|---|
| **Raw** | the drawn cohort | how much *training data* we lost. This is the one that corrects "the 10k pilot" to its real size. |
| **Reweighted** | `1/π_i` over the draw | what fraction of *the population* is like this. **This is the one that is a ceiling** on production quality. |
| **Per stratum** | within each §9 band | a free sanity check — see below. |

Raw and reweighted differ, and the direction is predictable: §9 deliberately
over-weights the contested band at 45%, and `undecidable` concentrates in exactly that
band, since "engines disagree" is close to the definition of both. **So the raw rate
overstates the population rate**, and quoting it as a production ceiling would be wrong.

The per-stratum split is worth the line it costs: `undecidable` *should* be concentrated
in contested and near-absent at the consensus ends. If it comes back roughly uniform
across bands, the labelling is not tracking difficulty and the rule is wrong before any
model is fitted.

One caution on reading the `undecidable` rate at all: it is partly **our** artifact. Rule
4 below *forces* `undecidable` when a detection count oscillates, so tightening that
stability threshold moves the rate. It measures the label process as much as it measures
the files — useful, as long as nobody quotes it as a pure property of the corpus.

### Worked edges

A covert miner is `malicious`; a disclosed one is `unwanted`. PsExec is `unwanted` with
reason `dual_use` — an informed owner would consent to a sysadmin tool, so it is not
malicious, but it is not something to train a negative on either. A Cobalt Strike beacon
with an attacker's address baked in is `malicious` even though the framework installer is
`unwanted`/`dual_use`; configuration changes the answer. A legitimate signed DLL abused by
sideloading is `benign` — the file is fine, the campaign is not, and we score files.

## What actually changes between T and the label

Two different mechanisms move `m`, and they are not interchangeable:

| Mechanism | What it is |
|---|---|
| **Verdict flips** | an engine present at both moments gives a different answer — genuine learning, and retractions |
| **Engine turnover** | engines appear or disappear between scans; nobody changed their mind |

Measured on six stage artifacts 2026-09-30: **5 verdict flips, 10 engines joined, 4 left.**
Both are real and they are unevenly distributed — three artifacts saw no change at all,
two changed purely by flips, and one changed purely by turnover. Measured on prod, run
`forced-a` (9,500 files, label scans at a median of 54 days): **11,226 flips, 276 of them
retractions; 3,609 engines joined, 19,813 left, 121,200 stable.** Turnover is larger than
revision, and revision runs one way.

**For the label, turnover is fine.** We want the best available assessment at the horizon,
and more engines is a better assessment. The label does not care who supplied it.

**For any statement about *change*, turnover is a confound.** The churn rate (§4), the
retraction signal (R9) and "how much did verdicts move" all intend to measure engines
revising their opinions. Computed naively they would count an engine that simply showed up
late. So any such diagnostic must be computed over **engines present at both moments**, and
report turnover separately rather than folding it in.

The draw already carries what is needed — `n_definite` at T and at the label — so the
coverage delta is recoverable per row and should be reported alongside the churn rate.

## Producing the pilot's labels

1. **Rescan at the horizon** ([`0014`](../decisions/0014-forced-rescans-for-the-training-arm.md))
   and **read the movement, not the level**
   ([`0016`](../decisions/0016-convergence-label-and-within-band-gate.md); the rule is
   estimand §3). Engines accrue and do not retract, so the level at the horizon is the level
   at T plus growth and a label that reads it restates the features. Growth — `Δm ≥ +0.15`
   over the engines present at both scans, or `m` across 0.5 — is `malicious`; no growth is
   `benign`, firm when the file stayed clean or fell, **provisional** (`stayed_contested`)
   when it stayed contested, to be confirmed by the T+90 and T+180 panel or revised by the
   gold slice. A clean reading on fewer than ten definite verdicts is `undecidable`
   (`thin_clean`): below the coverage at which `m` means anything, it is neither.
2. **Count independent clusters, not engines.** Five detections are not five opinions if
   four of those vendors license the same signature feed. Three independent *clusters*
   is a far stronger bar at identical cost.
3. **Weight family specificity.** Two independent clusters naming a specific family is
   near-dispositive; five engines saying `Trojan.Generic` is weak. Generic and heuristic
   names are discounted.
4. **Require stability.** A count steady for weeks is settled; one oscillating between 1
   and 4 is `undecidable` rather than forced.
5. **Mine the retractions.** A vendor that detected a file and later *stopped* is
   actively asserting "we were wrong." These are the strongest negatives available and
   they land exactly on the hard cases. The old extraction already pulls them and throws
   the signal away. Measured on prod at 54 days they barely exist (276 of 11,226 flips),
   which is why the negative class is defined by the absence of growth rather than by
   retraction; a longer horizon may change that.
6. **Carve out a gold slice** — even 200 files, hand-adjudicated against estimand §3,
   drawn **at random** rather than from the interesting end.
7. **Let a strong sandbox finding raise the label**, and let a quiet one change nothing
   ([`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)). The next section is the rule.

## A strong sandbox finding raises the label

The movement rule reads the same engines twice, so it cannot see what they never saw. A
detonation report is the one other answer the platform already holds for many files, and
it is grade 2: a different modality. The label reads it **one way** ([`0023`](../decisions/0023-a-strong-sandbox-finding-raises-the-label.md)).

| The report | What it does to the label |
|---|---|
| scores 8 or more | `malicious`, grade 2, reason and source `sandbox`, unless the movement rule already made the file `malicious` or `unwanted` |
| scores under 8 | nothing |
| does not exist | nothing |

The asymmetry is the evidence, not a caution added to it. On the hand-checked files of
run `forced-c` that hold a report and a decided verdict, with `unwanted` counted as
malicious:

| Sandbox score | Files | Malicious or unwanted | Benign | Movement rule right |
|---|---|---|---|---|
| 8 or more | 71 | 71 | 0 | 45 |
| under 8 | 92 | 73 | 19 | 55 |

A sample that does not show itself in a sandbox looks the same as a clean file, so a low
score would relabel four files in five wrongly if it were allowed to clear them. Over the
same 163 files the movement rule alone matches the hand verdict on 100, a sandbox that
decides both ways on 90, and a sandbox that can only raise on 126.

What the rule keeps and what it refuses:

- **The movement rule's own answer stays in the row,** as `movement_label` and
  `movement_reason`, beside `sandbox_score`. A raised row can be found and undone.
- **The sandbox is never an input in the same run.** No column of the feature matrix reads
  a detonation report, so the answer does not restate the features.
- **A raised row is `malicious`.** The sandbox does not tell `unwanted` from `malicious`,
  so the `unwanted` share is read over the rows the movement rule labelled.
- **A file with no band at T is not raised.** Every reading is per band, and the label
  table takes the band from the movement rule's evidence.

Three limits travel with it. The reach is uneven: only a detonated file can be raised,
and detonation follows an engine naming a family
([`06-signals.md`](./06-signals.md#Signals-and-the-combiner) § 5, problem 1). The score is a vendor aggregate that
moves when the vendor's rules do, so stage 03a records report years and analyzer versions.
And the slice that tested the rule also chose it, with 19 benign files on the side that
matters most, so the second hand-checked slice is the check that is owed.

## Why the gold slice matters more than its size suggests

Two hundred files cannot train anything. What they do is **measure how wrong the cheap
labels are** — an error rate that is otherwise completely unknown and that caps model
quality. They also tell you whether the cluster threshold should be three or four, and
they are the only thing that can ever validate a calibration curve.

Draw at random. Adjudicating the files the model found interesting teaches you only
about the region the model already believed in — that is verification bias, and it is
how a system becomes confident about what it already thought.

A slice can also be drawn across every band of a run's test fold, where the slices before
it each cover the contested band of their own run. It is drawn at random within strata of
the band and the side of the cheap label, in an order whose every prefix is a sample, so it
can be signed off as far as the analysts got. The contract is stage 03b's in
[`04-pipeline.md`](./04-pipeline.md#Stage-contracts), and the reasons are in decision
[`0033`](../decisions/0033-a-gold-slice-drawn-across-the-test-fold.md).

## How the gold slice is adjudicated

The rubric is estimand §3's sentence and the four labels with their worked edges. The
conventions below are how the adjudication of run `forced-c`'s slice applied it. They are
written here so that a later slice is judged the same way and a convention can be
overruled in one place.

- **The file's own content.** The verdict is about what these bytes do when they run the
  way they are meant to run. The campaign, the publisher's reputation and what scanners
  call the file are context, never evidence.
- **The consent test separates `malicious` from `unwanted`.** Hidden or deceptive
  behaviour that serves someone else is `malicious`. A tool its owner runs knowingly for
  their own ends, with nothing hidden inside, is `unwanted`: a game cheat, a crack, a
  bundler with a visible offer. The same tool with a hidden payload is `malicious`.
- **An infected or modified legitimate program** is judged by the added code, which is
  what runs.
- **A loader or dropper** is followed as far as the bytes allow and judged by what ends up
  running. Where the payload is not in the file, a file whose evident purpose is to fetch
  or decrypt and run code covertly is `malicious` as a loader.
- **An intact file that needs a companion** is judged by what it is built to do, on either
  side: a signed launcher that needs its product beside it is `benign`, a side-loading
  loader whose payload file is missing is `malicious`.
- **A file that cannot start is `undecidable`,** in the rubric's own words, when its
  header does not load: a piece cut out of a larger file, a truncated or overwritten
  program. That it cannot start is shown from the header, not assumed. The report still
  says what the content is, so the label by content is kept beside the verdict.
- **A memory image** that slipped past the byte rules is judged by the program it
  pictures.
- **`undecidable` is a finding.** It is used when no label is more likely than not after
  the analysis is done, and the report says what is missing.
- **Copies share a verdict.** Files that are the same program get one analysis and one
  verdict, and each copy's own bytes are checked against it. Files that share only a stock
  stub, or only a symptom, are judged one by one.

The analyses are static: no sample is executed. Each verdict carries a confidence and a
report that names the convention that carried it, argues the nearest other label and says
what evidence would change it. The adjudicator of record reviews the rows that carry a
written case for another label and signs the table off, and stage 03c imports it
([`04-pipeline.md`](./04-pipeline.md#Stage-contracts)).

**Four rules are applied at the sign-off**
([`0032`](../decisions/0032-a-gold-slice-can-be-signed-off-in-part.md)). They were fixed on
2026-12-23, when the first part of the slice of run `pool-a` was signed off. A rule changes
the label of record and never an analyst's report. The table can carry what the analyst
concluded beside the label, and what the label rests on, and the import keeps both
([`04-pipeline.md`](./04-pipeline.md#Stage-contracts), 03c).

- **Malicious code is `malicious` whether or not it can run.** A file that holds code its
  analysis read as malicious does not stop being malicious because it cannot start, or
  because it starts a clean program and no path reaches the code
  ([`0035`](../decisions/0035-the-content-rule-goes-onto-the-first-slice.md)). An informed
  owner of a machine would not choose to run or keep it, and it may be the store another
  running program reads the code from. A clean file was born clean and has not been altered
  to hold such code. Where the analyst recorded such a file `undecidable` or `benign`, under
  the conventions above, the sign-off makes it `malicious`. Alteration alone moves no label:
  a file that was altered and holds nothing malicious keeps the label its content earns
  ([`0036`](../decisions/0036-an-altered-file-with-nothing-malicious-stays-benign.md)).
- **A label given to a file that does not run as it is stands.** The file keeps the label
  its analyst gave it.
- **A copy takes its twin's verdict when every code section equals the twin's.** The twin
  is a file an analyst read. A copy that fails that check gets an analyst of its own.
- **A third reader breaks a tie.** Where a second reader reaches another verdict than the
  analyst, a third reads the file, and its verdict is the label of record.

The slice of run `forced-c` was signed off on 2026-12-01, before these rules, with every
verdict as recorded. The first rule went onto it on 2026-12-23 as a dated revision
([`0035`](../decisions/0035-the-content-rule-goes-onto-the-first-slice.md)): 29 of its 35
`undecidable` files hold code their reports read as malicious and are `malicious`, and six
stay `undecidable`. A file that was altered, with nothing malicious in it, stays `benign`:
the seventeen such files on the first two slices keep their label
([`0036`](../decisions/0036-an-altered-file-with-nothing-malicious-stays-benign.md)).
