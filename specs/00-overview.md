# PolyScore v2

**Scope**

What this repo is, what it is not, and how the pieces fit. Read first.

**Invariants**

- The deliverable is a **calibrated probability**, not a ranking wearing a percentage sign.
- The pilot's job is to walk the process and measure the constraints, **not** to ship a model.
- Nothing in this repo is interpretable without [`01-estimand.md`](./01-estimand.md#The-estimand).

**What this is**

PolyScore is a **second-order model**: it does not look at a file, it aggregates what
~40 antivirus engines *said* about that file. This repo rebuilds it so that its output
is a probability that can be checked:

<blockquote>
Of all FILE artifacts we score near <strong>0.40</strong>, drawn from a named reference
population, about <strong>40%</strong> are independently adjudicated malicious <strong>within 30 days</strong>
of first sighting.
</blockquote>

Every clause is load-bearing. *Independently* rules out labels derived from the model's
own inputs. *Named reference population* rules out a bare number. *Within 30 days* gives
"malicious" a date. And the claim is falsifiable, which is the point.

**Why a rebuild rather than a retrain**

The shipped model is a single logistic regression over one slot per engine display
name, frozen since 2023-09-26. Three defects make a retrain insufficient:

1. **The labels are derived from the features.** Ground truth was "≥3 engines called it
   malicious," and those same verdicts are the inputs. A model that perfectly reproduced
   the vote count would have scored flawlessly and known nothing about malware. Every
   metric that pipeline ever produced is uninterpretable for that reason alone.
2. **Clean, silent and unknown are the same number.** A benign verdict, an engine that
   did not answer, and an engine the model has never heard of all arrive as `0.0`. This
   is the structural cause of the constant `0.33460048640798623065` that every
   undetected file receives — it is `sigmoid(intercept)`, the model's fallback when no
   input fires.
3. **There is no calibration layer at all.** The output is raw `predict_proba`. Nothing
   ever mapped the model's numbers onto observed frequencies, so the word "probability"
   has never been earned.

A retrain reproduces all three with fresher coefficients.

**The two-stage shape**

```
engine evidence ->  base model  ->  raw score --+
                  (discriminates)                |
signature signals --------------------------> COMBINER -> coverage gate -> score record
sandbox signals ----------------------------->  (small,    (may refuse     (polyscore,
                                                 fitted)    to answer)      status,
                                                                            components)
```

Note: **"Rank" means two different things and they are not the same step.** The base model
*discriminates*: it emits a raw score whose **ordering** is the part that can be trusted,
which is what ROC-AUC measures and all it measures. It never emits a rank. The product
**ranking number** — a percentile of the finished `polyscore` over a named cohort — is
downstream of everything in this diagram and is not built yet
([`08-future-work.md`](./08-future-work.md#Future-work) F1). Ordering is a property of the score;
a rank is a separate artifact computed from the score plus a cohort.

The discriminator and the calibrator are **separately versioned** and fitted on
different data. The calibrator is the mechanism that makes the number a probability,
and it may only be fitted on independently adjudicated labels — see
[`03-labels.md`](./03-labels.md#Labels).

`polyscore` is the **combiner's** output — one calibrated number, composed from several
evidence sources, with the base probability and per-signal contributions exposed for
drill-down. See [`06-signals.md`](./06-signals.md#Signals-and-the-combiner).

Note: The combiner was dropped on 2026-12-21
([`0031`](../decisions/0031-there-is-no-combiner.md)). The score is the calibrated output of
the model, and the diagram above still draws the earlier shape.

The coverage gate is what permanently kills the 0.33 problem: when there is not enough
evidence, the system returns *no score and a reason* rather than a number.

**Repo layout**

| Path | Contents |
|---|---|
| `specs/` | Design contracts. Authoritative on intent. |
| `decisions/` | Dated decision records. Authoritative on why. |
| `pipeline/` | The nine numbered stages, run in order by a human watching the output. |
| `src/polyscore_v2/` | Shared code the stages import — config, io, db, features, labels, splits, metrics. |
| `tests/` | Guards against the specific failure modes named in the specs. |
| `data/` | Snapshots and outputs. Gitignored and reproducible; the manifest is the unit of reproducibility. |

**What the pilot is**

Ten thousand Windows PE files, end to end, to answer one question: **are our labels
good enough to build on?** The measurement that answers it is in stage 06 and costs no
model at all — see [`05-evaluation.md`](./05-evaluation.md#Evaluation).

A pilot that ends with "the labels are the bottleneck, here is the number that proves
it" has succeeded.

**Format**

The specs are written in [Spec Markdown](https://spec-md.com) and compile into one numbered
document, with this file as its root:

```bash
npx spec-md@3.1.0 specs/00-overview.md > build/polyscore-v2.html
```

Each spec is one top-level section, numbered by the number in its heading (`# 05. Evaluation`),
which is its file number. **Scope** and **Invariants** are unnumbered sub-headings. Spec Markdown
is stricter than GitHub's Markdown in ways that go wrong without an error, so:

- an aside is a `Note:` paragraph; there are no `>` block quotes and no `---` rules;
- a list item is one paragraph, and no wrapped line begins with a list marker;
- a heading carries no inline markup;
- outside code, braces and an underscore inside a word are escaped, and so is the colon when
  a paragraph opens with one capitalised word and a colon (`Rules\:`);
- a table cell is never empty (`&nbsp;`);
- a link to another spec names the section, `[labels](./03-labels.md#Labels)`, so it resolves
  inside the compiled document.

# [The estimand](./01-estimand.md)

# [Data](./02-data.md)

# [Labels](./03-labels.md)

# [Pipeline](./04-pipeline.md)

# [Evaluation](./05-evaluation.md)

# [Signals and the combiner](./06-signals.md)

# [Requests](./07-requests.md)

# [Future work](./08-future-work.md)

# [Extraction runbook](./09-extraction-runbook.md)

# [Estimand B: settled-state labels over a decade](./10-estimand-b-settled-state.md)

# [Extraction runbook: Estimand B](./11-extraction-runbook-b.md)

# [The API slice — the pilot's source while the replica is out of reach](./12-api-slice-pilot.md)

# [The rescan pool — runs from files that already have a later scan](./13-rescan-pool.md)

# [The bundle — a model as files a scorer reads](./14-bundle.md)

# [Open questions](./99-open-questions.md)
