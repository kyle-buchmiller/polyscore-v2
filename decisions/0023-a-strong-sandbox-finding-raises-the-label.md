# 0023 — A strong sandbox finding raises the label

- **Status:** Accepted
- **Date:** 2026-12-20
- **Affects:** `specs/01-estimand.md` (§3; version 11), `specs/03-labels.md`,
  `specs/04-pipeline.md` (stage table; 03a · sandbox findings; 03 · label),
  `specs/06-signals.md` (§5), `specs/02-data.md`, `src/polyscore_v2/config.py`
  (`ESTIMAND_VERSION`, `LABEL_SANDBOX_SCORE`), `src/polyscore_v2/labels.py`,
  `src/polyscore_v2/sandbox.py`, `pipeline/03a_sandbox_findings.py`, `pipeline/03_label.py`,
  `pipeline/05_split.py`

## Context

The movement rule is weakest exactly where the score matters. On the hand-checked slice of
run `forced-c`, of the hard-band files the rule calls benign, 43% are malicious and 17% are
benign. The rule reads the same engines a second time, so it cannot see what they never saw.

Where the platform detonated a file, the pool row carries the sandbox's report, and a
report scores the detonation from 1 to 10. The project owner proposed letting that report
stand as the label where one exists. The comparison that tests it was already on record:
181 of the slice's 200 files have a report, and 163 of those have a decided verdict. With
`unwanted` counted as malicious ([`0020`](./0020-unwanted-counts-as-malicious.md)):

| Sandbox score | Files | Malicious or unwanted | Benign | Movement rule right |
|---|---|---|---|---|
| 8 or more | 71 | 71 | 0 | 45 |
| under 8 | 92 | 73 | 19 | 55 |

A high score was right on every file, and 26 of those files are ones the movement rule
calls benign. A low score is no finding at all: four in five of the files that scored low
are malicious or unwanted anyway, because a sample that does not show itself in a sandbox
looks the same as a clean one. Read as three possible rules over the same 163 files:

| Rule | Labels that match the hand verdict |
|---|---|
| the movement rule alone | 100 |
| the sandbox decides wherever a report exists | 90 |
| the sandbox can only raise | 126 |

In the pool, 376,666 of 1,306,266 run files hold a scored report and 155,226 of those score
8 or more. Every report that names a family scores 8 or more.

## Decision

A file whose sandbox report scores 8 or more is `malicious`, at grade 2 and with reason
`sandbox`, unless the movement rule already put it in the positive class. A lower score
changes nothing, and neither does the absence of a report. What the movement rule said is
kept beside the label. A file with no band at T stays as it was.

The sandbox is an answer and never an input. A run labelled this way carries no column
read from a detonation report, so the answer still comes from somewhere the inputs did
not. A finding can still move a served score, through the combiner.

## Alternatives considered

| Alternative | Why not |
|---|---|
| The sandbox decides both ways, as first proposed | it matches the hand verdict on fewer files than the movement rule alone: 90 against 100. Silence proves nothing ([`06-signals.md`](../specs/06-signals.md#Signals-and-the-combiner) § 5, problem 4) |
| Leave the label as it was | the 26 files a high score corrects all sit on the benign side of the hard band, where the label is weakest |
| A lower cut | at 4 or more the rule would also relabel 8 of the slice's 19 benign files. At 7 it would relabel 4 |
| Read only the hard facts: a named family, a pulled configuration | a named family alone reaches about half as many pool files, and the files that score 8 or more without one were malicious or unwanted on all 55 decided cases |
| Sandbox columns as model inputs | not both at once. As an input a report helps only the files that were detonated before scoring. As an answer it corrects what every file's model is trained toward |
| The second sandbox's reports as well | never compared with hand verdicts. It waits for its own check |

## Consequences

- Estimand version 11. Stage 03a reads each cohort file's finding from the pool's day
  files, and stage 03 takes it with `--sandbox-findings`. A run without the argument is
  labelled by the movement rule alone, and its manifest says so.
- On the pool the rule moves 7,042 files from `benign` to `malicious` and 2,181 from
  `undecidable` to `malicious`. In the hard band that is 3,508 of 90,423 benign labels.
- **The reach is uneven.** Only a detonated file can be raised, and detonation follows an
  engine naming a family. The correction lands where an engine already said something, and
  38% of the hard band has a report. A random detonation arm
  ([`07-requests.md`](../specs/07-requests.md#Requests), R1) would even it out.
- **The score is a vendor aggregate and it drifts with the vendor's rules.** Among
  hard-band files the movement rule calls benign, 5% of the reports on files first seen in
  2023 score 8 or more, against 24% for 2025 and 2026. The findings manifest records report
  years and analyzer versions so a later reading can be compared.
- **The slice that tested the rule also chose it,** so it is no longer an independent check
  of it, and the benign side of that test is 19 files. The second hand-checked slice is the
  check that is owed.
- A raised row is `malicious`. The sandbox does not tell `unwanted` from `malicious`, so
  the `unwanted` share is read over the rows the movement rule labelled.
- A raised row belongs to neither group of the gold draw. A later draw has to place it.
- 874 pool files score 8 or more and have no band at T. They stay `undecidable`.
