# 0032 — A gold slice can be signed off in part, and malicious content decides the label

- **Status:** Accepted
- **Date:** 2026-12-23
- **Affects:** `specs/03-labels.md` (How the gold slice is adjudicated),
  `specs/04-pipeline.md` (03c · gold import, 07c · gold, 09 · evaluate),
  `specs/05-evaluation.md` (Reading the gold slice), `specs/99-open-questions.md`,
  `src/polyscore_v2/gold.py`, `pipeline/03c_gold_import.py`, `pipeline/07c_gold.py`,
  `pipeline/09_evaluate.py`. Amends [0026](./0026-a-gold-slice-inside-the-test-fold.md).

## Context

A gold slice is 200 files. They are adjudicated blind, the project owner signs the verdict
table off, and stage 03c imports it. Stage 03c refused a table that did not hold every file
of the sheet, and stage 07c stopped unless every drawn file had a verdict.

The slice of run `pool-a` was drawn across the pool's dates, so it has files on both sides
of the date cut of run `pool-e`. Of its 200 files, 52 are rows of that run's test fold
([0027](./0027-every-test-row-leaves-the-opening-with-its-score.md)). On 2026-12-23 the
project owner signed off those 52. The other 148 are not signed off and stay blind.

Two things stood between that sign-off and a reading.

**The import and the reading took a whole slice or nothing.** Nothing could record that 52
files are closed and 148 are not.

**The scores of the 52 files were never written for stage 07c.** It reads a slice inside the
test fold from `reports/test_scores_<slice>.parquet`, and only an opening of the fold wrote
that file ([0026](./0026-a-gold-slice-inside-the-test-fold.md)). The fold of `pool-e` has
been opened twice. The second opening kept every row's score so that nothing those scores
can answer would be a reason for a third (0027), and a third is not allowed. The file for
`pool-a` was written at neither opening.

The sign-off also had to settle how four kinds of row are labelled: a file that holds
intact malicious code and cannot start, a file that was given a label although it does not
run as it is, a copy that no analyst read, and a file on which a second reader reached
another verdict than the analyst. On the first slice a file that cannot start was recorded
`undecidable`, and the label of its content was kept beside the verdict for a side reading
([03](../specs/03-labels.md)).

## Decision

1. **A slice can be signed off in part, and the part is imported by itself.** Stage 03c
   takes the sheet lines of the part (`--lines`) and a table that holds exactly the files on
   those lines. It writes their rows alone and records the part in the manifest. Stage 07c
   reads the imported files and no other, with the weights the draw recorded, and says in
   its report, its JSON and the slice's access log that a part was read. No number changes
   its definition.
2. **The scores of a slice named after the opening come from the kept scores, and not from
   a third opening.** `09_evaluate.py --gold <slice> --from-kept` cuts the slice's test rows
   from `reports/test_scores.parquet`, through `runs.kept_test_scores`, and writes the file
   an opening writes: the family markers and each model's raw score, with no label. It
   reads no row of the fold and logs no opening, and the read of the kept scores is logged
   beside them. A part whose files are all test rows is then read exactly as a whole slice
   inside the fold is (0026).
3. **Four rules are applied when a table is signed off.** They change the label of record
   and never an analyst's report.
   - A file that holds intact malicious code is `malicious` whether or not it starts. The
     project owner's reason, in substance: a file does not stop being malicious because it
     cannot start, an informed owner of a machine would not choose to run it, and it may be
     the store another running program reads the code from.
   - A file that was given a label although it does not run as it is keeps the label.
   - A copy whose every code section equals an analysed twin's takes the twin's verdict. A
     copy that fails that check gets an analyst of its own.
   - Where a second reader reaches another verdict than the analyst, a third reader breaks
     the tie, and its verdict is the label of record.
4. **The table can say what each label rests on.** Two optional columns, `basis` (`analyst`,
   `content`, `copy` or `tiebreak`) and `analyst_verdict`, are checked at the import and
   kept in the rows. No reading uses them.
5. **The first slice is not revised.** The slice of run `forced-c` was signed off on
   2026-12-01 with every verdict as recorded. Whether the first rule goes onto it is an open
   question for the project owner
   ([99](../specs/99-open-questions.md#Blocking-a-real-model)).

## Alternatives considered

| Alternative | Why not |
|---|---|
| Wait until all 200 files are signed off | the files inside the fold and the files before the cut are read apart in any case, since no one reading holds both (0026). Waiting adds nothing to the reading of the 52, and holds back the second check of the models against answers a person gave |
| Open the fold a third time, with `--gold` | each opening is the exposure the look-once rule guards against. The second one kept every row's score so that a later reading would not need another (0027), and the kept scores are the scores an opening would write |
| Keep the label by content as a side reading only, as on the first slice | a file that holds intact malicious code would stay out of both classes of the reading that decides because it cannot start, which says nothing about its code. On the first slice 34 of the 200 files cannot start ([99](../specs/99-open-questions.md#Blocking-a-real-model)) |

## Consequences

- **A part speaks for its own files.** The reading of the 52 files is not a reading of the
  slice, nor of the band it was drawn from. Within a group of the draw each file kept its
  chance of being drawn, so the recorded weights stand, provided the part is chosen without
  looking at a verdict. Being a test row of `pool-e` is such a choice.
- **The other 148 files stay blind.** They have no row among the imported verdicts. When
  they are signed off, the table of all 200 is imported in place of the part, and a verdict
  of the 52 that differs there is a dated revision like any other. Nothing in the import
  checks that.
- **The kept scores gain a reader that 0027 did not list.** That record names the next
  slice among its reasons for keeping the scores, and its list of readings does not hold
  this one. The cut is dated here, 2026-12-23, and each use of it is in the log beside the
  kept scores. A slice with no file in the fold costs one logged read and writes nothing.
- **The two slices do not carry the same label rule.** On the first, a file that cannot
  start is `undecidable`, and its label by content feeds side readings
  ([0030](./0030-the-gold-reading-counts-unwanted-as-malicious.md)). On a table signed off
  under the first rule, such a file is `malicious` when it holds intact malicious code, and
  it counts in the reading that decides. Until the open question is settled the two
  readings are not like for like, and how two slices are pooled into one reading is not
  defined ([99](../specs/99-open-questions.md#Blocking-a-real-model)).
- **Applying the first rule to the first slice would be a revision.** Its verdicts change
  only through a dated revision recorded with the run, and reading it again is one more
  logged look at it.
- **What the rules moved can be read back.** Where the table carries the two columns, the
  rows keep the analyst's verdict beside the label of record, so the reading on the
  analysts' own verdicts can be made. It would be a dated side reading.
- **A slice imported whole still stops stage 07c when its files lie on both sides of a
  cut.** 0026 said so of the `pool-a` draw. Its part inside the fold can now be read, and
  its files before the cut have no reading yet.
- **Nothing was read to write this, and no stage was run.** No verdict, no score and no
  row of the fold was read. The import's checks and the cut from the kept scores were tried
  on made-up rows. Stage 07c has not read a part yet, on a stand-in or otherwise.
