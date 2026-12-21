# 0026 — A gold slice inside the test fold is read from the scores of the one opening

- **Status:** Accepted
- **Date:** 2026-12-21
- **Affects:** `specs/04-pipeline.md` (07c · gold, 09 · evaluate), `specs/05-evaluation.md`
  (Reading the gold slice), `pipeline/07c_gold.py`, `pipeline/09_evaluate.py`,
  `src/polyscore_v2/gold.py`

## Context

The 200 adjudicated files of `forced-c` were first seen in the pilot month. On a pool run
split by date ([0019](./0019-the-split-is-by-date-alone.md)) every one of them is a test
row. Stage 07c scored gold files out of fold, among the rows outside the test fold, so on
such a run it stopped: the files it had to score are the ones no stage but 09 may read.
The open questions held two answers. Read the files inside stage 09's one opening, scored
by the frozen models, or keep adjudicated files out of the test fold by rule.

The gold reading is the only check of the models against answers a person gave. A run
whose test fold holds the whole slice has no such check until the fold is opened.

## Decision

1. **A slice whose files are all test rows is read with the fold.** Stage 09, told the
   slice (`--gold`), writes at its opening the raw score each model gave each of the
   slice's files, with the file's family markers and no label
   (`reports/test_scores_<slice>.parquet`).
2. **Stage 07c reads the slice from that file and refits nothing.** The scorers are the
   count, the incumbent, and (b) and (c), each as tuned and as refitted
   ([0025](./0025-the-test-fold-is-read-on-the-refit.md)). The numbers, the weights, the two
   intervals, the side readings and the access log are the stage's own and do not change.
3. **The stage stops and logs no look** until those scores exist, and when they come from
   another split or another draw, or lack a file of the slice.
4. **The dry check says whether the slice is whole in the fold.** Before the opening, stage
   09 counts the slice's files among the test rows, on the two `sha256` columns alone.

## Alternatives considered

- **Keep adjudicated files out of the test fold by rule.** The cut is by date alone (0019),
  and the slice was drawn from the months the fold covers. The rule would move 200 files
  into the rows a model trains on, under cheap labels the slice itself shows to be wrong
  for many of them, and would read them on models other than the one the fold is opened for.
- **Let stage 09 compute the gold reading itself.** The reading's rules live in stage 07c:
  the program union, the two bootstraps, the side readings, the log. A second copy would
  drift. Stage 09 hands over scores and stage 07c reads.
- **Open the fold a second time for the slice.** One opening is the rule, and the first
  already scored the files.
- **Write the score of every test row.** It would serve any later reading without another
  opening, and would let such readings happen unlogged. Only the slice's rows leave the
  fold.
- **Read every model the fold was opened for.** The slice can show whether a lead over the
  count survives adjudicated labels. It cannot rank models
  ([05](../specs/05-evaluation.md)). The reading stays on the two that go forward.

## Consequences

- **The gold reading of a date-split run follows its test read** and cannot come before it.
- **It is not the out-of-fold reading of earlier runs.** There every program of a gold file
  was held out of the model that scored it. Here the model is the one that would be put to
  use, and it may have trained on an earlier file of the same program under its cheap
  label. The report counts the slice's files whose family the train fold and the refit
  rows hold. The count and the incumbent are the same scores as before, so they are the
  fixed points when the two readings are set side by side.
- **Rehearsed on a stand-in.** On run `pool-e-rehearsal`, 200 contested files of its test
  fold were given made-up verdicts. Stage 07c stopped before the opening and logged
  nothing, stage 09 wrote the files' scores at a second opening that reproduced the first
  to the digit, and stage 07c then read the slice from them. The stand-in was removed.
- **On `pool-e` the slice is whole in the fold.** The dry check counts all 200 files of
  `forced-c`'s slice among the test rows. Nothing of the fold or of the verdicts was read
  to learn that.
- **A slice with files on both sides of a cut still stops the stage.** The blind `pool-a`
  draw is one ([99](../specs/99-open-questions.md)).
