# 0029 — The model leaves as a bundle, and the one-file path is checked against the matrix

- **Status:** Accepted
- **Date:** 2026-12-22
- **Affects:** `specs/14-bundle.md` (new), `specs/04-pipeline.md` (stage table; 03d · static
  block; 11 · bundle; Running), `src/polyscore_v2/bundle.py` (new),
  `src/polyscore_v2/static_block.py`, `pipeline/11_bundle.py` (new)

## Context

A model of this repo is a joblib file: a pickled classifier, its column names and a flag.
A scorer that runs elsewhere cannot use it. A pickle runs code when it is loaded and needs
the Python packages of the day it was written. And the file does not hold what its columns
mean.

Reading the feature code for what a scorer would need found three things a column takes
from the rows it is fitted on, none of them in the model file:

- **Seventy-seven static columns are positions in word lists** fitted on the training
  rows. They were in the static block's manifest, beside the run.
- **One column was computed from the whole batch.** A file counts as having a rich header
  when its hash of it is not the commonest value of the batch, on the reasoning that the
  commonest value is the analyzer's answer for a file without one. On one file alone the
  commonest value is the file's own, and the column reads 0 for every file.
- **The engine columns are the engines that answered a training file.** An engine that
  joins later has none.

Training also builds every row at once, and a scorer builds one row at a time. Nothing
showed that the two give the same row.

## Decision

1. **Stage 11 writes a bundle.** A folder with the trees in LightGBM's text format, the
   columns in order, the vocabulary, the calibrators, golden cases, and a manifest that
   lists every other file's hash. The layout and what a reader must check are in
   [14](../specs/14-bundle.md). A bundle's identity is the hash of its manifest file.
2. **The one-file path is the training code.** `bundle.input_row` calls the functions of
   stages 03d and 04 on one file, with the vocabulary from the bundle. No column is written
   a second time in this repo.
3. **The export checks that path against the matrix.** It rebuilds rows of the run one file
   at a time from the pool's own evidence and compares each with its row of
   `features.parquet`. One differing value stops the stage before a bundle is written.
4. **The static block keeps the value that stands for no rich header** in its vocabulary
   from now on. A block built before this has none: stage 11 fits it from the day files and
   checks the column it gives on every row of the matrix.
5. **An engine with no column is left out of the row, counts included.** The counts the
   model learned from are counts over the engines it has columns for.
6. **The manifest routes each file family** to a model and to the column groups a file of
   that family leaves empty. For an ELF those are the signature and static groups, the row
   the ELF stand-in was read on.
7. **A calibrator has an id.** The model gives a raw score, and a stored score can name the
   calibrator that read it.
8. **A fixture bundle is fitted on made-up rows with made-up engines.** It holds nothing
   that could not be public.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Ship the joblib file | it runs code on load, pins the reader's packages, and holds neither the word lists nor the rich-header value |
| Convert the trees to another runtime's format | a second scoring engine has to be shown equal to LightGBM on every row; the text format is read by the library that wrote it |
| Describe each column in a spec and let the scorer implement from the text | a description cannot be run against 1.3 million rows; the code can, and the golden cases come from it |
| Put the rule constants in the bundle as data | the word lists and the fitted value are data and ride in it; a regular expression or a vendor list is code, and moving it changes `feature_version` |
| Hash a canonical form of the manifest inside the manifest | two languages write a floating-point number differently; the hash of the file's bytes has no such question |
| Count an engine with no column in the summary columns | the model would see counts above anything its per-engine columns account for, which no training row shows |

## Consequences

- **On run `pool-e` the one-file path equals the matrix.** 2,000 rows, some of every
  signature and metadata state, rebuilt one file at a time: no value differs in any of the
  222 columns. The value that stands for no rich header is the empty string, and the column
  it gives equals the stored one on all 1,306,266 rows.
- **The text file scores as the fitted model does,** to the last digit on every golden row.
  The bundle of `(c_final)` is 5.8 MB.
- **A change to a column's rule is a new `feature_version`.** A reader that does not
  implement it refuses the bundle. The golden cases are what catch a rule that moved
  without the number.
- **Five points are left to the scorer,** listed in
  [14](../specs/14-bundle.md#What-a-scorer-has-to-settle). Four are places where the
  evidence production holds differs from what training read. The largest is the two
  signature facts that do not depend on the day they are computed: seven signature columns
  rest on them, and one static column through the valid-signature column, which the trees
  may only read downwards.
- **The stage stops on a tree with uncommitted changes,** because the manifest names the
  commit its feature code came from.
