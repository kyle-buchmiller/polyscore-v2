# 0033 — A gold slice is drawn across the test fold, every band, in an order whose every prefix is a sample

- **Status:** Accepted
- **Date:** 2026-12-23
- **Affects:** `specs/04-pipeline.md` (03b · gold draw), `specs/03-labels.md` (Why the gold
  slice matters more than its size suggests), `specs/05-evaluation.md` (The look-once rule),
  `specs/99-open-questions.md`, `src/polyscore_v2/gold.py`, `src/polyscore_v2/io.py`,
  `pipeline/03b_gold_draw.py`.

## Context

The gold slices so far each cover one band of their own run. The slices of `forced-a`,
`forced-c` and `pool-a` are 200 files each, 100 per group of the cheap label, all from the
contested band at T ([0004](./0004-labels-time-separated-for-the-pilot.md)). They say how
wrong the cheap label is in that band, and they are the check of the models there.

Two things need adjudicated files from every band, each with recorded odds. A question
about the fold as a whole cannot be answered from one band. And the open item on the
probability asks for such a set to calibrate against
([99](../specs/99-open-questions.md#Blocking-a-real-model)).

Two facts shaped the draw. How many files the analysts could read was not known when it was
made. And a slice can be signed off in part
([0032](./0032-a-gold-slice-can-be-signed-off-in-part.md)), so the files that are read
first have to be a sample by themselves.

A slice named `test-a` was drawn from the test fold of run `pool-e` by a script outside the
repository, on the evening of 2026-12-22 PST. The manifest it wrote is stamped 2026-12-23
04:21 UTC and carries the hash of that script as `script_sha256`. Analysts began to read
the files in the order the script wrote. The draw had no stage, no contract and no test.

## Decision

1. **A slice can be drawn across a fold, every band.** `03b_gold_draw.py --fold test` draws
   from the test fold of the run. The eligible files are the rows of the fold that are in
   no earlier slice the draw is told to exclude. An excluded slice that was itself drawn
   across a fold leaves with every file it recorded, not with its queue alone, because a
   top-up reads further down the same order. The slice has a name of its own and a stream
   of the seed of its own.
2. **The strata are the band at T crossed with the side of the cheap label.** The side is
   `positive` for `malicious` or `unwanted` and `benign` otherwise
   ([0020](./0020-unwanted-counts-as-malicious.md)). Every stratum gives the same number of
   files, whatever its size.
3. **Each stratum is put in one random order.** Its files are sorted by `sha256` and
   permuted once. The first 250 of that order are recorded, each with its place,
   `order_in_stratum`, and the size of its stratum, `n_eligible`.
4. **The analysts read a queue.** A round takes one file from every stratum, with the
   strata in a fresh random order. The queue holds 60 rounds. The number of a file in the
   queue says nothing about its stratum, and the sheet carries no stratum.
5. **Any prefix of the queue is a stratified random sample.** The first `k` files of a
   stratum are a simple random sample of it, each with the inclusion probability
   `k / n_eligible`. So the slice can be signed off as far as the analysts got, and it is
   topped up by reading further down the same order.
6. **The draw reads the `sha256` column of the fold and the cheap labels, and no score and
   no model.** It is not an opening of the fold, and `test_access.log` gains no line.
7. **The slice `test-a` is this draw on the test fold of run `pool-e`.** The seed is the
   repository's, 20260922, with the stream 20261223. The fold has 320,319 rows. The three
   earlier slices are excluded. `forced-a` holds 60 files of the fold, `forced-c` 200 and
   `pool-a` 52. The 60 of `forced-a` are among the 200 of `forced-c`, which continued it,
   so 252 files leave the fold and 320,067 are eligible, in the eight strata of the table
   below. Each stratum records 250 files, 2,000 in all, and the 60 rounds queue 480.
8. **The recorded draw stands, and stage 03b reproduces it.** The stage was written after
   the draw. On 2026-12-23 its `--verify` recomputed the draw of `test-a` from the inputs,
   with the same stream, keep, rounds and excluded slices, and printed "the recorded draw
   is reproduced row for row: 2000 rows and 23 columns of draw.parquet, 480 queued files of
   hashes.txt". It also printed that the recomputed draw has the content hash of the
   recorded manifest. Nothing the script wrote is rewritten.

| Band at T | Side | Eligible files |
|---|---|---|
| `clean` | `benign` | 208,626 |
| `clean` | `positive` | 12,571 |
| `consensus_malicious` | `benign` | 3,105 |
| `consensus_malicious` | `positive` | 51,278 |
| `contested` | `benign` | 20,003 |
| `contested` | `positive` | 7,769 |
| `leaning_malicious` | `benign` | 8,173 |
| `leaning_malicious` | `positive` | 8,542 |

## Alternatives considered

| Alternative | Why not |
|---|---|
| A fixed number of files per band, drawn up front | the number of files the analysts could read was not known when the draw was made, and a prefix of the queue is a sample at any length |
| Files in proportion to the size of each stratum | most files would be clean and benign, the cell that says least. Of 480 files about 313 would come from it, and about five from the smallest stratum |
| Draw by a model's score | never. Adjudicating the files a model found interesting is verification bias, and a gold slice is drawn at random ([0004](./0004-labels-time-separated-for-the-pilot.md)) |
| Redraw with the stage and discard the script's draw | analysts had already read files in the recorded order. The stage is held to the recorded draw instead |

## Consequences

- **The weights wait for the sign-off.** The draw records `n_eligible` and no probability.
  The inclusion probability of a file is `k / n_eligible` for the `k` files of its stratum
  that are signed off. No weight exists before a part is signed off, and a further part
  changes it.
- **The slice speaks for the fold without the files of the earlier slices.** The 252
  excluded files are not among the eligible, so a number read from the slice is about the
  other 320,067 rows.
- **The import and the reading are open.** Stages 03c and 07c cannot take such a slice.
  What they need, whether part of the slice serves as the calibration set, and how the
  queue is topped up are open questions
  ([99](../specs/99-open-questions.md#Blocking-a-real-model)).
- **The verdicts of this slice are blind until the sign-off.** Nobody reads the stratum,
  side, label, reason or band of a drawn file before its verdict is signed off. The stage
  prints counts, and its comparison with the recorded draw printed counts and no row.
- **A number for the whole fold leans on few files.** Every stratum gives the same number
  of files and the largest stratum is 67 times the smallest, so the weights are far from
  equal. By Kish's formula the 480 queued files weigh like about 131 equally weighted files
  in a number for the whole fold. Inside one stratum every file has the same weight.
- **The recorded files are the record.** numpy does not promise that the methods of a
  generator give the same values for a seed in a later version. If they change, `--verify`
  fails and the recorded draw still stands. A test holds a small draw to its literal
  queue, so the change shows there first.
- **The recorded manifest is the script's.** Its `stage` reads `gold_draw_test_months` and
  its `fold` reads `test (date split)`. It has no `labels_content_sha256`, `split_id`,
  `rubric`, `fold_rows` or `eligible_rows`, which a draw made by the stage records. An
  import of `test-a` cannot expect those keys.
- **What was read to write this.** The recorded manifest and the manifests of the three
  earlier slices. The comparison read the `sha256` column of the fold, the label and cohort
  columns that the draw records, the sheets of the earlier slices, and the recorded draw
  and queue, and it printed counts. No verdict and no score was read, and no column of the
  fold but `sha256`.
