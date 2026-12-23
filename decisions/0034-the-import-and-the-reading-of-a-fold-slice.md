# 0034 — A gold slice drawn across a fold gets its weights at the sign-off, and is read by itself in scopes

- **Status:** Accepted
- **Date:** 2026-12-23
- **Affects:** `specs/04-pipeline.md` (03b · gold draw, 03c · gold import, 07c · gold),
  `specs/05-evaluation.md` (Reading the gold slice), `specs/99-open-questions.md`,
  `src/polyscore_v2/gold.py`, `pipeline/03c_gold_import.py`, `pipeline/07c_gold.py`.

## Context

Stage 03b can draw a gold slice across the test fold, every band
([0033](./0033-a-gold-slice-drawn-across-the-test-fold.md)). That decision left the import
and the reading of such a slice open: stages 03c and 07c could not take one.

The weights of such a slice do not exist at the draw. Each stratum is put in one random
order, and the draw records the size of the stratum, `n_eligible`, and no probability. The
inclusion probability of a file is `k / n_eligible` for the `k` files of its stratum that
are signed off, and `k` is known only at the sign-off. A further part changes it.

The stages were built for a slice of one band. Its draw records two groups of the cheap
label and a probability for every file, `pi_overall`, and the reading gives its numbers for
those two groups and for the band. A draw across a fold has a stratum for every band and
side of the cheap label, eight in the slice `test-a`. It has no `group` and no
`pi_overall`, and its manifest names no band.

The manifest of the slice `test-a` was written by a script, and it lacks keys that a draw
made by the stage records
([0033](./0033-a-gold-slice-drawn-across-the-test-fold.md)). The access log of a slice lives
under the run the slice is named after, and a slice drawn across a fold is named after no
run.

The slice `test-a` is blind and is not signed off. Nothing of it was read to decide this.

## Decision

1. **A slice drawn across a fold is known by its draw manifest.** It is one when the
   manifest carries a `fold` key, whatever the value. Of that manifest the stages need the
   run and the hash of the draw, which a draw recorded by a script carries too. Every other
   slice is imported and read exactly as before.
2. **The import takes the slice by its name, under the run it was drawn from.**
   `03c_gold_import.py --slice <name>` reads the files under `data/gold/<name>/`. The sheet
   must be the queue: `hashes.txt` lists the queued files of the draw in queue order. The
   part is the lines that `--lines` names, or the whole queue.
3. **Within every stratum the signed-off files are its first `k`.** The order is
   `order_in_stratum`. `k` may be 0 and may differ between strata. The import refuses any
   other part, and it says how many strata fail and never which files.
4. **The weights are fixed at the import.** `pi_gold = k / n_eligible`. Every row carries
   its stratum, `k`, `n_eligible` and `pi_gold`, and the manifest records the slice, the
   fold and, for every stratum, its eligible and its signed-off files. A stratum with no
   signed-off file is reported in the output and in the manifest. The stage prints counts
   per stratum and never the stratum of a file.
5. **The reading has a path of its own.** `07c_gold.py --slice <name>` reads the imported
   part under the run the draw names. Every file of the part must be a test row of that
   run. The scores are the ones stage 09 wrote for the slice, and nothing is refit. A file
   weighs `1 / (pi x pi_gold)`, with `pi` from the draw and `pi_gold` from the import. The
   stage checks that the `k` of a stratum is the number of its imported rows. The reading
   of a slice of one band is left as it is.
6. **Every number is given per scope.** A scope is a set of strata: `fold` is every
   stratum, each band is its own, and `contested+leaning_malicious` is those two bands
   together. The scopes follow from the bands the draw holds. The numbers are the make-up,
   the cheap label against gold within each stratum and read the other way per scope, and
   the scorers against gold: ROC-AUC raw and reweighted for the count, the incumbent and
   each model among (b), (c) and their refits, with the gaps over the count and the
   incumbent. Every reading is computed for every scope, and the reading that decides is
   unchanged ([0030](./0030-the-gold-reading-counts-unwanted-as-malicious.md)). Both classes
   of every scope and reading are given as files, programs and effective files.
7. **One set of resamples serves every scope.** The intervals are 95% over the resamples,
   two ways as before: files resampled within their stratum, and whole programs resampled.
   Each resample is of the whole part, and a scope's number is computed on the resampled
   rows of its strata. A share of exactly 0 or 1 gets the exact bound. A program is the
   same union of keys as in the reading of a band slice.
8. **The look is logged beside the draw.** The log is `data/gold/<slice>/gold_access.log`,
   and no folder is made for the slice under `data/runs/`. The line is written after the
   last check of the inputs. It names the run, says that the reading is from the test read,
   and gives the part and the start of the verdicts' hash.
9. **Slices are read apart.** Each slice has its own draw, weights, report and log. No
   number pools two slices.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Fix the weights at the draw | how many files would be signed off was not known then, so `k` did not exist. A weight written at the draw would be wrong for every part but one |
| Require the part to be a whole number of rounds | a prefix of the queue is enough, and the condition that matters is per stratum: the signed-off files are its first `k`. A rule on rounds would refuse sound parts, such as one that ends inside a round, and would still need the check per stratum |
| One pooled number over all the slices | the slices speak for different populations, one band of one run against every band of a fold. The weights of the slice drawn across the fold would swamp the others, so the pooled number would be that slice's with noise added |
| Refactor the reading of a band slice into the general one | the earlier reports must stay reproducible byte for byte. The two paths share the small helpers and nothing else |

## Consequences

- **A number for the fold leans on few files.** Every stratum gives the same number of
  files and the strata differ widely in size, so the weights are far from equal
  ([0033](./0033-a-gold-slice-drawn-across-the-test-fold.md)). A part is smaller than the
  queue, and a band holds a quarter of it. The report prints the effective number of files
  beside every scope and every class. With a few files in a stratum the resampled intervals
  are rough themselves, and a stratum with one signed-off file cannot vary when files are
  resampled within their stratum. The report counts such strata.
- **A stratum with no signed-off file is outside the reading.** A scope then speaks for the
  eligible files of its other strata, and the report names the strata left out. A band with
  no signed-off file has no scope.
- **A further part is a new import.** It changes `k`, and with it the weight of every file
  of the stratum, so the part is imported again and read again, and the look is logged
  again.
- **The part is a sample when its depth was not chosen by its files.** The import checks
  that the signed-off files of a stratum are its first `k`, and cannot see why the stratum
  ends there. A queue cut where the reading stopped is sound. A stratum cut short because
  its next file was hard leaves the files before it short of hard files.
- **A part that ends inside a round says something of files not signed off.** A round
  holds one file of each stratum, so the counts per stratum show which strata the rest of
  that round is in, and the stratum of its last file when one is left. This is the price
  of taking any prefix of the queue. A part of whole rounds shows nothing, so signing off
  whole rounds keeps the blind whole.
- **The reading is fixed before any verdict of `test-a` is joined to a stratum or a score.**
  The numbers, the scopes, the weights and the intervals are named here and in the contract
  of the stage ([04](../specs/04-pipeline.md#Stage-contracts)). A reading thought of after
  the first look is a dated side reading.
- **Numbers that rest on a probability wait.** Calibration on adjudicated files, any number
  computed from a probability, and whether a part of the slice serves as the calibration
  set wait for that decision. The top-up of the queue is open too
  ([99](../specs/99-open-questions.md#Blocking-a-real-model)).
- **What was read to write this.** Nothing of `test-a`: no draw, label, score or verdict.
  The import and the reading were built and checked on made-up data, with a draw made by
  stage 03b, and a slice of one band was read by the stages before and after the change
  with the same output.
