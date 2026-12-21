# 0022 — Resource columns join the static block as an optional group

- **Status:** Accepted
- **Date:** 2026-12-20
- **Affects:** `specs/04-pipeline.md` (stage table; 03d · static block),
  `src/polyscore_v2/static_block.py`, `pipeline/03d_static_block.py`

## Context

The pefile analyzer records each file's resource table, and the pool's day files did not
carry it. A second pull of the pool's selection brought it in: 1,719,390 rows, all but one
of the run's 1,306,266 files, with a table on 57% of the rows.

Whether a missing table means no resources or a table never recorded had to be settled
first, because the share of rows with a table rises with the first-scan year, from 37% in
2023 to 75% in 2026. A sample of 460 files was fetched and each resource tree walked
directly. None of 300 files without a table held any resource data, none of 60 files with
neither a resource section nor a table did, and 99 of 100 files with a table did. Files
whose version information an analyzer read have a table 99.5% of the time in every year. A
missing table is a fact about the file: the index keeps no empty list.

Measured in scratch on the pool run, in the hard band, with unwanted counted as malicious:

| Columns | Engine families held out | Program builds held out |
|---|---|---|
| engines | 0.723 | 0.735 |
| engines + resources | 0.748 | 0.754 |
| engines + signature + static | 0.784 | 0.786 |
| all of those + resources | 0.785 | 0.785 |

On top of the engines alone the resource columns add +0.025 [+0.016, +0.045] and +0.019
[+0.011, +0.030]. On top of signature and static metadata they add +0.000 [−0.001, +0.002]
and −0.001 [−0.003, +0.001]: version information, size and section layout already say it.

The first pool run under the date split carried the group, so the same question was put to
its validate fold, five seeds averaged. The hard band reads 0.650 without the group and
0.656 with it, +0.006 [+0.005, +0.007]. The clean band moves by −0.001 and the
leaning-malicious band not at all.

## Decision

The resource columns are a group of the static block that a run switches on with one
argument of stage 03d, and pool runs leave it off. Half a point in one band does not pay
for a third input, and the project owner chose the smaller model on 2026-12-20. The
columns state what a table holds and never which blob: counts, shares of the file,
entropy, kinds of content and the main resource language. A file with no table reads zero
where its section list shows the analyzer parsed it, and null otherwise.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Carry the group in every pool run | the first pool run did, and the gain was +0.006 in the hard band and nothing elsewhere |
| Drop the code with the columns | the pull is on disk and the reader is tested, so the question can be asked again when the model's size is chosen |
| Count the files that share a resource | each entry carries digests of its blob, so shared icons could be counted; that is a seen-before feature, and its value at the scoring moment needs the order in which files arrived, which the pull does not give |
| Parse resources locally, as the signature read does | not needed: unlike the signature tags, the stored table does not depend on the day the analyzer ran |

## Consequences

- Stage 03d takes an optional third input, and a run that names it gains 30 columns. A run
  that does not is unchanged, and that is every pool run from `pool-d` on.
- A served model needs the table at scoring time only if a run that carries the group is
  the one shipped. The pefile analyzer produces it at intake.
- The resource language is read the way the version-information language already is, as
  one of a small fitted vocabulary.
