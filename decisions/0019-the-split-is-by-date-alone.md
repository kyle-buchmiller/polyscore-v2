# 0019 — The split is by date alone, and the test fold is read twice (amends estimand §5)

- **Status:** Accepted
- **Date:** 2026-12-16, accepted 2026-12-20
- **Affects:** `specs/01-estimand.md` (§5, version 9), `specs/04-pipeline.md` (05 · split,
  09 · evaluate), `specs/05-evaluation.md`, `specs/99-open-questions.md`,
  `src/polyscore_v2/splits.py`, `src/polyscore_v2/config.py` (`ESTIMAND_VERSION`),
  `pipeline/05_split.py`, `pipeline/09_evaluate.py`

## Context

Estimand §5 cut the folds forward in time and kept each family whole: groups ordered by
their earliest row, cut at 60/15/25, with a 30-day gap before the test fold. No run has had
a test fold under that rule. The forced runs cover one month, so the gap passes the
window's end ([99](../specs/99-open-questions.md)). The rescan pool
([13](../specs/13-rescan-pool.md)) covers 2023-01 to 2026-11 and has none either, for
another reason.

Measured on run `pool-b`, 1,266,600 trainable rows. The family group is the modal family
string at T ([0011](./0011-provisional-pilot-rules.md)): the pool holds no TLSH cluster and
no import hash. That gives 482,206 groups, of which 464,600 are one file and 107 hold
1,000 files or more, 518,140 files between them. The large groups are names that engines
give for years. A group is placed by its earliest row, so the train fold takes them whole:
669,015 of its 759,960 files are in groups that still gain members in 2026, and its last
row is on the pool's last day. Every row left for the test fold is then inside the gap:
316,650 dropped, test 0.

Kyle Buchmiller chose the rule below on 2026-12-15. The choice was made on the fold counts
of this record and on no model's score.

## Decision

**The folds are cut by scoring moment alone**: the earliest 60% train, the next 15%
validate, the last 25% test, with the horizon gap kept between the end of train and the
start of test. A family may sit in more than one fold. **The test fold is read twice**: on
every row, and on the rows whose family has no row in the train fold. Stage 05 marks each
row (`family_in_train`) and stage 09 prints both readings from one opening.

On `pool-b` the cuts fall on 2025-11-24 and 2026-04-07: train 759,960, validate 189,990,
test 316,650, none in the gap.

| Test fold, band at T | Files | Family not in train | of which no engine named a family |
|---|---|---|---|
| Clean | 218,960 | 214,963 | 210,336 |
| Contested | 27,760 | 7,121 | 1,000 |
| Leaning malicious | 16,504 | 2,583 | 0 |
| Consensus malicious | 53,426 | 3,727 | 0 |

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the rule of version 8 | No test fold on any base so far, and none on the pool at any size: the long-lived names reach its last day. |
| Cut by date and drop a family's later members, so a family belongs to the fold of its earliest row | Families stay whole and the pool gets a test fold, at the cost of 158,046 dropped files, 36,755 of them contested, with 4,944 contested files left in the test fold. What goes is every later file of a known family, which is most of what production scores, so the test would speak for new families only. The second reading gives that number and keeps the files. |
| A sharper family key first: TLSH cluster, import hash, program | The pool has neither column, and a program table was built for the forced runs only. A sharper key shrinks the long-lived groups and is still owed (0011). It does not settle whether a family is kept whole. |
| Shorten or drop the horizon gap | The gap is not what empties the pool's test fold. Placing whole families is. |

## Consequences

- Estimand version 9. Stage 05 writes `family_in_train` and the two cuts, and stage 09
  exits before it opens the fold when the column is missing. A run split under version 8
  keeps its files until it is split again.
- The test fold now holds files of families the model trained on: 20,639 of the 27,760
  contested files on `pool-b`. The first reading is the higher for it, and quoting it
  without the second repeats the error the family rule was there to prevent.
- "Family not in train" is as good as the family key and no better. With the modal family
  string, a name engines give to many programs counts as a family the model has seen, and a
  file no engine named counts as one it has not: 1,000 of the 7,121 contested files of the
  second reading. The second reading sharpens when the key does.
- The train fold is older and mostly malware (75.6% malicious, with 110,767 clean-band
  files in 759,960). The test fold is newer and mostly clean (24.5% malicious). The band at
  T carries part of that shift, one more reason the reading is per band.
- **The test fold of `pool-b` is not unseen.** Its rows sat in the train and validate folds
  of the version 8 split and in stage 07b's and 07c's folds, and the choices made on that
  run (the band weights, the three models) were read on numbers that included them. The
  first opening under this rule is the first by a model trained only on earlier files. It
  is not the first look at those files.
- Every label of the pool is read at pull time ([13](../specs/13-rescan-pool.md)), so a
  train row's label was formed after the test rows' scoring moments. The horizon gap does
  not keep the two apart on this base as it does on one labelled at T+30.
- The gold slice of `forced-c` was first seen in the pilot month, after the test cut. On a
  pool run split by date its 200 files are test rows, and stage 07c stops when a gold file
  is a test row ([99](../specs/99-open-questions.md)).
- A one-month window still has no test fold: the 30-day gap passes its end under any
  forward split.
