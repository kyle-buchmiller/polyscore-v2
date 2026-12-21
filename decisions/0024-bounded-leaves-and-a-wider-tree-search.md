# 0024 — Tree leaves are bounded and the trees are sized by a wider search

- **Status:** Accepted
- **Date:** 2026-12-20
- **Affects:** `specs/04-pipeline.md` (07 · train), `specs/13-rescan-pool.md` (Pool runs),
  `src/polyscore_v2/modelling.py` (`LEAF_BOUNDS`, `DETERMINISTIC`, `fit_c`),
  `pipeline/07_train.py`

## Context

Stage 07 tried the tree model at 7 or 15 leaves a tree and at 100 or 300 trees. The pool
runs `pool-c` and `pool-d` both took the largest corner, 15 leaves by 300 trees, which is
what a search returns when the best lies outside it. Two things were wrong with that model.

**Some scores ran away.** A raw score is a log-odds, and ±10 is already certainty. On
`pool-d`'s validate fold the tree model's raw score ran from −37 to +2,308. 489 rows sat
beyond ±20, 24 malicious rows scored under −6 and 6 benign rows over +6. Of the model's
4,500 leaves, 53 held a value beyond ±5, the largest 1,021. The cause is how a boosted tree
sets a leaf's value: the summed error of the leaf's rows over their summed curvature, and
a row the model is already sure of has almost no curvature left. LightGBM lets a leaf form
on a summed curvature of 0.001 and applies no penalty, so a few rows the model has
confidently wrong, once a tree isolates them, take a step of thousands. On `pool-c` the
stability stage showed the same fault as scores that moved by 5.12 between repeats, where
the model without the static block moved by 0.138.

**The model was far too small.** With the leaves bounded, one fit a row, on `pool-d`'s
validate fold, where the hard band is the contested band at T:

| Leaves by trees | Log loss | Clean | Hard band | Leaning malicious |
|---|---|---|---|---|
| 15 by 300, the old corner | 0.2061 | 0.839 | 0.639 | 0.722 |
| 15 by 2000 | 0.1969 | 0.861 | 0.686 | 0.749 |
| 31 by 2000 | 0.1949 | 0.867 | 0.705 | 0.756 |
| 63 by 1300 | 0.1954 | 0.869 | 0.699 | 0.756 |
| 127 by 600 | 0.1960 | 0.866 | 0.705 | 0.755 |
| 255 by 1000 | 0.2009 | 0.866 | 0.714 | 0.757 |

The hard band gains 0.06 from size alone, more than any group of columns has added. Past
31 leaves by 2000 trees the sizes sit within what one fit differs from the next: three
fits that differ only in their seed spread by up to 0.014 in the hard band.

The largest trees keep a lead in the hard band, +0.010 [+0.005, +0.015] for 255 by 1000
over 31 by 2000 (three fits averaged, paired bootstrap of the validate rows). The lead is
on rows whose family has a row in train, +0.011. On the 2,831 hard-band rows whose family
is new the two tie, +0.004 [−0.008, +0.015]. Their log loss is the worst in the table:
more trees make the raw probabilities more extreme, and the fold pays for it.

Further settings were tried at 31 leaves, three fits each:

| Setting, at 31 leaves by 2000 trees | Log loss, fits averaged | Hard band | Hard band, family not in train | Clean |
|---|---|---|---|---|
| as fitted | 0.1942 | 0.705 | 0.700 | 0.867 |
| each tree on half the columns | 0.1937 | 0.705 | 0.700 | 0.868 |
| each tree on half the columns and 70% of the rows | 0.1931 | 0.709 | 0.703 | 0.869 |
| leaves of at least 100 rows | 0.1934 | 0.711 | 0.701 | 0.867 |
| no leaf bounds | 0.2001 | 0.691 | 0.685 | 0.864 |

Sampling columns also steadies the larger trees: the seed spread of the 63-leaf fits fell
from 0.014 to 0.005 in the hard band. Without the bounds the raw score reached −3,811 and
+138,513 across the three fits, and the hard band fell by 0.014 [−0.016, −0.012]: at this
size the bounds are not a safeguard beside the model, they are part of what makes it work.
With them, no fit in the test left the range −13.5 to +15.8.

## Decision

1. **Every tree fit bounds its leaves.** A leaf holds a summed curvature of at least 1
   (`min_child_weight`) and its value carries an L2 penalty of 1 (`reg_lambda`), the
   values XGBoost ships as defaults. They are `modelling.LEAF_BOUNDS`, applied in `fit_c`
   under the caller's parameters, so the refits of 07b and 07c carry them too.
2. **Each tree is grown on half the columns and 70% of the rows**, drawn afresh for every
   tree, at a rate of 0.05 (`07_train.TREE_SHAPE`).
3. **Stage 07 searches a wider range:** 7, 15, 31, 63 and 127 leaves a tree; 100, 300, 600,
   1000, 1500, 2000 and 3000 trees; leaves of at least 20 or 100 rows. One fit per shape at
   3000 trees is read on validate at every count, since the first trees of a boosted model
   are the model fitted with that many trees. The winner is refitted at its own size.
4. **The rule is unchanged:** the lowest log loss on validate.
5. **The report shows what would have caught this.** For each model it prints the raw
   score range on validate, what the fit was tuned to, a loud word when a tuned value sits
   at an end of the values tried, and the validate AUC a second time on the rows whose
   family has no row in train.
6. **Every tree fit is pinned to be reproducible** (`modelling.DETERMINISTIC`: LightGBM's
   `deterministic` switch and row-wise histograms). Two fits of the chosen settings with
   one seed, in two processes, gave two different models, 0.7606 and 0.7614 in the
   leaning-malicious band; with the switches they gave one model and took no longer.

## Alternatives considered

- **A cap on each tree's step** (`max_delta_step`). It removed the runaway too in the test
  on `pool-c`. The bounds go to the cause, a leaf formed on almost no curvature; a cap on
  top of them would never bind.
- **Clipping the score afterwards.** It hides the values and keeps the damage: the trees
  still spend their leaves on them, which is the 0.014 the hard band loses.
- **The largest trees.** 255 leaves lead only on families already seen in training, at
  four times the leaves and the worst log loss. The search stops at 127.
- **Choosing the size by the hard band's AUC, or by the log loss after recalibration.**
  Both prefer more trees than the raw log loss does, because stage 08's recalibration
  removes the overconfidence the raw loss charges for. What they would add is about 0.005
  in the hard band, on families seen in training; on new families the choices tie. The raw
  log loss picks the smaller model, and the rule stays.
- **Averaging several fits.** Three fits averaged beat any single one (log loss after
  recalibration 0.1915, against 0.1921 to 0.1927 for the three alone, at 63 leaves by 1300
  trees). Every stage that loads a model would have to load several, so it is left for the
  serving design.
- **A fixed size, with no search.** A size chosen on 770,000 training rows is wrong for a
  6,000-row pilot run. The search adapts: on a copy of `forced-a` it picks 31 leaves by
  600 trees.

## Consequences

Run `pool-e` is `pool-d`'s labels, columns and split, copied whole, under the new search.
Stage 07 chose 31 leaves by 1500 trees with leaves of at least 20 rows, and no value sits at
an end of its range. On validate, beside `pool-d`'s tree model from the old search:

| On validate | `pool-d`, old search | `pool-e` |
|---|---|---|
| Log loss | 0.2072 | 0.1934 |
| Clean | 0.839 | 0.868 |
| Hard band | 0.646 | 0.706 |
| Leaning malicious | 0.726 | 0.764 |
| Hard band, family not in train | 0.674 | 0.715 |
| Leaning malicious, family not in train | 0.650 | 0.706 |
| Raw score | −37.1 to +2,307.5 | −9.5 to +13.1 |
| Largest leaf value | 1,021 | 1.27 |
| Malicious rows scored under −6 | 24 | 13 |

- **The runaway is gone, and ordinary misses remain.** No row scores beyond ±20 and no leaf
  holds a value beyond ±1.3. Thirteen malicious rows of 192,191 still score under −6: the
  model is wrong about them in the ordinary way, inside the range a score should have.
- **The prediction on record in spec 04 no longer holds on the pool.** It said the logistic
  model (b) would land close to the trees (c), and that the step from the old encoding (a)
  to (b) would dwarf both. In the hard band the three now read 0.583, 0.644 and 0.706, and
  in the clean band 0.513, 0.698 and 0.868: the trees add as much over (b) as the encoding
  added over (a). The earlier agreement of (b) and (c) was the undersized search.
- **The stability stage agrees.** Out of fold with families held out, `pool-e`'s trees
  read 0.825 in the hard band, where the count reads 0.569 and (b) 0.705. They read 0.913
  in the clean band and 0.821 in the leaning-malicious band, and every gated band clears.
  Between repeats a file's score moves by 0.34 on average, where `pool-c`'s moved by 5.12,
  and the repeats rank the files alike, Spearman 0.992.
- **Stage 07 costs more.** It fits ten tree models of 3000 trees where it fitted four of
  300 at most. On the pool the stage takes 37 minutes where it took 4, and 07b, which
  refits the chosen trees 25 times, takes 47 where it took 19.
- **Validate has chosen more than it had.** About eighty tree settings were read on the
  validate fold to make this decision, so the validate numbers of the chosen model carry
  some optimism. The test fold was not read and is where the unbiased number will come
  from.
- **One fit is one draw.** At 31 leaves by 2000 trees with this sampling, the hard band of
  a single fit moved by 0.004 across three seeds. A difference of that size between two
  runs is not a finding.
- **`pool-e` was fitted before the fits were pinned,** so a rerun of it will not return
  its saved model to the last digit. A pinned refit of the same settings on its train fold
  reads 0.868, 0.705 and 0.762 in the clean, hard and leaning-malicious bands, where the
  saved model reads 0.868, 0.706 and 0.764. Runs from here on reproduce exactly on one
  machine and one version of the library.
- **The logistic comparison is unchanged, and it has outliers of its own.** On `pool-d`'s
  validate fold the raw score of (b) runs from −59.5 to +15.7, with 17 malicious rows under
  −6: a linear model extrapolating on outlying inputs. It is the comparison, not the model
  that goes forward, and the report now prints its range.
