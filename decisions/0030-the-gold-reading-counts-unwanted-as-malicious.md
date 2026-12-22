# 0030 — The gold reading that decides counts unwanted as malicious

- **Status:** Accepted
- **Date:** 2026-12-22
- **Affects:** `specs/04-pipeline.md` (07c · gold), `specs/05-evaluation.md` (Reading the
  gold slice), `specs/13-rescan-pool.md` (Pool runs), `src/polyscore_v2/gold.py`,
  `pipeline/07c_gold.py`

## Context

`unwanted` has counted as malicious in the training target since
[0020](./0020-unwanted-counts-as-malicious.md). That record left the gold report as it was:
the reading that decides ranked adjudicated `malicious` over adjudicated `benign` and left
`unwanted` out, and `unwanted` counted with `malicious` was one of four side readings. So
the model was trained to raise one set of files and graded on another. Sixty-nine of the
200 hand-checked files are `unwanted`, more than a third, and the reading that decides did
not look at them.

The project owner decided on 2026-12-22 that the pipeline follows the choice already made
for the score: wherever the distinction has to be drawn, `unwanted` counts as malicious.

**This changes which number is quoted after both numbers were seen.** The new reading is
not new: it was fixed with the stage before the first look and has been printed at every
look since. On the look of 2026-12-21, run `pool-e`, the refit read from the test fold:

| Against gold | Unwanted left out | Unwanted as malicious |
|---|---|---|
| Positive and negative files | 77 and 19 | 146 and 19 |
| `(c_refit)` | 0.844 | 0.846 |
| Count at T | 0.701 | 0.742 |
| Incumbent | 0.563 | 0.645 |
| `(c_refit)` less the count | +0.143 | +0.104 |
| `(c_refit)` less the incumbent | +0.281 | +0.201 |

The model's own number does not move. The two baselines read higher, so both of the model's
leads are smaller under the reading adopted here. What the leads support is unchanged: the
one over the incumbent clears zero under both kinds of interval, and the one over the count
does not.

## Decision

1. **The reading that decides is `unwanted_with_malicious`:** adjudicated `malicious` and
   `unwanted` as the positive class, adjudicated `benign` as the negative, `undecidable`
   left out. It is the score's own positive class (estimand §3). `gold.HEADLINE` names it.
2. **The earlier reading stays, as a side reading, under a name that says what it does.**
   `unwanted_left_out` is what reports before this date call `primary`, and
   `unwanted_left_out_by_content` is what they call `by_content`. No key keeps its name
   with other classes behind it.
3. **A by-content twin of the new reading is added, dated 2026-12-22:** files that cannot
   start labelled by their content, with `unwanted` as malicious. It was thought of after
   the first look and is a side reading for that reason alone.
4. **Reports already written are not rewritten.** Their keys read as in point 2.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Leave the reading and quote the side reading in prose | the pipeline's report and every page written from it would keep disagreeing about which number is the result |
| Keep the key `primary` and change the classes behind it | a report of one date read beside one of another would compare two different things under one name |
| Drop the reading with `unwanted` left out | it is the number every look before this date decided on, and it has to stay reproducible |

## Consequences

- **The negative class is still 19 files in 9 programs,** so the intervals are no narrower
  in kind. The positive class grows from 77 files in 31 programs to 146 in 48.
- **The estimand does not change.** Its §3 already names the positive class. The reading
  now follows it.
- **A second slice is read the same way.** Its `unwanted` verdicts count as malicious in
  the number that decides, and the side readings show what that choice moves.
- **Nothing was read to make this change.** The figures above are the ones the look of
  2026-12-21 wrote.
