# 0020 — Unwanted software counts as malicious

- **Status:** Accepted
- **Date:** 2026-12-18
- **Affects:** `specs/01-estimand.md` (§3; version 10), `specs/03-labels.md`,
  `src/polyscore_v2/config.py` (`ESTIMAND_VERSION`), `src/polyscore_v2/labels.py`,
  `pipeline/03_label.py`, `pipeline/05_split.py`, `pipeline/07b_noise_band.py`,
  `pipeline/07c_gold.py`

## Context

Training used `malicious` against `benign` and left `unwanted` and `undecidable` out of both
classes, reported as rates ([`0007`](./0007-four-labels-for-the-pilot.md)). The estimand held
the fold back until the size of the `unwanted` class was known.

It is known now. In the first pool run 12,495 of 1,306,266 files are `unwanted`, about 1%:
11,299 by a potentially-unwanted family consensus and 1,196 by a dual-use family consensus.
Among the 200 hand-checked files of the gold slice the share is far larger: 69 `unwanted`
beside 77 `malicious` and 19 `benign`. On those files nothing tells `malicious` from
`unwanted`: the engine count, the incumbent score and every model tried score between 0.43
and 0.60 on that line, and added columns do not move it. Counting `unwanted` with `benign`
pulls every scorer to between 0.51 and 0.65.

## Decision

`unwanted` counts as malicious for this score. The positive class is `malicious` and
`unwanted`, the negative class is `benign`, and `undecidable` alone stays out of both and is
reported as a rate. The label column still records `unwanted` and its reason, so the fold is
reversible, and stage 03 reports the `unwanted` share of the positive class. Dual-use tools
stay under `unwanted` for now and so count as malicious too: when an analyst is looking at
one, a malicious use has usually drawn the attention. Decided by the project owner on
2026-12-18.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Keep `unwanted` rate-only | the model scores these files in production having never seen one, and on the gold slice they are a third of the hard files |
| Count `unwanted` as `benign` | every scorer falls toward chance on the gold slice, and a score consumer who blocks on the number would let adware and cracks through |
| Fold only the potentially-unwanted reason, keep dual-use rate-only | not chosen for now: a dual-use tool that reaches an analyst has usually been noticed through a malicious use; the fold trains 1,196 such files as malicious, and the reason field keeps them separable |

## Consequences

- The estimand is version 10. Tables written under an earlier version keep their old
  `trainable` column: stage 03 has to run again before any later stage of that run.
- The gold report's primary reading is still `malicious` against `benign` with `unwanted`
  set aside. The reading that matches the new target is `unwanted_with_malicious`. From
  2026-12-22 that reading is the one that decides
  ([0030](./0030-the-gold-reading-counts-unwanted-as-malicious.md)).
- A file the engines call a dual-use tool by consensus is now a positive example.
