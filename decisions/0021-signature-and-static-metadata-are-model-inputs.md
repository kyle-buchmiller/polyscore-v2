# 0021 — Signature and static metadata are model inputs

- **Status:** Accepted
- **Date:** 2026-12-18
- **Affects:** `specs/04-pipeline.md` (stage table; 03d · static block; 04 · features),
  `src/polyscore_v2/static_block.py`, `pipeline/03d_static_block.py`

## Context

The model's inputs were the engines' verdicts at the scoring moment. The file's signature
was kept outside the model as a term of a later combiner. Two things changed that. The team
asked for such signals inside the model, where their interplay with the engines can be
learned. And both sources now cover the whole pool: the analyzers' stored metadata rides in
the pool's day files, and a local run of the production signature parser read all 1,306,266
files with verification flags that do not depend on the day of the read.

Measured in scratch on the pool run, in the hard band, with engine families held out:

| Columns | AUC |
|---|---|
| engines | 0.730 |
| engines + signature | 0.751 |
| engines + static metadata | 0.785 |
| engines + both | 0.790 |

With program builds held out too the last line reads 0.792 against 0.744. Among files no
engine flags, 0.642 becomes 0.856. Those figures read the cheap label. Against the 200 hand
verdicts of the gold slice, `malicious` against `benign` moves from 0.606 to 0.802 with
copies of a program held out, and from 0.701 to 0.758 with engine families held out as well.

## Decision

Signature and static-metadata columns are inputs of model (c). Stage 03d builds them for a
run and stage 04 merges them through its static-block hook. Every column is stated as of
the scoring moment: a signature is valid when it matches the file and was either
timestamped or inside its certificate's window at that moment, and ages are measured to
that moment. No signer or vendor name is a column.

Sandbox columns are not part of this decision. A report exists for a small share of files
that was not drawn at random, and the rule for which hard files are detonated is open.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Keep the signature in the combiner only | a hand-set rule cannot learn where a valid signature and many detections coincide, and those files are 82% malicious by the label |
| Use production's stored signature tags | they exist only on files analysed after the parser shipped, and they judge the certificate on the analysis day, not at the scoring moment |
| A trusted-root check | not built: the read records whether the embedded links verify and anchors nothing to a root store, so the chain columns say only that |

## Consequences

- Stage 04's matrix gains 157 columns when the block is given; a run without it is unchanged.
- A valid signature should only lower a score. A monotone constraint on `sg_verified` cost
  nothing in the test (−0.000 [−0.002, +0.001]) and is not yet in `modelling.fit_c`.
- A pool beyond the files already read needs the signature read extended first. Rows
  without a read keep nulls.
- A signal inside the model is no longer an independent term for the combiner, which must
  not count it twice.
