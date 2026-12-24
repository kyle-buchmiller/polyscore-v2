# Decision records

Short, dated, immutable notes on **why** something is the way it is. Specs say what the
design *is*; these say what else was considered and what tipped it.

## Conventions

- One file per decision: `NNNN-short-kebab-title.md`, numbered in order, never renumbered.
- **Immutable.** A decision that turns out wrong is *superseded* by a new record, not
  edited. Mark the old one `Superseded by 00NN` and leave the reasoning intact — the
  wrong turn is often the most useful thing in the file.
- Statuses: `Proposed`, `Accepted`, `Superseded by 00NN`, `Reversed`.
- Keep them short. If it needs more than a page, it is a spec.

## Why bother

The system being replaced failed partly because its reasoning was never written down.
Three years on, nobody could say why ground truth was "≥3 engines", whether the negative
class had been considered, or what the 0.33 constant was supposed to mean. The code was
readable; the intent was gone.

Worth noting the precedent: the firehose repo's decision log contains **eighteen recorded
reversals**, each naming its error class — and three of them are precisely the errors
that produced the 2023 PolyScore model. A log that records being wrong is worth more
than one that records being right.

## Index

| # | Decision | Status |
|---|---|---|
| [0001](./0001-contract-is-a-calibrated-probability.md) | The contract is a calibrated probability; rank derives from it | Accepted |
| [0002](./0002-metadata-not-binaries.md) | Train on metadata, not file bytes | Accepted |
| [0003](./0003-pilot-scope-10k-pe.md) | Pilot scope is 10,000 Windows PE files | Accepted |
| [0004](./0004-labels-time-separated-for-the-pilot.md) | Pilot labels are time-separated consensus, not adjudication | Accepted |
| [0005](./0005-composite-polyscore-via-a-fitted-combiner.md) | Composite PolyScore via a fitted combiner (amends 0001) | Superseded by [0031](./0031-there-is-no-combiner.md) |
| [0006](./0006-stratified-sampling-with-recorded-inclusion-probabilities.md) | Stratified sampling with recorded inclusion probabilities | Accepted |
| [0007](./0007-four-labels-for-the-pilot.md) | Four labels for the pilot (reconciles §3 with 03-labels) | Accepted |
| [0008](./0008-training-population-is-broader-than-the-reference-population.md) | The training population is broader than the reference population | Accepted |
| [0009](./0009-a-second-estimand-for-aged-artifacts.md) | A second estimand for aged artifacts, run as a comparison | Accepted |
| [0010](./0010-natural-rescans-for-training-forced-for-validation.md) | Natural rescans for training, forced rescans for validation; two-tier extraction | Accepted |
| [0011](./0011-provisional-pilot-rules.md) | The stand-ins that let the pilot run end to end — label rule, split group, calibration on grade-1 labels | Proposed |
| [0012](./0012-band-edges-halved.md) | The band edges are halved; consensus malicious starts at half — by judgement | Accepted |
| [0013](./0013-pilot-data-from-the-public-api.md) | The pilot's data comes from the public API, as a sha256-prefix slice | Accepted |
| [0014](./0014-forced-rescans-for-the-training-arm.md) | Forced rescans label the training arm too (amends 0010) | Accepted |
| [0015](./0015-injection-arm-from-the-index-authenticode-and-virustotal.md) | The injection arm is drawn from the index by Authenticode and admitted on VirusTotal's signature check too | Accepted |
| [0016](./0016-convergence-label-and-within-band-gate.md) | The answer column reads movement between the scans, and the gate is scored within band (supersedes 0011's label rule) | Accepted |
| [0017](./0017-memory-images-are-not-training-material.md) | Memory images are not training material; on-disk variants of one program stay | Accepted |
| [0018](./0018-memory-images-are-told-from-the-bytes.md) | Memory images are told from the file's bytes, with a presumption, a reviewed list and a third slice (amends 0017) | Proposed |
| [0019](./0019-the-split-is-by-date-alone.md) | The split is by date alone, and the test fold is read twice (amends estimand §5) | Accepted |
| [0020](./0020-unwanted-counts-as-malicious.md) | Unwanted software counts as malicious in the training target (amends estimand §3) | Accepted |
| [0021](./0021-signature-and-static-metadata-are-model-inputs.md) | Signature and static metadata are model inputs, stated as of the scoring moment | Accepted |
| [0022](./0022-resource-columns-join-the-static-block.md) | Resource columns join the static block as an optional group | Accepted |
| [0023](./0023-a-strong-sandbox-finding-raises-the-label.md) | A strong sandbox finding raises the label, one way only (amends estimand §3) | Accepted |
| [0024](./0024-bounded-leaves-and-a-wider-tree-search.md) | Tree leaves are bounded and the trees are sized by a wider search | Accepted |
| [0025](./0025-the-test-fold-is-read-on-the-refit.md) | The test fold is read on the model refitted through the validate window, a horizon short of it (amends estimand §5) | Accepted |
| [0026](./0026-a-gold-slice-inside-the-test-fold.md) | A gold slice inside the test fold is read from the scores of the one opening | Accepted |
| [0027](./0027-every-test-row-leaves-the-opening-with-its-score.md) | Every test row leaves the opening with its score, and the fold is opened once more for it (amends 0026) | Accepted |
| [0028](./0028-the-model-that-ships-is-fitted-on-every-fold.md) | The model that ships is fitted on every fold, after the test fold's reading is kept (amends estimand §5) | Accepted |
| [0029](./0029-the-model-leaves-as-a-bundle.md) | The model leaves as a bundle, and the one-file path is checked against the matrix | Accepted |
| [0030](./0030-the-gold-reading-counts-unwanted-as-malicious.md) | The gold reading that decides counts unwanted as malicious (amends 0020) | Accepted |
| [0031](./0031-there-is-no-combiner.md) | There is no combiner, and the score is the calibrated output of the model (supersedes 0005) | Accepted |
| [0032](./0032-a-gold-slice-can-be-signed-off-in-part.md) | A gold slice can be signed off in part, and malicious content decides the label (amends 0026) | Accepted |
| [0033](./0033-a-gold-slice-drawn-across-the-test-fold.md) | A gold slice is drawn across the test fold, every band, in an order whose every prefix is a sample | Accepted |
| [0034](./0034-the-import-and-the-reading-of-a-fold-slice.md) | A gold slice drawn across a fold gets its weights at the sign-off, and is read by itself in scopes | Accepted |
| [0035](./0035-the-content-rule-goes-onto-the-first-slice.md) | The content rule covers the first slice, and carried malicious code is not benign (amends 0032) | Accepted |
| [0036](./0036-an-altered-file-with-nothing-malicious-stays-benign.md) | An altered file with nothing malicious in it stays benign (amends 0035) | Accepted |
