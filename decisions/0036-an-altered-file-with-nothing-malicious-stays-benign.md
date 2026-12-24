# 0036 — An altered file with nothing malicious in it stays benign

- **Status:** Accepted
- **Date:** 2026-12-24
- **Affects:** `specs/03-labels.md` (How the gold slice is adjudicated),
  `specs/99-open-questions.md`. Amends
  [0035](./0035-the-content-rule-goes-onto-the-first-slice.md). No code changes.

## Context

[0035](./0035-the-content-rule-goes-onto-the-first-slice.md) made a file that carries
malicious code `malicious`, reached or not. It rests on the adjudicator's sentence that a
clean file was born clean and has not been tampered with. Read alone, that sentence also
takes `benign` from a file that was altered and holds nothing malicious.

Seventeen files signed off `benign` on the first two slices are of that kind. Sixteen are a
vendor program with other vendor programs joined after it by a hand the bytes do not show.
One carries a block of unreadable bytes that no code reaches. 0035 left their label open.
The slice drawn across the test fold holds more files of this kind among those analysed so
far, so the next sign-off would meet the question again.

The adjudicator answered it on 2026-12-24: altered files do not automatically mean
malicious.

## Decision

Alteration alone moves no label. A file that was altered and holds nothing malicious keeps
the label its content earns, which is `benign` when everything in it is harmless. The
content rule of 0035 still decides the other way: malicious code in the file makes it
`malicious`, whether or not it can run.

## Alternatives considered

| Option | Why not |
|---|---|
| Make every altered file `undecidable` | it takes the label from 17 files whose content was read and found harmless, starts a dated revision of both slices and one more look at each, and gives `undecidable` a second meaning beside "could not be judged" |
| Make every altered file `malicious` | nothing in such a file acts against the owner. The rubric labels what a file holds and does, not who touched it |
| Decide file by file at each sign-off, with no written rule | the next sign-off asks the same question again, and two sign-offs can answer it differently |

## Consequences

- **No label of record moves.** The 17 files stay `benign`, and neither slice is read
  again. The first slice stays at 22 looks and the signed-off part of `pool-a` at one.
- **The first sign-off rule now reads both ways.** Malicious code in a file makes it
  `malicious` whether or not it runs. An alteration with no malicious code changes nothing.
- **An alteration is still evidence.** An analyst reports the joined programs, the invalid
  signature or the unread block, and an altered file gets the closer look that an infected
  program gets. `benign` with high confidence still needs the comparison with the genuine
  build.
- **If this turns out wrong, it can be undone in one step.** The verdict tables name the
  altered files in the text their label rests on, so a later revision can re-route them
  without a new analysis.
- **What was read to write this.** Nothing new. The check of the `benign` files against
  their reports is the one 0035 records.
