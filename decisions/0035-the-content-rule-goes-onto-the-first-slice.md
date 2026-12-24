# 0035 — The content rule covers the first slice, and carried malicious code is not benign

- **Status:** Accepted
- **Date:** 2026-12-24
- **Affects:** `specs/03-labels.md` (How the gold slice is adjudicated),
  `specs/13-rescan-pool.md` (Pool runs), `specs/99-open-questions.md`. Amends
  [0032](./0032-a-gold-slice-can-be-signed-off-in-part.md). No code changes.

## Context

[0032](./0032-a-gold-slice-can-be-signed-off-in-part.md) fixed four rules that are applied
when a verdict table is signed off. The first makes a file that holds intact malicious code
`malicious` whether or not it starts. That record left the first slice, of run `forced-c`,
as it was signed off on 2026-12-01 under the convention before the rule: a file that cannot
start is `undecidable`, and the label of its content is kept beside the verdict. Until the
project owner settled whether the rule goes onto that slice, the two slices did not carry
the same label rule.

The project owner settled it on 2026-12-23. The files recorded `undecidable` are checked
again. A file that holds code its analysis read as malicious becomes `malicious`, and the
others stay `undecidable`.

A second question came from the slice drawn across the test fold
([0033](./0033-a-gold-slice-drawn-across-the-test-fold.md)) while its files were being
analysed. Some files start a clean program and also carry malicious code that no path in
the file reaches: a vendor program with the inert bodies of a file infector behind it, for
one. The rubric labels a file by what runs, so their analysts recorded them `benign`, and
the first rule of 0032 speaks of files that cannot start. The project owner answered on
2026-12-24, in substance: a clean file was born clean and has not been tampered with, and
it holds no malicious code, dead or not.

## Decision

1. **The first rule of 0032 is applied to the first slice, as a dated revision.** The 35
   files recorded `undecidable` were checked against their own reports. In 29 the report
   reads the code the file holds as malicious. Their label of record is now `malicious`,
   with `content` as its basis and the analyst's verdict kept beside it. Six stay
   `undecidable`: the content of four is benign, the content of one is unwanted, and one
   has no label by content. The revision is dated 2026-12-23, and no report was edited.
2. **The rule does not depend on whether the code can run.** A file that holds code its
   analysis read as malicious is `malicious`, when the file cannot start and also when it
   starts a clean program and no path reaches the code. Where the analyst recorded such a
   file `undecidable` or `benign`, the sign-off makes it `malicious`, with `content` as the
   basis. A file whose label of record is `benign` holds no code that was read as
   malicious.
3. **The slice is read again on the revised labels, and that reading is the one quoted.**
   Earlier readings keep their dates and their figures
   ([13](../specs/13-rescan-pool.md#Pool-runs)).

## Alternatives considered

| Alternative | Why not |
|---|---|
| Leave the first slice as it was signed off | the two slices would carry different label rules and could not be set side by side (0032), and 29 files that hold malicious code would stay out of both classes of the reading that decides |
| Relabel only the files whose code would run if it were cut out | the rule turns on what the code was read as, and not on whether it could be started. Four of the 29 would fall out: three hold only cut copies of the code, and one is a fragment read from its structure |
| Keep labelling a file that starts a clean program by what runs, whatever it carries | a file that was altered to hold malicious code is not a clean file. An owner of a machine who knew what it holds would not keep it, and the code is there for another program to read |

## Consequences

- **The two slices carry the same label rule.** The consequence that 0032 recorded under
  that name is closed, and so is its open question
  ([99](../specs/99-open-questions.md#Blocking-a-real-model)). How two slices are set side
  by side is in [0034](./0034-the-import-and-the-reading-of-a-fold-slice.md): they are
  never pooled.
- **The first slice holds 106 malicious, 69 unwanted, 19 benign and 6 undecidable files.**
  It held 77, 69, 19 and 35. The reading that decides
  ([0030](./0030-the-gold-reading-counts-unwanted-as-malicious.md)) sets 175 files against
  19, where it set 146 against 19.
- **The reading that decides moved little, and against the models.** `(c_refit)` reads
  0.841 where it read 0.846, the count 0.756 where it read 0.742, and the incumbent 0.685
  where it read 0.645. The lead over the incumbent is +0.156, from +0.201. It is still
  clear of zero under both kinds of interval, by 0.008 over programs. The lead over the
  count is +0.085, from +0.104, and both of its intervals reach zero, as they did.
- **The revision cost two logged looks at the slice, the twenty-first and the
  twenty-second.** The twenty-first was run without the source of the header build ids, so
  it joined files into programs by two keys and found 67 programs where three keys find
  66. Its readings and its intervals over files equal those of the twenty-second, and its
  intervals over programs are not used. The twenty-second is the reading of record. The
  import and the report from before the revision, and the report of the twenty-first look,
  are kept beside the slice's verdicts.
- **Four of the 29 rest on thin evidence.** Three hold only cut copies of the code, and one
  is a fragment whose report reads it as malicious from its structure. They follow the rule
  as it is worded. A reading without them would be a dated side reading.
- **The side readings by content now differ from the others by five files.** The content
  table holds the four files whose content is benign and the one whose content is unwanted.
- **The second half of the rule has changed no label yet.** The 19 `benign` files of the
  first slice and the 10 of the signed-off part of `pool-a` were checked against their
  reports on 2026-12-24, and none holds code its report reads as malicious. Three files
  analysed so far in the slice drawn across the test fold do. They have no label of record
  until their table is signed off.
- **A file altered without malicious code is not settled.** Of those 29 `benign` files, 16
  are a vendor program with other vendor programs joined after it by a hand the bytes do
  not show, and one more carries a block of unreadable bytes that no code reaches. All were
  signed off `benign`. Whether a file that was altered, with nothing malicious in it, stays
  `benign` is open ([99](../specs/99-open-questions.md#Blocking-a-real-model)).
- **What was read to write this.** The reports and the verdict tables of the two slices'
  signed-off files, and the first slice twice through stage 07c, against the scores the
  second opening of the test fold wrote. The fold was not opened, and the kept scores of
  every test row were not read.
