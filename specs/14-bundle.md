# 14. The bundle — a model as files a scorer reads

**Scope**

What leaves this repo when a model is released: the layout of the folder, what a reader of
it must check, how one file's evidence becomes the model's input row, the golden cases, and
the checks the export makes. Stage `pipeline/11_bundle.py`, module
`src/polyscore_v2/bundle.py`.
The scorer itself, its request and the record it stores belong to the service that reads the
bundle and are not specified here.

**Invariants**

- **A bundle is never committed to this repo.** Its model file names engines. The stage
  writes under `data/bundles/`, which git ignores, and the fixture is the only bundle whose
  content could be public.
- **A reader refuses what it cannot verify.** A layout version or a column-rules version it
  does not know, a folder that is not exactly the files the manifest lists, a file whose
  hash is not the listed one, a model whose own feature names are not the column list.
- **The one-file path is the training code.** `bundle.input_row` calls the functions stages
  03d and 04 call, on one file. Nothing about a column is written a second time here.
- **Nothing a column needs is left behind in the training rows.** What a column took from
  the rows it was fitted on rides in the bundle, and the export proves it on real rows.
- **The model gives a raw score; a probability is a calibrator's reading of it.** Each
  calibrator has an id, so a stored raw score can be read again by a later one.
- **A bundle is written once.** Its version is in its folder's name, and the stage stops on
  a folder that exists.
- **The export fits nothing and reads no label.**

## The folder

| File | What it holds |
|---|---|
| `manifest.json` | the entry point: versions, where the model came from, and every other file with its SHA-256 and size |
| `model.txt` | the trees, in LightGBM's text format |
| `columns.json` | the model's columns in input order, each with its group; an engine column also names its engine key and whether it is the `responded` or the `malicious` one |
| `vocabulary.json` | what the columns took from the rows they were fitted on |
| `calibrators.json` | the maps from raw score to probability |
| `golden/evidence.jsonl` | made-up files: evidence, the input row it must give, and the scores |
| `golden/inputs.jsonl` | input rows of training files and the scores they must give; no hash and no file content |

The model is stored as text because a pickled model runs code when it is loaded and ties the
reader to the Python packages of the day it was written. The text file is LightGBM's own
interchange format, and the export checks that it scores as the fitted model does.

**A bundle's identity is the SHA-256 of its manifest file.** The manifest lists every other
file's hash, so that one value covers the whole folder, and it is what a stored score names
beside the bundle's version.

## The manifest

| Key | Meaning |
|---|---|
| `schema_version` | the layout of the folder, 1 here. It moves when a file or a key a reader depends on changes |
| `feature_version` | what the columns mean, 1 here. It moves when a column's rule changes in the training code |
| `bundle_version` | this bundle's name, by default the run, the model and the UTC date |
| `created_at` | when it was written, UTC |
| `provisional` | true while the default calibrator was fitted on anything less than adjudicated labels |
| `feature_code` | the SHA-256 of each source file whose text decides a column: provenance for comparing two bundles |
| `source` | the run, the stage and model key, the estimand version, the split, the parameters, the rows it was fitted on, the repo commit, the label and the positive class |
| `frame` | what the model was trained on: the file family, the fewest definite verdicts a file had, the first-scan dates |
| `models` | by model id: the model file, its format and library version, its column file, the count of columns by group, the engines, the default calibrator |
| `calibrators`, `vocabulary` | the file each lives in |
| `file_families` | by file family: the model that scores it and the column groups such a file leaves empty |
| `golden` | the two case files, their counts, and the tolerances |
| `checks` | what the export measured: the stored model against the fitted one, the one-file path against the matrix |
| `files` | every other file of the folder: SHA-256 and bytes |

A bundle of layout 1 holds one model, `main`. The keys allow more, each with its own column
file and calibrators, so that a model for one file family can be added without a new layout.

`frame` is information for the scorer and decides nothing here. A file with fewer definite
verdicts than `min_definite_verdicts`, or of a family in `file_families` and not in
`file_families_trained`, is scored by a model that never saw one like it.

## What a reader checks

A reader loads the manifest, then stops unless all of these hold:

1. `schema_version` and `feature_version` are ones it implements.
2. The folder holds the manifest and exactly the files under `files`.
3. Each file's SHA-256 is the listed one.
4. Each model's own feature names are its column list, in order, and their count is
   `n_features`.
5. Each model's default calibrator is in `calibrators.json`, and each file family names a
   model the bundle holds.

`bundle.load` is the reference. It then exposes the model, the columns, the vocabulary and
the golden cases.

## Scoring a file

1. Build the file's input row: one 64-bit number per column, in column order, NaN where a
   value is empty ([the input row](#The-input-row)). The file family picks the model and
   the groups left empty.
2. The raw score is the sum of the trees' leaf values for that row, LightGBM's prediction
   with `raw_score` set. It is in log-odds, and higher means more likely malicious. A NaN
   goes to the model as NaN and is never filled.
3. A probability is `1 / (1 + exp(-(a * raw_score + b)))` with a calibrator's `a` and `b`.

A stored score should keep the raw score and the calibrator's id beside the probability,
with the bundle's version and identity. The ordering of files is the raw score's. A later
calibrator, fitted for another purpose or on better labels, then re-reads stored scores
without scoring any file again.

## The evidence

`bundle.input_row` takes one file's evidence in this shape. It is the shape the golden
cases carry.

```json
{
  "file_family": "pe",
  "scoring_moment": "2026-06-01T12:00:00Z",
  "size": 61440,
  "assertions": [
    {"engine": "Display Name", "verdict": true, "malware_family": "Trojan.Generic"}
  ],
  "metadata": {
    "exiftool": {}, "pefile": {}, "lief": {},
    "scan": {"mimetype": {"extended": "PE32 executable (GUI) Intel 80386, for MS Windows"}}
  },
  "signature_check": {
    "verification_skip_cert_time": ["OK"],
    "signatures": [{"chain_links": [null, ["OK"]]}]
  }
}
```

| Field | What it is | Read by |
|---|---|---|
| `file_family` | `pe`, `elf` or `macho` | the routing in `file_families` |
| `scoring_moment` | when the scan being scored was made, UTC | eight columns: whether a signature was valid then or had lapsed, whether its certificate had expired, the certificate's age and time left, the age of the compile date and whether it lies in the future, and the vendor-claim column that reads the valid-signature column |
| `size` | the file's size in bytes | the size and tail columns |
| `assertions` | one entry per engine that answered the scan. `verdict` is true for malicious, false for benign and null for an answer with no verdict. `malware_family` is the engine's family name | the engine and summary groups |
| `metadata.exiftool` | `codesize`, `initializeddatasize`, `uninitializeddatasize`, `petype`, `subsystem`, `languagecode`, `companyname`, `productname`, `filedescription`, `originalfilename`, `internalname`, `comments`, `fileversionnumber`, `assemblyversion` | the static group |
| `metadata.pefile` | `sections` (each with `name`, `entropy`, `raw_size`, `virtual_size`), `compile_date`, `has_debug_info`, `has_export_table`, `has_import_table`, `is_dll`, `is_driver`, `is_exe`, `pdb`, `rich_header_hash_sha256`, `verify_checksum`, `warnings` | the static group |
| `metadata.lief` | `has_nx`, `is_pie`, `virtual_size`, `libraries`, `imported_functions`, `exported_functions`; and of the Authenticode part `signature_tags`, `signatures` (each with `signers` and `certificates`, which carry `issuer`, `serial_number`, `valid_from`, `valid_to`), `signer.organization`, `certificate_table` | the static and signature groups |
| `metadata.scan.mimetype.extended` | the scan's description of the file type | the 30 file-type columns |
| `signature_check` | two facts about the signature that do not depend on the day they are computed, below | seven signature columns and, through `sg_verified`, one static column |

**The two date-free facts.** `verification_skip_cert_time` is the list of flags LIEF's
signature verification returns when certificate dates are left out of the check
(`SKIP_CERT_TIME`). `signatures[].chain_links` holds, for each certificate of a signature in
order, the flags of verifying it against its issuer when the issuer is embedded in the same
signature, and null when it is not. Training took both from a read of every file's bytes
([0021](../decisions/0021-signature-and-static-metadata-are-model-inputs.md)). The
production parser's stored `verification` is computed against the clock of the day the file
was analysed, and its chain walk stops at the first link that fails, so neither stored field
is these two facts. They decide `sg_mismatch`, `sg_verified`, `sg_verified_lapsed`,
`sg_robustly_verified`, `sg_failed_robust_verification`, `sg_chain_ok` and
`sg_chain_broken`. The static column `st_ver_big_vendor_not_validly_signed` reads
`sg_verified`, so it rests on them too.

## The input row

The row is built by `features.encode_engine_verdicts`, `features.aggregates`,
`features.family_scalars` and `static_block.build`, the functions the training stages call.
A second implementation equals them on every golden case. The rules a reader of that code
can miss:

**Engines.**

- **An engine's key is made from its display name:** lowercase, every run of characters
  other than `a` to `z` and `0` to `9` becomes one underscore, and underscores at the two
  ends are dropped (`pool.engine_key`). The training rows name engines by display name and
  not by address.
- **An engine has two columns.** The `responded` one is 1 when any of the scan's assertions
  carries the engine's key, and the `malicious` one is 1 when any of them says malicious.
  An answer with no verdict counts as responded and not as definite.
- **An engine with no column is left out of the row, counts included.** Every engine that
  answered a training file has a column, so the counts the model learned from are counts
  over those engines. `input_row` returns how many engines answered and how many it left
  out, for the scorer to store.
- **The summary columns** count the assertions kept: `n_responded`, `n_definite`,
  `n_malicious`, `n_benign`, `n_unknown`, the share `m` of definite verdicts that are
  malicious with `m_defined` beside it, and `malicious_share_responded`. Seven more read the
  family names of the malicious assertions through `labels.family_class`.
- **A file with no assertion** reads 0 in every count and empty in the two shares.
- **Bids are not read.**

**Signature and static columns.**

- **They are computed in 32-bit floats and then widened.** The training matrix stores these
  157 columns as 32-bit numbers. A value computed in 64 bits agrees to about seven digits
  and can fall on the other side of a tree's threshold, so a second implementation rounds
  each of these values to 32 bits before the model reads it.
- **Seventy-seven static columns are one column per item of a word list.** The lists were
  fitted on the training rows and are in `vocabulary.json`: 30 words of the file-type
  description, 40 imported library names, 4 subsystems and 3 version-information languages
  in the model of run `pool-e`. Column `st_lib_07` is 1 when the file imports item 7 of the
  `st_lib_` list. Before matching, a word is lowercased and stripped, and in a file-type
  description every run of digits becomes `#` and a word that contains `section` is dropped.
  A column of a group is empty when the group's source value is missing.
- **The rich-header column needs a value from the training rows.** A file has a rich header
  when the pefile result's hash of it is neither empty nor the value that stands for no
  header, and that value is the commonest one among the rows the block was built on. On one
  file alone the commonest value is the file's own. The vocabulary holds it under
  `rich_absent`.
- **A missing tool result leaves its columns empty, with thirteen exceptions.** With no
  exiftool and no pefile result the training code reads 0, not empty, in the eight
  version-information presence columns, in `st_dbg_pdb_in_user_folder` and
  `st_dbg_has_pdb`, and in `st_hdr_n_warnings`, `st_sec_n_empty_on_disk` and
  `st_sec_n_odd_names`. The model learned from rows built that way, so a reader does the
  same. `st_size_log` needs only the size.
- **Every signature column is empty when the lief result has no Authenticode part,** and
  five of them are empty for an unsigned file.
- **A valid signature is valid at the scoring moment.** It matches the file, and it is
  either counter-signed or the moment lies inside its leaf certificate's window. The leaf is
  the certificate the first signer names by issuer and serial number.

**File families.** For a family, the groups listed under `empty_groups` are NaN in every
column, whatever the evidence holds. For `elf` and `macho` those are the signature and
static groups, all 157 columns, the size and file-type columns among them: that is the row
the ELF stand-in of [13](./13-rescan-pool.md#Pool-runs) was read on. Such a file is scored on
what the engines said and nothing else. No labelled ELF or Mach-O file has been read, so a
route says that a file can be scored, not how well. Whether a scorer uses it is the
scorer's rule.

## Golden cases

Two files of cases, both replayed by the export through the files as written.

`golden/evidence.jsonl` holds made-up files, one per state a second implementation has to
get right: a PE no engine has answered, an ELF, a Mach-O, an engine that answers without a
verdict, an engine with no column, each signature state, a missing tool result, packed
sections, odd compile dates. Each case carries the evidence, the input row, the two engine
counts, the raw score and the default calibrator's probability. The engines' display names
are derived from the model's own keys when the bundle is written, so no engine is named in
this repo.

`golden/inputs.jsonl` holds input rows of training files with the raw score and probability
each must give. They test the loader, the model and the calibrator on realistic rows
without the feature code. A row carries no hash and no content of the file.

A second implementation passes a case when its input row equals the case's within a relative
difference of one part in a million, an empty value where the case has one, and its raw
score and probability are within one millionth. With the same model file and the same row
the scores are the same to the last digit: a difference beyond the tolerance is an input
that fell on the other side of a threshold.

## What the export checks

**The one-file path against the matrix.** A scorer builds one file's row at a time, and
training built every row at once. With the pool's day files and the signature read's
records the stage draws rows of the run, some of every signature and metadata state and the
rest at random, rebuilds each from its own evidence through `input_row`, and compares it
with the same row of `features.parquet` value for value. One differing cell stops the stage
before a bundle is written. This is what shows that the vocabulary holds everything the
columns took from the training rows.

**The rich-header value.** A static block built before the value was kept has none in its
manifest. The stage then fits it from the day files as stage 03d does, and checks the
column it gives against the stored one on every row of the matrix.

**The stored model.** The text file is loaded back and scored beside the fitted model on
every golden row. The largest difference is in the manifest.

**The replay.** The finished folder is loaded through `bundle.load` and every golden case is
replayed through it.

The stage stops on a tree with uncommitted changes unless told to record that, because the
manifest names the commit the feature code came from.

## The fixture

`bundle.fixture` writes a bundle of a small model fitted on made-up rows with five made-up
engines (`make fixture-bundle FIXTURE=<folder>`). It has the layout, the routing, the golden
cases and every code path of a real bundle, and no number in it means anything. It is what a
scorer is built and tested against before a real model is released, and it holds nothing
that could not be public.

## What a scorer has to settle

These are outside this repo. Each is a place where a row built in production can differ
from the row the model learned from.

- **The two date-free signature facts.** They are not in the stored parser result. They can
  be added to the parser's output, or derived from the stored flags. Which one is right is
  measured by scoring files both ways, not assumed.
- **Long import lists.** Training counted the import names the byte read kept, up to a
  megabyte of names for a file. A stored result that keeps fewer gives lower counts on files
  with very long lists.
- **Where a lief value comes from.** Training took `has_nx`, `is_pie` and `virtual_size`
  from the result stored when the file was analysed, and every other lief value from the
  later byte read. In production all of them come from the stored result.
- **Two assertions of one scan under one engine name.** The training export holds one
  answer per name for a scan. `input_row` counts whatever it is given, so the scorer decides
  how such a pair collapses before it builds the row.
- **Files outside the frame.** The manifest's `frame` says what the model saw. What a file
  outside it gets is the scorer's rule.
