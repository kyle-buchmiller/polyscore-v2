.PHONY: help setup lock lint test clean \
        slice force-static force-bytes force-draw force-submit force-collect inject-draw inject-confirm inject-collect pool \
        pe-gate survey base extract compose compose-run draw label gold-draw gold-import features split baselines train noise-band gold refit calibrate evaluate evaluate-check final bundle fixture-bundle \
        all rehearsal

VENV ?= .venv
PY   ?= $(VENV)/bin/python

# ---- the run: environment variables every stage from 01b on reads (override on the command line) ----
export POLYSCORE_BASE_SNAPSHOT ?= data/base/$(WINDOW_START)_$(WINDOW_END).parquet
export POLYSCORE_RUN_ID        ?= stage-a
export POLYSCORE_COHORT_SIZE   ?= 10000
export POLYSCORE_RANDOM_SEED   ?= 1

# ---- extraction parameters: the stage rehearsal of 2026-10-05 as defaults ----
# (comments on their own lines: make keeps the spaces before an inline comment as part of the value)
# ENV names the PE gate file: stage | prod
ENV             ?= stage
KUBE_CONTEXT    ?= us-stage-blue
WINDOW_START    ?= 2024-01-01
WINDOW_END      ?= 2026-09-01
# HORIZON_MAX is read off the survey's gap_p90 on prod; 1000 kept all 32 on stage
HORIZON_MAX     ?= 1000
# the survey's artifact sample, in percent
SAMPLE_PCT      ?= 10
PE_CONFIRMED    ?= data/pe_confirmed/$(ENV)_$(WINDOW_START)_$(WINDOW_END).txt
EXTRACT_FLAGS   ?= --chunk-days 1 --timeout 1800s
# BASELINES_FLAGS=--no-gate on stage, where the feed-vs-customer gate fails by construction
BASELINES_FLAGS ?=
# NOISE_FLAGS=--repeats N --folds K for the noise band; the default is settings.stability_runs x 5
NOISE_FLAGS     ?=
# GOLD_FLAGS=--per-group N --band <band> for the gold draw; the default is 100 per group from the contested band.
# GOLD_FLAGS=--continues <run> tops that run's gold slice up under POLYSCORE_RUN_ID instead of drawing anew
# GOLD_FLAGS=--fold test --slice <name> --stream N draws a slice across the run's test fold; --verify recomputes it
GOLD_FLAGS      ?=
# GOLD_IMPORT_FLAGS=--verdicts <table> --signed-off "<who>, <date>" [--content <table>] for the gold import
# GOLD_IMPORT_FLAGS=--slice <name> --lines <file> ... imports a signed-off part of a slice drawn across a fold
GOLD_IMPORT_FLAGS ?=
# GOLD_READ_FLAGS=--programs <parquet of sha256, program> for the gold reading; --bytes names 00b's bytes.jsonl
# or 00d's frame.parquet; --slice <run> reads that run's slice; --hold-family holds a gold file's family out
# GOLD_READ_FLAGS=--slice <name> reads the imported part of a slice drawn across a fold, under its run
GOLD_READ_FLAGS ?=
# CALIBRATE_FLAGS=--provisional until grade-3 labels exist
CALIBRATE_FLAGS ?= --provisional
# EVALUATE_FLAGS=--gold <run> when that run's gold slice lies inside the test fold: evaluate writes the
# slice's scores at its one opening, and `make gold GOLD_READ_FLAGS="--slice <run> ..."` reads the slice from them;
# --keep-scores writes every test row's score, which later metrics and `make final` read in place of the fold
EVALUATE_FLAGS  ?=
# BUNDLE_FLAGS="--pool-days <the pool's days/ folder> --records <the signature read's records>" so the
# export checks its one-file path against the matrix; --model and --bundle-version name another model or folder
BUNDLE_FLAGS    ?=
# FIXTURE names the folder `make fixture-bundle` writes; it must not exist
FIXTURE         ?= data/bundles/fixture-1
# OVERWRITE=--overwrite to replace a stage's outputs; they are written once on purpose
OVERWRITE       ?=
# RUN=<id> makes `make compose` report that run beside the base
RUN             ?=
# the API slice (step 0): a lowercase hex sha256 prefix, pi = 16^-len; empty derives one from the seed
PREFIX          ?=
SLICE_FLAGS     ?=
# the forced-rescan run (step 0b): the slices to draw from, and the phase flags
SLICES          ?= data/api_slice/2026-09-08_2026-10-08_a1.parquet data/api_slice/2026-09-08_2026-10-08_a0.parquet
FORCE_FLAGS     ?=
# further slices of the same window, read only after SLICES: they top up the bands SLICES cannot fill
TOP_UP_SLICES   ?=
# a tab-separated list (sha256, note) of files a person found to be memory images where no rule says so
REVIEWED        ?=
FRAME            = $(foreach s,$(SLICES),--slice $(s)) $(foreach s,$(TOP_UP_SLICES),--top-up-slice $(s)) \
                   $(if $(REVIEWED),--reviewed $(REVIEWED),) --max-age-days $(HORIZON_MAX)
# where sample files are kept, named by sha256, outside the repo; fetched files go to the first
SAMPLES         ?=
# the rescan pool (step 0d): the export's folder, the byte reader's record files, and the stage's flags
# POOL_FLAGS=--allow-unexamined while a band is read in part; --cohort-size N draws at the SS9 shares
POOL            ?= data/firehose_pool
POOL_BYTES      ?=
POOL_FLAGS      ?=
# the injection arm (step 0c): the sha256 prefixes of the candidate slice, and the phase flags
INJECT_PREFIX   ?= a
INJECT_FLAGS    ?=

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'
	@echo
	@echo "  run:  POLYSCORE_RUN_ID=$(POLYSCORE_RUN_ID)  POLYSCORE_COHORT_SIZE=$(POLYSCORE_COHORT_SIZE)  POLYSCORE_RANDOM_SEED=$(POLYSCORE_RANDOM_SEED)"
	@echo "  base: $(POLYSCORE_BASE_SNAPSHOT)   window $(WINDOW_START)..$(WINDOW_END)   gate $(PE_CONFIRMED)"

setup:  ## editable install with dev extras
	uv pip install -e '.[dev]'

lock:  ## regenerate the pinned lock from pyproject.toml
	uv pip compile pyproject.toml -o requirements.txt

lint:  ## ruff check + format check
	$(VENV)/bin/ruff check src pipeline tests
	$(VENV)/bin/ruff format --check src pipeline tests

test:  ## run the test suite
	$(PY) -m pytest -q tests

clean:  ## remove caches (never touches data/)
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .ruff_cache

# --- extraction: needs the Postgres tunnel open and kubectl pointed at $(KUBE_CONTEXT) -----------
slice:  ## step 0 (API): a sha256-prefix slice of the public metadata index and its survey; needs POLYSCORE_API_KEY
	$(PY) pipeline/00_api_slice.py --start $(WINDOW_START) --end $(WINDOW_END) $(if $(PREFIX),--prefix $(PREFIX),) \
	    --horizon-max-days $(HORIZON_MAX) $(SLICE_FLAGS) $(OVERWRITE)

force-static:  ## step 0b survey, not needed by the draw: what the index's layout fields say of the frame (needs POLYSCORE_API_KEY)
	$(PY) pipeline/00b_force_rescan.py $(OVERWRITE) static $(FRAME) $(FORCE_FLAGS)

force-bytes:  ## step 0b.1: read the bytes of the files the draw needs, SAMPLES=<dir outside the repo> (needs POLYSCORE_API_KEY from here on)
	$(PY) pipeline/00b_force_rescan.py bytes $(FRAME) $(foreach d,$(SAMPLES),--samples $(d)) $(FORCE_FLAGS)

force-draw:  ## step 0b.2: band the slices at T and draw the cohort past the memory images (FORCE_FLAGS=--continues <run> to top an earlier run up)
	$(PY) pipeline/00b_force_rescan.py $(OVERWRITE) draw $(FRAME) $(FORCE_FLAGS)

force-submit:  ## step 0b.3: POST the rescans, resumably (FORCE_FLAGS=--limit 20 for a canary)
	$(PY) pipeline/00b_force_rescan.py submit $(FORCE_FLAGS)

force-collect:  ## step 0b.4: read the forced scans back; writes the base and the run cohort
	$(PY) pipeline/00b_force_rescan.py $(OVERWRITE) collect $(FORCE_FLAGS)

inject-draw:  ## step 0c.1: the Microsoft-signed, verified, scanned-first candidates under INJECT_PREFIX (needs POLYSCORE_API_KEY)
	$(PY) pipeline/00c_inject_known_good.py $(OVERWRITE) draw $(foreach p,$(INJECT_PREFIX),--prefix $(p)) $(INJECT_FLAGS)

inject-confirm:  ## step 0c.2: each candidate's render and VirusTotal signature check, resumably (needs POLYSCORE_VT_API_KEY)
	$(PY) pipeline/00c_inject_known_good.py confirm $(INJECT_FLAGS)

inject-collect:  ## step 0c.3: the trusted set, written as the arm's base and cohort
	$(PY) pipeline/00c_inject_known_good.py $(OVERWRITE) collect $(INJECT_FLAGS)

pool:  ## step 0d: a run from the rescan pool -- the base and the run cohort, every file in frame (POOL_BYTES=<records> ...)
	$(PY) pipeline/00d_pool.py $(OVERWRITE) --pool $(POOL) $(foreach b,$(POOL_BYTES),--bytes $(b)) \
	    $(if $(REVIEWED),--reviewed $(REVIEWED),) $(POOL_FLAGS)

pe-gate:  ## step 1: the confirmed-PE hash list from OpenSearch, run inside the CLI pod
	mkdir -p data/pe_confirmed
	POD=$$(kubectl --context $(KUBE_CONTEXT) -n ai get pods -o name | grep artifact-index-cli-terminal); \
	kubectl --context $(KUBE_CONTEXT) -n ai exec -i "$$POD" -- python3 - \
	    --window-start $(WINDOW_START) --window-end $(WINDOW_END) --direct < pipeline/03_pe_confirm.py \
	    > $(PE_CONFIRMED)
	wc -l $(PE_CONFIRMED)

survey:  ## step 2: the survey over a SAMPLE_PCT sample of artifacts; pulls nothing
	$(PY) pipeline/01_extract.py --window-start $(WINDOW_START) --window-end $(WINDOW_END) \
	    --sample-pct $(SAMPLE_PCT) --survey --horizon-max-days $(HORIZON_MAX) $(EXTRACT_FLAGS)

base:  ## step 3 (01a): the base pull, feeds in, PE gate on -- rare, heavy, resumable
	$(PY) pipeline/01_extract.py --window-start $(WINDOW_START) --window-end $(WINDOW_END) \
	    --pe-confirmed $(PE_CONFIRMED) --horizon-max-days $(HORIZON_MAX) $(EXTRACT_FLAGS) $(OVERWRITE)

extract: base  ## alias of base

# --- the run: local only, from the base -----------------------------------------------------------
compose:  ## step 4: the composition table of the base (RUN=<id> adds that run's)
	$(PY) pipeline/02_compose.py $(if $(RUN),--run $(RUN),)

compose-run:  ## the composition table of $(POLYSCORE_RUN_ID)
	$(PY) pipeline/02_compose.py --run $(POLYSCORE_RUN_ID)

draw:  ## step 5 (01b): the run draw -- stratified, seeded, pi recorded; never touches the database
	$(PY) pipeline/01b_draw.py

label:  ## step 6: attach the answer column (LABEL_FLAGS=--sandbox-findings <stage 03a's table>)
	$(PY) pipeline/03_label.py $(OVERWRITE) $(LABEL_FLAGS)

gold-draw:  ## step 6b: the 200-file gold slice to adjudicate, drawn at random from the contested band (GOLD_FLAGS=--per-group N, --continues <run>)
	$(PY) pipeline/03b_gold_draw.py $(OVERWRITE) $(GOLD_FLAGS)

gold-import:  ## step 6c: the adjudicator's closed verdict table as grade-3 rows (GOLD_IMPORT_FLAGS=--verdicts <table> --signed-off ...)
	$(PY) pipeline/03c_gold_import.py $(OVERWRITE) $(GOLD_IMPORT_FLAGS)

features:  ## step 7: build the feature matrix (and the control sample's)
	$(PY) pipeline/04_features.py $(OVERWRITE)

split:  ## step 8: temporal split with each row's family marked, plus the random variant
	$(PY) pipeline/05_split.py $(OVERWRITE)

baselines:  ## step 9: the four baselines and the probes (BASELINES_FLAGS=--no-gate to report a failed gate instead of exiting 2)
	$(PY) pipeline/06_baselines.py $(BASELINES_FLAGS)

train:  ## step 10: the three comparisons, tuned on validate
	$(PY) pipeline/07_train.py $(OVERWRITE)

noise-band:  ## step 10b: the seed-reshuffle noise band, per band at T (NOISE_FLAGS=--repeats N --folds K)
	$(PY) pipeline/07b_noise_band.py $(NOISE_FLAGS)

gold:  ## step 10c: the cheap label and the scorers against the gold verdicts -- by hand, not part of `all` (GOLD_READ_FLAGS=--programs ...)
	$(PY) pipeline/07c_gold.py $(GOLD_READ_FLAGS)

refit:  ## step 10d: (b) and (c) fitted again through the validate window, at the parameters train tuned
	$(PY) pipeline/07d_refit.py $(OVERWRITE)

calibrate:  ## step 11: fit the calibrator and the combiner (CALIBRATE_FLAGS=--provisional until grade-3 labels)
	$(PY) pipeline/08_calibrate.py $(CALIBRATE_FLAGS)

evaluate-check:  ## step 12, dry: every check evaluate makes before it opens the test set, and nothing more
	$(PY) pipeline/09_evaluate.py --check $(EVALUATE_FLAGS)

evaluate:  ## step 12: open the test set, once -- deliberately not part of `all` (EVALUATE_FLAGS=--gold <run>)
	$(PY) pipeline/09_evaluate.py $(EVALUATE_FLAGS)

final:  ## step 13: the model that ships, fitted on every fold -- by hand, and only after evaluate has kept the fold's scores (EVALUATE_FLAGS=--keep-scores)
	$(PY) pipeline/10_final_fit.py $(OVERWRITE)

bundle:  ## step 14: the model as files a scorer reads, under data/bundles/ -- by hand, from a committed tree (BUNDLE_FLAGS=--pool-days ... --records ...)
	$(PY) pipeline/11_bundle.py $(BUNDLE_FLAGS)

fixture-bundle:  ## a bundle of a toy model on made-up rows and engines, to build a scorer against (FIXTURE=<folder>)
	$(PY) pipeline/11_bundle.py --fixture $(FIXTURE)

all: draw compose-run label features split baselines train noise-band refit calibrate  ## one run end to end from an existing base, stopping before evaluate
	@echo
	@echo "Deliberately stopping before evaluate: the test set is opened once, by hand, with 'make evaluate'."

rehearsal: pe-gate survey base compose all  ## the stage rehearsal of 2026-10-05, start to finish (tunnel open; then 'make evaluate')
