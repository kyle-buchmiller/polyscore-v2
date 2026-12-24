"""The bundle: a fitted model as files another program scores from, and the one-file path to
the model's input row.

A bundle is a folder: the model in LightGBM's text format, its columns in order, what the
columns take from the rows they were fitted on, the calibrators, golden cases and a manifest
with every other file's hash. The one-file path (`input_row`) is the training code run on a
single file, so a second implementation has a reference to equal.

Contract: specs/14-bundle.md, decisions/0029.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from . import features, static_block
from .pool import ASSERTION_COLUMNS, engine_key, scan
from .pool import _moment as pool_moment

#: The layout of the folder. A reader refuses a bundle of a layout it does not know.
SCHEMA_VERSION = 1
#: What the columns mean. It moves when a column's rule changes in features.py or
#: static_block.py, and a reader refuses a bundle whose rules it does not implement.
FEATURE_VERSION = 1
#: The files whose text decides what a column means; their hashes ride in the manifest.
FEATURE_SOURCES = ("features.py", "static_block.py", "labels.py", "pool.py", "bundle.py")

MANIFEST, MODEL_FORMAT = "manifest.json", "lightgbm-text"
GROUPS = ("engine", "summary", "signature", "static")
SUMMARY = ("n_responded", "n_definite", "n_malicious", "n_benign", "n_unknown", "m", "m_defined",
           "malicious_share_responded", *features.FAMILY_FEATURES)
#: File family -> the column groups a file of that family leaves empty.
FILE_FAMILIES = {"pe": (), "elf": ("signature", "static"), "macho": ("signature", "static")}
#: What the stored lief result gave training; every other lief field came from the byte read.
STORED_LIEF = ("has_nx", "is_pie", "virtual_size")
#: How far a second implementation may sit from a golden case. see specs/14-bundle.md § Golden cases
TOLERANCE = {"inputs_relative": 1e-6, "inputs_absolute": 1e-9, "raw_score": 1e-6, "probability": 1e-6}
_FILE, _PAD = "file", "pad"


def group_of(column: str) -> str:
    """The group a model column belongs to. Raises ValueError for a column no group holds."""
    if column.startswith("engine_") and column.endswith(("_responded", "_malicious")):
        return "engine"
    if column.startswith("sg_"):
        return "signature"
    if column.startswith("st_"):
        return "static"
    if column in SUMMARY:
        return "summary"
    raise ValueError(f"{column!r} is a column the bundle cannot describe")


def roster(columns: Sequence[str]) -> list[str]:
    """The engine keys the columns hold, in column order. Each has both of its columns."""
    keys = [c[len("engine_"):-len("_responded")] for c in columns
            if c.startswith("engine_") and c.endswith("_responded")]
    twins = {c[len("engine_"):-len("_malicious")] for c in columns
             if c.startswith("engine_") and c.endswith("_malicious")}
    if set(keys) != twins or len(set(keys)) != len(keys):
        raise ValueError("an engine has one of its two columns, or a column twice")
    return keys


def _moment(value) -> pd.Timestamp:
    """A scoring moment as naive UTC, the cohort's convention."""
    moment = pd.Timestamp(value)
    return moment.tz_convert("UTC").tz_localize(None) if moment.tzinfo else moment


def _assertions(sha: str, evidence: Mapping, known: Collection[str] | None) -> tuple[list[tuple], int]:
    """The evidence's assertions as rows of ASSERTION_COLUMNS, and how many were left out
    because the engine has no column."""
    rows, outside = [], 0
    for entry in evidence.get("assertions") or []:
        name = str(entry["engine"])
        key = engine_key(name)
        if known is not None and key not in known:
            outside += 1
            continue
        verdict = entry.get("verdict")
        rows.append((sha, "feature", 0, key, name, None if verdict is None else bool(verdict),
                     entry.get("malware_family") or None))
    return rows, outside


def _assertion_frame(rows: list[tuple]) -> pd.DataFrame:
    frame = pd.DataFrame(rows, columns=list(ASSERTION_COLUMNS))
    frame["verdict"] = pd.array(frame["verdict"].tolist(), dtype="boolean")
    return frame


def _record(sha: str, evidence: Mapping) -> dict:
    """The evidence as a signature-read record, the shape static_block.record_facts takes."""
    return {"sha256": sha, "size": evidence.get("size"),
            "lief": (evidence.get("metadata") or {}).get("lief") or {},
            "extra": evidence.get("signature_check") or {}}


def _facts(shas: Sequence[str], evidences: Sequence[Mapping]) -> pd.DataFrame:
    records = [static_block.record_facts(_record(sha, e)) for sha, e in zip(shas, evidences, strict=True)]
    metadata = [static_block.metadata_facts({"sha256": sha, "metadata": e.get("metadata") or {}})
                for sha, e in zip(shas, evidences, strict=True)]
    return static_block.facts_frame(records, metadata)


def _cohort(shas: Sequence[str], evidences: Sequence[Mapping]) -> pd.DataFrame:
    moments = pd.Series([_moment(e["scoring_moment"]) for e in evidences]).astype("datetime64[us]")
    return pd.DataFrame({"sha256": list(shas), "scoring_moment": moments})


def input_row(evidence: Mapping, columns: Sequence[str], vocabulary: Mapping[str, list[str]], *,
              empty_groups: Collection[str] = ()) -> tuple[np.ndarray, dict[str, int]]:
    """One file's evidence as the model's input row, in `columns` order, and the count of
    engines that answered beside the count the row leaves out for having no column.

    Every value is the training code's, run on this file alone: `vocabulary` carries what that
    code took from its rows. `empty_groups` are left NaN. see specs/14-bundle.md § The input row
    """
    groups = [group_of(c) for c in columns]
    if any(c.startswith("rs_") for c in columns):
        raise NotImplementedError("resource columns have no evidence in a bundle yet")
    keys = roster(columns)
    if not keys:
        raise ValueError("the columns hold no engine")
    rows, outside = _assertions(_FILE, evidence, set(keys))
    answered = len(rows) + outside
    # one row of a second file keeps every pivot of the training code non-empty
    rows.append((_PAD, "feature", 0, keys[0], keys[0], True, "pad"))
    assertions = _assertion_frame(rows)
    artifacts = pd.Index([_FILE, _PAD])
    values: dict[str, float] = {}
    values.update(features.encode_engine_verdicts(assertions, artifacts, keys).loc[_FILE].to_dict())
    values.update(features.aggregates(assertions, artifacts).loc[_FILE].to_dict())
    families = features.family_scalars(assertions, artifacts)
    values.update(families.loc[_FILE, features.FAMILY_FEATURES].to_dict())
    if "signature" in groups or "static" in groups:
        block, _ = static_block.build(_cohort([_FILE], [evidence]), _facts([_FILE], [evidence]),
                                      dict(vocabulary))
        values.update(block.iloc[0].drop(["sha256", "pe_as_of"]).to_dict())
    absent = [c for c in columns if c not in values]
    if absent:
        raise ValueError(f"the evidence gives no value for {absent[:5]}")
    row = np.array([values[c] for c in columns], dtype="float64")
    row[[g in set(empty_groups) for g in groups]] = np.nan
    return row, {"engines_answered": answered, "engines_outside_roster": outside}


def training_frames(evidences: Sequence[Mapping]) -> tuple[pd.DataFrame, dict[str, list[str]], dict]:
    """Many files' evidence as the matrix the pipeline's own stages build from it, with its
    feature columns and the vocabulary fitted on these rows. Row i is file `f<i>`."""
    shas = [f"f{i:06d}" for i in range(len(evidences))]
    cohort = _cohort(shas, evidences)
    rows = [row for sha, e in zip(shas, evidences, strict=True) for row in _assertions(sha, e, None)[0]]
    block, vocabulary = static_block.build(cohort, _facts(shas, evidences))
    matrix, groups = features.build_matrix(cohort, _assertion_frame(rows), static_block=block)
    return matrix, groups, vocabulary


def pool_evidence(row: Mapping, record: Mapping | None) -> dict:
    """A rescan-pool row and its signature-read record as one PE file's evidence, each field
    from the source training read it from."""
    metadata = dict(row.get("metadata") or {})
    stored, read = metadata.get("lief") or {}, (record or {}).get("lief") or {}
    lief = {k: v for k, v in read.items() if k not in STORED_LIEF}
    lief.update({k: stored[k] for k in STORED_LIEF if k in stored})
    metadata["lief"] = lief
    return {"file_family": "pe", "scoring_moment": pool_moment(row["first_created"]).isoformat(),
            "size": (record or {}).get("size"),
            "assertions": [{"engine": name, "verdict": verdict, "malware_family": family}
                           for name, verdict, family in scan(row.get("first_assertions"))],
            "metadata": metadata, "signature_check": (record or {}).get("extra")}


def differing(got: np.ndarray, want: np.ndarray, *, relative: float = 0.0,
              absolute: float = 0.0) -> np.ndarray:
    """Where two input rows or matrices differ: a NaN against a number, or two numbers further
    apart than `absolute + relative * |want|`."""
    got, want = np.asarray(got, dtype="float64"), np.asarray(want, dtype="float64")
    blank = np.isnan(got) | np.isnan(want)
    with np.errstate(invalid="ignore"):
        apart = np.abs(got - want) > absolute + relative * np.abs(want)
    return np.where(blank, np.isnan(got) != np.isnan(want), apart)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _numbers(row: np.ndarray) -> list[float | None]:
    return [None if np.isnan(v) else float(v) for v in np.asarray(row, dtype="float64")]


def _array(values: Sequence[float | None]) -> np.ndarray:
    return np.array([np.nan if v is None else v for v in values], dtype="float64")


def _platt(raw: np.ndarray, calibrator: Mapping) -> np.ndarray:
    z = float(calibrator["a"]) * np.asarray(raw, dtype="float64") + float(calibrator["b"])
    return 1.0 / (1.0 + np.exp(-z))


def bundle_hash(folder: Path) -> str:
    """A bundle's identity: the hash of its manifest file, which holds every other file's."""
    return _sha256(Path(folder) / MANIFEST)


@dataclass(frozen=True)
class Model:
    """One model of a bundle as loaded: its booster, columns and calibrators by id."""

    key: str
    booster: object
    columns: list[str]
    calibrators: dict[str, dict]
    default_calibrator: str

    def raw_score(self, rows: np.ndarray) -> np.ndarray:
        """The sum of the trees' leaf values, in log-odds: what ranks, and what a calibrator reads."""
        rows = np.atleast_2d(np.asarray(rows, dtype="float64"))
        return np.asarray(self.booster.predict(rows, raw_score=True), dtype="float64")

    def probability(self, raw: np.ndarray, calibrator: str | None = None) -> np.ndarray:
        return _platt(raw, self.calibrators[calibrator or self.default_calibrator])


@dataclass(frozen=True)
class Bundle:
    folder: Path
    manifest: dict
    hash: str
    models: dict[str, Model]
    vocabulary: dict[str, list[str]]

    def model_for(self, file_family: str) -> tuple[Model, tuple[str, ...]]:
        """The model that scores a file family and the groups such a file leaves empty.
        KeyError for a family the bundle does not score."""
        route = self.manifest["file_families"][file_family]
        return self.models[route["model"]], tuple(route["empty_groups"])

    def row(self, evidence: Mapping) -> tuple[np.ndarray, dict[str, int]]:
        model, empty = self.model_for(evidence["file_family"])
        return input_row(evidence, model.columns, self.vocabulary, empty_groups=empty)

    def golden(self, kind: str) -> list[dict]:
        path = self.folder / self.manifest["golden"][kind]["file"]
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def load(folder: Path) -> Bundle:
    """A bundle from its folder, refused unless the folder holds exactly the files the manifest
    lists, each with its listed hash, in a layout and with column rules this code knows."""
    import lightgbm

    folder = Path(folder)
    manifest = json.loads((folder / MANIFEST).read_text())
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"bundle layout {manifest.get('schema_version')}, and this code reads "
                         f"{SCHEMA_VERSION}")
    if manifest.get("feature_version") != FEATURE_VERSION:
        raise ValueError(f"column rules {manifest.get('feature_version')}, and this code builds "
                         f"{FEATURE_VERSION}")
    listed = manifest["files"]
    held = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()} - {MANIFEST}
    if held != set(listed):
        raise ValueError("the folder and the manifest name different files: "
                         f"{sorted(held ^ set(listed))[:5]}")
    for name, entry in listed.items():
        if _sha256(folder / name) != entry["sha256"]:
            raise ValueError(f"{name} is not the file the manifest lists")
    stored = json.loads((folder / manifest["calibrators"]["file"]).read_text())["calibrators"]
    models = {}
    for key, entry in manifest["models"].items():
        if entry["format"] != MODEL_FORMAT:
            raise ValueError(f"model {key} is stored as {entry['format']}")
        booster = lightgbm.Booster(model_file=str(folder / entry["file"]))
        columns = [c["name"] for c in json.loads((folder / entry["columns"]).read_text())["columns"]]
        if booster.feature_name() != columns or booster.num_feature() != entry["n_features"]:
            raise ValueError(f"model {key} and its column list disagree")
        mine = {c["id"]: c for c in stored if c["model"] == key}
        if entry["default_calibrator"] not in mine:
            raise ValueError(f"model {key} has no calibrator {entry['default_calibrator']!r}")
        models[key] = Model(key, booster, columns, mine, entry["default_calibrator"])
    for family, route in manifest["file_families"].items():
        if route["model"] not in models or not set(route["empty_groups"]) <= set(GROUPS):
            raise ValueError(f"file family {family} names a model or a group the bundle does not hold")
    vocabulary = json.loads((folder / manifest["vocabulary"]["file"]).read_text())
    return Bundle(folder, manifest, bundle_hash(folder), models, vocabulary)


def replay(bundle: Bundle) -> dict[str, float]:
    """Every golden case through the loaded files: the largest difference of each kind.
    ValueError when one is over the manifest's tolerance. see specs/14-bundle.md § Golden cases"""
    limits = bundle.manifest["golden"]["tolerance"]
    worst = {"inputs_differing": 0.0, "raw_score": 0.0, "probability": 0.0}
    for kind in ("inputs", "evidence"):
        for case in bundle.golden(kind):
            model = bundle.models[case["model"]]
            want = _array(case["inputs"])
            if kind == "evidence":
                got, note = bundle.row(case["evidence"])
                off = int(differing(got, want, relative=limits["inputs_relative"],
                                    absolute=limits["inputs_absolute"]).sum())
                worst["inputs_differing"] = max(worst["inputs_differing"], off)
                if off or any(note[k] != case[k] for k in note):
                    raise ValueError(f"golden case {case['id']}: {off} inputs differ, counts {note}")
            raw = float(model.raw_score(want)[0])
            probability = float(model.probability(np.array([raw]), case["calibrator"])[0])
            worst["raw_score"] = max(worst["raw_score"], abs(raw - case["raw_score"]))
            worst["probability"] = max(worst["probability"], abs(probability - case["probability"]))
            if abs(raw - case["raw_score"]) > limits["raw_score"] or (
                    abs(probability - case["probability"]) > limits["probability"]):
                raise ValueError(f"golden case {case['id']}: raw score {raw}, probability {probability}")
    return worst


def feature_code() -> dict[str, str]:
    """The hash of each file whose text decides what a column means."""
    here = Path(__file__).parent
    return {name: _sha256(here / name) for name in FEATURE_SOURCES}


def _case(case_id: str, model_key: str, booster, calibrator: Mapping, row: np.ndarray, **more) -> dict:
    raw = float(np.asarray(booster.predict(np.atleast_2d(row), raw_score=True), dtype="float64")[0])
    return {"id": case_id, **more, "model": model_key, "inputs": _numbers(row), "raw_score": raw,
            "calibrator": calibrator["id"], "probability": float(_platt(np.array([raw]), calibrator)[0])}


def write(folder: Path, *, bundle_version: str, model, columns: Sequence[str],
          vocabulary: Mapping[str, list[str]], calibrators: Sequence[Mapping], source: Mapping,
          frame: Mapping, golden_rows: Mapping[str, np.ndarray] | None = None,
          file_families: Mapping[str, Sequence[str]] = FILE_FAMILIES, created_at: str | None = None,
          checks: Mapping | None = None) -> Bundle:
    """Write a bundle of one model into `folder`, which must not exist, then load it back and
    replay its golden cases through the files as written.

    `model` is the fitted LightGBM classifier, `calibrators` its Platt fits as mappings with
    `id`, `a`, `b`, `status` and what they were fitted on, the default one first. `golden_rows`
    are input rows by case id, added to the model's golden cases beside the made-up evidence.
    """
    import lightgbm

    folder, columns = Path(folder), list(columns)
    if folder.exists():
        raise FileExistsError(f"{folder} exists; a bundle is written once")
    groups = [group_of(c) for c in columns]
    keys = roster(columns)
    for prefix, *_ in static_block.VOCABULARIES:
        need, items = sum(c.startswith(prefix) for c in columns), len(vocabulary.get(prefix, []))
        if need and need != items:
            raise ValueError(f"{need} {prefix} columns and {items} vocabulary items")
    if "static" in groups and not vocabulary.get(static_block.RICH_ABSENT):
        raise ValueError("the vocabulary does not say which value stands for no rich header")
    calibrators = [dict(c, model="main", method="platt", input="raw_score", output="probability",
                        formula="1 / (1 + exp(-(a * raw_score + b)))") for c in calibrators]
    if not calibrators or len({c["id"] for c in calibrators}) != len(calibrators):
        raise ValueError("a bundle needs a calibrator, and each id once")
    default = calibrators[0]

    booster = getattr(model, "booster_", model)
    (folder / "golden").mkdir(parents=True)
    booster.save_model(str(folder / "model.txt"))
    stored = lightgbm.Booster(model_file=str(folder / "model.txt"))
    if stored.feature_name() != columns:
        raise ValueError("the model's own feature names are not the columns")

    evidence_cases, rows = [], []
    for case_id, note, evidence in golden_evidence(keys):
        row, counts = input_row(evidence, columns, vocabulary,
                                empty_groups=file_families[evidence["file_family"]])
        rows.append(row)
        evidence_cases.append(_case(case_id, "main", stored, default, row, note=note,
                                    file_family=evidence["file_family"], evidence=evidence, **counts))
    input_cases = [_case(case_id, "main", stored, default, np.asarray(row, dtype="float64"))
                   for case_id, row in (golden_rows or {}).items()]
    rows += [_array(case["inputs"]) for case in input_cases]
    # the text file must give the fitted model's own scores
    reload_gap = float(np.max(np.abs(
        np.asarray(booster.predict(np.vstack(rows), raw_score=True), dtype="float64")
        - np.asarray(stored.predict(np.vstack(rows), raw_score=True), dtype="float64"))))
    if reload_gap > TOLERANCE["raw_score"] / 1000:
        raise ValueError(f"the stored model scores {reload_gap} away from the fitted one")

    def dump(name: str, payload) -> None:
        (folder / name).write_text(json.dumps(payload, indent=1, allow_nan=False) + "\n")

    def lines(name: str, cases: list[dict]) -> None:
        (folder / name).write_text("".join(json.dumps(c, allow_nan=False) + "\n" for c in cases))

    def engine_part(column: str) -> dict:
        cut = column.rindex("_")
        return {"engine": column[len("engine_"):cut], "kind": column[cut + 1:]}

    dump("columns.json", {"columns": [
        {"position": i, "name": c, "group": g, **(engine_part(c) if g == "engine" else {})}
        for i, (c, g) in enumerate(zip(columns, groups, strict=True))]})
    dump("vocabulary.json", {k: list(v) for k, v in vocabulary.items()})
    dump("calibrators.json", {"calibrators": calibrators})
    lines("golden/evidence.jsonl", evidence_cases)
    lines("golden/inputs.jsonl", input_cases)

    provisional = any(c["status"] != "adjudicated" for c in calibrators if c["id"] == default["id"])
    manifest = {
        "schema_version": SCHEMA_VERSION, "bundle_version": bundle_version,
        "created_at": created_at or dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "provisional": provisional, "feature_version": FEATURE_VERSION, "feature_code": feature_code(),
        "source": dict(source), "frame": dict(frame),
        "models": {"main": {
            "file": "model.txt", "format": MODEL_FORMAT, "library": "lightgbm",
            "library_version": lightgbm.__version__, "columns": "columns.json", "n_features": len(columns),
            "n_trees": int(stored.num_trees()), "output": "raw_score", "missing": "nan",
            "groups": {g: groups.count(g) for g in GROUPS}, "n_engines": len(keys),
            "default_calibrator": default["id"]}},
        "calibrators": {"file": "calibrators.json"},
        "vocabulary": {"file": "vocabulary.json"},
        "file_families": {family: {"model": "main", "empty_groups": list(empty)}
                          for family, empty in file_families.items()},
        "golden": {"evidence": {"file": "golden/evidence.jsonl", "n": len(evidence_cases)},
                   "inputs": {"file": "golden/inputs.jsonl", "n": len(input_cases)},
                   "tolerance": dict(TOLERANCE)},
        "checks": {"stored_model_against_fitted": reload_gap, **dict(checks or {})},
        "files": {p.relative_to(folder).as_posix(): {"sha256": _sha256(p), "bytes": p.stat().st_size}
                  for p in sorted(folder.rglob("*")) if p.is_file()},
    }
    dump(MANIFEST, manifest)
    bundle = load(folder)
    replay(bundle)
    return bundle


# -- golden evidence: made-up files, one per state a second implementation has to get right --

_LEAF = {"issuer": "CN=Example Issuing CA", "serial_number": "0a", "subject": "CN=Example Software",
         "valid_from": "2025-01-01T00:00:00Z", "valid_to": "2026-01-01T00:00:00Z"}
_ROOT = {"issuer": "CN=Example Root CA", "serial_number": "01", "subject": "CN=Example Issuing CA",
         "valid_from": "2015-01-01T00:00:00Z", "valid_to": "2035-01-01T00:00:00Z"}
_INSIDE, _AFTER = "2025-06-01T12:00:00Z", "2026-06-01T12:00:00Z"


def _display(key: str) -> str:
    """A display name that reads back as the engine key, to exercise the key rule."""
    name = key.replace("_", " ").title()
    return name if engine_key(name) == key else key


def _scan(keys: Sequence[str], verdicts: Sequence[bool | None],
          families: Sequence[str | None] = ()) -> list[dict]:
    families = list(families) + [None] * len(verdicts)
    return [{"engine": _display(k), "verdict": v, "malware_family": f if v else None}
            for k, v, f in zip(keys, verdicts, families, strict=False)]


def _pe(*, company: str | None = "Example Software", sections: Sequence[tuple] | None = None,
        compile_date: str | None = "2025-03-01 08:00:00",
        libraries: Sequence[str] = ("KERNEL32.dll", "USER32.dll"),
        imports: Sequence[str] = ("CreateFileW", "ReadFile", "GetProcAddress", "LoadLibraryA"),
        rich: str = "", magic: str = "PE32 executable (GUI) Intel 80386, for MS Windows, 4 sections",
        signature: Mapping | None = None, **pefile) -> dict:
    sections = sections or ((".text", 6.2, 0x8000, 0x7f00), (".rdata", 4.9, 0x2000, 0x1f00),
                            (".data", 2.1, 0x1000, 0x3000), (".rsrc", 3.5, 0x1000, 0xf00))
    exif = {"codesize": 32768, "initializeddatasize": 16384, "uninitializeddatasize": 0, "petype": "PE32",
            "subsystem": "Windows GUI", "languagecode": "English (U.S.)", "productname": "Example",
            "filedescription": "Example program", "fileversionnumber": "1.2.0.0"}
    if company:
        exif["companyname"] = company
    lief = {"has_nx": True, "is_pie": True, "virtual_size": 73728, "libraries": list(libraries),
            "imported_functions": list(imports), "exported_functions": [], "signature_tags": [],
            "signatures": [], **(signature or {})}
    return {"exiftool": exif,
            "pefile": {"sections": [{"name": n, "entropy": e, "raw_size": hex(r), "virtual_size": hex(v)}
                                    for n, e, r, v in sections],
                       "compile_date": compile_date, "has_debug_info": False, "has_export_table": False,
                       "has_import_table": True, "is_dll": False, "is_driver": False, "is_exe": True,
                       "pdb": [], "rich_header_hash_sha256": rich, "verify_checksum": True, "warnings": [],
                       **pefile},
            "lief": lief, "scan": {"mimetype": {"extended": magic}}}


def _signed(tags: Sequence[str], *, table: Mapping | None = None,
            organization: str = "Example Software") -> dict:
    signature = {"signers": [{"issuer": _LEAF["issuer"], "serial_number": _LEAF["serial_number"]}],
                 "certificates": [_ROOT, _LEAF]}
    return {"signature_tags": ["signed", *tags], "signatures": [signature],
            "signer": {"organization": organization},
            "certificate_table": dict(table) if table is not None else {"entries": 1, "signature_size": 9000}}


def _check(flags: Sequence[str] = ("OK",), links: Sequence = (None, ["OK"])) -> dict:
    return {"verification_skip_cert_time": list(flags),
            "signatures": [{"chain_links": [list(link) if link else None for link in links]}]}


def golden_evidence(keys: Sequence[str]) -> list[tuple[str, str, dict]]:
    """(id, what the case pins, evidence) for a model with the engine keys `keys`. The files
    are made up: no value comes from a sample."""
    n = len(keys)
    half = [i % 2 == 0 for i in range(n)]
    clean = [False] * n
    names = ["Trojan.Generic", "Win32/Examplefam.A", "Adware.Bundler", "HackTool.Example",
             "Win32/Examplefam.B"]
    fams = [names[i % len(names)] for i in range(n)]

    def file(moment: str, assertions: list[dict], metadata: Mapping | None, *, family: str = "pe",
             size: int = 61440, check: Mapping | None = None) -> dict:
        return {"file_family": family, "scoring_moment": moment, "size": size, "assertions": assertions,
                "metadata": dict(metadata or {}), "signature_check": dict(check) if check else None}

    unsigned_check = {"verification_skip_cert_time": ["NO_SIGNATURE"], "signatures": []}
    elf = {"exiftool": {"filetype": "ELF executable"},
           "lief": {"has_nx": True, "is_pie": True, "virtual_size": 40960},
           "scan": {"mimetype": {"extended": "ELF 64-bit LSB pie executable, x86-64, dynamically linked"}}}
    macho = {"exiftool": {"filetype": "Mach-O executable"},
             "lief": {"has_nx": True, "is_pie": True, "virtual_size": 4294983680},
             "scan": {"mimetype": {"extended": "Mach-O 64-bit x86_64 executable"}}}
    packed = _pe(sections=(("UPX0", 0.0, 0, 0x20000), ("UPX1", 7.93, 0x9000, 0x9000),
                           (".rsrc", 4.1, 0x800, 0x800)),
                 imports=("LoadLibraryA", "GetProcAddress", "VirtualAllocEx", "WriteProcessMemory",
                          "CreateRemoteThread"),
                 magic="PE32 executable (GUI) Intel 80386, for MS Windows, UPX compressed, 3 sections",
                 company=None, rich="b1", compile_date="2031-01-01 00:00:00")
    cases = [
        ("pe-unsigned-split", "an unsigned PE that half the engines flag, with family names of every class",
         file(_INSIDE, _scan(keys, half, fams), _pe(), check=unsigned_check)),
        ("pe-no-engine-verdict", "a PE with no assertion at all: counts of zero, shares empty",
         file(_INSIDE, [], _pe(), check=unsigned_check)),
        ("elf-split", "an ELF: engine columns as for a PE, signature and static groups empty",
         file(_INSIDE, _scan(keys, half, fams), elf, family="elf")),
        ("macho-split", "a Mach-O: the same empty groups as an ELF, whatever its tool results hold",
         file(_INSIDE, _scan(keys, half, fams), macho, family="macho")),
        ("pe-engine-answers-unknown",
         "engines that answer without a verdict count as answered, not as definite",
         file(_INSIDE, _scan(keys, [None if i % 3 == 0 else i % 3 == 1 for i in range(n)], fams), _pe(),
              check=unsigned_check)),
        ("pe-engine-outside-roster", "an engine the model has no column for is left out of the row",
         file(_INSIDE, [*_scan(keys, half, fams), {"engine": "An Engine The Model Never Saw", "verdict": True,
                                                   "malware_family": "Trojan.Generic"}], _pe(),
              check=unsigned_check)),
        ("pe-verified-timestamped",
         "a matching signature with a counter-signature stays valid after its certificate ends",
         file(_AFTER, _scan(keys, clean), _pe(signature=_signed(["verified", "counter-signed"])),
              check=_check())),
        ("pe-verified-in-window", "a matching signature without a timestamp, inside its certificate's window",
         file(_INSIDE, _scan(keys, clean), _pe(signature=_signed(["verified"])), check=_check())),
        ("pe-verified-lapsed", "the same signature after the window: not valid, lapsed",
         file(_AFTER, _scan(keys, clean), _pe(signature=_signed(["verified"])), check=_check())),
        ("pe-signature-mismatch", "a signature that does not match the file",
         file(_INSIDE, _scan(keys, half, fams), _pe(signature=_signed([])),
              check=_check(["BAD_DIGEST", "BAD_SIGNATURE"]))),
        ("pe-chain-broken", "a matching signature whose embedded chain fails by more than dates",
         file(_INSIDE, _scan(keys, clean), _pe(signature=_signed(["verified"])),
              check=_check(links=(None, ["BADCERT_NOT_TRUSTED"])))),
        ("pe-chain-dates-only", "a chain link that fails by date alone is not a broken chain",
         file(_AFTER, _scan(keys, clean), _pe(signature=_signed(["verified", "counter-signed"])),
              check=_check(links=(None, ["BADCERT_EXPIRED"])))),
        ("pe-failed-robust-verification", "a matching signature with data after it in the certificate table",
         file(_INSIDE, _scan(keys, clean),
              _pe(signature=_signed(["verified"], table={"entries": 1, "signature_size": 9000,
                                                        "trailing": {"size": 4096, "all_zero": False}})),
              check=_check())),
        ("pe-weak-self-signed", "self-signed, weak digests, several signatures",
         file(_INSIDE, _scan(keys, half, fams),
              _pe(signature=_signed(["verified", "self-signed", "weak-digest-sha1", "weak-digest-md5",
                                     "multiple-signatures", "nested-signature"])), check=_check())),
        ("pe-vendor-claim-unsigned", "a big vendor named in the version information, no valid signature",
         file(_INSIDE, _scan(keys, clean), _pe(company="Microsoft Corporation"), check=unsigned_check)),
        ("pe-packed-odd", "packed sections, injection imports, a rich header, a compile date in the future",
         file(_INSIDE, _scan(keys, [True] * n, fams), packed, check=unsigned_check)),
        ("pe-no-tool-results",
         "a PE with no stored tool result: signature and static columns empty, but for the size and the "
         "thirteen columns training read as 0",
         file(_INSIDE, _scan(keys, half, fams), None)),
        ("pe-old-compile-date", "a compile date before 2000, a DLL with exports and debug traces",
         file(_INSIDE, _scan(keys, clean),
              _pe(compile_date="1992-06-19 22:22:17", is_dll=True, is_exe=False, has_export_table=True,
                  has_debug_info=True, pdb=["C:\\Users\\dev\\src\\example\\release\\example.pdb"]),
              check=unsigned_check)),
    ]
    return cases


def fixture(folder: Path, *, seed: int = 20260922, rows: int = 600,
            bundle_version: str = "fixture-1") -> Bundle:
    """A bundle of a small model fitted on made-up rows with made-up engines: the layout and
    every code path of a real one, and no number that means anything."""
    from .calibration import fit_calibrator
    from .modelling import design, fit_c, raw_score

    rng = np.random.default_rng(seed)
    keys = [engine_key(f"Fixture Engine {word}") for word in ("One", "Two", "Three", "Four", "Five")]
    templates = [evidence for _, _, evidence in golden_evidence(keys) if evidence["file_family"] == "pe"]
    evidences, labels = [], []
    for _ in range(rows):
        template = templates[int(rng.integers(len(templates)))]
        share = float(rng.random())
        verdicts = [None if rng.random() < 0.1 else bool(rng.random() < share) for _ in keys]
        answering = [i for i in range(len(keys)) if rng.random() < 0.9]
        scan = _scan([keys[i] for i in answering], [verdicts[i] for i in answering],
                     ["Trojan.Generic" if rng.random() < 0.5 else "Win32/Examplefam.A" for _ in answering])
        evidences.append({**template, "assertions": scan, "size": int(rng.integers(20_000, 5_000_000))})
        labels.append(int(rng.random() < 0.15 + 0.7 * share))
    matrix, groups, vocabulary = training_frames(evidences)
    columns = groups["features_new"]
    train = pd.concat([matrix, pd.Series(labels, name="y", dtype="int8")], axis=1)
    params = {"n_estimators": 40, "num_leaves": 7, "min_child_samples": 5, "learning_rate": 0.1,
              "verbose": -1}
    model = fit_c(train, columns, params, seed)
    scores = raw_score(model, design(train, columns, impute=False))
    fit = fit_calibrator(scores, train["y"].to_numpy(), provisional=True)
    calibrator = {"id": "fixture", "a": fit.a, "b": fit.b, "status": "provisional", "n_fit": fit.n_fit,
                  "fitted_on": "the made-up rows the model was fitted on"}
    golden_rows = {f"fixture-row-{i:03d}": design(train.iloc[[i]], columns, impute=False).to_numpy()[0]
                   for i in range(0, rows, max(rows // 20, 1))}
    return write(folder, bundle_version=bundle_version, model=model, columns=columns, vocabulary=vocabulary,
                 calibrators=[calibrator], golden_rows=golden_rows,
                 source={"fixture": True, "note": "made-up rows and made-up engines: no score means anything",
                         "rows": rows, "random_seed": seed, "params": params},
                 frame={"file_families_trained": ["pe"], "min_definite_verdicts": None})
