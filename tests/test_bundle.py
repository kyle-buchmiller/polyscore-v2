"""The bundle: the one-file path to the model's input row, the folder a scorer reads, and the
checks that refuse a folder that is not what its manifest says."""

import json
import shutil

import numpy as np
import pytest

from polyscore_v2 import bundle as bundles
from polyscore_v2 import static_block
from polyscore_v2.pool import engine_key

KEYS = [engine_key(f"Fixture Engine {word}") for word in ("One", "Two", "Three", "Four", "Five")]


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    return bundles.fixture(tmp_path_factory.mktemp("bundle") / "fixture-1", rows=300)


def copy_of(made, tmp_path):
    return shutil.copytree(made.folder, tmp_path / "copy")


def relist(folder, name):
    """Make the manifest list `name` as it now is: a folder that is wrong and still consistent."""
    manifest = json.loads((folder / bundles.MANIFEST).read_text())
    manifest["files"][name]["sha256"] = bundles._sha256(folder / name)
    (folder / bundles.MANIFEST).write_text(json.dumps(manifest))


def evidence(case_id, keys=KEYS):
    return next(e for i, _, e in bundles.golden_evidence(keys) if i == case_id)


def test_a_fixture_bundle_loads_and_replays_its_golden_cases(made):
    again = bundles.load(made.folder)
    assert again.hash == bundles.bundle_hash(made.folder) == made.hash
    assert bundles.replay(again) == {"inputs_differing": 0.0, "raw_score": 0.0, "probability": 0.0}
    m = again.manifest
    assert m["schema_version"] == bundles.SCHEMA_VERSION and m["provisional"] and m["source"]["fixture"]
    assert m["golden"]["evidence"]["n"] == len(bundles.golden_evidence(KEYS))
    assert m["golden"]["inputs"]["n"] > 0
    assert set(m["files"]) == {"model.txt", "columns.json", "vocabulary.json", "calibrators.json",
                               "golden/evidence.jsonl", "golden/inputs.jsonl"}
    main = again.models["main"]
    assert bundles.roster(main.columns) == sorted(KEYS) and m["models"]["main"]["n_engines"] == len(KEYS)
    assert [bundles.group_of(c) for c in main.columns].count("summary") == len(bundles.SUMMARY)


def test_two_fixtures_of_one_seed_are_the_same_files(made, tmp_path):
    other = bundles.fixture(tmp_path / "again", rows=300)
    assert other.manifest["files"] == made.manifest["files"]


def test_a_changed_a_stray_and_a_missing_file_are_refused(made, tmp_path):
    changed = copy_of(made, tmp_path)
    stored = changed / "calibrators.json"
    stored.write_text(stored.read_text().replace('"a":', '"a" :'))
    with pytest.raises(ValueError, match="not the file the manifest lists"):
        bundles.load(changed)
    shutil.rmtree(changed)
    stray = copy_of(made, tmp_path)
    (stray / "notes.txt").write_text("x")
    with pytest.raises(ValueError, match="different files"):
        bundles.load(stray)
    shutil.rmtree(stray)
    missing = copy_of(made, tmp_path)
    (missing / "golden" / "inputs.jsonl").unlink()
    with pytest.raises(ValueError, match="different files"):
        bundles.load(missing)


@pytest.mark.parametrize("key", ["schema_version", "feature_version"])
def test_a_layout_or_column_rules_this_code_does_not_know_are_refused(made, tmp_path, key):
    folder = copy_of(made, tmp_path)
    manifest = json.loads((folder / bundles.MANIFEST).read_text())
    manifest[key] += 1
    (folder / bundles.MANIFEST).write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="this code"):
        bundles.load(folder)


def test_a_golden_case_the_model_does_not_give_fails_the_replay(made, tmp_path):
    folder = copy_of(made, tmp_path)
    path = folder / "golden" / "inputs.jsonl"
    cases = [json.loads(line) for line in path.read_text().splitlines()]
    cases[0]["raw_score"] += 1e-3
    path.write_text("".join(json.dumps(c) + "\n" for c in cases))
    relist(folder, "golden/inputs.jsonl")
    with pytest.raises(ValueError, match="golden case"):
        bundles.replay(bundles.load(folder))


def test_a_bundle_is_written_once_and_needs_the_rich_header_value(made, tmp_path):
    main = made.models["main"]
    with pytest.raises(FileExistsError):
        bundles.fixture(made.folder)
    bare = {k: v for k, v in made.vocabulary.items() if k != static_block.RICH_ABSENT}
    with pytest.raises(ValueError, match="rich header"):
        bundles.write(tmp_path / "bare", bundle_version="x", model=main.booster, columns=main.columns,
                      vocabulary=bare, calibrators=[{"id": "c", "a": 1.0, "b": 0.0, "status": "provisional"}],
                      source={}, frame={})


def test_the_one_file_row_is_the_row_of_the_matrix():
    cases = [e for _, _, e in bundles.golden_evidence(KEYS) if e["file_family"] == "pe"
             and all(engine_key(a["engine"]) in KEYS for a in e["assertions"])]
    matrix, groups, vocabulary = bundles.training_frames(cases)
    columns = groups["features_new"]
    assert vocabulary[static_block.RICH_ABSENT] == [""]
    want = matrix[columns].to_numpy(dtype="float64")
    for i, one in enumerate(cases):
        got, _ = bundles.input_row(one, columns, vocabulary)
        assert not bundles.differing(got, want[i]).any(), i


def test_a_file_alone_keeps_its_rich_header(made):
    main = made.models["main"]
    row, _ = made.row(evidence("pe-packed-odd"))
    at = main.columns.index("st_dbg_has_rich_header")
    assert row[at] == 1.0
    # without the kept value a lone file's own header is the commonest value of its rows
    bare = {k: v for k, v in made.vocabulary.items() if k != static_block.RICH_ABSENT}
    alone, _ = bundles.input_row(evidence("pe-packed-odd"), main.columns, bare)
    assert alone[at] == 0.0


@pytest.mark.parametrize("family", ["elf", "macho"])
def test_a_file_that_is_not_a_pe_leaves_the_signature_and_static_groups_empty(made, family):
    main = made.models["main"]
    groups = np.array([bundles.group_of(c) for c in main.columns])
    other, _ = made.row(evidence(f"{family}-split"))
    pe, _ = made.row(evidence("pe-unsigned-split"))
    blank = np.isin(groups, ["signature", "static"])
    assert np.isnan(other[blank]).all() and not np.isnan(other[groups == "engine"]).any()
    assert not bundles.differing(other[~blank], pe[~blank]).any()      # the same scan reads the same


def test_a_family_the_bundle_does_not_route_is_refused(made):
    assert set(made.manifest["file_families"]) == {"pe", "elf", "macho"}
    with pytest.raises(KeyError):
        made.row({**evidence("elf-split"), "file_family": "apk"})


def test_an_engine_without_a_column_is_left_out_of_the_row(made):
    with_it, counts = made.row(evidence("pe-engine-outside-roster"))
    without, plain = made.row(evidence("pe-unsigned-split"))
    assert not bundles.differing(with_it, without).any()
    assert counts == {"engines_answered": 6, "engines_outside_roster": 1}
    assert plain == {"engines_answered": 5, "engines_outside_roster": 0}


def test_no_assertion_reads_zero_counts_and_empty_shares(made):
    main = made.models["main"]
    row, counts = made.row(evidence("pe-no-engine-verdict"))
    value = dict(zip(main.columns, row, strict=True))
    assert counts["engines_answered"] == 0
    assert all(value[c] == 0 for c in main.columns if bundles.group_of(c) == "engine")
    assert value["n_responded"] == 0 and value["m_defined"] == 0 and value["n_with_family"] == 0
    assert np.isnan(value["m"]) and np.isnan(value["malicious_share_responded"])


def test_a_display_name_reaches_its_columns_through_the_engine_key(made):
    main = made.models["main"]
    one = {**evidence("pe-no-engine-verdict"),
           "assertions": [{"engine": "FIXTURE-engine  One!", "verdict": True, "malware_family": None},
                          {"engine": "fixture_engine_two", "verdict": None, "malware_family": None}]}
    value = dict(zip(main.columns, made.row(one)[0], strict=True))
    assert value["engine_fixture_engine_one_responded"] == 1
    assert value["engine_fixture_engine_one_malicious"] == 1
    assert value["engine_fixture_engine_two_responded"] == 1
    assert value["engine_fixture_engine_two_malicious"] == 0
    assert value["n_responded"] == 2 and value["n_definite"] == 1 and value["n_unknown"] == 1


def test_a_missing_tool_result_is_empty_except_where_training_read_zero(made):
    main = made.models["main"]
    value = dict(zip(main.columns, made.row(evidence("pe-no-tool-results"))[0], strict=True))
    block = [c for c in main.columns if bundles.group_of(c) in ("signature", "static")]
    read = sorted(c for c in block if not np.isnan(value[c]))
    assert all(np.isnan(value[c]) for c in block if c.startswith("sg_"))
    assert "st_size_log" in read and "st_ver_has_company" in read and "st_sec_count" not in read
    assert all(value[c] == 0 for c in read if c != "st_size_log")


def test_pool_evidence_takes_each_lief_field_from_the_source_training_read():
    row = {"sha256": "a" * 64, "first_created": "2026-05-01T10:00:00+00:00",
           "first_assertions": json.dumps({
               "Fixture Engine One": {"assertion": "malicious",
                                      "metadata": {"malware_family": "Trojan.Generic"}},
               "Fixture Engine Two": {"assertion": "unknown"}}),
           "metadata": {"lief": {"has_nx": True, "signature_tags": ["stored"]}, "pefile": {"is_exe": True}}}
    record = {"sha256": "a" * 64, "size": 4096, "extra": {"verification_skip_cert_time": ["OK"]},
              "lief": {"has_nx": False, "is_pie": True, "signature_tags": ["signed"], "libraries": ["a.dll"]}}
    got = bundles.pool_evidence(row, record)
    assert got["metadata"]["lief"] == {"has_nx": True, "signature_tags": ["signed"], "libraries": ["a.dll"]}
    assert got["size"] == 4096 and got["scoring_moment"] == "2026-05-01T10:00:00"
    assert got["assertions"] == [
        {"engine": "Fixture Engine One", "verdict": True, "malware_family": "Trojan.Generic"},
        {"engine": "Fixture Engine Two", "verdict": None, "malware_family": None}]
    assert bundles.pool_evidence(row, None)["metadata"]["lief"] == {"has_nx": True}
