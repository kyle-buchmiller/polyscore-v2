"""Guards on the rescan pool as a source: the tables it hands 02 -> 09 and its frame rule."""

from __future__ import annotations

import datetime as dt
import json

import pandas as pd
import pyarrow as pa
import pytest

from polyscore_v2 import image_bytes as ib
from polyscore_v2 import pool
from polyscore_v2.features import build_matrix
from polyscore_v2.labels import Label, label_by_movement

from .test_image_bytes import BOUND64, build

T = "2026-01-01T00:00:00.500000+00:00"
MONTH = dt.timedelta(days=30)
#: Six made-up engines: two flag the file at T, five at the label scan.
AT_T = {"Alpha AV": ("malicious", "Trojan.Foo"), "beta-scan": ("malicious", ""), "Gamma": ("benign", None),
        "Delta": ("benign", None), "Epsilon": ("benign", None), "Zeta": ("benign", None),
        "Eta": ("unknown", None)}
AT_L = {**AT_T, "Gamma": ("malicious", "Foo"), "Delta": ("malicious", "Foo"), "Epsilon": ("malicious", None)}


def _scan(verdicts: dict) -> str:
    return json.dumps({name: {"assertion": verdict, "metadata": {"malware_family": family} if family else {}}
                       for name, (verdict, family) in verdicts.items()})


def _row(sha: str, *, days: float = 45, at_t: dict = AT_T, at_l: dict = AT_L, **extra) -> str:
    first = dt.datetime.fromisoformat(T)
    return json.dumps({
        "sha256": sha, "first_created": T, "latest_created": (first + dt.timedelta(days=days)).isoformat(),
        "first_instance": "1111111111111111", "latest_instance": "2222222222222222",
        "first_assertions": _scan(at_t), "latest_assertions": _scan(at_l),
        "first_polyscore": 0.4, "latest_polyscore": 0.9, "first_definite": 6, **extra,
    })


def test_an_engine_key_is_safe_in_a_column_name():
    assert pool.engine_key("Alpha AV") == "alpha_av"
    assert pool.engine_key("beta-scan (v2)") == "beta_scan_v2"


def test_a_scan_keeps_unknown_apart_from_silent():
    assert pool.scan(_scan({"B": ("unknown", None), "A": ("malicious", "Fam"), "C": ("benign", "")})) == [
        ("A", True, "Fam"), ("B", None, None), ("C", False, None)]
    assert pool.scan(None) == []


def test_a_row_is_placed_by_its_gap_and_by_what_its_bytes_showed():
    lines = [_row("a"), _row("b", days=29.9), _row("c"), _row("d"), _row("e", days=400), "\n"]
    examined = {"a": None, "b": None, "c": pool.MEMORY_IMAGE, "e": None}
    day = pool.read_day(lines, examined, min_gap=MONTH, max_gap=dt.timedelta(days=365))
    assert dict(zip(day.files["sha256"], day.files["status"], strict=True)) == {
        "a": pool.IN_FRAME, "b": pool.NO_LATER_SCAN, "c": pool.MEMORY_IMAGE, "d": pool.NOT_EXAMINED,
        "e": pool.OVER_MAX_GAP}
    assert day.base["sha256"] == ["a"]
    # No cap: the long gap stays, and is recorded.
    kept = pool.read_day(lines, examined, min_gap=MONTH)
    assert kept.base["sha256"] == ["a", "e"] and kept.base["label_gap"][1] == "400 days 00:00:00"


def test_t_is_the_first_scan_and_the_label_the_latest():
    day = pool.read_day([_row("a")], {"a": None}, min_gap=MONTH)
    base = pool.base_frame(day.base)
    row = base.iloc[0]
    assert (row["instance_number"], row["label_instance_number"]) == (1111111111111111, 2222222222222222)
    assert row["scoring_moment"] == pd.Timestamp("2026-01-01 00:00:00.5")
    assert row["label_gap"] == "45 days 00:00:00"
    assert (row["n_definite"], row["n_malicious"], row["n_responded"]) == (6, 2, 7)
    assert (row["incumbent_polyscore"], row["label_polyscore"], row["provenance"]) == (0.4, 0.9, "unknown")
    assert day.count_drift == 0 and day.engines["alpha_av"] == {"Alpha AV"}
    assertions = pool.assertion_table(day.assertions).to_pandas()
    assert assertions["scan_role"].value_counts().to_dict() == {"feature": 7, "label": 7}
    assert str(assertions["verdict"].dtype) == "boolean" and assertions["verdict"].isna().sum() == 2
    at_t = assertions[assertions["scan_role"] == "feature"].set_index("author")
    assert at_t.loc["alpha_av", "malware_family"] == "Trojan.Foo"
    assert pd.isna(at_t.loc["beta_scan", "malware_family"])


def test_the_index_count_at_t_is_checked_against_the_assertions():
    assert pool.read_day([_row("a", first_definite=5)], {"a": None}, min_gap=MONTH).count_drift == 1


def test_the_later_stages_read_the_tables_unchanged():
    day = pool.read_day([_row("a"), _row("b", at_l=AT_T)], {"a": None, "b": None}, min_gap=MONTH)
    base = pool.base_frame(day.base)
    assertions = pool.assertion_table(day.assertions).to_pandas()
    cohort = pool.take_all(base, min_definite=5)
    matrix, groups = build_matrix(cohort, assertions)   # raises if the base's counts are not the assertions'
    row = matrix.set_index("sha256").loc["a"]
    engines = ["engine_alpha_av_malicious", "engine_eta_responded", "engine_eta_malicious"]
    assert row[engines].tolist() == [1, 1, 0]
    assert "bid_mean_malicious" not in groups["features_new"]
    labels = {sha: label_by_movement(history) for sha, history in assertions.groupby("sha256")}
    assert (labels["a"].label, labels["a"].reason) == (Label.MALICIOUS, "consensus")
    assert (labels["b"].label, labels["b"].reason) == (Label.BENIGN, "stayed_contested")


def _records(path, records: list[dict]):
    with pa.output_stream(str(path)) as out:   # compressed when the name ends in .zst
        out.write("".join(json.dumps(r) + "\n" for r in records).encode())
    return path


def _ok(sha: str, facts: dict | None, reader: str = pool.READER) -> dict:
    return {"sha256": sha, "status": "ok", "reader": reader, "facts": facts}


def test_the_last_settled_record_of_this_reader_wins(tmp_path):
    built = ib.read(build(checksum=True))
    path = _records(tmp_path / "bytes.jsonl.zst", [
        {"sha256": "a", "status": "runner_error", "reader": pool.READER},
        _ok("a", built),
        {"sha256": "b", "status": "not_found", "reader": pool.READER},
        _ok("c", None),
        _ok("d", built, reader="another reader"),
        {"sha256": "e", "status": "reader_error", "reader": pool.READER},
        {"sha256": "a", "status": "wrong_content", "reader": pool.READER},
    ])
    examined, table = pool.screen([path])
    assert examined == {"a": None, "b": pool.NO_BYTES, "c": None, "e": pool.NO_BYTES}
    rows = table.set_index("sha256")
    assert rows.loc["a", "verdict"] == ib.AS_BUILT and rows.loc["a", "build"] == built["build"]
    assert rows.loc["c", "verdict"] == ib.NOT_PE and rows.loc["b", "tells"] == "not_found"


@pytest.mark.parametrize("shards", [1, 8])
def test_files_of_one_build_are_judged_together_whatever_the_shards(tmp_path, shards):
    # Imports bound and no cookie: nothing either copy shows alone; two unusual bases tell.
    bound = {"is64": True, "stamp": 0xFFFF_FFFF, "slots": [BOUND64 + 0x10, BOUND64 + 0x20]}
    facts = {"a": ib.read(build(base=0x3F_0000, **bound)), "b": ib.read(build(base=0x80_0000, **bound))}
    facts |= {f"other{i}": ib.read(build(base=0x9E_0000, timestamp=0x6000_0000 + i, **bound))
              for i in range(12)}
    half = len(facts) // 2
    first = _records(tmp_path / "first.jsonl", [_ok(sha, f) for sha, f in list(facts.items())[:half]])
    second = _records(tmp_path / "second.jsonl", [_ok(sha, f) for sha, f in list(facts.items())[half:]])
    examined, table = pool.screen([second, first], shards=shards)
    whole = {row["sha256"]: row for row in ib.verdicts(sorted(facts.items()))}
    assert {r.sha256: (r.verdict, r.tells) for r in table.itertuples()} == {
        sha: (row["verdict"], row["tells"]) for sha, row in whole.items()}
    assert examined["a"] == examined["b"] == pool.MEMORY_IMAGE and examined["other0"] is None


def test_a_reviewed_file_is_a_memory_image_whatever_its_bytes_showed(tmp_path):
    path = _records(tmp_path / "bytes.jsonl", [_ok("a", ib.read(build(checksum=True)))])
    examined, table = pool.screen([path], {"a": "seen in a debugger", "z": "never read"})
    assert examined == {"a": pool.MEMORY_IMAGE, "z": pool.MEMORY_IMAGE}
    assert table.set_index("sha256").loc["a", "tells"] == pool.REVIEWED


def test_the_cohort_takes_every_file_in_frame_above_the_floor():
    files = pd.DataFrame({
        "sha256": list("abcdefgh"),
        "status": [pool.IN_FRAME, pool.IN_FRAME, pool.MEMORY_IMAGE, pool.NOT_EXAMINED, pool.IN_FRAME,
                   pool.NO_LATER_SCAN, pool.NO_BYTES, pool.IN_FRAME],
        "n_definite": [10, 10, 10, 10, 10, 10, 10, 4],
        "n_malicious": [3, 3, 3, 3, 0, 3, 0, 2],
    })
    files = pool.banded(files)
    assert files.set_index("sha256")["stratum"].to_dict() == {
        "a": "contested", "b": "contested", "c": "contested", "d": "contested", "e": "consensus_clean",
        "f": None, "g": "consensus_clean", "h": "below_floor"}
    base = files.loc[files["status"] == pool.IN_FRAME, ["sha256", "n_definite", "n_malicious"]]
    cohort = pool.take_all(base)
    assert cohort["sha256"].tolist() == ["e", "a", "b"] and (cohort["pi"] == 1.0).all()
    assert cohort.set_index("sha256")["n_available"].to_dict() == {"e": 1, "a": 2, "b": 2}
    reports = {r.stratum: r for r in pool.band_reports(files, cohort)}
    contested = reports["contested"]
    assert (contested.n_band, contested.not_examined, contested.memory_image) == (4, 1, 1)
    assert (contested.n_available, contested.n_draw, contested.pi) == (2, 2, 1.0)
    assert (reports["consensus_clean"].no_bytes, reports["leaning_clean"].n_draw) == (1, 0)
    with pytest.raises(ValueError):
        pool.take_all(cohort)
