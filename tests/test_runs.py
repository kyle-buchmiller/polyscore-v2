"""A base's assertions read a piece at a time are the assertions: no file split between two
pieces, and the rows and dtypes one read gives. See specs/04-pipeline.md."""
import json

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from polyscore_v2.io import write_snapshot
from polyscore_v2.runs import (
    KEPT_SCORES,
    KEPT_SCORES_LOG,
    Run,
    assertion_pieces,
    kept_test_scores,
    same_split,
)

SCHEMA = pa.schema([("sha256", pa.large_string()), ("scan_role", pa.large_string()),
                    ("instance_number", pa.int64()), ("author", pa.large_string()),
                    ("verdict", pa.bool_()), ("malware_family", pa.large_string())])


def rows(sha: str, verdicts: list, role: str = "feature") -> list[dict]:
    return [{"sha256": sha, "scan_role": role, "instance_number": 1, "author": f"e{i}", "verdict": v,
             "malware_family": "Trojan.X" if v else None} for i, v in enumerate(verdicts)]


def write(path, groups: list[list[dict]], **kwargs):
    """One row group per list of rows, as the pool loader writes one per day file."""
    with pq.ParquetWriter(path, SCHEMA, **kwargs) as writer:
        for group in groups:
            writer.write_table(pa.Table.from_pylist(group, schema=SCHEMA))
    return path


def ordered(frame: pd.DataFrame) -> pd.DataFrame:
    return frame.sort_values(["sha256", "scan_role", "author"]).reset_index(drop=True)


def test_pieces_are_the_whole_read_with_no_file_split(tmp_path):
    groups = [rows("a", [True, False]) + rows("a", [True, True], "label") + rows("b", [False, None]),
              rows("c", [True, True, False]),      # a row group with no unknown verdict
              rows("d", [False, False]) + rows("e", [None, True]),
              rows("f", [True])]
    path = write(tmp_path / "base.assertions.parquet", groups)
    whole = pd.read_parquet(path)
    pieces = list(assertion_pieces(path, rows=4))
    assert len(pieces) == 4
    for piece in pieces:
        assert piece.dtypes.to_dict() == whole.dtypes.to_dict()
    holders = pd.concat([p[["sha256"]].drop_duplicates() for p in pieces])
    assert not holders["sha256"].duplicated().any()
    pd.testing.assert_frame_equal(ordered(pd.concat(pieces, ignore_index=True)), ordered(whole))
    some = list(assertion_pieces(path, columns=["sha256", "author"], rows=4))
    assert all(list(p.columns) == ["sha256", "author"] for p in some) and sum(map(len, some)) == len(whole)


def test_row_groups_that_share_a_file_stay_in_one_piece(tmp_path):
    # What a plain to_parquet can leave behind: one file's rows in two row groups.
    groups = [rows("a", [True]), rows("b", [False]), rows("a", [False], "label"), rows("c", [True])]
    path = write(tmp_path / "base.assertions.parquet", groups)
    pieces = list(assertion_pieces(path, rows=1))
    assert [sorted(set(p["sha256"])) for p in pieces] == [["a"], ["b"], ["c"]]
    assert sorted(pieces[0]["scan_role"]) == ["feature", "label"]


def test_a_run_gives_its_assertions_whole_or_in_pieces(tmp_path):
    path = write(tmp_path / "base.assertions.parquet", [rows("a", [True]), rows("b", [None])])
    run = Run("r", tmp_path, pd.DataFrame(), {}, pd.DataFrame(), {}, path)
    assert len(run.assertions) == 2 and run.assertions is run.assertions   # read once, on first use
    assert [len(p) for p in run.assertion_pieces(rows=1)] == [1, 1]


def test_a_file_without_null_counts_is_read_as_one_piece(tmp_path):
    path = write(tmp_path / "base.assertions.parquet", [rows("a", [True]), rows("b", [None])],
                 write_statistics=False)
    pieces = list(assertion_pieces(path, rows=1))
    assert len(pieces) == 1
    pd.testing.assert_frame_equal(pieces[0], pd.read_parquet(path))


def test_a_manifest_written_from_another_split_stops_the_stage(tmp_path):
    def manifest(where: str, **body):
        path = tmp_path / where
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(body))

    manifest("splits/splits.manifest.json", split_id="aaaa")
    manifest("models/models.manifest.json", split_id="aaaa")
    manifest("models/calibration.manifest.json", split_id="aaaa")
    assert same_split(tmp_path, "models", "calibration") == "aaaa"
    manifest("models/calibration.manifest.json", split_id="bbbb")      # 05 and 07 ran again, 08 did not
    assert same_split(tmp_path, "models") == "aaaa"
    stale = "calibration.manifest.json was written from split bbbb.*aaaa: re-run 08. Untouched."
    with pytest.raises(SystemExit, match=stale):
        same_split(tmp_path, "models", "calibration", tail=" Untouched.")
    manifest("models/refit.manifest.json", split_id="bbbb")            # the refit of an earlier split
    stale = "refit.manifest.json was written from split bbbb.*aaaa: re-run 07d and 08"
    with pytest.raises(SystemExit, match=stale):
        same_split(tmp_path, "models", "refit")
    manifest("splits/splits.manifest.json")                             # a split from before the id existed
    with pytest.raises(SystemExit, match="models.manifest.json was written from split aaaa"):
        same_split(tmp_path, "models")
    manifest("models/models.manifest.json")
    assert same_split(tmp_path, "models") is None


def test_every_read_of_the_kept_test_scores_is_logged(tmp_path):
    with pytest.raises(SystemExit, match="--keep-scores"):
        kept_test_scores(tmp_path, "a reader")
    assert not (tmp_path / "reports" / KEPT_SCORES_LOG).exists()   # nothing read, nothing logged
    kept = pd.DataFrame({"sha256": ["a", "b"], "y": [0, 1], "c_refit": [-1.5, 2.0]})
    write_snapshot(kept, tmp_path / "reports" / KEPT_SCORES, stage="09_evaluate", split_id="s1")
    for reader in ("the metrics report", "a second reader"):
        df, manifest = kept_test_scores(tmp_path, reader)
        pd.testing.assert_frame_equal(df, kept)
        assert manifest["split_id"] == "s1"
    lines = (tmp_path / "reports" / KEPT_SCORES_LOG).read_text().splitlines()
    assert [line.split(" ", 1)[1] for line in lines] == ["the metrics report", "a second reader"]
    kept.assign(y=[1, 1]).to_parquet(tmp_path / "reports" / KEPT_SCORES, index=False)
    with pytest.raises(ValueError, match="changed since its manifest"):
        kept_test_scores(tmp_path, "a third reader")
