"""The sandbox finding reader (decisions/0023): what a pool row's detonation report says, for
the label and never for a feature."""
import pytest

from polyscore_v2.sandbox import FINDING_FIELDS, finding, findings_frame

SHA = "a" * 64


def row(**report) -> dict:
    return {"sha256": SHA, "metadata": {"triage_sandbox_v0": report} if report else {}}


def test_a_scored_report_is_read():
    got = finding(row(analysis={"score": 10, "family": ["x"], "tags": []}, sample_id="260115-sample",
                      version="0.3.1"))
    assert dict(zip(FINDING_FIELDS, got, strict=True)) == {
        "sha256": SHA, "sandbox_score": 10, "sandbox_family": True, "sandbox_reported": "2026-01-15",
        "sandbox_version": "0.3.1"}


def test_a_row_without_a_scored_report_has_no_finding():
    assert finding(row()) is None
    assert finding({"sha256": SHA}) is None
    assert finding(row(analysis={"tags": []}, sample_id="260115-sample")) is None
    assert finding(row(analysis={"score": None})) is None
    assert finding(row(analysis={"score": True})) is None


def test_a_family_is_read_from_either_place_and_an_odd_id_gives_no_day():
    got = finding(row(analysis={"score": 3}, malware_family=["x"], sample_id="odd"))
    assert got[2] is True and got[3] is None and got[4] is None
    assert finding(row(analysis={"score": 8}))[2] is False


def test_a_file_reported_twice_is_refused():
    one = finding(row(analysis={"score": 3}))
    with pytest.raises(ValueError, match="more than one"):
        findings_frame([one, one])
    assert list(findings_frame([one]).columns) == list(FINDING_FIELDS)
