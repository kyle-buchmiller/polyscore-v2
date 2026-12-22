"""The static block: facts from a record and a pool row, and columns as of the scoring moment."""

import numpy as np
import pandas as pd

from polyscore_v2 import static_block as sb
from polyscore_v2.features import BOOKKEEPING_NOT_FEATURES, FORBIDDEN_AS_FEATURES

LEAF = {"issuer": "CN=Issuer", "serial_number": "01", "subject": "CN=Vendor",
        "valid_from": "2024-01-01T00:00:00Z", "valid_to": "2025-01-01T00:00:00Z"}


def record(sha="a" * 64, *, tags=("signed", "verified"), skip=("OK",), links=(["OK"],), table=None,
           signed=True, imports=("CreateRemoteThread", "WriteProcessMemory", "GetProcAddress")):
    signature = {"signers": [{"issuer": "CN=Issuer", "serial_number": "01"}], "certificates": [LEAF]}
    lief = {"signature_tags": list(tags), "signatures": [signature] if signed else [],
            "libraries": ["KERNEL32.dll"], "imported_functions": list(imports), "exported_functions": [],
            "signer": {"organization": "Vendor Corporation"}}
    if table is not None:
        lief["certificate_table"] = table
    extra = {"verification_skip_cert_time": list(skip),
             "signatures": ([{"chain_links": [list(link) if link else None for link in links]}]
                            if signed else [])}
    return {"sha256": sha, "size": 200_000, "lief": lief, "extra": extra}


def pool_row(sha="a" * 64, **pe):
    sections = [{"name": ".text\x00", "entropy": 6.0, "raw_size": "0x1000", "virtual_size": "0x1000"},
                {"name": "UPX1", "entropy": 7.9, "raw_size": "12288", "virtual_size": "0x4000"},
                {"name": ".bss", "entropy": 0.0, "raw_size": "0", "virtual_size": "0x2000"}]
    return {"sha256": sha, "metadata": {
        "exiftool": {"codesize": 4096, "petype": "PE32+", "subsystem": "Windows GUI",
                     "companyname": "Vendor Corp",
                     "languagecode": "English (U.S.)"},
        "pefile": {"sections": sections, "compile_date": "2024-06-01 00:00:00", "is_exe": True,
                   "is_dll": False,
                   "verify_checksum": False, "warnings": ["w1", "w2"], "pdb": ["C:\\Users\\dev\\a.pdb"],
                   "rich_header_hash_sha256": "r1", **pe},
        "lief": {"has_nx": True, "is_pie": False, "virtual_size": 400_000},
        "scan": {"mimetype": {"extended": "PE32+ executable (GUI) x86-64, for MS Windows, 3 sections"}}}}


def frame(records, rows):
    return sb.facts_frame([sb.record_facts(r) for r in records], [sb.metadata_facts(r) for r in rows])


def columns(facts, moment):
    moments = pd.Series([pd.Timestamp(moment, tz="UTC")] * len(facts))
    return sb.signature_columns(facts, moments).iloc[0]


def test_record_facts_reads_the_date_free_checks_and_the_imports():
    facts = dict(zip(sb.RECORD_FIELDS, sb.record_facts(record(tags=("signed", "verified", "counter-signed"))),
                     strict=True))
    assert facts["has_block"] and facts["n_sig"] == 1 and facts["skip_flags"] == "OK"
    assert facts["counter_signed"] and facts["chain_ok"] and not facts["chain_broken"]
    assert facts["leaf_to"] == "2025-01-01T00:00:00Z" and facts["signer_org"] == "Vendor Corporation"
    assert facts["cap_injection"] == 2 and facts["cap_dynamic"] == 1 and facts["libs"] == "kernel32.dll"


def test_a_chain_link_that_fails_by_date_alone_is_not_a_broken_chain():
    by_date = dict(zip(sb.RECORD_FIELDS, sb.record_facts(record(links=(["BADCERT_EXPIRED"],))), strict=True))
    forged_facts = sb.record_facts(record(links=(["BADCERT_NOT_TRUSTED"],)))
    forged = dict(zip(sb.RECORD_FIELDS, forged_facts, strict=True))
    assert by_date["chain_ok"] and not by_date["chain_broken"]
    assert forged["chain_broken"] and not forged["chain_ok"]


def test_a_bare_signature_is_valid_only_inside_its_certificate_window():
    facts = frame([record()], [pool_row()])
    inside, after = columns(facts, "2024-06-01"), columns(facts, "2025-06-01")
    assert inside["sg_verified"] == 1 and inside["sg_verified_lapsed"] == 0 and inside["sg_leaf_expired"] == 0
    assert after["sg_verified"] == 0 and after["sg_verified_lapsed"] == 1 and after["sg_leaf_expired"] == 1
    assert round(float(inside["sg_leaf_age_days"])) == 152


def test_a_timestamped_signature_outlives_its_certificate():
    facts = frame([record(tags=("signed", "verified", "counter-signed"))], [pool_row()])
    after = columns(facts, "2025-06-01")
    assert after["sg_verified"] == 1 and after["sg_verified_lapsed"] == 0 and after["sg_leaf_expired"] == 1


def test_mismatch_unsigned_and_unread_files_are_three_different_rows():
    mismatch = columns(frame([record(skip=("BAD_DIGEST",))], [pool_row()]), "2024-06-01")
    unsigned = columns(frame([record(tags=("unsigned",), signed=False)], [pool_row()]), "2024-06-01")
    unread = columns(frame([], [pool_row()]), "2024-06-01")
    assert mismatch["sg_mismatch"] == 1 and mismatch["sg_verified"] == 0
    assert unsigned["sg_unsigned"] == 1 and np.isnan(unsigned["sg_n_sig"])
    assert unread.isna().all()


def test_the_robust_columns_follow_the_certificate_table():
    clean = columns(frame([record(table={"entries": 1})], [pool_row()]), "2024-06-01")
    data = {"entries": 1, "trailing": {"size": 4096, "all_zero": False}}
    dirty = columns(frame([record(table=data)], [pool_row()]), "2024-06-01")
    unmeasured = columns(frame([record()], [pool_row()]), "2024-06-01")
    assert clean["sg_robustly_verified"] == 1 and clean["sg_failed_robust_verification"] == 0
    assert dirty["sg_robustly_verified"] == 0 and dirty["sg_failed_robust_verification"] == 1
    assert unmeasured["sg_robustly_verified"] == 0 and unmeasured["sg_failed_robust_verification"] == 0


def test_metadata_facts_summarise_the_sections():
    facts = dict(zip(sb.METADATA_FIELDS, sb.metadata_facts(pool_row()), strict=True))
    assert facts["n_sections"] == 3 and facts["ent_max"] == 7.9 and facts["ent_big"] == 7.9
    assert facts["sum_raw"] == 4096 + 12288 and facts["share_high"] == 0.75
    assert facts["n_odd"] == 1 and facts["n_empty_raw"] == 1 and facts["n_high"] == 1
    assert facts["pdb_user"] and facts["n_warnings"] == 2 and facts["company"] == "vendor corp"


def test_build_gives_one_numeric_row_per_cohort_row_as_of_its_moment():
    facts = frame([record("a" * 64), record("b" * 64, tags=("unsigned",), signed=False)],
                  [pool_row("a" * 64), pool_row("b" * 64)])
    cohort = pd.DataFrame({"sha256": ["b" * 64, "a" * 64, "c" * 64],
                           "scoring_moment": pd.to_datetime(["2024-07-01"] * 3, utc=True)})
    block, vocabulary = sb.build(cohort, facts)
    assert block["sha256"].tolist() == cohort["sha256"].tolist()
    assert (block["pe_as_of"] == cohort["scoring_moment"]).all()
    feature_columns = [c for c in block.columns if c not in ("sha256", "pe_as_of")]
    assert all(str(block[c].dtype) == "float32" for c in feature_columns)
    assert not set(feature_columns) & (FORBIDDEN_AS_FEATURES | BOOKKEEPING_NOT_FEATURES)
    a = block.set_index("sha256").loc["a" * 64]
    assert a["st_hdr_64bit"] == 1 and round(float(a["st_hdr_compile_age_days"])) == 30
    assert a["st_ver_company_matches_signer"] == 1 and a["st_ver_claims_big_vendor"] == 0
    assert a["st_imp_cap_injection"] == 2 and a["st_dbg_has_pdb"] == 1
    assert block.set_index("sha256").loc["c" * 64, feature_columns].isna().all()
    again, _ = sb.build(cohort.iloc[:1], facts, vocabulary)
    assert list(again.columns) == list(block.columns)


def test_a_vendor_claim_without_a_valid_signature_is_its_own_column():
    row = pool_row()
    row["metadata"]["exiftool"]["companyname"] = "Microsoft Corporation"
    facts = frame([record(tags=("unsigned",), signed=False)], [row])
    cohort = pd.DataFrame({"sha256": ["a" * 64], "scoring_moment": pd.to_datetime(["2024-07-01"], utc=True)})
    block, _ = sb.build(cohort, facts)
    assert block.loc[0, "st_ver_claims_big_vendor"] == 1
    assert block.loc[0, "st_ver_big_vendor_not_validly_signed"] == 1


def resource_row(sha="a" * 64, entries=None):
    if entries is None:
        entries = [
            {"type": "RT_ICON", "size": "2048", "entropy": 3.0, "mimetype": "image/png",
             "language": "LANG_NEUTRAL"},
            {"type": "RT_RCDATA", "size": "8192", "entropy": 7.9, "mimetype": "application/x-dosexec",
             "extended_mimetype": "PE32 executable", "language": "LANG_RUSSIAN"},
            {"type": "PAYLOAD", "size": "0x1000", "entropy": 7.5, "mimetype": "application/zip",
             "language": "LANG_RUSSIAN"},
            {"type": "RT_VERSION", "size": "512", "entropy": 3.4, "mimetype": "application/octet-stream",
             "language": "LANG_ENGLISH"}]
    return {"sha256": sha, "metadata": {"pefile": {"resources": entries} if entries else {}}}


def test_resource_facts_summarise_the_table():
    facts = dict(zip(sb.RESOURCE_FIELDS, sb.resource_facts(resource_row()), strict=True))
    assert facts["res_n"] == 4 and facts["res_total"] == 2048 + 8192 + 4096 + 512
    assert facts["res_biggest"] == 8192 and facts["res_ent_max"] == 7.9
    assert facts["res_n_high"] == 2 and facts["res_high_bytes"] == 8192 + 4096
    assert facts["res_n_exec"] == 1 and facts["res_exec_bytes"] == 8192 and facts["res_n_archive"] == 1
    assert facts["res_n_types"] == 4 and facts["res_n_custom"] == 1 and facts["res_n_icon"] == 1
    assert facts["res_has_version"] == 1 and facts["res_has_manifest"] == 0
    assert facts["res_n_rcdata"] == 1 and facts["res_rcdata_bytes"] == 8192
    assert facts["res_n_langs"] == 3 and facts["res_language"] == "LANG_RUSSIAN"
    assert facts["res_neutral_only"] == 0
    empty = dict(zip(sb.RESOURCE_FIELDS, sb.resource_facts(resource_row(entries=[])), strict=True))
    assert empty["res_n"] == 0 and empty["res_language"] is None and empty["res_ent_max"] is None


def test_a_missing_table_reads_zero_only_where_the_analyzer_parsed_the_file():
    unparsed = pool_row("c" * 64)
    del unparsed["metadata"]["pefile"]["sections"]
    hollow = pool_row("b" * 64)
    hollow["metadata"]["pefile"]["sections"].append({"name": ".rsrc", "entropy": 0.0, "raw_size": "512"})
    shas = ["a" * 64, "b" * 64, "c" * 64, "d" * 64]
    facts = sb.facts_frame(
        [sb.record_facts(record(sha)) for sha in shas],
        [sb.metadata_facts(row) for row in (pool_row("a" * 64), hollow, unparsed, pool_row("d" * 64))],
        [sb.resource_facts(resource_row("a" * 64)), sb.resource_facts(resource_row("b" * 64, entries=[])),
         sb.resource_facts(resource_row("c" * 64, entries=[]))])
    cohort = pd.DataFrame({"sha256": shas, "scoring_moment": pd.to_datetime(["2024-07-01"] * 4, utc=True)})
    block, vocabulary = sb.build(cohort, facts)
    rs = block.set_index("sha256")[[c for c in block.columns if c.startswith("rs_")]]
    assert all(str(t) == "float32" for t in rs.dtypes) and vocabulary["rs_lang_"] == ["lang_russian"]
    with_table, hollow_row = rs.loc["a" * 64], rs.loc["b" * 64]
    assert with_table["rs_has"] == 1 and with_table["rs_n_exec"] == 1 and with_table["rs_lang_00"] == 1
    assert round(float(with_table["rs_share"]), 4) == round((2048 + 8192 + 4096 + 512) / 200_000, 4)
    assert hollow_row["rs_has"] == 0 and hollow_row["rs_empty_section"] == 1 and hollow_row["rs_n_log"] == 0
    assert hollow_row["rs_lang_00"] == 0 and np.isnan(hollow_row["rs_ent_max"])
    assert rs.loc["c" * 64].isna().all() and rs.loc["d" * 64].isna().all()


def test_the_block_has_no_resource_columns_without_the_resource_stream():
    cohort = pd.DataFrame({"sha256": ["a" * 64], "scoring_moment": pd.to_datetime(["2024-07-01"], utc=True)})
    block, vocabulary = sb.build(cohort, frame([record()], [pool_row()]))
    assert not [c for c in block.columns if c.startswith("rs_")] and "rs_lang_" not in vocabulary


def test_the_vocabulary_keeps_the_value_that_stands_for_no_rich_header():
    rows = [pool_row("a" * 64, rich_header_hash_sha256=""), pool_row("b" * 64, rich_header_hash_sha256=""),
            pool_row("c" * 64, rich_header_hash_sha256="r1")]
    facts = frame([record(r["sha256"]) for r in rows], rows)
    cohort = pd.DataFrame({"sha256": [r["sha256"] for r in rows],
                           "scoring_moment": [pd.Timestamp("2024-06-01")] * 3})
    block, vocabulary = sb.build(cohort, facts)
    assert vocabulary[sb.RICH_ABSENT] == [""] and block["st_dbg_has_rich_header"].tolist() == [0, 0, 1]
    alone, _ = sb.build(cohort.iloc[[2]], facts, vocabulary)
    assert alone["st_dbg_has_rich_header"].tolist() == [1]      # the kept value, not this row's own
    before = {k: v for k, v in vocabulary.items() if k != sb.RICH_ABSENT}
    unkept, _ = sb.build(cohort.iloc[[2]], facts, before)
    assert unkept["st_dbg_has_rich_header"].tolist() == [0]     # a vocabulary without the kept value
