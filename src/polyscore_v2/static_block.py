"""Static block: signature, static-metadata and resource columns for stage 04, as of each file's first scan.

Facts come from sources that hold only what a file's bytes say: the pool rows' analyzer
metadata, the local signature read's records and, when given, the pulled resource tables.
Columns are derived against each row's scoring moment, so nothing here moves with the day an
analyzer ran.

Contract: specs/04-pipeline.md (03d · static block), decisions/0021, decisions/0022.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable

import numpy as np
import pandas as pd

#: A chain link that fails on these alone fails by date, not by signature.
TIME_FLAGS = frozenset({"OK", "BADCERT_EXPIRED", "BADCERT_FUTURE"})
#: Bits per byte above which a section counts as compressed or encrypted.
HIGH_ENTROPY = 7.2
STANDARD_SECTIONS = frozenset({
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss", "code",
    "data", "bss", ".crt", ".didat", ".gfids", ".00cfg", ".ndata", ".itext", ".didata", ".sxdata", ".debug",
    "init", "page", ".xdata", ".orpc", ".eh_fram", ".rodata", ".ctors"})
CAPABILITIES = {
    "injection": r"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection"
                 r"|ZwUnmapViewOfSection|SetThreadContext|QueueUserAPC|NtWriteVirtualMemory",
    "network": r"InternetOpen|InternetReadFile|HttpSendRequest|URLDownloadToFile|WSAStartup|WinHttpOpen"
               r"|gethostbyname|getaddrinfo|InternetConnect",
    "crypto": r"CryptEncrypt|CryptDecrypt|CryptAcquireContext|CryptGenKey|BCryptEncrypt|BCryptDecrypt"
              r"|CryptHashData",
    "antidebug": r"IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString",
    "registry": r"RegSetValueEx|RegCreateKeyEx|RegDeleteValue|RegDeleteKey",
    "service": r"CreateService|StartService|OpenSCManager|ControlService",
    "process": r"CreateProcess|ShellExecute|WinExec|CreateToolhelp32Snapshot|Process32Next",
    "input": r"SetWindowsHookEx|GetAsyncKeyState|GetKeyboardState|GetForegroundWindow|GetClipboardData",
    "dynamic": r"LoadLibrary|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress",
    "privilege": r"AdjustTokenPrivileges|OpenProcessToken|LookupPrivilegeValue",
}
_CAPABILITY = {name: re.compile(pattern) for name, pattern in CAPABILITIES.items()}
BIG_VENDORS = ("microsoft", "google", "adobe", "apple", "mozilla", "oracle", "intel", "nvidia", "vmware",
               "cisco", "hewlett", "dell", "lenovo", "samsung", "amazon", "valve", "tencent", "symantec",
               "mcafee", "avast", "eset")
#: Content types that make a resource a program in its own right.
EXECUTABLE_TYPES = frozenset({"application/x-dosexec", "application/vnd.microsoft.portable-executable",
                              "application/x-msdownload", "application/x-msdos-program"})
ARCHIVE_WORDS = ("zip", "7z", "rar", "cab", "gzip", "bzip", "xz", "tar", "lzma", "compress")
#: Bytes from which a dense resource counts as packed content, and from which its entropy is read.
BIG_RESOURCE, MEASURED_RESOURCE = 4096, 1024

RECORD_FIELDS = (
    "sha256", "size", "has_block", "n_sig", "skip_flags", "counter_signed", "self_signed",
    "multiple", "nested",
    "weak_sha1", "weak_md5", "chain_ok", "chain_broken", "table_measured", "table_clean", "trailing_size",
    "leaf_from", "leaf_to", "n_certs", "signer_org", "has_imports", "n_libs", "n_imports", "n_exports",
    *(f"cap_{name}" for name in CAPABILITIES), "libs")
METADATA_FIELDS = (
    "sha256", "codesize", "idata", "udata", "petype", "subsystem", "language", "has_company", "has_product",
    "has_desc", "has_orig", "has_internal", "has_comments", "has_vernum", "has_assembly",
    "company", "compile",
    "has_debug", "has_export", "has_import", "is_dll", "is_driver", "is_exe", "n_pdb", "pdb_user", "rich",
    "n_sections", "ent_max", "ent_mean", "ent_min", "ent_big", "share_high", "n_high", "n_empty_raw", "n_odd",
    "sum_raw", "checksum_ok", "n_warnings", "magic", "has_nx", "is_pie", "vsize", "has_rsrc")
RESOURCE_FIELDS = (
    "sha256", "res_n", "res_total", "res_biggest", "res_ent_max", "res_ent_mean", "res_n_high",
    "res_high_bytes", "res_n_exec", "res_exec_bytes", "res_n_types", "res_n_custom", "res_n_icon",
    "res_has_version", "res_has_manifest", "res_n_rcdata", "res_rcdata_bytes", "res_n_langs",
    "res_language", "res_neutral_only", "res_n_archive")
#: (prefix, facts column, separator, most columns, least share of rows) of each one-column-per-item group.
VOCABULARIES = (
    ("st_magic_", "magic", ",", 40, 0.002),
    ("st_lib_", "libs", "|", 40, 0.005),
    ("st_hdr_subsystem_", "subsystem", "\x00", 5, 0.002),
    ("st_ver_language_", "language", "\x00", 8, 0.005),
)
RESOURCE_VOCABULARIES = (("rs_lang_", "res_language", "\x00", 8, 0.002),)
#: The vocabulary's entry for the value the pefile analyzer gives a file with no rich header.
RICH_ABSENT = "rich_absent"


def _number(value) -> int:
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return 0


def _leaf(signature: dict) -> dict:
    """The certificate that signed: matched by issuer and serial, never by position."""
    signers = signature.get("signers") or []
    if not signers:
        return {}
    for certificate in signature.get("certificates") or []:
        if (certificate.get("issuer") == signers[0].get("issuer")
                and certificate.get("serial_number") == signers[0].get("serial_number")):
            return certificate
    return {}


def record_facts(record: dict) -> tuple:
    """One signature-read record as a row of RECORD_FIELDS: signature state and import facts.

    Verdicts are read from the checks that leave certificate dates out, and from every chain
    link, so the row says the same thing whenever the read ran.
    """
    lief, extra = record.get("lief") or {}, record.get("extra") or {}
    tags = set(lief.get("signature_tags") or [])
    signatures = lief.get("signatures") or []
    first = signatures[0] if signatures else {}
    leaf = _leaf(first)
    chain_ok = chain_broken = False
    for signature in extra.get("signatures") or []:
        links = [set(link) for link in signature.get("chain_links") or [] if link]
        bad = any(link - TIME_FLAGS for link in links)
        chain_ok |= bool(links) and not bad
        chain_broken |= bad
    table = lief.get("certificate_table")
    trailing = (table or {}).get("trailing")
    zeroed = trailing is None or bool(trailing.get("all_zero"))
    clean = table is not None and "malformed" not in table and zeroed
    skip = extra.get("verification_skip_cert_time")
    has_imports = "imported_functions" in lief
    names = "\n".join(lief.get("imported_functions") or [])
    libraries = [str(name).lower() for name in lief.get("libraries") or []]
    return (
        record["sha256"], record.get("size"), "signature_tags" in lief, len(signatures),
        "|".join(skip) if skip else None, "counter-signed" in tags, "self-signed" in tags,
        "multiple-signatures" in tags, "nested-signature" in tags, "weak-digest-sha1" in tags,
        "weak-digest-md5" in tags, chain_ok, chain_broken, table is not None, clean,
        (trailing or {}).get("size", 0) if table is not None else None, leaf.get("valid_from"),
        leaf.get("valid_to"), len(first.get("certificates") or []),
        (lief.get("signer") or {}).get("organization"),
        has_imports, len(libraries) if has_imports else None,
        len(lief.get("imported_functions") or []) if has_imports else None,
        len(lief.get("exported_functions") or []) if has_imports else None,
        *((len(set(rx.findall(names))) if has_imports else None) for rx in _CAPABILITY.values()),
        "|".join(libraries[:60]) if has_imports else None)


def metadata_facts(row: dict) -> tuple:
    """One pool row as a row of METADATA_FIELDS: header, section, version-info and debug facts."""
    metadata = row.get("metadata") or {}
    exif, pe, lief = metadata.get("exiftool") or {}, metadata.get("pefile") or {}, metadata.get("lief") or {}
    entropies, raws, odd, empty, rsrc = [], [], 0, 0, False
    for section in pe.get("sections") or []:
        raw = _number(section.get("raw_size"))
        name = str(section.get("name") or "").strip("\x00 ").lower()
        if isinstance(section.get("entropy"), (int, float)):
            entropies.append(float(section["entropy"]))
            raws.append(raw)
        odd += name not in STANDARD_SECTIONS
        rsrc |= name == ".rsrc"
        empty += raw == 0 and _number(section.get("virtual_size")) > 0
    total = sum(raws)
    weighted = sum(e * w for e, w in zip(entropies, raws, strict=True))
    high = sum(w for e, w in zip(entropies, raws, strict=True) if e > HIGH_ENTROPY)
    mean = weighted / total if total else (sum(entropies) / len(entropies) if entropies else None)
    pdb = pe.get("pdb") or []
    magic = str(((metadata.get("scan") or {}).get("mimetype") or {}).get("extended") or "")[:200]
    return (
        row["sha256"], exif.get("codesize"), exif.get("initializeddatasize"),
        exif.get("uninitializeddatasize"),
        exif.get("petype"), exif.get("subsystem"), exif.get("languagecode"), bool(exif.get("companyname")),
        bool(exif.get("productname")), bool(exif.get("filedescription")), bool(exif.get("originalfilename")),
        bool(exif.get("internalname")), bool(exif.get("comments")), bool(exif.get("fileversionnumber")),
        bool(exif.get("assemblyversion")), str(exif.get("companyname") or "")[:60].lower() or None,
        pe.get("compile_date"), pe.get("has_debug_info"), pe.get("has_export_table"),
        pe.get("has_import_table"),
        pe.get("is_dll"), pe.get("is_driver"), pe.get("is_exe"), len(pdb),
        any("\\users\\" in str(path).lower() for path in pdb), pe.get("rich_header_hash_sha256"),
        len(pe.get("sections") or []) if "sections" in pe else None,
        max(entropies) if entropies else None, mean,
        min(entropies) if entropies else None, entropies[raws.index(max(raws))] if entropies else None,
        high / total if total else None, sum(e > HIGH_ENTROPY for e in entropies) if entropies else None,
        empty, odd, total, pe.get("verify_checksum"), len(pe.get("warnings") or []), magic or None,
        lief.get("has_nx"), lief.get("is_pie"), lief.get("virtual_size"),
        rsrc if "sections" in pe else None)


def _real(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def resource_facts(row: dict) -> tuple:
    """One pulled row as a row of RESOURCE_FIELDS: what the pefile analyzer's resource table holds.

    The index keeps no empty table, so a row without one is a file with no resource data: its
    counts are zero and its entropies and language are null.
    """
    pe = (row.get("metadata") or {}).get("pefile") or {}
    entries = [entry for entry in pe.get("resources") or [] if isinstance(entry, dict)]
    total = biggest = high_bytes = exec_bytes = rcdata_bytes = weight = weighted = 0.0
    n_high = n_exec = n_archive = 0
    ent_max = None
    types, languages = Counter(), Counter()
    for entry in entries:
        size = float(max(_number(entry.get("size")), 0))
        entropy = _real(entry.get("entropy"))
        kind = str(entry.get("type"))
        mime, described = str(entry.get("mimetype") or ""), str(entry.get("extended_mimetype") or "")
        total += size
        biggest = max(biggest, size)
        if entropy is not None:
            weighted += entropy * size
            weight += size
            if size >= MEASURED_RESOURCE and (ent_max is None or entropy > ent_max):
                ent_max = entropy
            if entropy > HIGH_ENTROPY and size >= BIG_RESOURCE:
                n_high += 1
                high_bytes += size
        if mime in EXECUTABLE_TYPES or described.startswith("PE32") or "MS-DOS executable" in described:
            n_exec += 1
            exec_bytes += size
        n_archive += any(word in mime for word in ARCHIVE_WORDS)
        rcdata_bytes += size * (kind == "RT_RCDATA")
        types[kind] += 1
        languages[str(entry.get("language") or "")] += 1
    named = [(n, name) for name, n in languages.items() if name and name != "LANG_NEUTRAL"]
    language = (max(named)[1] if named else "LANG_NEUTRAL") if entries else None
    return (
        row["sha256"], len(entries), total, biggest, ent_max, weighted / weight if weight else None,
        n_high, high_bytes, n_exec, exec_bytes, len(types), sum(not t.startswith("RT_") for t in types),
        types["RT_ICON"], int("RT_VERSION" in types), int("RT_MANIFEST" in types), types["RT_RCDATA"],
        rcdata_bytes, len(languages), language, int(bool(entries) and not named), n_archive)


def facts_frame(records: Iterable[tuple], metadata: Iterable[tuple],
                resources: Iterable[tuple] | None = None) -> pd.DataFrame:
    """One row per file from the fact streams; a file missing from one keeps nulls there."""
    a = pd.DataFrame(list(records), columns=list(RECORD_FIELDS)).drop_duplicates("sha256", keep="last")
    b = pd.DataFrame(list(metadata), columns=list(METADATA_FIELDS)).drop_duplicates("sha256", keep="last")
    facts = a.merge(b, on="sha256", how="outer")
    if resources is None:
        return facts
    c = pd.DataFrame(list(resources), columns=list(RESOURCE_FIELDS)).drop_duplicates("sha256", keep="last")
    return facts.merge(c, on="sha256", how="outer")


def _f32(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").astype("float32")


def _flag(series: pd.Series) -> pd.Series:
    return series.map(lambda v: np.nan if v is None or v != v else float(bool(v))).astype("float32")


def _yes(series: pd.Series) -> pd.Series:
    return series.fillna(False).astype(bool)


def signature_columns(facts: pd.DataFrame, moment: pd.Series) -> pd.DataFrame:
    """The `sg_` columns as of `moment`, each row's scoring moment; null where no read exists.

    A signature is valid at the moment the way Windows reads it: it matches the file, and
    either it is timestamped or its certificate is inside its validity window.
    """
    moment = pd.to_datetime(moment, utc=True)
    stamp = moment.dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    block = _yes(facts["has_block"])
    signed = block & (facts["n_sig"].fillna(0) > 0)
    skip = facts["skip_flags"].fillna("")
    matches = signed & (skip == "OK")
    counter = _yes(facts["counter_signed"])
    in_window = (facts["leaf_from"].fillna("9") <= stamp) & (stamp <= facts["leaf_to"].fillna("0"))
    measured = _yes(facts["table_measured"])
    clean = _yes(facts["table_clean"])
    out = pd.DataFrame(index=facts.index)
    out["sg_unsigned"] = block & ~signed
    out["sg_mismatch"] = signed & skip.str.contains("BAD_DIGEST|BAD_SIGNATURE")
    out["sg_verified"] = matches & (counter | in_window)
    out["sg_verified_lapsed"] = matches & ~(counter | in_window)
    for name, column in (("sg_counter_signed", "counter_signed"), ("sg_self_signed", "self_signed"),
                         ("sg_multiple", "multiple"), ("sg_nested", "nested"), ("sg_weak_sha1", "weak_sha1"),
                         ("sg_weak_md5", "weak_md5"), ("sg_chain_ok", "chain_ok"),
                         ("sg_chain_broken", "chain_broken")):
        out[name] = _yes(facts[column])
    out["sg_robustly_verified"] = matches & measured & clean
    out["sg_failed_robust_verification"] = matches & measured & ~clean
    out["sg_leaf_expired"] = signed & (facts["leaf_to"].fillna("9") < stamp)
    out = out.astype("float32")
    out["sg_trailing_log"] = np.log1p(_f32(facts["trailing_size"])).where(signed)
    leaf_from = pd.to_datetime(facts["leaf_from"], utc=True, errors="coerce")
    leaf_to = pd.to_datetime(facts["leaf_to"], utc=True, errors="coerce")
    out["sg_leaf_age_days"] = ((moment - leaf_from).dt.total_seconds() / 86400).where(signed)
    out["sg_leaf_left_days"] = ((leaf_to - moment).dt.total_seconds() / 86400).where(signed)
    out["sg_n_sig"] = _f32(facts["n_sig"]).where(signed)
    out["sg_n_certs"] = _f32(facts["n_certs"]).where(signed)
    out.loc[~block, :] = np.nan
    return out.astype("float32")


def _items(series: pd.Series, separator: str, clean: Callable[[str], str]) -> pd.Series:
    return series.fillna("").astype(str).map(lambda v: {clean(t) for t in v.split(separator) if clean(t)})


def _cleaner(prefix: str) -> Callable[[str], str]:
    if prefix == "st_magic_":
        # digits fold to '#', so one token covers every bit width; a section count is not a file type
        return lambda t: "" if "section" in t else re.sub(r"\d+", "#", t.strip().lower())
    return lambda t: t.strip().lower()


def _commonest(series: pd.Series) -> str:
    values = series.fillna("")
    return str(values.value_counts().index[0]) if len(values) else ""


def fit_vocabulary(facts: pd.DataFrame) -> dict[str, list[str]]:
    """What the columns take from the rows they are fitted on: the items that get a column in
    each one-column-per-item group, most common first, and under RICH_ABSENT the one value
    that stands for no rich header. see specs/04-pipeline.md § Stage contracts"""
    vocabulary = {}
    for prefix, column, separator, top, floor in VOCABULARIES + RESOURCE_VOCABULARIES:
        if column not in facts.columns:
            continue
        counts = Counter(t for items in _items(facts[column], separator, _cleaner(prefix)) for t in items)
        vocabulary[prefix] = [t for t, n in counts.most_common(top) if n >= floor * len(facts)]
    if "rich" in facts.columns:
        # the commonest value is the analyzer's answer for a file with no rich header
        vocabulary[RICH_ABSENT] = [_commonest(facts["rich"])]
    return vocabulary


def _one_hot(facts: pd.DataFrame, groups: tuple, vocabulary: dict[str, list[str]]) -> list[pd.DataFrame]:
    """One column per vocabulary item of each group, null where the group's fact is."""
    parts = []
    for prefix, column, separator, _top, _floor in groups:
        items = _items(facts[column], separator, _cleaner(prefix))
        hot = pd.DataFrame({f"{prefix}{i:02d}": items.map(lambda s, t=t: t in s).astype("float32")
                            for i, t in enumerate(vocabulary.get(prefix, []))}, index=facts.index)
        hot.loc[facts[column].isna().to_numpy(), :] = np.nan
        parts.append(hot)
    return parts


def static_columns(facts: pd.DataFrame, moment: pd.Series, verified: pd.Series,
                   vocabulary: dict[str, list[str]]) -> pd.DataFrame:
    """The `st_` columns: size and layout, sections, header, imports, version info, debug traces.

    `verified` is `sg_verified` of the same rows, for the column that crosses a vendor claim
    with the signature. `vocabulary` fixes the one-column-per-item groups and the value that
    stands for no rich header (`fit_vocabulary`).
    """
    moment = pd.to_datetime(moment, utc=True)
    size = _f32(facts["size"])
    has_sections = facts["n_sections"].notna()
    described = has_sections | facts["petype"].notna()
    tail = (size - _f32(facts["sum_raw"])).clip(lower=0)
    compiled = pd.to_datetime(facts["compile"], utc=True, errors="coerce")
    age = (moment - compiled).dt.total_seconds() / 86400
    out = pd.DataFrame(index=facts.index)
    out["st_size_log"] = np.log10(size.clip(lower=1))
    for name, column in (("st_size_code_log", "codesize"), ("st_size_idata_log", "idata"),
                         ("st_size_udata_log", "udata"), ("st_size_virtual_log", "vsize")):
        out[name] = np.log10(_f32(facts[column]).clip(lower=0) + 1)
    out["st_size_virtual_ratio"] = _f32(facts["vsize"]) / size.clip(lower=1)
    out["st_size_tail_share"] = (tail / size.clip(lower=1)).where(has_sections)
    out["st_size_tail_log"] = np.log10(tail + 1).where(has_sections)
    for name, column in (("st_sec_count", "n_sections"), ("st_sec_ent_max", "ent_max"),
                         ("st_sec_ent_mean", "ent_mean"), ("st_sec_ent_min", "ent_min"),
                         ("st_sec_ent_biggest", "ent_big"), ("st_sec_share_high", "share_high"),
                         ("st_sec_n_high", "n_high"), ("st_sec_n_empty_on_disk", "n_empty_raw"),
                         ("st_sec_n_odd_names", "n_odd"), ("st_hdr_n_warnings", "n_warnings"),
                         ("st_imp_n_libraries", "n_libs"), ("st_imp_n_functions", "n_imports"),
                         ("st_imp_n_exports", "n_exports")):
        out[name] = _f32(facts[column])
    for name, column in (("st_hdr_dll", "is_dll"), ("st_hdr_exe", "is_exe"), ("st_hdr_driver", "is_driver"),
                         ("st_hdr_nx", "has_nx"), ("st_hdr_aslr", "is_pie"),
                         ("st_hdr_checksum_ok", "checksum_ok"),
                         ("st_hdr_has_imports", "has_import"), ("st_hdr_has_exports", "has_export"),
                         ("st_dbg_has_debug_info", "has_debug"), ("st_ver_has_number", "has_vernum"),
                         ("st_ver_has_company", "has_company"), ("st_ver_has_product", "has_product"),
                         ("st_ver_has_description", "has_desc"), ("st_ver_has_original_name", "has_orig"),
                         ("st_ver_has_internal_name", "has_internal"),
                         ("st_ver_has_comments", "has_comments"),
                         ("st_ver_dotnet_assembly", "has_assembly"),
                         ("st_dbg_pdb_in_user_folder", "pdb_user")):
        out[name] = _flag(facts[column])
    out["st_hdr_64bit"] = facts["petype"].map(
        lambda v: np.nan if v is None or v != v else float("+" in str(v)))
    out["st_hdr_compile_age_days"] = age
    out["st_hdr_compile_future"] = (age < -1).astype("float32").where(compiled.notna())
    out["st_hdr_compile_before_2000"] = (compiled.dt.year < 2000).astype("float32").where(compiled.notna())
    unreadable = compiled.isna() & facts["compile"].notna()
    out["st_hdr_compile_unreadable"] = unreadable.astype("float32").where(described)
    out["st_imp_tiny"] = (_f32(facts["n_imports"]) <= 5).astype("float32").where(facts["n_imports"].notna())
    for name in CAPABILITIES:
        out[f"st_imp_cap_{name}"] = _f32(facts[f"cap_{name}"])
    company = facts["company"].fillna("").astype(str)
    claim = company.map(lambda c: any(vendor in c for vendor in BIG_VENDORS))
    out["st_ver_claims_big_vendor"] = claim.astype("float32").where(described)
    out["st_ver_big_vendor_not_validly_signed"] = (claim & (verified != 1)).astype("float32").where(described)
    signer = facts["signer_org"].fillna("").astype(str).str.lower()
    word = company.str.extract(r"([a-z0-9]{4,})", expand=False).fillna("")
    match = pd.Series([bool(w) and w in s for w, s in zip(word, signer, strict=True)], index=facts.index)
    out["st_ver_company_matches_signer"] = match.astype("float32").where((company != "") & (signer != ""))
    out["st_dbg_has_pdb"] = (_f32(facts["n_pdb"]) > 0).astype("float32").where(facts["n_pdb"].notna())
    rich = facts["rich"].fillna("")
    # a vocabulary without the entry: these rows' own commonest value stands in
    absent = (vocabulary.get(RICH_ABSENT) or [_commonest(rich)])[0]
    has_rich = (rich != "") & (rich != absent)
    out["st_dbg_has_rich_header"] = has_rich.astype("float32").where(facts["rich"].notna())
    return pd.concat([out.astype("float32"), *_one_hot(facts, VOCABULARIES, vocabulary)], axis=1)


def resource_columns(facts: pd.DataFrame, vocabulary: dict[str, list[str]]) -> pd.DataFrame:
    """The `rs_` columns: how much the resource table holds and what kind of content.

    A file the pull has with no table has no resources and reads zero, as long as its section
    list shows the analyzer parsed it. Every other row without a table is null.
    """
    count = _f32(facts["res_n"])
    table = count.fillna(0) > 0
    known = (count.notna() & (table | facts["n_sections"].notna())).to_numpy()
    size = pd.to_numeric(facts["size"], errors="coerce").astype("float64").clip(lower=1)

    def amount(column: str) -> pd.Series:
        return pd.to_numeric(facts[column], errors="coerce").astype("float64").fillna(0)

    out = pd.DataFrame(index=facts.index)
    out["rs_has"] = table
    out["rs_empty_section"] = ~table & _yes(facts["has_rsrc"])
    out["rs_n_log"] = np.log1p(amount("res_n"))
    out["rs_total_log"] = np.log10(amount("res_total") + 1)
    for name, column in (("rs_share", "res_total"), ("rs_biggest_share", "res_biggest"),
                         ("rs_high_share", "res_high_bytes"), ("rs_exec_share", "res_exec_bytes"),
                         ("rs_rcdata_share", "res_rcdata_bytes")):
        out[name] = (amount(column) / size).clip(upper=1.5)
    for name in ("n_high", "n_exec", "n_types", "n_custom", "n_icon", "has_version", "has_manifest",
                 "n_rcdata", "n_langs", "neutral_only", "n_archive"):
        out[f"rs_{name}"] = amount(f"res_{name}")
    out = out.astype("float32")
    out["rs_ent_max"] = _f32(facts["res_ent_max"])
    out["rs_ent_mean"] = _f32(facts["res_ent_mean"])
    languages = _one_hot(facts, RESOURCE_VOCABULARIES, vocabulary)[0].fillna(0)
    out = pd.concat([out, languages], axis=1)
    out.loc[~known, :] = np.nan
    return out.astype("float32")


def build(cohort: pd.DataFrame, facts: pd.DataFrame,
          vocabulary: dict[str, list[str]] | None = None) -> tuple[pd.DataFrame, dict[str, list[str]]]:
    """The static block for `cohort` (sha256, scoring_moment), in the cohort's row order.

    `pe_as_of` is each row's scoring moment: the facts are fixed by the bytes, and every
    date-dependent column is computed against that moment. The `rs_` columns are added when
    the facts carry the resource stream. Returns the block and the vocabulary used, which a
    later run passes back to get the same columns.
    """
    rows = cohort[["sha256", "scoring_moment"]].merge(facts, on="sha256", how="left")
    if vocabulary is None:
        vocabulary = fit_vocabulary(rows)
    signature = signature_columns(rows, rows["scoring_moment"])
    static = static_columns(rows, rows["scoring_moment"], signature["sg_verified"], vocabulary)
    as_of = pd.DataFrame({"pe_as_of": rows["scoring_moment"].to_numpy()}, index=rows.index)
    parts = [rows[["sha256"]], as_of, signature, static]
    if "res_n" in rows.columns:
        parts.append(resource_columns(rows, vocabulary))
    return pd.concat(parts, axis=1), vocabulary
