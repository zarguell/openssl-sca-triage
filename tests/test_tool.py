#!/usr/bin/env python3
"""Tests for openssl-sca-triage.

Synthetic unit tests build tiny PE files and always run. Integration tests use
real psqlODBC / PostgreSQL Windows binaries when available; point the env vars
OPENSSL_SCA_PSQLODBC_X64, OPENSSL_SCA_PSQLODBC_X86 and OPENSSL_SCA_PG18 at the
extracted `bin` directories, or extract the artifacts next to this repo under
`../psqlodbc-openssl-audit/` (see fixtures/README.md).

Run with pytest:
    python3 -m pytest -q

Run directly (same tests without pytest):
    python3 tests/test_tool.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
TOOL = REPO / "openssl_sca_triage.py"
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))

from synthetic_pe import build_pe  # noqa: E402

import openssl_sca_triage as tool  # noqa: E402

try:
    import pytest
except ImportError:  # direct-script mode
    pytest = None


def _fixture_dir(env_name: str, relative: str) -> Path:
    override = os.environ.get(env_name)
    if override:
        return Path(override)
    return REPO.parent / "psqlodbc-openssl-audit" / relative


PSQLODBC_X64 = _fixture_dir("OPENSSL_SCA_PSQLODBC_X64", "extracted/x64_msi/PFiles64/psqlODBC/1800/bin")
PSQLODBC_X86 = _fixture_dir("OPENSSL_SCA_PSQLODBC_X86", "extracted/x86_msi/Program Files/psqlODBC/1800/bin")
PG18 = _fixture_dir("OPENSSL_SCA_PG18", "pg_dl/x/pgsql/bin")


def _skip(reason: str) -> None:
    if pytest is not None:
        pytest.skip(reason)
    print(f"SKIP {reason}")


def run_tool(target: Path, extra: list[str] | None = None) -> dict:
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "out.json"
        md = Path(td) / "out.md"
        cmd = [sys.executable, str(TOOL), str(target), "--json", str(out), "--out", str(md)]
        if extra:
            cmd.extend(extra)
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        return json.loads(out.read_text())


def by_cve(result: dict) -> dict[str, dict]:
    return {f["cve"]: f for f in result["findings"]}


# --------------------------------------------------------------------------- unit tests


def test_version_tuple_parses_and_compares():
    assert tool.version_tuple("3.5.10 1 Dec 2026") == (3, 5, 10)
    assert tool.version_tuple("3.5.10") > tool.version_tuple("3.5.8")
    assert tool.version_tuple("3.5.3") < tool.version_tuple("3.5.4")
    assert tool.version_tuple("not-a-version") == (0,)


def test_branch_fixed_version_resolution():
    profile = json.loads((REPO / "profiles" / "CVE-2025-15467.json").read_text())
    assert profile["fixed_version"] == "3.3.6"  # profile-level default, not 3.5's fix
    fixed, branch, tracked = tool.resolve_fixed_version(profile, "3.5.10 1 Dec 2026")
    assert (fixed, branch, tracked) == ("3.5.5", "3.5", True)
    fixed, branch, tracked = tool.resolve_fixed_version(profile, "3.3.5 30 Sep 2025")
    assert (fixed, branch, tracked) == ("3.3.6", "3.3", True)
    # A 3.1 build is not listed in the advisory's fixed branches: no guessed version.
    fixed, branch, tracked = tool.resolve_fixed_version(profile, "3.1.0")
    assert fixed is None
    assert branch == "3.1"
    assert tracked is False


def test_synthetic_exact_symbol_matching(tmp_path: Path):
    """libpq imports SSL_free and not SSL_free_buffers: no conflation."""
    build_pe(
        tmp_path / "libssl-3-x64.dll",
        arch="x64",
        exports=["SSL_free_buffers", "SSL_free", "OpenSSL_version"],
        strings=["OpenSSL 3.5.10 1 Dec 2026"],
    )
    build_pe(
        tmp_path / "libpq.dll",
        arch="x64",
        imports={"libssl-3-x64.dll": ["SSL_free", "SSL_new"]},
        exports=["PQconnectdb"],
        strings=["GetProcAddress"],
    )
    result = run_tool(tmp_path)
    f = by_cve(result)
    cve = f["CVE-2024-4741"]
    assert cve["verdict"] == "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
    assert cve["exported"] == ["libssl-3-x64.dll!SSL_free_buffers"]
    assert cve["imported_by_consumer"] == []
    # Branch-specific fix for 3.5 is 3.5.0, not the profile default 3.3.1.
    assert cve["fixed_version"] == "3.5.0"
    assert cve["fixed_version_branch"] == "3.5"
    assert cve["library_fixed"] is True

    # Now make a consumer actually import SSL_free_buffers.
    build_pe(
        tmp_path / "consumer.exe",
        arch="x64",
        imports={"libssl-3-x64.dll": ["SSL_free_buffers"]},
    )
    result = run_tool(tmp_path)
    cve = by_cve(result)["CVE-2024-4741"]
    assert cve["verdict"] == "TRIGGER_API_IMPORTED_BY_CONSUMER"
    assert cve["imported_by_consumer"] == [["consumer.exe", "libssl-3-x64.dll!SSL_free_buffers"]]


def test_fixed_version_is_rendered_from_report(tmp_path: Path):
    build_pe(
        tmp_path / "libcrypto-3-x64.dll",
        arch="x64",
        exports=["CMS_decrypt", "CMS_ContentInfo_new"],
        strings=["OpenSSL 3.5.3 16 Sep 2025"],
    )
    build_pe(
        tmp_path / "libpq.dll",
        arch="x64",
        imports={"libcrypto-3-x64.dll": ["EVP_sha256"]},
    )
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "r.md"
        subprocess.run(
            [
                sys.executable,
                str(TOOL),
                str(tmp_path),
                "--out",
                str(out),
                "--label",
                "synthetic target",
                "--no-callsites",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        md = out.read_text()
    assert "Scan target: `synthetic target`" in md
    assert str(tmp_path) not in md
    # CVE-2025-15467 3.5 branch fix is 3.5.5; the profile default 3.3.6 must not appear.
    assert "Fixed in OpenSSL: 3.3.6" not in md
    section = md.split("## CVE-2025-15467", 1)[1].split("## CVE-2025-9230", 1)[0]
    assert "Fixed in OpenSSL: 3.5.5 (3.5 branch)" in section
    assert "predates upstream fix" in section
    assert "Bundled OpenSSL 3.5.3 16 Sep 2025 vs fixed version for branch 3.5 (3.5.5)" in section


def test_untracked_branch_renders_explicit_label(tmp_path: Path):
    build_pe(
        tmp_path / "libcrypto-3-x64.dll",
        arch="x64",
        exports=["CMS_decrypt"],
        strings=["OpenSSL 3.1.0"],
    )
    result = run_tool(tmp_path, ["--no-callsites"])
    cve = by_cve(result)["CVE-2025-9230"]
    assert cve["fixed_version"] is None
    assert cve["fixed_version_branch"] == "3.1"
    assert cve["fixed_version_tracked"] is False
    assert cve["library_fixed"] is None
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "r.md"
        subprocess.run(
            [sys.executable, str(TOOL), str(tmp_path), "--out", str(out), "--no-callsites"],
            check=True,
            capture_output=True,
            text=True,
        )
        md = out.read_text()
    section = md.split("## CVE-2025-9230", 1)[1].split("## CVE-2026-75803", 1)[0]
    assert "Fixed in OpenSSL: not tracked for branch 3.1 (out of scope)" in section
    assert "branch 3.1 is not tracked by this advisory profile" in section
    assert "not tracked (3.1)" in md


def test_cms_consumer_import_is_reported(tmp_path: Path):
    build_pe(
        tmp_path / "libcrypto-3-x64.dll",
        arch="x64",
        exports=["CMS_decrypt", "CMS_EncryptedData_decrypt"],
        strings=["OpenSSL 3.5.10 1 Dec 2026"],
    )
    build_pe(tmp_path / "tool.exe", arch="x64", imports={"libcrypto-3-x64.dll": ["CMS_decrypt"]})
    result = run_tool(tmp_path, ["--no-callsites"])
    cve = by_cve(result)["CVE-2025-9230"]
    assert cve["verdict"] == "TRIGGER_API_IMPORTED_BY_CONSUMER"
    assert cve["imported_by_consumer"] == [["tool.exe", "libcrypto-3-x64.dll!CMS_decrypt"]]


def test_internal_callsite_without_objdump_data(tmp_path: Path):
    build_pe(
        tmp_path / "libcrypto-3-x64.dll",
        arch="x64",
        exports=["EVP_Cipher"],
        strings=["OpenSSL 3.5.10 1 Dec 2026"],
    )
    build_pe(
        tmp_path / "libssl-3-x64.dll",
        arch="x64",
        imports={"libcrypto-3-x64.dll": ["EVP_Cipher"]},
        exports=["SSL_new"],
    )
    result = run_tool(tmp_path, ["--no-callsites"])
    cve = by_cve(result)["CVE-2026-75803"]
    assert cve["verdict"] == "LIBSSL_IMPORTS_API_NO_CALLSITE_DATA"
    assert cve["internal_imports"] == [["libssl-3-x64.dll", "libcrypto-3-x64.dll!EVP_Cipher"]]
    result = run_tool(tmp_path)
    cve = by_cve(result)["CVE-2026-75803"]
    # No call instruction in the synthetic file, and objdump may be absent: never claim sites.
    assert cve["verdict"] in {
        "LIBSSL_IMPORTS_API_BUT_NO_DIRECT_CALL_XREFS",
        "LIBSSL_IMPORTS_API_NO_CALLSITE_DATA",
    }


def test_pe_parser_reads_imports_exports_and_version(tmp_path: Path):
    build_pe(
        tmp_path / "libssl-3.dll",
        arch="x86",
        exports=["SSL_free_buffers"],
        imports={"libcrypto-3.dll": ["EVP_Cipher"]},
        strings=["OpenSSL 3.3.5 30 Sep 2025"],
    )
    b = tool.load_binary(tmp_path / "libssl-3.dll")
    assert b.kind == "pe"
    assert b.arch == "x86"
    assert b.openssl_version == "3.3.5 30 Sep 2025"
    assert "SSL_free_buffers" in b.exported_symbols()
    assert b.imported_symbols("libcrypto-3.dll") == ["EVP_Cipher"]
    assert b.has_getprocaddress is False


def test_meta_has_no_local_paths(tmp_path: Path):
    target = tmp_path / "nested" / "bin"
    target.mkdir(parents=True)
    build_pe(target / "libssl-3-x64.dll", exports=["SSL_free_buffers"], strings=["OpenSSL 3.5.10 1 Dec 2026"])
    result = run_tool(target)
    assert "path" not in result["meta"]["binaries"][0]
    assert str(tmp_path) not in json.dumps(result)


def test_dynamic_lookup_literal_flagged(tmp_path: Path):
    build_pe(tmp_path / "libssl-3-x64.dll", exports=["SSL_free_buffers"], strings=["OpenSSL 3.5.10 1 Dec 2026"])
    build_pe(tmp_path / "loader.exe", imports={"KERNEL32.dll": ["GetProcAddress"]}, strings=["SSL_free_buffers"])
    result = run_tool(tmp_path, ["--no-callsites"])
    cve = by_cve(result)["CVE-2024-4741"]
    assert any("loader.exe" in e and "SSL_free_buffers" in e for e in cve["dynamic_lookup"])
    assert any("GetProcAddress is imported by" in e and "loader.exe" in e for e in cve["dynamic_lookup"])


# --------------------------------------------------------------------------- integration tests


def test_psqlodbc_18_00_0009_x64():
    if not PSQLODBC_X64.exists():
        _skip("psqlODBC x64 fixtures missing")
        return
    res = run_tool(PSQLODBC_X64)
    f = by_cve(res)
    for cve in ("CVE-2024-4741", "CVE-2025-9230", "CVE-2025-15467"):
        assert f[cve]["verdict"] == "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
        assert f[cve]["imported_by_consumer"] == []
    assert f["CVE-2024-4741"]["fixed_version"] == "3.5.0"
    assert f["CVE-2025-9230"]["fixed_version"] == "3.5.4"
    assert f["CVE-2025-15467"]["fixed_version"] == "3.5.5"
    assert f["CVE-2025-9230"]["library_fixed"] is True
    assert f["CVE-2025-15467"]["library_fixed"] is True
    assert f["CVE-2026-75803"]["fixed_version"] == "3.5.8"
    assert f["CVE-2026-75803"]["library_fixed"] is True
    assert f["CVE-2026-75803"]["verdict"] == "LIBSSL_INTERNAL_CALLSITES=2"
    sites = f["CVE-2026-75803"]["call_sites"][0]["call_sites"]
    assert sites == ["0x1800a80f0", "0x1800aa8d0"], sites
    print("PASS psqlODBC 18.00.0009 x64")


def test_psqlodbc_18_00_0009_x86():
    if not PSQLODBC_X86.exists():
        _skip("psqlODBC x86 fixtures missing")
        return
    res = run_tool(PSQLODBC_X86)
    f = by_cve(res)
    assert f["CVE-2024-4741"]["verdict"] == "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
    assert f["CVE-2025-15467"]["fixed_version"] == "3.5.5"
    assert f["CVE-2026-75803"]["fixed_version"] == "3.5.8"
    assert f["CVE-2026-75803"]["verdict"] == "LIBSSL_INTERNAL_CALLSITES=2"
    assert f["CVE-2026-75803"]["call_sites"][0]["call_sites"] == ["0x1009850a", "0x1009a79d"]
    print("PASS psqlODBC 18.00.0009 x86")


def test_postgresql_18_0_windows_x64():
    if not PG18.exists():
        _skip("PostgreSQL 18 fixtures missing")
        return
    res = run_tool(PG18)
    f = by_cve(res)
    assert f["CVE-2024-4741"]["library_fixed"] is True
    assert f["CVE-2025-9230"]["library_fixed"] is False
    assert f["CVE-2025-15467"]["library_fixed"] is False
    assert f["CVE-2026-75803"]["library_fixed"] is False
    assert f["CVE-2025-15467"]["fixed_version"] == "3.5.5"
    assert f["CVE-2026-75803"]["fixed_version"] == "3.5.8"
    assert f["CVE-2025-9230"]["verdict"] == "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
    assert f["CVE-2025-15467"]["verdict"] == "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
    assert f["CVE-2026-75803"]["verdict"] == "LIBSSL_INTERNAL_CALLSITES=2"
    sites = f["CVE-2026-75803"]["call_sites"][0]["call_sites"]
    assert sites == ["0x1800aa436", "0x1800acc70"], sites
    print("PASS PostgreSQL 18.0 Windows x64")


def test_real_libpq_imports_ssl_free_not_ssl_free_buffers():
    """Real-binary check: libpq imports SSL_free, never SSL_free_buffers."""
    if not PSQLODBC_X64.exists():
        _skip("psqlODBC x64 fixtures missing")
        return
    libpq = tool.load_binary(PSQLODBC_X64 / "libpq.dll")
    libssl_name = next(d for d in libpq.dependencies() if d.lower().startswith("libssl"))
    syms = libpq.imported_symbols(libssl_name)
    assert "SSL_free" in syms
    assert "SSL_free_buffers" not in syms
    res = run_tool(PSQLODBC_X64)
    f = by_cve(res)["CVE-2024-4741"]
    assert f["imported_by_consumer"] == []
    assert f["verdict"] == "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
    print("PASS real libpq exact symbol matching")


if __name__ == "__main__":
    tests = [
        test_version_tuple_parses_and_compares,
        test_branch_fixed_version_resolution,
        test_synthetic_exact_symbol_matching,
        test_fixed_version_is_rendered_from_report,
        test_untracked_branch_renders_explicit_label,
        test_cms_consumer_import_is_reported,
        test_internal_callsite_without_objdump_data,
        test_pe_parser_reads_imports_exports_and_version,
        test_meta_has_no_local_paths,
        test_dynamic_lookup_literal_flagged,
    ]
    integration = [
        test_psqlodbc_18_00_0009_x64,
        test_psqlodbc_18_00_0009_x86,
        test_postgresql_18_0_windows_x64,
        test_real_libpq_imports_ssl_free_not_ssl_free_buffers,
    ]
    for fn in tests:
        with tempfile.TemporaryDirectory() as td:
            if "tmp_path" in fn.__code__.co_varnames[: fn.__code__.co_argcount]:
                fn(Path(td))
            else:
                fn()
        print(f"PASS {fn.__name__}")
    skipped = 0
    for fn in integration:
        missing = not PSQLODBC_X64.exists()
        if fn is test_psqlodbc_18_00_0009_x86 and not PSQLODBC_X86.exists():
            missing = True
        if fn is test_postgresql_18_0_windows_x64 and not PG18.exists():
            missing = True
        if missing:
            print(f"SKIP {fn.__name__} (fixtures missing)")
            skipped += 1
            continue
        fn()
    print(f"{len(tests) + len(integration) - skipped} passed, {skipped} skipped")
