# openssl-sca-triage

Evidence-based triage for OpenSSL SCA findings. Answer a narrower question than a file scanner does: is the flagged code actually reachable from the binaries in front of you?

`openssl-sca-triage` is a zero-dependency Python 3 tool. Point it at a directory of compiled binaries (Windows PE is the primary path; ELF/Mach-O symbol checks are best effort) and a set of OpenSSL CVE profiles. For each profile it reports the bundled OpenSSL version and whether it predates the branch-specific fix, which library exports the trigger API, which consumers import it, and - for bugs inside a library primitive - how many direct call sites exist in the compiled library.

## Why this exists

Vulnerability scanners are good at matching files, versions, and export tables. That is not the same as reachability. When a scanner flags `libcrypto-3-x64.dll` because `CMS_*` symbols are present, it has shown that the API exists, not that any application calls it. A patched build can still be flagged by version matching alone, and an unpatched build can be flagged on code paths no consumer ever enters. That gap is CVE fatigue: a long list of findings where the priority signal is buried under file-presence noise.

The question that turns scanner output into a decision is narrower:

1. Is the vulnerable API exported by the bundled library?
2. Does a non-OpenSSL binary import it?
3. If the bug lives in an internal libssl call path, where are the call sites in the compiled DLL?
4. Does the bundled version predate the fix for that release branch?

This tool answers those questions from headers, import tables, exports, version strings, and (for PE) disassembly. It is evidence for a human decision, not a proof of universal non-exploitability.

The four profiles came from auditing psqlODBC's bundled OpenSSL and then running the same check against PostgreSQL 18 for Windows as an acceptance gate. All four CVEs have impactful CISA Vulnrichment SSVC signals even where the OpenSSL CNA rated them Low or Moderate. See the audit for the full writeup: [docs/psqlodbc-openssl-audit.md](docs/psqlodbc-openssl-audit.md).

## Quick start

Requires Python 3.10+. No third-party packages. `objdump` (GNU binutils or LLVM) is optional and used only for PE call-site cross-references.

```bash
git clone https://github.com/zarguell/openssl-sca-triage
cd openssl-sca-triage

python3 openssl_sca_triage.py assets \
  --out report.md --json report.json
```

`assets` is any directory or single binary containing `.dll`, `.exe`, `.so`, `.dylib`, `.pyd`, `.ocx`, or `.cgi` files. `.msi` and `.cab` containers are not unpacked; extract them first.

Options:

| Flag | Purpose |
|---|---|
| `--profiles DIR` | Directory of CVE profile JSON files (default: `profiles/`) |
| `--cve ID` | Run only the named profile; repeatable |
| `--out FILE` | Write the Markdown report |
| `--json FILE` | Write the JSON results |
| `--label TEXT` | Human-readable target label for the report (default: target basename) |
| `--no-callsites` | Skip objdump call-site xref analysis |
| `--version` | Print the tool version |

## Example reports

Generated from the psqlODBC and PostgreSQL artifacts listed in [fixtures/README.md](fixtures/README.md). Reports label the target and embed no local paths.

| Report | Findings |
|---|---|
| [reports/psqlodbc-18.00.0009-x64.md](reports/psqlodbc-18.00.0009-x64.md) | OpenSSL 3.5.10; all four CVEs fixed; three `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`; CVE-2026-75803 `LIBSSL_INTERNAL_CALLSITES=2` |
| [reports/psqlodbc-18.00.0009-x86.md](reports/psqlodbc-18.00.0009-x86.md) | Same verdicts for the 32-bit DLLs (call sites `0x1009850a`, `0x1009a79d`) |
| [reports/postgresql-18.0-windows-x64.md](reports/postgresql-18.0-windows-x64.md) | EDB PostgreSQL 18.0: OpenSSL 3.5.3; CVE-2025-9230, CVE-2025-15467, CVE-2026-75803 fixes missing; consumer import gates absent |

Each Markdown report has a `.json` twin.

## Verdicts

For `application_must_import` profiles:

| Verdict | Meaning |
|---|---|
| `NOT_PRESENT` | The trigger API is not exported by the scoped OpenSSL library in the scan set |
| `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` | The scoped library exports the API, and no non-OpenSSL binary imports it |
| `TRIGGER_API_IMPORTED_BY_CONSUMER` | At least one non-OpenSSL binary imports the API; inspect that path |
| `NO_SCOPED_OPENSSL_LIBRARY` | No `libssl`/`libcrypto` binary matching the profile's component was found (possibly static linking or an unsupported container) |

For `internal_callsite` profiles:

| Verdict | Meaning |
|---|---|
| `LIBSSL_DOES_NOT_IMPORT_API` | The scoped library does not import the internal primitive |
| `LIBSSL_IMPORTS_API_NO_CALLSITE_DATA` | It imports the primitive, but call-site analysis was disabled or unavailable |
| `LIBSSL_IMPORTS_API_BUT_NO_DIRECT_CALL_XREFS` | It imports the primitive, and no direct call xrefs were found |
| `LIBSSL_INTERNAL_CALLSITES=N` | It imports the primitive and makes N direct calls to the import thunk |

`LIBSSL_INTERNAL_CALLSITES=N` is an evidence label, not a vulnerability verdict. A call site existing in a DLL does not mean the path is reachable under default configuration. Read the profile notes and the audit context.

Each finding also reports `library_fixed` (`true`, `false`, or `null` when the branch is not tracked or the version is unknown) plus the effective branch fix version. A branch absent from `fixed_versions_by_branch` is rendered as `not tracked ... (out of scope)` rather than compared against another branch's version.

## How it works

1. **Binary discovery** walks the target for PE/ELF/Mach-O files by magic bytes and extension.
2. **PE parsing (stdlib only)** reads imports and exports directly from the PE headers. No `pefile`, `dumpbin`, or Visual Studio needed.
   - Exports are what the scoped OpenSSL library exposes, which is what file-based scanners often match.
   - Imports are what consumers actually link against.
3. **Bundled OpenSSL version** is read from the `OpenSSL x.y.z <date>` string inside the DLL.
4. **Consumer vs internal imports** classifies each trigger-API import. An OpenSSL library importing from another OpenSSL library is an `internal_import`; any other binary importing from `libssl`/`libcrypto` is a consumer. Matching is exact by symbol name, so `SSL_free` never matches `SSL_free_buffers`.
5. **Call-site xrefs (PE only, optional)** resolves the IAT slot VA from the import descriptor, finds the `jmp [rip+...]`/`jmp [imm32]` import thunk, and counts direct `call <thunk>` instructions in `objdump -d` output.
6. **Exported-API action** resolves the effective fixed version for the detected release branch. When the version is below that fix, `library_fixed` is `false`.
7. **Dynamic lookup check** looks for trigger-API names as string literals in non-OpenSSL binaries (OpenSSL DLLs are excluded because their export name tables always contain the names) and reports whether binaries import `GetProcAddress`.

Primary target is PE (x86/x64). ELF and Mach-O support covers dynamic symbol presence only, via `nm`; call-site analysis is PE-only.

## Profiles

Each profile is a JSON file in `profiles/`:

```json
{
  "id": "CVE-2024-4741",
  "title": "Use-after-free in SSL_free_buffers",
  "severity": "Low",
  "advisory": "https://openssl-library.org/news/secadv/20240528.txt",
  "component": "libssl",
  "mechanism": "application_must_import",
  "trigger_apis": ["SSL_free_buffers"],
  "fixed_version": "3.3.1",
  "fixed_versions_by_branch": {
    "3.5": "3.5.0",
    "3.4": "3.4.0",
    "3.3": "3.3.1",
    "3.2": "3.2.2",
    "3.1": "3.1.6",
    "3.0": "3.0.14",
    "1.1.1": "1.1.1y"
  },
  "notes": ["..."]
}
```

- `fixed_versions_by_branch` is authoritative. `fixed_version` is a fallback used only when a profile has no branch map.
- `mechanism` is `application_must_import` or `internal_callsite`.
- For `internal_callsite`, set `callsite_library` (e.g. `libssl`) and `callsite_symbol` (e.g. `EVP_Cipher`).
- `severity` is the OpenSSL CNA's qualitative severity from the advisory.

To add a CVE, copy a profile, update the advisory URL, trigger APIs, and branch fix versions.

## Tests

Synthetic unit tests need no binaries and run on a fresh clone:

```bash
python3 -m pytest -q
python3 tests/test_tool.py
```

Integration tests run the tool end-to-end against the real psqlODBC and PostgreSQL binaries when they are present. They read:

- `OPENSSL_SCA_PSQLODBC_X64` - extracted `bin` directory for psqlODBC 18.00.0009 x64
- `OPENSSL_SCA_PSQLODBC_X86` - extracted `bin` directory for psqlODBC 18.00.0009 x86
- `OPENSSL_SCA_PG18` - extracted `pgsql/bin` directory for PostgreSQL 18.0 Windows x64

If the env vars are unset, the tests look for `../psqlodbc-openssl-audit/` next to this repo. Missing fixtures skip the integration tests; the synthetic tests still run. See [fixtures/README.md](fixtures/README.md) for artifact URLs, hashes, extraction layout, and reproduction commands.

## Scope and limitations

Read these before using the output as a negative finding.

- **PE is the primary production path.** ELF and Mach-O handling is best effort and covers dynamic symbol import/export presence only. Call-site xrefs are PE-only and require a working `objdump`.
- **Direct calls only.** Call-site counts are direct PE `call <import-thunk>` xrefs from disassembly. They are not a full reachability proof: indirect calls, computed jumps, inlined code, or alternate import paths are not modeled.
- **Version strings and exports are not runtime behavior.** The tool reports what is in the scan set. It does not execute the binaries.
- **Negative conclusions are bounded by the scan set.** "No consumer imports the trigger API" means no non-OpenSSL binary in the scanned directory imports it in its static PE import table. It does not cover:
  - obfuscated or computed dynamic lookup (string slicing, decryption, hash-based resolution) beyond the literal-string check;
  - static linking of OpenSSL into a consumer, unless the consumer is itself parsed and exports/imports are visible;
  - custom OpenSSL providers or ENGINE modules loaded from outside the scan set;
  - vendor patches that backport or alter behavior while keeping the upstream version string;
  - binaries not included in the scanned directory.
- **Call-site counts are evidence, not verdicts.** `LIBSSL_INTERNAL_CALLSITES=N` says N direct calls exist; whether they are reachable depends on configuration and call chains documented per profile.
- **Dynamic lookup evidence is a heuristic.** `GetProcAddress` imported plus a literal API name is a signal to inspect; no literal name is not proof that name-based lookup cannot happen. Conversely, `GetProcAddress` presence alone proves nothing.
- **Profiles cover only the CVEs committed here.** Add profiles for other advisories. Version comparison assumes numeric `major.minor.patch` ordering and the branch map supplied by the profile.

## License

MIT. See [LICENSE](LICENSE).
