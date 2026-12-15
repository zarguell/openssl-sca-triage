# psqlODBC and OpenSSL CVE triage

**Deliverable.** Binary-level and source-level evidence for whether four OpenSSL CVEs are reachable through psqlODBC (via its bundled `libpq` and OpenSSL DLLs), plus the same check run against PostgreSQL 18.0 for Windows as an acceptance gate. The reusable tool and its reports live in this repository; the downloaded binaries and source trees are not committed.

## Artifacts

Repository files (published):

| Artifact | Location |
|---|---|
| Triage tool | [`openssl_sca_triage.py`](../openssl_sca_triage.py) |
| CVE profiles | [`profiles/`](../profiles/) |
| psqlODBC 18.00.0009 x64 report | [`reports/psqlodbc-18.00.0009-x64.md`](../reports/psqlodbc-18.00.0009-x64.md) ([JSON](../reports/psqlodbc-18.00.0009-x64.json)) |
| psqlODBC 18.00.0009 x86 report | [`reports/psqlodbc-18.00.0009-x86.md`](../reports/psqlodbc-18.00.0009-x86.md) ([JSON](../reports/psqlodbc-18.00.0009-x86.json)) |
| PostgreSQL 18.0 Windows x64 report | [`reports/postgresql-18.0-windows-x64.md`](../reports/postgresql-18.0-windows-x64.md) ([JSON](../reports/postgresql-18.0-windows-x64.json)) |
| Fixture download URLs, hashes, extraction layout | [fixtures/README.md](../fixtures/README.md) |

Local artifacts used during the audit, not committed: official MSI packages, extracted binaries, the EDB zip, and source checkouts. Their URLs, SHA-256 hashes, extraction layouts, and reproduction commands are in [fixtures/README.md](../fixtures/README.md).

## Why this work

Most OpenSSL CVE work starts with a file scan. The scan reports that a DLL contains a vulnerable OpenSSL version and exports a vulnerable symbol. That is true and still not the decision. A bundle that happens to carry an old OpenSSL can sit behind an application that never calls the affected API, and a patched bundle can be flagged because a version string or an export table still matches. The result is CVE fatigue: a backlog where the urgent path and the irrelevant path look the same.

Reachability is the question that separates them:

- Does the bundled library export the trigger API? That is what a file-based scanner matches.
- Does a consumer binary import that exact API? An export existing in a DLL is not a caller.
- If the bug is inside an OpenSSL internal primitive, where does the library itself call it?
- Does the bundled version predate the fix for its release branch?

CISA BOD 26-04, [Prioritizing Security Updates Based on Risk](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) (June 10, 2026), makes the same point at the policy level. It directs federal civilian agencies to remediate vulnerabilities on timelines informed by the Stakeholder-Specific Vulnerability Categorization (SSVC) model, using asset exposure, KEV status, exploit automation, and technical impact. CISA publishes KEV status, Automatable, and Technical Impact for every CVE through the [Vulnrichment Program](https://github.com/cisagov/vulnrichment). A low CNA severity is one input, not a priority verdict.

The CVEs in this audit show the gap between the two. As checked on 2026-12-15 against the `cisagov/vulnrichment` repository (`develop`), all four have impactful CISA ADP SSVC values, including three that OpenSSL's CNA rates Low or Moderate:

| CVE | OpenSSL CNA severity | CISA ADP CVSS 3.1 | SSVC Exploitation | Automatable | Technical Impact |
|---|---|---:|---|---|---|
| [CVE-2024-4741](https://github.com/cisagov/vulnrichment/blob/develop/2024/4xxx/CVE-2024-4741.json) | Low | 9.8 | none | yes | total |
| [CVE-2025-9230](https://github.com/cisagov/vulnrichment/blob/develop/2025/9xxx/CVE-2025-9230.json) | Moderate | 9.8 | none | yes | total |
| [CVE-2025-15467](https://github.com/cisagov/vulnrichment/blob/develop/2025/15xxx/CVE-2025-15467.json) | High | 8.8 | poc | yes | total |
| [CVE-2026-75803](https://github.com/cisagov/vulnrichment/blob/develop/2026/75xxx/CVE-2026-75803.json) | Low | 9.1 | none | yes | total |

Notes on that table:

- OpenSSL's CNA severity comes from its security policy (Low, Moderate, High) and is the rating in each advisory. CISA's ADP container independently records CVSS 3.1 base scores and SSVC values. The two are different producers and can disagree sharply; neither one is a reachability finding.
- CVE-2025-15467 also has a Red Hat ADP CVSS 3.1 score of 9.8; the table uses CISA's ADP score of 8.8. CISA's SSVC values are `Exploitation: poc`, `Automatable: yes`, `Technical Impact: total`.
- None of the four CVEs was in CISA's Known Exploited Vulnerabilities catalog as of 2026-12-15 (catalog version 2026.12.15). SSVC `Exploitation: none` or `poc` is not the same as KEV listing.
- CISA's ADP CVSS scores are base scores published in Vulnrichment, not OpenSSL's CNA severity. The difference matters when a scanner shows "Low" or "Moderate" from the vendor advisory while a risk-based program sees CVSS near 9 and `Automatable: yes` / `Technical Impact: total`.
- BOD 26-04's [Implementation Guidance](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk) explains that the remediation timelines are informed by SSVC and that CISA supplies KEV status, exploit automation, and technical impact through Vulnrichment; asset exposure is assessed by the agency. The directive applies to Federal Civilian Executive Branch systems and is not a general mandate for private organizations, but its risk model is useful beyond that scope.

This is why the audit does not stop at "the scanner says Low" or "the scanner says the DLL is vulnerable." The priority context is real, and the reachability evidence is what tells you whether the priority applies to this deployment.

## Tested artifacts

### psqlODBC 18.00.0009

Official psqlODBC `REL-18_00_0009` (published 2026-12-09):

| Artifact | SHA-256 |
|---|---|
| `psqlodbc_x64.msi` | `ff2154db9341ba7f9eacf7dd2818a6ece03594c0e5dc1b66693b37f685e05597` |
| `psqlodbc_x86.msi` | `61872d642d3bf7e7b42c87e4d3dcbb1a3928716cfe82079c39a271098652d22b` |

Extracted binary layout: `PFiles64/psqlODBC/1800/bin/` (x64), `Program Files/psqlODBC/1800/bin/` (x86).

Bundled OpenSSL version string in `libssl-3-x64.dll` / `libcrypto-3-x64.dll`: `OpenSSL 3.5.10 1 Dec 2026`. psqlODBC's build workflow pins `POSTGRESQL_SOURCE_TAG: 'REL_18_STABLE'` and `OPENSSL_VERSION: '3_5_10'` (psqlODBC source `b548e19`, `.github/workflows/main.yml:29-30`); the workflow downloads the slproweb `Win64OpenSSL-3_5_10` installer to provide the OpenSSL binaries.

Key DLL hashes (x64):

| File | SHA-256 |
|---|---|
| `podbc35w.dll` | `0df56991fecf2681066affeb7a41ce585d19fabde08a49530e1db720bb9d44aa` |
| `podbc30a.dll` | `d1696d06fa12b587185c774d95b273f1a02a0342871a54fafe472638370621a5` |
| `libpq.dll` | `ffb3bcb9272856c9a037ae5f11985c9a111e13bfbf353d7e7b6579bed21ad906` |
| `libssl-3-x64.dll` | `dfef0cf3fe598451ddeabe8b26c7131e1cc017223be4c1c5b49456a06bf48b0a` |
| `libcrypto-3-x64.dll` | `1c96760ff05effdaf2d883221a73b4642c74c57216367cdec67a862000b19bf1` |

All four CVEs are **fixed in the bundled 3.5.10**. Independently of that, the reachability gates show none of the consumer-imported paths.

### PostgreSQL 18.0 for Windows (EDB)

EDB `postgresql-18.0-1-windows-x64-binaries.zip`, SHA-256 `4a1ea6e6ecbde1747103c7b5bc0674cc415b9aa8ef7b7bad3a4ee38c37c051b1`. Extracted `pgsql/bin/` has 67 binaries. Bundled OpenSSL version string: `OpenSSL 3.5.3 16 Sep 2025`.

## Dependency graph (from PE import tables)

For psqlODBC 18.00.0009:

```
podbc35w.dll / podbc30a.dll  ->  libpq.dll
libpq.dll                    ->  libssl-3-x64.dll, libcrypto-3-x64.dll
libssl-3-x64.dll             ->  libcrypto-3-x64.dll
```

`podbc35w.dll` and `podbc30a.dll` import only `libpq.dll` from the OpenSSL stack; they do not import `libssl` or `libcrypto` directly. `libpq.dll` imports 41 symbols from `libssl-3-x64.dll` and 59 from `libcrypto-3-x64.dll`; none match the trigger APIs in any of the four profiles. The same counts hold for the x86 psqlODBC DLLs. In PostgreSQL 18.0, `libpq.dll` imports 41 symbols from `libssl` and 58 from `libcrypto`; `postgres.exe` links `libssl`/`libcrypto` directly, and `psql.exe` links `libpq.dll` only.

Exact symbol matching matters: `libpq.dll` imports `SSL_free` (for example, to release an `SSL` object) and does not import `SSL_free_buffers`. A substring or prefix match would turn that into a false positive.

## CVE-2024-4741: use-after-free in `SSL_free_buffers`

**OpenSSL advisory:** [20240528.txt](https://openssl-library.org/news/secadv/20240528.txt). OpenSSL CNA severity: Low. CISA ADP: CVSS 3.1 9.8, SSVC `none` / `yes` / `total` (checked 2026-12-15).

Fixed versions from the advisory: 3.3.1, 3.2.2, 3.1.6, 3.0.14, 1.1.1y. OpenSSL 1.0.2 is not affected. The 3.4.0 and 3.5.0 releases (unreleased when the advisory was published) include the fix; verified in source: `ssl/record/methods/tls_common.c:tls_free_buffers` in 3.3.0 lacks `curr_rec != num_released` and `rstate == SSL_ST_READ_BODY`, while 3.3.1, 3.4.0, and 3.5.0 have both checks. The fix commit is `e5093133c3` ("Only free the read buffers if we're not using them").

### Binary evidence (psqlODBC 18.00.0009 x64)

- `libssl-3-x64.dll` **exports** `SSL_free_buffers` (ordinal base 1, ordinal 326, RVA 7221). That export is why a file-based scanner flags the DLL.
- Import scan of every DLL in the installation: **no non-OpenSSL binary imports `SSL_free_buffers`**.
  - `libpq.dll` imports `SSL_free` from `libssl`, not `SSL_free_buffers`. Exact matching keeps them separate.
- String-literal scan of non-OpenSSL binaries: no `SSL_free_buffers` string. `libpq.dll` imports `GetProcAddress`, but no consumer contains the literal name.
- OpenSSL 3.5.10 source has only the definition in `ssl/ssl_lib.c:6980`; no internal caller exists in `ssl/` or `crypto/`.
- The same gate holds for the x86 DLLs and the historical releases below: `libssl` exports `SSL_free_buffers`, and `libpq` imports zero trigger APIs.

**Gate result:** `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`. Not reachable through the scanned consumers.

## CVE-2025-9230: out-of-bounds read and write in RFC 3211 KEK Unwrap (CMS PWRI)

**OpenSSL advisory:** [20250930.txt](https://openssl-library.org/news/secadv/20250930.txt). OpenSSL CNA severity: Moderate. CISA ADP: CVSS 3.1 9.8, SSVC `none` / `yes` / `total` (checked 2026-12-15).

Fixed versions from the advisory: 3.5.4, 3.4.3, 3.3.5, 3.2.6, 3.0.18, 1.1.1zd, 1.0.2zm. Vulnerable code: `crypto/cms/cms_pwri.c:kek_unwrap_key()`. Fix commit `9c462be` changes `if (inlen < (size_t)(tmp[0] - 4))` to `if (inlen < 4 + (size_t)tmp[0])`.

Source confirmation in the bundled 3.5.10 tree: `crypto/cms/cms_pwri.c:243` has the fixed check `if (inlen < 4 + (size_t)tmp[0])`. The 3.5.3 tree still has the old `inlen < (size_t)(tmp[0] - 4)` check at line 245.

### Binary evidence (psqlODBC 18.00.0009 x64)

- `libcrypto-3-x64.dll` **exports** `CMS_decrypt`, `CMS_EncryptedData_decrypt`, `CMS_decrypt_set1_password`, `CMS_decrypt_set1_pkey`, and the rest of the CMS family. That export is expected, and it is the reason scanners match the file.
- Import scan: **no non-OpenSSL binary imports any `CMS_*` symbol**, and `libssl` does not import `CMS_*` from `libcrypto` either.
- `libpq.dll` imports 59 symbols from `libcrypto`; they are BIO, X509, EVP digest/MD, HMAC, RAND, ENGINE, ASN1, and `OPENSSL_sk`/generic helpers. Zero CMS symbols.
- No non-OpenSSL binary contains any string token with `CMS_` in it.
- Source: CMS is used inside `crypto/cms/`; TLS (`ssl/`) has zero `CMS_` references. Other internal callers are `crypto/crmf/` (`CMS_EnvelopedData_decrypt`, `CMS_SignedData_verify`, `CMS_SignedData_free`) and CMP's internal `ossl_cms_sign_encrypt`; no consumer in the scan set imports CRMF or CMP symbols either.
- Bundled version check: 3.5.10 >= 3.5.4. Upstream fix present.

**Gate result:** `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`. Not reachable through the scanned consumers; fixed in the bundle.

## CVE-2025-15467: stack buffer overflow in CMS (Auth)EnvelopedData parsing

**OpenSSL advisory:** [20260127.txt](https://openssl-library.org/news/secadv/20260127.txt). OpenSSL CNA severity: High. CISA ADP: CVSS 3.1 8.8, SSVC `poc` / `yes` / `total` (checked 2026-12-15).

Fixed versions from the advisory: 3.6.1, 3.5.5, 3.4.4, 3.3.6, 3.0.19. OpenSSL 1.1.1 and 1.0.2 are not affected. Fix commit `6ced0fe` changes `crypto/evp/evp_lib.c:evp_cipher_get_asn1_aead_params()` to pass the destination buffer in the size probe and reject `i > EVP_MAX_IV_LENGTH`; the call chain reaches it through `evp_cipher_asn1_to_param_ex()` from `crypto/cms/cms_enc.c:102`.

Source confirmation in the bundled 3.5.10 tree: `crypto/evp/evp_lib.c:233-235` passes `iv` and checks `i <= 0 || i > EVP_MAX_IV_LENGTH`. The 3.5.3 tree at lines 231-234 still probes with `NULL` and then copies `i` bytes without the upper bound check.

### Binary evidence (psqlODBC 18.00.0009 x64)

- `libcrypto-3-x64.dll` exports `CMS_decrypt`, `CMS_AuthEnvelopedData_create_ex`, `CMS_ContentInfo_new`, `CMS_ContentInfo_new_ex`, and the rest of the CMS family. File-level match only.
- Import scan: no non-OpenSSL binary imports any trigger API; `libssl` imports no CMS symbols; no non-OpenSSL binary contains a CMS string literal.
- Bundled version check: 3.5.10 >= 3.5.5. Upstream fix present.

**Gate result:** `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`. Not reachable through the scanned consumers; fixed in the bundle.

## CVE-2026-75803: AEAD forgeries with empty ciphertext when using `EVP_Cipher()`

**OpenSSL advisory:** [20260825.txt](https://openssl-library.org/news/secadv/20260825.txt). OpenSSL CNA severity: Low. CISA ADP: CVSS 3.1 9.1, SSVC `none` / `yes` / `total` (checked 2026-12-15).

Fixed versions from the advisory: 4.0.2, 3.6.4, 3.5.8, 3.4.7, 3.0.22. OpenSSL 1.1.1 and 1.0.2 are not affected; the 3.3 branch is not listed among the vulnerable branches. Fix commit `119ab95` changes `providers/implementations/ciphers/cipher_aes_ocb.c` and `cipher_chacha20_poly1305.c`: ChaCha20-Poly1305 and AES-OCB decryption with an empty ciphertext could report success without verifying the supplied tag when the operation was finalized by calling `EVP_Cipher()`.

This CVE is different from the first three. The vulnerable operation can be reached through `EVP_Cipher()` itself, and `EVP_Cipher()` is called inside `libssl`'s legacy record-layer paths. The question is therefore whether the compiled `libssl` calls `EVP_Cipher` on a path reachable from a `libpq` TLS connection.

### Binary evidence: call-site trace in the real DLLs

In `libssl-3-x64.dll` (OpenSSL 3.5.10, psqlODBC x64):

- `EVP_Cipher` is imported from `libcrypto-3-x64.dll` at IAT RVA `0x136340` (VA `0x180136340`).
- Import thunk: `0x1800e5cdb: jmp *0x5065f(%rip)` -> `0x180136340`.
- Disassembly scan (`objdump -d`) finds exactly **two direct call sites** to that thunk:
  - `0x1800a80f0`: `tls1_cipher()` legacy (non-provider) branch, OpenSSL source `ssl/record/methods/tls1_meth.c:433`.
  - `0x1800aa8d0`: `ssl3_cipher()`, OpenSSL source `ssl/record/methods/ssl3_meth.c:180`.
- For x86 18.00.0009 (`libssl-3.dll`), the same two calls appear at `0x1009850a` and `0x1009a79d` (thunk `0x100ce016`).

Why these are legacy-only paths:

- `libssl` does not export `EVP_Cipher`; it imports it from `libcrypto`. The buggy provider callbacks live in `libcrypto-3-x64.dll` (ChaCha20-Poly1305 and AES-OCB).
- `libpq.dll` does not import `EVP_Cipher` or any `EVP_Cipher*` variant. Its `EVP_*` imports are digest functions (`EVP_Digest*`, `EVP_MD_CTX*`, `EVP_sha*`, `EVP_md5`, `EVP_get_digestbyname`).
- In OpenSSL 3.5.10, `tls1_cipher()` sets `provided = (EVP_CIPHER_get0_provider(enc) != NULL)` (`tls1_meth.c:235`). All built-in TLS ciphers, including ChaCha20-Poly1305 and AES-GCM, are provider ciphers, so the provider branch runs and uses `EVP_CipherUpdate` (with provider TLS AAD/tag parameters) rather than `EVP_Cipher`. The `EVP_Cipher` call at `tls1_meth.c:433` is in the `else /* Legacy cipher */` branch, reached only when an ENGINE supplies a legacy `EVP_CIPHER` (`ssl/ssl_lib.c:7511` `ssl_evp_cipher_fetch` consults `tls_get_cipher_from_engine` first; `tls_depr.c:29` implements it).
- `libpq` sets `SSL_CTX_new(TLS_method())` and `SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3` (`fe-secure-openssl.c:841,876` in the PostgreSQL source snapshot used for this audit, commit `2f2e51e`), with default minimum protocol TLSv1.2 (`fe-connect.c:345`).
- `libpq` only touches an ENGINE if the application/user configures one through the `sslkey` `engine:key` syntax (`fe-secure-openssl.c:1189-1215`). No ENGINE is loaded by default. `ENGINE_*` imports in `libpq.dll` exist because that code path is compiled in, not because it runs by default.
- `ssl3_cipher()` runs for SSLv3 record protection only. `libpq` disables SSLv3 and sets a TLSv1.2 minimum by default.
- Bundled version check: 3.5.10 >= 3.5.8. Upstream fix present regardless of reachability.

For PostgreSQL 18.0 (OpenSSL 3.5.3, fix missing), `libssl-3-x64.dll` has the same two call sites at `0x1800aa436` and `0x1800acc70` (thunk `0x1800e8737`). Source at tag `openssl-3.5.3` has the same `provided` check and the same two `EVP_Cipher` call sites. The provider-side fix is absent, but the default `libpq` TLS path still uses the provider update path, not `EVP_Cipher`.

**Gate result for psqlODBC 18.00.0009:** `LIBSSL_INTERNAL_CALLSITES=2` (both legacy-only). Not reachable from a default `libpq`/psqlODBC TLS connection; fixed in the bundle.

**`LIBSSL_INTERNAL_CALLSITES=2` is an evidence label, not a vulnerability verdict.** It counts direct call xrefs in the compiled library. It does not claim that either call is reachable from a default connection; that conclusion comes from the source and configuration analysis above.

## Acceptance gate: PostgreSQL 18.0 for Windows

The same tool and profiles were run against the EDB PostgreSQL 18.0 bundle as an acceptance gate.

| CVE | Fixed in 3.5 branch | PG 18 bundle (3.5.3) fixed? | Exported | Imported by consumer | Verdict |
|---|---|---|---|---|---|
| CVE-2024-4741 | 3.5.0 | yes | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2025-9230 | 3.5.4 | **no** (vulnerable code present) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2025-15467 | 3.5.5 | **no** (vulnerable code present) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2026-75803 | 3.5.8 | **no** (vulnerable code present) | no | no | `LIBSSL_INTERNAL_CALLSITES=2` |

Notes on the PostgreSQL 18 run:

- Bundle structure: `postgres.exe` and `libpq.dll` link `libssl-3-x64.dll` and `libcrypto-3-x64.dll`; `psql.exe` links `libpq.dll`. `postgres.exe` does not import any CMS/KMS trigger API.
- No non-OpenSSL binary imports a `CMS_*` symbol or contains a `CMS_` string token.
- `libssl-3-x64.dll` (3.5.3) has the same two `EVP_Cipher` call sites as 3.5.10, matching the source tags: 3.5.3 has the same legacy-only call structure.
- 3.5.3 source confirms the two CMS bugs are present: `crypto/cms/cms_pwri.c:245` still has `inlen < (size_t)(tmp[0] - 4)`; `crypto/evp/evp_lib.c:231-234` still has the pre-fix size probe. The 3.5.3 provider ChaCha20-Poly1305/AES-OCB cipher code also lacks the `119ab95` fix.
- The tool produces identical verdicts on a different product, which shows it is target-agnostic and not psqlODBC-specific. For PostgreSQL's server and client binaries, scanners flag `libcrypto`/`libssl`, but no consumer imports CMS or `SSL_free_buffers`, and the two `EVP_Cipher` call sites in libssl are the legacy-only record-layer paths.

## Historical psqlODBC releases (x64)

The same check was run on earlier psqlODBC x64 releases:

| Release | OpenSSL | libpq -> libssl / libcrypto imports | Import gate (3 app CVEs) | `EVP_Cipher` xrefs |
|---|---|---|---|---|
| `REL-17_00_0005` | 3.3.3 | 40 / 73, no trigger APIs | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` | 2 (`0x18009f19b`, `0x1800a1521`) |
| `REL-17_00_0007` | 3.3.5 | 41 / 58, no trigger APIs | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` | 2 (`0x18009fa1b`, `0x1800a1da1`) |
| `REL-18_00_0002` | 3.5.7 | 41 / 59, no trigger APIs | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` | 2 (`0x1800aaa86`, `0x1800ad2c0`) |

Across those releases, `SSL_free_buffers` and the CMS APIs remain exported and never imported by a consumer. `REL-18_00_0002` (3.5.7) predates the 3.5.8 fix for CVE-2026-75803, while `REL-18_00_0009` (3.5.10) has it. The 3.3.x releases are not listed as affected by CVE-2026-75803, and the profile's 3.3 branch is untracked; the tool renders that state as `not tracked ... (out of scope)` rather than borrowing another branch's version.

## Reusable tool

[`openssl_sca_triage.py`](../openssl_sca_triage.py) is stdlib-only Python 3:

- parses PE imports/exports directly from headers (no `dumpbin`/`pefile` needed);
- reads the `OpenSSL x.y.z` version string and compares it against the branch-specific fix version from JSON profiles;
- classifies binary evidence into `exported_by`, `imported_by` (consumers), and `internal_imports` (OpenSSL-to-OpenSSL);
- resolves the IAT slot and import thunk to count direct `call` xrefs in disassembly (requires `objdump`, optional);
- scans non-OpenSSL binaries for trigger-API string literals and reports `GetProcAddress` importers;
- emits Markdown + JSON with a target label and no local paths.

Usage, profile schema, verdict meanings, limitations, and test instructions are in the [README](../README.md). Example:

```bash
python3 openssl_sca_triage.py /path/to/bin \
  --label "psqlODBC 18.00.0009 x64 (psqlodbc_x64.msi)" \
  --out reports/psqlodbc-18.00.0009-x64.md --json reports/psqlodbc-18.00.0009-x64.json
```

## Verification

The tool was tested in two modes:

- **Fresh clone, no fixtures:** `python3 -m pytest -q` runs 10 synthetic tests (PE parsing, version parsing, branch fixed-version resolution, verdict logic, exact symbol matching, dynamic lookup heuristic, report labels). Integration tests skip only when fixture directories are absent.
- **With fixtures:** `OPENSSL_SCA_PSQLODBC_X64=... OPENSSL_SCA_PSQLODBC_X86=... OPENSSL_SCA_PG18=... python3 -m pytest -q` runs 14 tests, including the three real-binary integration tests and the real `libpq` exact-symbol test.

The reports in `reports/` were regenerated with the tool on the extracted binaries and then checked for local paths, personal identifiers, and secrets.

## Caveats and scope

- This is evidence, not a proof of universal non-exploitability. Negative conclusions apply to the scanned binaries and the static import tables they expose.
- PE is the primary path; ELF/Mach-O support is dynamic-symbol presence only. Call-site xrefs are PE direct-call xrefs from `objdump`, not full reachability analysis.
- Not covered by the negative conclusions: obfuscated or computed dynamic lookup (beyond literal strings), static linking, custom providers or ENGINE modules outside the scan set, vendor patches that change behavior while keeping an upstream version string, and binaries outside the scanned directory.
- `LIBSSL_INTERNAL_CALLSITES=N` is an evidence label, not a vulnerability verdict.
- CVE-2026-75803 is rated Low, and its default-path reachability from libpq is absent; the CVE is included because the SSVC/Vulnrichment signals keep it in scope for triage.
- Profiles cover only these four CVEs. The CISA ADP CVSS/SSVC values and KEV status were checked on 2026-12-15; re-check before using them for a current decision.

## Sources

- OpenSSL advisories: [20240528.txt](https://openssl-library.org/news/secadv/20240528.txt), [20250930.txt](https://openssl-library.org/news/secadv/20250930.txt), [20260127.txt](https://openssl-library.org/news/secadv/20260127.txt), [20260825.txt](https://openssl-library.org/news/secadv/20260825.txt)
- CISA BOD 26-04: [Prioritizing Security Updates Based on Risk](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) and [Implementation Guidance](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk)
- CISA Vulnrichment records: [CVE-2024-4741](https://github.com/cisagov/vulnrichment/blob/develop/2024/4xxx/CVE-2024-4741.json), [CVE-2025-9230](https://github.com/cisagov/vulnrichment/blob/develop/2025/9xxx/CVE-2025-9230.json), [CVE-2025-15467](https://github.com/cisagov/vulnrichment/blob/develop/2025/15xxx/CVE-2025-15467.json), [CVE-2026-75803](https://github.com/cisagov/vulnrichment/blob/develop/2026/75xxx/CVE-2026-75803.json)
- CISA KEV catalog: [known_exploited_vulnerabilities.json](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) (catalog version 2026.12.15 at check time)
- psqlODBC releases: [postgresql-interfaces/psqlodbc releases](https://github.com/postgresql-interfaces/psqlodbc/releases)
- EDB PostgreSQL 18.0 Windows binaries: [postgresql-18.0-1-windows-x64-binaries.zip](https://get.enterprisedb.com/postgresql/postgresql-18.0-1-windows-x64-binaries.zip)
