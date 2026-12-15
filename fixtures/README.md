# Fixtures and reproduction

The published reports were generated from official vendor artifacts. Binaries, MSI packages, and ZIP files are **not committed**. Download them yourself into a directory outside this repo (the examples use `../psqlodbc-openssl-audit/` next to the repo), verify hashes, extract, then run the tool.

`fixtures/` is gitignored except for this file.

## Artifacts

### psqlODBC 18.00.0009 (reports: x64 and x86)

Release: [REL-18_00_0009](https://github.com/postgresql-interfaces/psqlodbc/releases/tag/REL-18_00_0009) (published 2026-12-09).

| File | Download URL | SHA-256 |
|---|---|---|
| `psqlodbc_x64.msi` | https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0009/psqlodbc_x64.msi | `ff2154db9341ba7f9eacf7dd2818a6ece03594c0e5dc1b66693b37f685e05597` |
| `psqlodbc_x86.msi` | https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0009/psqlodbc_x86.msi | `61872d642d3bf7e7b42c87e4d3dcbb1a3928716cfe82079c39a271098652d22b` |

Extraction layout (one directory per architecture, both `bin` directories passed to the tool):

- x64: `psqlodbc_x64.msi` -> `extracted/x64_msi/PFiles64/psqlODBC/1800/bin/`
- x86: `psqlodbc_x86.msi` -> `extracted/x86_msi/Program Files/psqlODBC/1800/bin/`

Key binary hashes in the extracted x64 directory:

| File | SHA-256 |
|---|---|
| `libcrypto-3-x64.dll` | `1c96760ff05effdaf2d883221a73b4642c74c57216367cdec67a862000b19bf1` |
| `libpq.dll` | `ffb3bcb9272856c9a037ae5f11985c9a111e13bfbf353d7e7b6579bed21ad906` |
| `libssl-3-x64.dll` | `dfef0cf3fe598451ddeabe8b26c7131e1cc017223be4c1c5b49456a06bf48b0a` |
| `podbc35w.dll` | `0df56991fecf2681066affeb7a41ce585d19fabde08a49530e1db720bb9d44aa` |
| `podbc30a.dll` | `d1696d06fa12b587185c774d95b273f1a02a0342871a54fafe472638370621a5` |

### PostgreSQL 18.0 Windows x64 (EDB binaries)

| File | Download URL | SHA-256 |
|---|---|---|
| `postgresql-18.0-1-windows-x64-binaries.zip` | https://get.enterprisedb.com/postgresql/postgresql-18.0-1-windows-x64-binaries.zip | `4a1ea6e6ecbde1747103c7b5bc0674cc415b9aa8ef7b7bad3a4ee38c37c051b1` |

Extraction layout: `postgresql-18.0-1-windows-x64-binaries.zip` -> `pg_dl/x/pgsql/bin/` (67 binaries, OpenSSL 3.5.3).

Key binary hashes in `pgsql/bin/`:

| File | SHA-256 |
|---|---|
| `libcrypto-3-x64.dll` | `23a97c88a8bf0cd6be206f7afbd1572b6f73494bbe22603004734ac6b5f94157` |
| `libssl-3-x64.dll` | `079339e12f578c1b9a19fe673497708dd3cf5791c3539056d1d52f0bba7e5bcd` |
| `libpq.dll` | `8f571d54f1122a59c5b173238370a50905ef87c1f2eff5518424fd1a009cbb80` |
| `postgres.exe` | `f6d1141efa9cbb8ae209a25e31f748ba1bfe40ec892f0602b01b6cc161ffbfbe` |
| `psql.exe` | `5a9612603ec375cddd17d3c80a1abce0af2a7ca81027313d86e3343f7bba0595` |

### Historical psqlODBC x64 releases (audit table only)

Used for the historical import-gate table in `docs/psqlodbc-openssl-audit.md`; no reports are committed for these.

| File | Download URL | SHA-256 |
|---|---|---|
| `REL-17_00_0005/psqlodbc_x64.msi` | https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-17_00_0005/psqlodbc_x64.msi | `1e2afa23530c9f3ed9e5dbf3be6ec605816973a422dc6072fdbdaa66c5eb8e3b` |
| `REL-17_00_0007/psqlodbc_x64.msi` | https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-17_00_0007/psqlodbc_x64.msi | `13ad522be4213221dc81e99fd44a9a06883bc42d5605f714d05609b47b966410` |
| `REL-18_00_0002/psqlodbc_x64.msi` | https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0002/psqlodbc_x64.msi | `f732181b1337df8114ec46dc1bb75d5176122c5345bdcaddbe887ed0672576f1` |

Extract these into `extracted/REL-17_00_0005_x64/PFiles64/psqlODBC/1700/bin`, `extracted/REL-17_00_0007_x64/PFiles64/psqlODBC/1700/bin`, and `extracted/REL-18_00_0002_x64/PFiles64/psqlODBC/1800/bin`.

`REL-17_00_0005`'s GitHub release asset has no `digest` field; the hash above was computed from the downloaded file and matched on a second download. The other hashes match the release asset digests.

## Reproduce

```bash
# 1. Download into a directory outside this repo
mkdir -p ../psqlodbc-openssl-audit/{dl,pg_dl/x}
curl -L -o ../psqlodbc-openssl-audit/dl/psqlodbc_x64.msi \
  https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0009/psqlodbc_x64.msi
curl -L -o ../psqlodbc-openssl-audit/dl/psqlodbc_x86.msi \
  https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0009/psqlodbc_x86.msi
curl -L -o ../psqlodbc-openssl-audit/pg_dl/postgresql-18.0-1-windows-x64-binaries.zip \
  https://get.enterprisedb.com/postgresql/postgresql-18.0-1-windows-x64-binaries.zip

# 2. Verify hashes
shasum -a 256 ../psqlodbc-openssl-audit/dl/psqlodbc_x64.msi \
  ../psqlodbc-openssl-audit/dl/psqlodbc_x86.msi \
  ../psqlodbc-openssl-audit/pg_dl/postgresql-18.0-1-windows-x64-binaries.zip

# 3. Extract
cd ../psqlodbc-openssl-audit
msiextract -C extracted/x64_msi dl/psqlodbc_x64.msi
msiextract -C extracted/x86_msi dl/psqlodbc_x86.msi
mkdir -p pg_dl/x && unzip -q pg_dl/postgresql-18.0-1-windows-x64-binaries.zip -d pg_dl/x

# 4. Run the tool from the openssl-sca-triage repo checkout
cd ../openssl-sca-triage
python3 openssl_sca_triage.py ../psqlodbc-openssl-audit/extracted/x64_msi/PFiles64/psqlODBC/1800/bin \
  --label "psqlODBC 18.00.0009 x64 (psqlodbc_x64.msi)" \
  --out reports/psqlodbc-18.00.0009-x64.md --json reports/psqlodbc-18.00.0009-x64.json
python3 openssl_sca_triage.py "../psqlodbc-openssl-audit/extracted/x86_msi/Program Files/psqlODBC/1800/bin" \
  --label "psqlODBC 18.00.0009 x86 (psqlodbc_x86.msi)" \
  --out reports/psqlodbc-18.00.0009-x86.md --json reports/psqlodbc-18.00.0009-x86.json
python3 openssl_sca_triage.py ../psqlodbc-openssl-audit/pg_dl/x/pgsql/bin \
  --label "PostgreSQL 18.0 Windows x64 (EDB postgresql-18.0-1-windows-x64-binaries.zip)" \
  --out reports/postgresql-18.0-windows-x64.md --json reports/postgresql-18.0-windows-x64.json
```

`msiextract` comes from `msitools` (`brew install msitools` on macOS, or `apt install msitools`). 7-Zip (`7z x`) also extracts these MSI files. On Linux/macOS use `shasum -a 256` or `sha256sum`.

### Run the fixture-backed tests

```bash
export OPENSSL_SCA_PSQLODBC_X64="$PWD/../psqlodbc-openssl-audit/extracted/x64_msi/PFiles64/psqlODBC/1800/bin"
export OPENSSL_SCA_PSQLODBC_X86="$PWD/../psqlodbc-openssl-audit/extracted/x86_msi/Program Files/psqlODBC/1800/bin"
export OPENSSL_SCA_PG18="$PWD/../psqlodbc-openssl-audit/pg_dl/x/pgsql/bin"
python3 -m pytest -q
python3 tests/test_tool.py
```

If the env vars are unset, the tests check `../psqlodbc-openssl-audit/` relative to the repo. Missing fixtures skip only the integration tests; the synthetic unit tests always run. Without `OPENSSL_SCA_*` overrides, a clone that has no sibling `psqlodbc-openssl-audit/` directory will still get a green unit test run (10 tests).

Call-site xref tests and report generation need `objdump` on `PATH` (`x86_64-w64-mingw32-objdump` or `llvm-objdump` for x64; `i686-w64-mingw32-objdump` or `llvm-objdump` for x86). Without it the tool reports `no-objdump` and does not claim call-site counts.

## Notes

- `podbc35w.pdb`, `podbc30a.pdb`, `psqlodbc30a.pdb`, and `psqlodbc35w.pdb` are present in the extracted MSI but ignored by the tool (not binary suffixes).
- Source-level confirmation in the audit used OpenSSL tags `openssl-3.3.3`, `openssl-3.3.5`, `openssl-3.5.3`, `openssl-3.5.7`, and `openssl-3.5.10`, psqlODBC commit `b548e19` (tag `REL-18_00_0009` lineage), and PostgreSQL commit `2f2e51e`. Clone them from https://github.com/openssl/openssl, https://github.com/postgresql-interfaces/psqlodbc, and https://github.com/postgres/postgres if you want to repeat the source checks. They are not needed to run the tool or its tests.
- The historical psqlODBC releases show that `libpq.dll` imports 40 symbols from `libssl` / 73 from `libcrypto` in 17.00.0005, 41 / 58 in 17.00.0007, and 41 / 59 in 18.00.0002 and 18.00.0009.
