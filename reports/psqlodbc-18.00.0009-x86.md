# OpenSSL SCA triage report

- Tool: `openssl-sca-triage 1.1.0`
- Scan target: `psqlODBC 18.00.0009 x86 (psqlodbc_x86.msi)`
- Binaries inspected: 10

## Summary

| CVE | Severity | Bundled OpenSSL | Fixed? (branch) | Exported | Imported by consumer | Verdict |
|---|---|---|---|---|---|---|
| CVE-2024-4741 | Low | 3.5.10 1 Dec 2026 | yes (3.5.0) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2025-15467 | High | 3.5.10 1 Dec 2026 | yes (3.5.5) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2025-9230 | Moderate | 3.5.10 1 Dec 2026 | yes (3.5.4) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2026-75803 | Low | 3.5.10 1 Dec 2026 | yes (3.5.8) | no | no | `LIBSSL_INTERNAL_CALLSITES=2` |

## Binaries

| Binary | Arch | SHA-256 | OpenSSL | Depends on OpenSSL libs |
|---|---|---|---|---|
| `libcrypto-3.dll` | x86 | `1360d014eae22c598c5c697a0f3bed473ba93c188b9d31d0f7e7a10c30599c29` | 3.5.10 1 Dec 2026 | - |
| `libpq.dll` | x86 | `c386a2682c211b59a214ae53d528478d84e0fcb1b2fb132b12f74db12d7d7054` | - | `libcrypto-3.dll`, `libssl-3.dll` |
| `libssl-3.dll` | x86 | `e131cbd8e2bfd6d2cbb547efb051fbf76ebff927f59f3a6424f46b9ed7d14907` | - | `libcrypto-3.dll` |
| `msvcp140.dll` | x86 | `400aa17deeaa4c051cb94131ca31aa1fcd5a25a39129ebc53b970b96594495fe` | - | - |
| `pgenlist.dll` | x86 | `5185635f0f7cf6bd05f3e933f5b3dcfacadd49cdce8d6078352d79dde2d2878f` | - | - |
| `pgenlista.dll` | x86 | `7dd99be05f65d5d2cacedbd1ffb66ada9b06c3b189b9fbf2bb853651593a16b9` | - | - |
| `pgxalib.dll` | x86 | `e0c297884cf956cfb680784dc2056125b4adcce6e10d9bc7081e74856dfd3504` | - | - |
| `podbc30a.dll` | x86 | `678acd01a5b6af2cd0b7c9ddda689aa8ea99d614a2ced5f81a73860ca7498d0a` | - | - |
| `podbc35w.dll` | x86 | `396c5f59eeaf6e8246cd475732cd1a343c76d087b693009a9c6582dbeaae9f55` | - | - |
| `vcruntime140.dll` | x86 | `d097ea772560718f27c24d3e5788072b6abf8a8dadc3cee4335d7a7e52d9601d` | - | - |

## CVE-2024-4741 — Use-after-free in SSL_free_buffers

- Severity: Low
- Advisory: https://openssl-library.org/news/secadv/20240528.txt
- Fixed in OpenSSL: 3.5.0 (3.5 branch)
- Verdict: `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`

### Binary evidence

- OpenSSL library under test: `libssl-3.dll` (e131cbd8e2bfd6d2…), version string: `3.5.10 1 Dec 2026`
- Bundled OpenSSL 3.5.10 1 Dec 2026 vs fixed version for branch 3.5 (3.5.0): **upstream fix present**
- Exported API matching SCA finding: `libssl-3.dll!SSL_free_buffers`
- No non-OpenSSL binary in the scan set imports any trigger API (SSL_free_buffers).
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `libpq.dll`, `msvcp140.dll`, `pgenlist.dll`, `pgenlista.dll`, `pgxalib.dll`, `podbc30a.dll`, `podbc35w.dll`; no trigger-API string literal was found in those binaries.

### Reachability gate

- OpenSSL advisory: 'only applications that directly call the SSL_free_buffers function are affected'. Applications that do not call it are not vulnerable.
- The function is exported by libssl-3 (so file-based scanners flag it), but exports are not callers. Gate on IAT imports of consumers such as libpq/psqlodbc, not on the DLL file.
- Check also for dynamic lookup (GetProcAddress/dlsym with the literal name): no string literal found in consumers is evidence against named lookup.
- OpenSSL itself (libssl/libcrypto) does not call SSL_free_buffers internally.

## CVE-2025-15467 — Stack buffer overflow in CMS (Auth)EnvelopedData parsing

- Severity: High
- Advisory: https://openssl-library.org/news/secadv/20260127.txt
- Fixed in OpenSSL: 3.5.5 (3.5 branch)
- Verdict: `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`

### Binary evidence

- OpenSSL library under test: `libcrypto-3.dll` (1360d014eae22c59…), version string: `3.5.10 1 Dec 2026`
- Bundled OpenSSL 3.5.10 1 Dec 2026 vs fixed version for branch 3.5 (3.5.5): **upstream fix present**
- Exported API matching SCA finding: `libcrypto-3.dll!CMS_decrypt`, `libcrypto-3.dll!CMS_AuthEnvelopedData_create_ex`, `libcrypto-3.dll!CMS_ContentInfo_new`, `libcrypto-3.dll!CMS_ContentInfo_new_ex`
- No non-OpenSSL binary in the scan set imports any trigger API (CMS_decrypt, CMS_AuthEnvelopedData_create_ex, CMS_ContentInfo_new, CMS_ContentInfo_new_ex).
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `libpq.dll`, `msvcp140.dll`, `pgenlist.dll`, `pgenlista.dll`, `pgxalib.dll`, `podbc30a.dll`, `podbc35w.dll`; no trigger-API string literal was found in those binaries.

### Reachability gate

- Trigger requires parsing untrusted CMS AuthEnvelopedData (e.g. S/MIME or CMS signed/encrypted content) with an AEAD cipher such as AES-GCM.
- Reachable in OpenSSL only through CMS APIs (CMS_decrypt / CMS_* ASN.1 parsing paths). TLS does not parse CMS.
- Even though CMS_ContentInfo_new is a trigger-ish entry point, the actual overflow is during parameter decoding; gate primarily on whether the consumer imports any CMS_* APIs or dynamically resolves CMS names.
- OpenSSL 1.1.1 and 1.0.2 are not affected per advisory.

## CVE-2025-9230 — Out-of-bounds read and write in RFC 3211 KEK Unwrap (CMS PWRI)

- Severity: Moderate
- Advisory: https://openssl-library.org/news/secadv/20250930.txt
- Fixed in OpenSSL: 3.5.4 (3.5 branch)
- Verdict: `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`

### Binary evidence

- OpenSSL library under test: `libcrypto-3.dll` (1360d014eae22c59…), version string: `3.5.10 1 Dec 2026`
- Bundled OpenSSL 3.5.10 1 Dec 2026 vs fixed version for branch 3.5 (3.5.4): **upstream fix present**
- Exported API matching SCA finding: `libcrypto-3.dll!CMS_decrypt`, `libcrypto-3.dll!CMS_EncryptedData_decrypt`, `libcrypto-3.dll!CMS_decrypt_set1_password`, `libcrypto-3.dll!CMS_decrypt_set1_pkey`
- No non-OpenSSL binary in the scan set imports any trigger API (CMS_decrypt, CMS_EncryptedData_decrypt, CMS_decrypt_set1_password, CMS_decrypt_set1_pkey).
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `libpq.dll`, `msvcp140.dll`, `pgenlist.dll`, `pgenlista.dll`, `pgxalib.dll`, `podbc30a.dll`, `podbc35w.dll`; no trigger-API string literal was found in those binaries.

### Reachability gate

- Reached only via CMS PasswordRecipientInfo (PWRI) decryption: CMS_decrypt / CMS_EncryptedData_decrypt with a password.
- TLS/libssl does not use CMS at all. libpq does not import any CMS_* symbols.
- If a binary imports no CMS_* symbol and contains no CMS name string for dynamic resolution, the vulnerable code path is unreachable through that binary.
- The API still exists inside libcrypto-3 (file-based scanners will flag it); presence in libcrypto is not reachability.

## CVE-2026-75803 — AEAD forgeries with empty ciphertext when using EVP_Cipher() (ChaCha20-Poly1305 / AES-OCB)

- Severity: Low
- Advisory: https://openssl-library.org/news/secadv/20260825.txt
- Fixed in OpenSSL: 3.5.8 (3.5 branch)
- Verdict: `LIBSSL_INTERNAL_CALLSITES=2`

### Binary evidence

- OpenSSL library under test: `libssl-3.dll` (e131cbd8e2bfd6d2…), version string: `3.5.10 1 Dec 2026`
- Bundled OpenSSL 3.5.10 1 Dec 2026 vs fixed version for branch 3.5 (3.5.8): **upstream fix present**
- Trigger API is not exported by the scoped library itself; it is an OpenSSL internal primitive used inside that library.
- No non-OpenSSL binary in the scan set imports any trigger API (EVP_Cipher).
- OpenSSL-internal imports: `libssl-3.dll -> libcrypto-3.dll!EVP_Cipher`
- `EVP_Cipher` call-site xrefs in libssl: 2 direct call(s) to import thunk VA `0x100ce016` at `0x1009850a`, `0x1009a79d` (method: objdump)
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `libpq.dll`, `msvcp140.dll`, `pgenlist.dll`, `pgenlista.dll`, `pgxalib.dll`, `podbc30a.dll`, `podbc35w.dll`; no trigger-API string literal was found in those binaries.

### Reachability gate

- EVP_Cipher itself is exported by libcrypto; the buggy callbacks are the ChaCha20-Poly1305 and AES-OCB provider ciphers.
- In OpenSSL 3.x every built-in TLS cipher is a provider cipher: tls1_cipher() sets provided=(EVP_CIPHER_get0_provider(enc)!=NULL) and uses EVP_CipherUpdate (and the provider's TLS AAD/tag parameters), not EVP_Cipher.
- The legacy non-provider branch that calls EVP_Cipher is only reachable when an ENGINE supplies a legacy EVP_CIPHER (tls1_meth.c legacy branch). libpq loads an ENGINE only when an application or user configures one through the sslkey engine:key syntax; no ENGINE is loaded by default.
- libssl contains two direct call xrefs to EVP_Cipher (tls1_cipher legacy, ssl3_cipher). libpq itself does not import EVP_Cipher.
- ssl3_cipher() runs only for SSLv3 record protection; libpq sets SSL_OP_NO_SSLv3 and defaults ssl_min_protocol_version to TLSv1.2.
- The binary xref count is an evidence label, not a vulnerability verdict. OpenSSL 1.1.1 and 1.0.2 are not affected per the advisory.
- Even if reachable, the advisory rates it Low severity: empty-ciphertext AEAD forgery for ChaCha20-Poly1305/AES-OCB.
