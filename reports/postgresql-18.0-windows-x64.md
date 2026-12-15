# OpenSSL SCA triage report

- Tool: `openssl-sca-triage 1.1.0`
- Scan target: `PostgreSQL 18.0 Windows x64 (EDB postgresql-18.0-1-windows-x64-binaries.zip)`
- Binaries inspected: 67

## Summary

| CVE | Severity | Bundled OpenSSL | Fixed? (branch) | Exported | Imported by consumer | Verdict |
|---|---|---|---|---|---|---|
| CVE-2024-4741 | Low | 3.5.3 16 Sep 2025 | yes (3.5.0) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2025-15467 | High | 3.5.3 16 Sep 2025 | no (3.5.5) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2025-9230 | Moderate | 3.5.3 16 Sep 2025 | no (3.5.4) | yes | no | `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS` |
| CVE-2026-75803 | Low | 3.5.3 16 Sep 2025 | no (3.5.8) | no | no | `LIBSSL_INTERNAL_CALLSITES=2` |

## Binaries

| Binary | Arch | SHA-256 | OpenSSL | Depends on OpenSSL libs |
|---|---|---|---|---|
| `clusterdb.exe` | x64 | `1aae4394dee45373347b3575afb14a1eda1eda599f2a1f9a39a79814e4452717` | - | - |
| `createdb.exe` | x64 | `d1c166270e64a5e4140cd0e805149fc1f36c65a83d74beafb731ab3e32f1fec6` | - | - |
| `createuser.exe` | x64 | `68cfd24dc04aa5e7c8eb637da25cfe376b0a4ebd7fd6c45a26ca31441f3710a8` | - | - |
| `dropdb.exe` | x64 | `b99ea432951cbdecf54612f9d175b4be3d6039293a99f43840f1f64b6df8ffb8` | - | - |
| `dropuser.exe` | x64 | `fe0a79cf996fb840a35321cfd00ea90a8a2e36226f46c1b6a8d36b77ead98a0d` | - | - |
| `ecpg.exe` | x64 | `d1002c1148086644558c82509da42221c7017269172fffe6fbfad3eb75347b7c` | - | - |
| `icudt77.dll` | x64 | `55fbff084b5911e567cafe1711760782bd173aa89b4d57a2be320a7f6d58a6b3` | - | - |
| `icuin77.dll` | x64 | `3160effb15521ac507d6f9fc835f3d1dfe0f3e86297b2da9439e5a3186c2f1eb` | - | - |
| `icuio77.dll` | x64 | `827a70dbcc798da04326d5e38a23c6acfc85620db6d2a7c7d9a1cfbb3f8d2e34` | - | - |
| `icutu77.dll` | x64 | `1bafc07cd8791e697442b9963a237c825272babb560607a2268aebe82ae08d59` | - | - |
| `icuuc77.dll` | x64 | `a1fb6aafc268a46babf0cd7cf1c2827c083227bd61424355a61fc8bddf4709f5` | - | - |
| `initdb.exe` | x64 | `340221ace1b2abcfe036c66da3af6a92839a2bc8d7c5756a5d57d0a64496768b` | - | - |
| `libcrypto-3-x64.dll` | x64 | `23a97c88a8bf0cd6be206f7afbd1572b6f73494bbe22603004734ac6b5f94157` | 3.5.3 16 Sep 2025 | - |
| `libcurl.dll` | x64 | `3d9b2f542aad28297e4833d247954796d05ed89e7168d33518c91626ba9e9062` | - | - |
| `libecpg.dll` | x64 | `a55159c9d41c104d4f7616099701b3ed65c0d5b0ae2a72772a2d6aebb0dc3c4d` | - | - |
| `libecpg_compat.dll` | x64 | `3864cc8c787d0b66c4ff432bdbcfff31c4e415ecc75d59179dc93567a0a59ec1` | - | - |
| `libiconv-2.dll` | x64 | `d611f0bef9d06c2892ad2529c094c7e2da5cbd6659ebfb1edd6bf22840cb44c5` | - | - |
| `libintl-9.dll` | x64 | `1125ac8dc0c4f5c3ed4712e0d8ad29474099fcb55bb0e563a352ce9d03ef1d78` | - | - |
| `liblz4.dll` | x64 | `096af775241b3bd4b1c3d79c83b103bb8f02da54ec4cd76c5d49eef61a68ad01` | - | - |
| `libpgtypes.dll` | x64 | `6398f1999745e7000e0be225113dbacab265e3304ee6efd5d566602a08e7852d` | - | - |
| `libpq.dll` | x64 | `8f571d54f1122a59c5b173238370a50905ef87c1f2eff5518424fd1a009cbb80` | - | `libcrypto-3-x64.dll`, `libssl-3-x64.dll` |
| `libssl-3-x64.dll` | x64 | `079339e12f578c1b9a19fe673497708dd3cf5791c3539056d1d52f0bba7e5bcd` | - | `libcrypto-3-x64.dll` |
| `libwinpthread-1.dll` | x64 | `ffe2d56375bb4e8bdee9037df6befc5016ddd8871d0d85027314dd5792f8fdc9` | - | - |
| `libxml2.dll` | x64 | `e23d110393a47bc500a0efca37b5565372e65523c413e9d548dff51284dd84fa` | - | - |
| `libxslt.dll` | x64 | `a073cb5ce97936ad57bed825378552c3c10ab15f34e7164094d5282283e3228c` | - | - |
| `libzstd.dll` | x64 | `70a7eff9e264322df7c5ebe862436914fb56ec3ce2826429bff505ea06db4fdb` | - | - |
| `oid2name.exe` | x64 | `faf3d9ce9f31a1f5cf800e438f74f8e75a92393cadc3ae18f65790472bdead31` | - | - |
| `pg_amcheck.exe` | x64 | `ffb853bb06be3f9b27590f8ce3f8ed2eba019b8e65e240b394c30ff7b93fdea7` | - | - |
| `pg_archivecleanup.exe` | x64 | `0617798fe9110c57229c1a3e2f3deccb5bdc5aeeedca6a03aaeaeebca83affe5` | - | - |
| `pg_basebackup.exe` | x64 | `877508c96557d21ada5fc0e2704a7b1a05aed8d9df119eba65087cc266e3bebd` | - | - |
| `pg_checksums.exe` | x64 | `fced64f456b8946330bdc7b0ffb617442c322f4100f671bd0e5337c7c55903f3` | - | - |
| `pg_combinebackup.exe` | x64 | `ebd0e98992b8f8ccf29f4362fec73654c9c156c91cd9de41008a98cbc9d3072a` | - | `libcrypto-3-x64.dll` |
| `pg_config.exe` | x64 | `ee6958969e97b3f2ffe1c5e205df256bf79cd9ed4bd4025429beb57e275e01ee` | - | - |
| `pg_controldata.exe` | x64 | `2ae3f5468f80c299191afef85205c3319833a272f9b2154658ea4c0d0eadb0db` | - | - |
| `pg_createsubscriber.exe` | x64 | `bd847c645c18e6475342a256c2ff80ae4003ce5e54c63092058c8ef69815a4d0` | - | - |
| `pg_ctl.exe` | x64 | `436f0f658c070edaba20dd9505e5c75a15c2a6a5d62cad73e271e9f4fcc55f5f` | - | - |
| `pg_dump.exe` | x64 | `12bf643e37358e050cc821e25e67345bb1f0ed7d0018e8d11ff761068e9b459c` | - | `libcrypto-3-x64.dll` |
| `pg_dumpall.exe` | x64 | `b1b0cb1b2a4923e10eb4c4336536b32523a8fe4f62a35117fea55748f4457743` | - | `libcrypto-3-x64.dll` |
| `pg_isready.exe` | x64 | `f93408d4f18458fc806422d21aa92954d8066bcb251883c95018f6d404fe47bb` | - | - |
| `pg_receivewal.exe` | x64 | `b0ccf0213d07e586e857c03e078f2ce5f050918dfaeeecb40937165847d13c66` | - | - |
| `pg_recvlogical.exe` | x64 | `2d539e2b39cdc3c0f53bd28d1586c57e0fb02f7c1768da7b91c8d8ab4189c489` | - | - |
| `pg_resetwal.exe` | x64 | `b682828de0e8112613063e520b7842f87b9eb19f858fa5e70594e83aeca782de` | - | - |
| `pg_restore.exe` | x64 | `a0633a6a392a76008f6a1b8c7cb4a37b242a56a60820b2e435f7f0f3a63751d2` | - | `libcrypto-3-x64.dll` |
| `pg_rewind.exe` | x64 | `026909f3599e68db62310541bbe840670ab83edcde01e1887ccead60f2a29fef` | - | - |
| `pg_test_fsync.exe` | x64 | `49adc0c7064521dd4fc0939b909d1b293adbd4accaaa58aa732f695aa6812d81` | - | - |
| `pg_test_timing.exe` | x64 | `0c3ceaa230a691334a08cb8846d729e199e193e4a09c89ae6e802cbf971d70c3` | - | - |
| `pg_upgrade.exe` | x64 | `4a7c1edf60430dd4a808a4ddd811ccf41da12f67aca9fbcd23fcf0e0b28fff0e` | - | - |
| `pg_verifybackup.exe` | x64 | `eff826a81bed1dc67fb0c4bb68558c4e54957a467cee78628bcf661eeab13be7` | - | `libcrypto-3-x64.dll` |
| `pg_waldump.exe` | x64 | `c76f5556fff76fbe230c7a92c9cfe75685b1c7b99032c241cb8a853007c7b160` | - | - |
| `pg_walsummary.exe` | x64 | `5807fb6e74f99c5442afa9c68508167e0e28023e2f741cffe276978ff763d0d8` | - | - |
| `pgbench.exe` | x64 | `522724aaa9d0d45d39e77928696a78cfc29e7364c84eb0b28100c9d25da5b0f6` | - | `libcrypto-3-x64.dll` |
| `postgres.exe` | x64 | `f6d1141efa9cbb8ae209a25e31f748ba1bfe40ec892f0602b01b6cc161ffbfbe` | - | `libcrypto-3-x64.dll`, `libssl-3-x64.dll` |
| `psql.exe` | x64 | `5a9612603ec375cddd17d3c80a1abce0af2a7ca81027313d86e3343f7bba0595` | - | - |
| `reindexdb.exe` | x64 | `ea140f38cb33d6bbfdbb112ca9edf1ce947673afea37e9a75af15fb1ac5d6faf` | - | - |
| `stackbuilder.exe` | x64 | `9bf2b3407ac154f986685b480d0d5689c806d78ac0c79501d92e394218584a92` | - | - |
| `testplug.dll` | x64 | `fcb8ba269e6e3bf099fedcb60abb3a822d426dbff53efa6780a2cd3901c98ca3` | - | - |
| `vacuumdb.exe` | x64 | `23a735bc182ae91e854bf2df6395a311904f044a68aaa6258a4fc0b2e0eb3703` | - | - |
| `vacuumlo.exe` | x64 | `00dac1d6e4ea7765014efcffc67727ab4b0c73def5754f5bb0434b47eaa4f94b` | - | - |
| `wxbase328u_net_vc_x64_custom.dll` | x64 | `6c520a537f4ab8e18da8bb77947e022daf07997be84febdf0b462da6e3b1246f` | - | - |
| `wxbase328u_vc_x64_custom.dll` | x64 | `6428f560778dab4734e99682537dc817d3bf5744da823efa6504c3e068ee82c5` | - | - |
| `wxbase328u_xml_vc_x64_custom.dll` | x64 | `dc43a3150f9c792c01ef9a2f4fe136415445b7874c0ac04c66fcc1a8aac65d7d` | - | - |
| `wxmsw328u_adv_vc_x64_custom.dll` | x64 | `456303cf108a4f0821405a449f5e594df562f2a97411aecd611db006fd88a544` | - | - |
| `wxmsw328u_aui_vc_x64_custom.dll` | x64 | `896e334b6e50d4a43652fdbe6ebea6429e9061cce0775013265e665fa3acd7d7` | - | - |
| `wxmsw328u_core_vc_x64_custom.dll` | x64 | `0545358c18e5e8f1ca01d0c5b6ea6e2b6ac2a21adb034c3d94813c1ca3ea2a27` | - | - |
| `wxmsw328u_html_vc_x64_custom.dll` | x64 | `5796a8f505a8910d84cf130e08c18c36acd6056ea3d1f219609cb0904b523663` | - | - |
| `wxmsw328u_xrc_vc_x64_custom.dll` | x64 | `f818ee44304624de0f18448873e3eae7572fb250bfd0a883b11a0f8e90b7015f` | - | - |
| `zlib1.dll` | x64 | `8af75452efadd51320a71cc1db155f5cbc6bbc860d4473940ebc6de5ac662e68` | - | - |

## CVE-2024-4741 — Use-after-free in SSL_free_buffers

- Severity: Low
- Advisory: https://openssl-library.org/news/secadv/20240528.txt
- Fixed in OpenSSL: 3.5.0 (3.5 branch)
- Verdict: `EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS`

### Binary evidence

- OpenSSL library under test: `libssl-3-x64.dll` (079339e12f578c1b…), version string: `3.5.3 16 Sep 2025`
- Bundled OpenSSL 3.5.3 16 Sep 2025 vs fixed version for branch 3.5 (3.5.0): **upstream fix present**
- Exported API matching SCA finding: `libssl-3-x64.dll!SSL_free_buffers`
- No non-OpenSSL binary in the scan set imports any trigger API (SSL_free_buffers).
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `clusterdb.exe`, `createdb.exe`, `createuser.exe`, `dropdb.exe`, `dropuser.exe`, `ecpg.exe`, `icuuc77.dll`, `initdb.exe`, `libcurl.dll`, `libintl-9.dll`, `libpq.dll`, `libwinpthread-1.dll`, `libxml2.dll`, `libzstd.dll`, `oid2name.exe`, `pg_amcheck.exe`, `pg_archivecleanup.exe`, `pg_basebackup.exe`, `pg_checksums.exe`, `pg_combinebackup.exe`, `pg_config.exe`, `pg_controldata.exe`, `pg_createsubscriber.exe`, `pg_ctl.exe`, `pg_dump.exe`, `pg_dumpall.exe`, `pg_isready.exe`, `pg_receivewal.exe`, `pg_recvlogical.exe`, `pg_resetwal.exe`, `pg_restore.exe`, `pg_rewind.exe`, `pg_test_fsync.exe`, `pg_test_timing.exe`, `pg_upgrade.exe`, `pg_verifybackup.exe`, `pg_waldump.exe`, `pg_walsummary.exe`, `pgbench.exe`, `postgres.exe`, `psql.exe`, `reindexdb.exe`, `vacuumdb.exe`, `vacuumlo.exe`, `wxbase328u_net_vc_x64_custom.dll`, `wxbase328u_vc_x64_custom.dll`; no trigger-API string literal was found in those binaries.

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

- OpenSSL library under test: `libcrypto-3-x64.dll` (23a97c88a8bf0cd6…), version string: `3.5.3 16 Sep 2025`
- Bundled OpenSSL 3.5.3 16 Sep 2025 vs fixed version for branch 3.5 (3.5.5): **predates upstream fix (vulnerable code present)**
- Exported API matching SCA finding: `libcrypto-3-x64.dll!CMS_decrypt`, `libcrypto-3-x64.dll!CMS_AuthEnvelopedData_create_ex`, `libcrypto-3-x64.dll!CMS_ContentInfo_new`, `libcrypto-3-x64.dll!CMS_ContentInfo_new_ex`
- No non-OpenSSL binary in the scan set imports any trigger API (CMS_decrypt, CMS_AuthEnvelopedData_create_ex, CMS_ContentInfo_new, CMS_ContentInfo_new_ex).
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `clusterdb.exe`, `createdb.exe`, `createuser.exe`, `dropdb.exe`, `dropuser.exe`, `ecpg.exe`, `icuuc77.dll`, `initdb.exe`, `libcurl.dll`, `libintl-9.dll`, `libpq.dll`, `libwinpthread-1.dll`, `libxml2.dll`, `libzstd.dll`, `oid2name.exe`, `pg_amcheck.exe`, `pg_archivecleanup.exe`, `pg_basebackup.exe`, `pg_checksums.exe`, `pg_combinebackup.exe`, `pg_config.exe`, `pg_controldata.exe`, `pg_createsubscriber.exe`, `pg_ctl.exe`, `pg_dump.exe`, `pg_dumpall.exe`, `pg_isready.exe`, `pg_receivewal.exe`, `pg_recvlogical.exe`, `pg_resetwal.exe`, `pg_restore.exe`, `pg_rewind.exe`, `pg_test_fsync.exe`, `pg_test_timing.exe`, `pg_upgrade.exe`, `pg_verifybackup.exe`, `pg_waldump.exe`, `pg_walsummary.exe`, `pgbench.exe`, `postgres.exe`, `psql.exe`, `reindexdb.exe`, `vacuumdb.exe`, `vacuumlo.exe`, `wxbase328u_net_vc_x64_custom.dll`, `wxbase328u_vc_x64_custom.dll`; no trigger-API string literal was found in those binaries.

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

- OpenSSL library under test: `libcrypto-3-x64.dll` (23a97c88a8bf0cd6…), version string: `3.5.3 16 Sep 2025`
- Bundled OpenSSL 3.5.3 16 Sep 2025 vs fixed version for branch 3.5 (3.5.4): **predates upstream fix (vulnerable code present)**
- Exported API matching SCA finding: `libcrypto-3-x64.dll!CMS_decrypt`, `libcrypto-3-x64.dll!CMS_EncryptedData_decrypt`, `libcrypto-3-x64.dll!CMS_decrypt_set1_password`, `libcrypto-3-x64.dll!CMS_decrypt_set1_pkey`
- No non-OpenSSL binary in the scan set imports any trigger API (CMS_decrypt, CMS_EncryptedData_decrypt, CMS_decrypt_set1_password, CMS_decrypt_set1_pkey).
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `clusterdb.exe`, `createdb.exe`, `createuser.exe`, `dropdb.exe`, `dropuser.exe`, `ecpg.exe`, `icuuc77.dll`, `initdb.exe`, `libcurl.dll`, `libintl-9.dll`, `libpq.dll`, `libwinpthread-1.dll`, `libxml2.dll`, `libzstd.dll`, `oid2name.exe`, `pg_amcheck.exe`, `pg_archivecleanup.exe`, `pg_basebackup.exe`, `pg_checksums.exe`, `pg_combinebackup.exe`, `pg_config.exe`, `pg_controldata.exe`, `pg_createsubscriber.exe`, `pg_ctl.exe`, `pg_dump.exe`, `pg_dumpall.exe`, `pg_isready.exe`, `pg_receivewal.exe`, `pg_recvlogical.exe`, `pg_resetwal.exe`, `pg_restore.exe`, `pg_rewind.exe`, `pg_test_fsync.exe`, `pg_test_timing.exe`, `pg_upgrade.exe`, `pg_verifybackup.exe`, `pg_waldump.exe`, `pg_walsummary.exe`, `pgbench.exe`, `postgres.exe`, `psql.exe`, `reindexdb.exe`, `vacuumdb.exe`, `vacuumlo.exe`, `wxbase328u_net_vc_x64_custom.dll`, `wxbase328u_vc_x64_custom.dll`; no trigger-API string literal was found in those binaries.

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

- OpenSSL library under test: `libssl-3-x64.dll` (079339e12f578c1b…), version string: `3.5.3 16 Sep 2025`
- Bundled OpenSSL 3.5.3 16 Sep 2025 vs fixed version for branch 3.5 (3.5.8): **predates upstream fix (vulnerable code present)**
- Trigger API is not exported by the scoped library itself; it is an OpenSSL internal primitive used inside that library.
- No non-OpenSSL binary in the scan set imports any trigger API (EVP_Cipher).
- OpenSSL-internal imports: `libssl-3-x64.dll -> libcrypto-3-x64.dll!EVP_Cipher`
- `EVP_Cipher` call-site xrefs in libssl: 2 direct call(s) to import thunk VA `0x1800e8737` at `0x1800aa436`, `0x1800acc70` (method: objdump)
- No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.
- GetProcAddress is imported by `clusterdb.exe`, `createdb.exe`, `createuser.exe`, `dropdb.exe`, `dropuser.exe`, `ecpg.exe`, `icuuc77.dll`, `initdb.exe`, `libcurl.dll`, `libintl-9.dll`, `libpq.dll`, `libwinpthread-1.dll`, `libxml2.dll`, `libzstd.dll`, `oid2name.exe`, `pg_amcheck.exe`, `pg_archivecleanup.exe`, `pg_basebackup.exe`, `pg_checksums.exe`, `pg_combinebackup.exe`, `pg_config.exe`, `pg_controldata.exe`, `pg_createsubscriber.exe`, `pg_ctl.exe`, `pg_dump.exe`, `pg_dumpall.exe`, `pg_isready.exe`, `pg_receivewal.exe`, `pg_recvlogical.exe`, `pg_resetwal.exe`, `pg_restore.exe`, `pg_rewind.exe`, `pg_test_fsync.exe`, `pg_test_timing.exe`, `pg_upgrade.exe`, `pg_verifybackup.exe`, `pg_waldump.exe`, `pg_walsummary.exe`, `pgbench.exe`, `postgres.exe`, `psql.exe`, `reindexdb.exe`, `vacuumdb.exe`, `vacuumlo.exe`, `wxbase328u_net_vc_x64_custom.dll`, `wxbase328u_vc_x64_custom.dll`; no trigger-API string literal was found in those binaries.

### Reachability gate

- EVP_Cipher itself is exported by libcrypto; the buggy callbacks are the ChaCha20-Poly1305 and AES-OCB provider ciphers.
- In OpenSSL 3.x every built-in TLS cipher is a provider cipher: tls1_cipher() sets provided=(EVP_CIPHER_get0_provider(enc)!=NULL) and uses EVP_CipherUpdate (and the provider's TLS AAD/tag parameters), not EVP_Cipher.
- The legacy non-provider branch that calls EVP_Cipher is only reachable when an ENGINE supplies a legacy EVP_CIPHER (tls1_meth.c legacy branch). libpq loads an ENGINE only when an application or user configures one through the sslkey engine:key syntax; no ENGINE is loaded by default.
- libssl contains two direct call xrefs to EVP_Cipher (tls1_cipher legacy, ssl3_cipher). libpq itself does not import EVP_Cipher.
- ssl3_cipher() runs only for SSLv3 record protection; libpq sets SSL_OP_NO_SSLv3 and defaults ssl_min_protocol_version to TLSv1.2.
- The binary xref count is an evidence label, not a vulnerability verdict. OpenSSL 1.1.1 and 1.0.2 are not affected per the advisory.
- Even if reachable, the advisory rates it Low severity: empty-ciphertext AEAD forgery for ChaCha20-Poly1305/AES-OCB.
