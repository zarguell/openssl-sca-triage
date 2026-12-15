#!/usr/bin/env python3
"""
openssl-sca-triage - evidence-based triage of OpenSSL CVE findings against real binaries.

For each CVE profile, the tool answers:
  1. Which OpenSSL library is bundled / linked (hash + version string)?
  2. Does that library export the vulnerable API (what a file-based SCA scanner matches)?
  3. Does any consumer in the dependency closure import that API (PE IAT / ELF-Mach-O symbols)?
  4. For CVEs reached through an internal libssl primitive (e.g. EVP_Cipher), where are the
     actual call sites inside the compiled libssl? (direct call xrefs to the IAT thunk)
  5. Does any binary reference the API name as a string (dynamic lookup by name)?

Primary target: Windows PE (x86/x64). Best effort: ELF / Mach-O dynamic symbol tables.
Only the Python standard library is required; `objdump` (GNU binutils or llvm-objdump) is
optional and only used for call-site xrefs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

TOOL_VERSION = "1.1.0"
DEFAULT_PROFILES = Path(__file__).resolve().parent / "profiles"

BIN_SUFFIXES = {".dll", ".exe", ".so", ".dylib", ".pyd", ".ocx", ".cgi"}
OPENSSL_LIB_RE = re.compile(r"^(libssl|libcrypto|ssleay|libeay)", re.IGNORECASE)
OPENSSL_VERSION_RE = re.compile(rb"OpenSSL\s+(\d+\.\d+\.\d+[A-Za-z0-9.\- ]*)")


# --------------------------------------------------------------------------- utils


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version_tuple(v: str) -> tuple[int, ...]:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", v)
    if not m:
        return (0,)
    return tuple(int(x) for x in m.groups())


def resolve_fixed_version(profile: dict, lib_version: str | None) -> tuple[str | None, str | None, bool | None]:
    """Return (effective fixed version, branch, branch_tracked) for a profile and version.

    ``fixed_versions_by_branch`` is authoritative. A branch absent from that map is
    out of scope for the profile: return no fixed version and ``branch_tracked=False``
    rather than falling back to another branch's version.
    """
    branch_map = profile.get("fixed_versions_by_branch") or {}
    if branch_map:
        if not lib_version:
            return None, None, None
        branch = ".".join(lib_version.split(".")[:2])
        if branch in branch_map:
            return branch_map[branch], branch, True
        return None, branch, False
    fallback = profile.get("fixed_version")
    return fallback, None, (True if fallback else None)


def find_objdump(machine: str) -> str | None:
    candidates = []
    if machine == "x64":
        candidates += ["x86_64-w64-mingw32-objdump", "llvm-objdump", "objdump"]
    elif machine == "x86":
        candidates += ["i686-w64-mingw32-objdump", "llvm-objdump", "objdump"]
    else:
        candidates += ["objdump", "llvm-objdump"]
    for c in candidates:
        p = shutil.which(c)
        if p:
            return p
    return None


# --------------------------------------------------------------------------- PE parser


@dataclass
class PEInfo:
    path: Path
    arch: str
    image_base: int
    imports: dict[str, list[str]]
    exports: dict[str, tuple[int, int]]  # name -> (ordinal, rva)
    sections: list[tuple[str, int, int, int, int]]
    data: bytes

    def rva_to_off(self, rva: int) -> int | None:
        for _name, va, vsize, roff, rsize in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return roff + (rva - va)
        return None

    def read_cstr(self, rva: int) -> str | None:
        off = self.rva_to_off(rva)
        if off is None:
            return None
        end = self.data.find(b"\0", off)
        if end < 0:
            return None
        return self.data[off:end].decode("utf-8", "replace")

    def imported_by(self, dll_basename: str) -> list[str] | None:
        for dll, syms in self.imports.items():
            if dll.lower() == dll_basename.lower():
                return syms
        return None


def parse_pe(path: Path) -> PEInfo | None:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe : pe + 4] != b"PE\0\0":
        return None
    _machine, nsec = struct.unpack_from("<HH", data, pe + 4)
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    is64 = magic == 0x20B
    image_base = struct.unpack_from("<Q" if is64 else "<I", data, opt + (24 if is64 else 28))[0]
    rva_off = 112 if is64 else 96
    ndirs = struct.unpack_from("<I", data, opt + rva_off - 4)[0]
    dirs = []
    for i in range(min(ndirs, 16)):
        if opt + rva_off + 8 * i + 8 > len(data):
            break
        dirs.append(struct.unpack_from("<II", data, opt + rva_off + 8 * i))

    sections: list[tuple[str, int, int, int, int]] = []
    so = opt + opt_size
    for i in range(nsec):
        o = so + 40 * i
        if o + 40 > len(data):
            break
        name = data[o : o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
        sections.append((name, va, vsize, roff, rsize))

    peinfo = PEInfo(
        path=path,
        arch="x64" if is64 else "x86",
        image_base=image_base,
        imports={},
        exports={},
        sections=sections,
        data=data,
    )

    # Imports
    if len(dirs) > 1 and dirs[1][0]:
        off = peinfo.rva_to_off(dirs[1][0])
        while off is not None and off + 20 <= len(data):
            ilt, _ts, _fc, name_rva, iat = struct.unpack_from("<IIIII", data, off)
            if not (ilt or name_rva or iat):
                break
            dll = peinfo.read_cstr(name_rva) if name_rva else None
            if not dll:
                break
            syms: list[str] = []
            t = peinfo.rva_to_off(ilt or iat)
            step = 8 if is64 else 4
            while t is not None and t + step <= len(data):
                v = struct.unpack_from("<Q" if is64 else "<I", data, t)[0]
                if v == 0:
                    break
                if v & (1 << (63 if is64 else 31)):
                    syms.append("#%d" % (v & 0xFFFF))
                else:
                    h = peinfo.rva_to_off(v & 0x7FFFFFFF)
                    if h is None:
                        break
                    end = data.find(b"\0", h + 2)
                    if end < 0:
                        break
                    syms.append(data[h + 2 : end].decode("ascii", "replace"))
                t += step
            peinfo.imports.setdefault(dll, []).extend(syms)
            off += 20

    # Exports
    if len(dirs) > 0 and dirs[0][0]:
        o = peinfo.rva_to_off(dirs[0][0])
        if o is not None and o + 40 <= len(data):
            (
                _flags,
                _ts,
                _major,
                _minor,
                _name_rva,
                base,
                _nfuncs,
                nnames,
                addr_rva,
                nameptr_rva,
                ord_rva,
            ) = struct.unpack_from("<IIHHIIIIIII", data, o)
            aoff = peinfo.rva_to_off(addr_rva)
            noff2 = peinfo.rva_to_off(nameptr_rva)
            ooff = peinfo.rva_to_off(ord_rva)
            if aoff is not None and noff2 is not None and ooff is not None:
                for i in range(min(nnames, 65536)):
                    if noff2 + 4 * i + 4 > len(data) or ooff + 2 * i + 2 > len(data):
                        break
                    nrva = struct.unpack_from("<I", data, noff2 + 4 * i)[0]
                    name = peinfo.read_cstr(nrva)
                    if not name:
                        continue
                    ordidx = struct.unpack_from("<H", data, ooff + 2 * i)[0]
                    if aoff + 4 * ordidx + 4 > len(data):
                        continue
                    frva = struct.unpack_from("<I", data, aoff + 4 * ordidx)[0]
                    peinfo.exports[name] = (base + ordidx, frva)
    return peinfo


# --------------------------------------------------------------------------- ELF / Mach-O symbol support


def read_dynamic_symbols(path: Path) -> tuple[str | None, dict[str, dict[str, list[str]]]] | None:
    """Best-effort undefined/defined dynamic symbols for ELF and Mach-O via nm/objdump.

    Returns (arch, {"imports": {lib?: [sym]}, "exports": {"": [sym]}}). Library attribution
    is not resolved here (ELF PLT does not record the providing library in symbols), so
    imports are reported keyed by "".
    """
    with path.open("rb") as f:
        magic = f.read(4)
    if magic[:4] == b"\x7fELF":
        kind = "elf"
    elif magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        kind = "macho"
    elif magic[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        kind = "macho"
    else:
        return None
    nm = shutil.which("nm") or shutil.which("llvm-nm")
    if not nm:
        return None
    imports: list[str] = []
    exports: list[str] = []
    try:
        args = [nm, "-D" if kind == "elf" else "-gU", str(path)]
        out = subprocess.run(args, capture_output=True, text=True, timeout=60).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-2] in ("U", "undefined"):
                imports.append(parts[-1].split("@")[0])
        if kind == "elf":
            out2 = subprocess.run(
                [nm, "-D", "--defined-only", str(path)],
                capture_output=True,
                text=True,
                timeout=60,
            ).stdout
            for line in out2.splitlines():
                parts = line.split()
                if parts:
                    exports.append(parts[-1].split("@")[0])
    except Exception:
        return None
    return ("elf" if kind == "elf" else "macho", {"imports": {"": imports}, "exports": {"": exports}})


# --------------------------------------------------------------------------- binary model


@dataclass
class Binary:
    path: Path
    sha256: str
    arch: str
    kind: str  # "pe" | "elf" | "macho" | "unknown"
    pe: PEInfo | None = None
    elf_macho: dict | None = None
    openssl_version: str | None = None
    has_getprocaddress: bool = False
    strings_cache: set[str] | None = None

    @property
    def name(self) -> str:
        return self.path.name

    def dependencies(self) -> list[str]:
        if self.pe:
            return list(self.pe.imports.keys())
        return []

    def all_string_tokens(self) -> set[str]:
        if self.strings_cache is not None:
            return self.strings_cache
        tokens: set[str] = set()
        if self.pe:
            data = self.pe.data
            for m in re.finditer(rb"[ -~]{4,}", data):
                tokens.add(m.group(0).decode("ascii", "replace"))
        else:
            try:
                data = self.path.read_bytes()
                for m in re.finditer(rb"[ -~]{4,}", data):
                    tokens.add(m.group(0).decode("ascii", "replace"))
            except Exception:
                pass
        self.strings_cache = tokens
        return tokens

    def imported_symbols(self, dll_name: str | None = None) -> list[str]:
        if self.pe:
            if dll_name is not None:
                return self.pe.imported_by(dll_name) or []
            out: list[str] = []
            for syms in self.pe.imports.values():
                out.extend(syms)
            return out
        if self.elf_macho:
            return self.elf_macho["imports"].get("", [])
        return []

    def exported_symbols(self) -> set[str]:
        if self.pe:
            return set(self.pe.exports.keys())
        if self.elf_macho:
            return set(self.elf_macho["exports"].get("", []))
        return set()


def load_binary(path: Path) -> Binary:
    digest = sha256_file(path)
    pe = parse_pe(path)
    if pe:
        b = Binary(path=path, sha256=digest, arch=pe.arch, kind="pe", pe=pe)
        for v in OPENSSL_VERSION_RE.findall(pe.data):
            b.openssl_version = v.decode("ascii", "replace").strip()
            break
        b.has_getprocaddress = any(
            sym == "GetProcAddress"
            for syms in pe.imports.values()
            for sym in syms
        )
        return b
    em = read_dynamic_symbols(path)
    if em:
        arch, data = em
        b = Binary(path=path, sha256=digest, arch="unknown", kind=arch, elf_macho=data)
        try:
            for v in OPENSSL_VERSION_RE.findall(path.read_bytes()):
                b.openssl_version = v.decode("ascii", "replace").strip()
                break
        except Exception:
            pass
        return b
    return Binary(path=path, sha256=digest, arch="unknown", kind="unknown")


def discover_binaries(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    out: list[Path] = []
    for root, _dirs, files in os.walk(target):
        for fn in files:
            p = Path(root) / fn
            if p.suffix.lower() in BIN_SUFFIXES and not p.name.lower().startswith("api-ms-"):
                # Cheap magic sniff
                try:
                    with p.open("rb") as f:
                        magic = f.read(4)
                except OSError:
                    continue
                if magic[:2] == b"MZ" or magic[:4] == b"\x7fELF" or magic[:4] in (
                    b"\xcf\xfa\xed\xfe",
                    b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xce",
                    b"\xfe\xed\xfa\xcf",
                    b"\xca\xfe\xba\xbe",
                    b"\xbe\xba\xfe\xca",
                ):
                    out.append(p)
    return sorted(out)


# --------------------------------------------------------------------------- call-site analysis


@dataclass
class CallSiteResult:
    function: str
    library: str | None = None
    import_rva: int | None = None
    thunk_va: int | None = None
    call_sites: list[int] = field(default_factory=list)
    method: str = "none"
    error: str | None = None


def _objdump_path(binobj: Binary) -> str | None:
    machine = "x64" if binobj.arch == "x64" else ("x86" if binobj.arch == "x86" else "other")
    return find_objdump(machine)


def find_call_sites(binobj: Binary, symbol: str, timeout: int = 300) -> CallSiteResult:
    """Locate direct call xrefs to an imported symbol inside a PE binary.

    Works by resolving the IAT slot address from the import table, finding the
    `jmp [rip+...]` (x64) / `jmp [imm32]` (x86) import thunk that references that
    slot, then counting `call <thunk>` instructions in the disassembly.
    """
    res = CallSiteResult(function=symbol, library=None)
    if binobj.kind != "pe" or binobj.pe is None:
        res.method = "unsupported-format"
        res.error = "call-site xref scan supports PE (Windows) only"
        return res
    pe = binobj.pe

    # Locate the IAT slot for the symbol
    slot_va = None
    providing_dll = None
    for dll, syms in pe.imports.items():
        if symbol in syms:
            providing_dll = dll
            # Re-walk the descriptor to get the exact thunk VA for this symbol.
            # Simpler: find IAT entry address by re-parsing import descriptors.
            slot_va = _find_iat_slot_va(pe, dll, symbol)
            break
    if slot_va is None:
        res.method = "not-imported"
        return res
    res.library = providing_dll
    res.import_rva = slot_va - pe.image_base

    objdump = _objdump_path(binobj)
    if not objdump:
        res.method = "no-objdump"
        res.error = "no objdump on PATH; cannot resolve call xrefs"
        return res

    try:
        dis = subprocess.run(
            [objdump, "-d", str(binobj.path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception as e:  # noqa: BLE001
        res.method = "objdump-error"
        res.error = str(e)
        return res
    if dis.returncode != 0:
        res.method = "objdump-error"
        res.error = (dis.stderr or "").strip()[:200]
        return res

    lines = dis.stdout.splitlines()
    slot_hex = f"0x{slot_va:x}"
    slot_hex_lower = slot_hex.lower()
    thunk_va = None
    thunk_re = re.compile(r"^\s*([0-9a-f]+):")
    for line in lines:
        low = line.lower()
        if slot_hex_lower in low and ("jmp" in low):
            m = thunk_re.match(line)
            if m:
                thunk_va = int(m.group(1), 16)
                break
    if thunk_va is None:
        res.method = "no-thunk"
        res.error = f"IAT slot {slot_hex} found in imports but no jmp thunk disassembled"
        return res
    res.thunk_va = thunk_va
    thunk_hex = f"{thunk_va:x}"
    call_re = re.compile(r"^\s*([0-9a-f]+):.*\bcall\b.*\b(?:0x)?" + re.escape(thunk_hex) + r"\b", re.IGNORECASE)
    sites = []
    for line in lines:
        m = call_re.match(line)
        if m:
            sites.append(int(m.group(1), 16))
    res.call_sites = sorted(set(sites))
    res.method = "objdump"
    return res


def _find_iat_slot_va(pe: PEInfo, dll_name: str, symbol: str) -> int | None:
    """Return the virtual address of the IAT entry for symbol from dll_name."""
    is64 = pe.arch == "x64"
    # Import directory entry
    data = pe.data
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    opt = pe_off + 24
    rva_off = 112 if is64 else 96
    imp_dir_rva = struct.unpack_from("<I", data, opt + rva_off + 8 * 1)[0]
    off = pe.rva_to_off(imp_dir_rva)
    if off is None:
        return None
    while off + 20 <= len(data):
        ilt, _ts, _fc, name_rva, iat = struct.unpack_from("<IIIII", data, off)
        if not (ilt or name_rva or iat):
            break
        name = pe.read_cstr(name_rva) if name_rva else None
        if name and name.lower() == dll_name.lower():
            t = pe.rva_to_off(ilt or iat)
            idx = 0
            step = 8 if is64 else 4
            while t is not None and t + step <= len(data):
                v = struct.unpack_from("<Q" if is64 else "<I", data, t)[0]
                if v == 0:
                    break
                if not (v & (1 << (63 if is64 else 31))):
                    h = pe.rva_to_off(v & 0x7FFFFFFF)
                    if h is not None:
                        end = data.find(b"\0", h + 2)
                        if end > 0 and data[h + 2 : end].decode("ascii", "replace") == symbol:
                            return pe.image_base + iat + idx * step
                idx += 1
                t += step
        off += 20
    return None


# --------------------------------------------------------------------------- profiles


def load_profiles(profile_dir: Path, selected: list[str] | None) -> list[dict]:
    profiles = []
    for p in sorted(profile_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text())
        except Exception as e:  # noqa: BLE001
            print(f"warning: skipping {p}: {e}", file=sys.stderr)
            continue
        if selected and data.get("id") not in selected:
            continue
        profiles.append(data)
    return profiles


# --------------------------------------------------------------------------- analysis


@dataclass
class Finding:
    cve_id: str
    title: str
    severity: str
    advisory: str
    fixed_version: str | None  # effective fix for the detected branch, when tracked
    fixed_version_branch: str | None
    fixed_version_tracked: bool | None
    library_name: str | None
    library_version: str | None
    library_fixed: bool | None
    exported_by: list[str]
    imported_by: list[tuple[str, str]]  # (binary, dll)
    internal_imports: list[tuple[str, str]]  # OpenSSL libs importing trigger API
    call_sites: list[CallSiteResult]
    dynamic_lookup_evidence: list[str]
    verdict: str
    evidence: list[str]
    notes: list[str]


def analyze(
    binaries: list[Binary],
    profiles: list[dict],
    enable_callsites: bool = True,
    verbose: bool = False,
) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    meta = {
        "tool": "openssl-sca-triage",
        "tool_version": TOOL_VERSION,
        "binary_count": len(binaries),
        "binaries": [],
    }
    for b in binaries:
        meta["binaries"].append(
            {
                "name": b.name,
                "sha256": b.sha256,
                "arch": b.arch,
                "kind": b.kind,
                "openssl_version": b.openssl_version,
                "exports_count": len(b.exported_symbols()),
                "imports": sorted(b.dependencies()),
            }
        )

    for prof in profiles:
        cve_id = prof["id"]
        trigger_apis = prof.get("trigger_apis", [])
        mechanism = prof.get("mechanism", "application_must_import")
        internal_lib_for_callsites = prof.get("callsite_library")  # e.g. "libssl"
        profile_fixed_version = prof.get("fixed_version")

        # Find OpenSSL libraries in scope
        libs = [b for b in binaries if OPENSSL_LIB_RE.match(b.name)]
        # Identify library matching the profile's component
        component = prof.get("component", "any")

        def lib_matches(b: Binary) -> bool:
            n = b.name.lower()
            if component == "libssl":
                return n.startswith("libssl")
            if component == "libcrypto":
                return n.startswith("libcrypto")
            return bool(OPENSSL_LIB_RE.match(b.name))

        scoped_libs = [b for b in libs if lib_matches(b)]
        if not scoped_libs:
            # Might be statically linked into a consumer (or unsupported format)
            findings.append(
                Finding(
                    cve_id=cve_id,
                    title=prof.get("title", ""),
                    severity=prof.get("severity", ""),
                    advisory=prof.get("advisory", ""),
                    fixed_version=None,
                    fixed_version_branch=None,
                    fixed_version_tracked=None,
                    library_name=None,
                    library_version=None,
                    library_fixed=None,
                    exported_by=[],
                    imported_by=[],
                    internal_imports=[],
                    call_sites=[],
                    dynamic_lookup_evidence=[],
                    verdict="NO_SCOPED_OPENSSL_LIBRARY",
                    evidence=["No libssl/libcrypto binary found in scan set."],
                    notes=[],
                )
            )
            continue

        # Pick the primary library (first) for version; libcrypto carries the version
        # string even when the scoped component is libssl.
        lib = scoped_libs[0]
        lib_version = lib.openssl_version
        if not lib_version:
            for other in libs:
                if other.openssl_version:
                    lib_version = other.openssl_version
                    break
        lib_fixed = None
        effective_fixed, version_branch, branch_tracked = resolve_fixed_version(prof, lib_version)
        if lib_version and effective_fixed:
            lib_fixed = version_tuple(lib_version) >= version_tuple(effective_fixed)

        exported_by = []
        for lib_obj in scoped_libs:
            for api in trigger_apis:
                if api in lib_obj.exported_symbols():
                    exported_by.append(f"{lib_obj.name}!{api}")

        # Consumer imports: any binary that imports trigger API
        imported_by: list[tuple[str, str]] = []
        internal_imports: list[tuple[str, str]] = []
        for b in binaries:
            for dll, syms in (b.pe.imports.items() if b.pe else [("", b.imported_symbols())]):
                for api in trigger_apis:
                    if api in syms:
                        # "Internal" means an OpenSSL library importing from another OpenSSL
                        # library; a consumer importing from libssl is still a consumer.
                        is_openssl = bool(OPENSSL_LIB_RE.match(b.name))
                        rec = (b.name, f"{dll}!{api}" if dll else api)
                        if is_openssl:
                            internal_imports.append(rec)
                        else:
                            imported_by.append(rec)

        # Internal call-site analysis for CVEs triggered via libssl internal primitive
        call_sites: list[CallSiteResult] = []
        if enable_callsites and mechanism == "internal_callsite" and internal_lib_for_callsites:
            callsite_symbol = prof.get("callsite_symbol") or (trigger_apis[0] if trigger_apis else None)
            if callsite_symbol:
                for lib_obj in libs:
                    if not lib_obj.name.lower().startswith(internal_lib_for_callsites):
                        continue
                    if callsite_symbol not in lib_obj.imported_symbols():
                        continue
                    cs = find_call_sites(lib_obj, callsite_symbol)
                    call_sites.append(cs)

        # String / dynamic lookup evidence
        dyn: list[str] = []
        gpa_importers: list[str] = []
        literal_hits = False
        for b in binaries:
            # Skip OpenSSL libs themselves: their export name tables contain the symbol
            # name even without runtime lookup, so string presence is not evidence of dlsym.
            if OPENSSL_LIB_RE.match(b.name):
                continue
            if b.has_getprocaddress:
                gpa_importers.append(b.name)
            toks = b.all_string_tokens()
            hits = [api for api in trigger_apis if api in toks]
            if hits:
                literal_hits = True
                dyn.append(f"{b.name}: string literal(s) {', '.join(hits)} present (possible dynamic lookup)")
        if not literal_hits:
            dyn.append("No non-OpenSSL binary in the scan set contains a string literal for the trigger APIs.")
        if gpa_importers:
            dyn.append(
                "GetProcAddress is imported by "
                + ", ".join(f"`{n}`" for n in sorted(gpa_importers))
                + ("; the trigger-API string literal(s) above are the named-lookup candidates."
                   if literal_hits else "; no trigger-API string literal was found in those binaries.")
            )
        else:
            dyn.append("No binary in the scan set imports GetProcAddress.")

        # Build verdict
        if mechanism == "internal_callsite":
            if call_sites:
                total_sites = sum(len(c.call_sites) for c in call_sites)
                if total_sites > 0:
                    verdict = f"LIBSSL_INTERNAL_CALLSITES={total_sites}"
                else:
                    verdict = "LIBSSL_IMPORTS_API_BUT_NO_DIRECT_CALL_XREFS"
            elif internal_imports:
                verdict = "LIBSSL_IMPORTS_API_NO_CALLSITE_DATA"
            else:
                verdict = "LIBSSL_DOES_NOT_IMPORT_API"
        else:
            if imported_by:
                verdict = "TRIGGER_API_IMPORTED_BY_CONSUMER"
            elif exported_by:
                verdict = "EXPORTED_BUT_NOT_IMPORTED_BY_CONSUMERS"
            else:
                verdict = "NOT_PRESENT"

        evidence: list[str] = []
        evidence.append(
            f"OpenSSL library under test: `{lib.name}` ({lib.sha256[:16]}…), "
            f"version string: `{lib_version or 'unknown'}`"
        )
        if lib_fixed is not None:
            evidence.append(
                f"Bundled OpenSSL {lib_version} vs fixed version for branch {version_branch} ({effective_fixed}): "
                + ("**upstream fix present**" if lib_fixed else "**predates upstream fix (vulnerable code present)**")
            )
        elif lib_version and branch_tracked is False:
            evidence.append(
                f"Bundled OpenSSL {lib_version}: branch {version_branch} is not tracked by this "
                "advisory profile (out of scope); upstream fix status not assessed."
            )
        elif lib_version and (profile_fixed_version or prof.get("fixed_versions_by_branch")):
            evidence.append(
                f"Bundled OpenSSL {lib_version}: fixed version unknown; upstream fix status not assessed."
            )
        if exported_by:
            evidence.append("Exported API matching SCA finding: " + ", ".join(f"`{x}`" for x in exported_by))
        elif mechanism == "internal_callsite":
            evidence.append(
                "Trigger API is not exported by the scoped library itself; it is an OpenSSL "
                "internal primitive used inside that library."
            )
        else:
            evidence.append("Trigger API(s) not exported by the scoped OpenSSL library.")
        if imported_by:
            evidence.append(
                "Consumer imports of trigger API(s): "
                + ", ".join(f"`{b} -> {dll}`" for b, dll in imported_by)
            )
        else:
            evidence.append(
                "No non-OpenSSL binary in the scan set imports any trigger API "
                f"({', '.join(trigger_apis) or 'n/a'})."
            )
        if internal_imports:
            evidence.append(
                "OpenSSL-internal imports: "
                + ", ".join(f"`{b} -> {dll}`" for b, dll in internal_imports)
            )
        for cs in call_sites:
            if cs.call_sites:
                evidence.append(
                    f"`{cs.function}` call-site xrefs in libssl: {len(cs.call_sites)} direct call(s) to import thunk "
                    f"VA `0x{cs.thunk_va:x}` at "
                    + ", ".join(f"`0x{s:x}`" for s in cs.call_sites)
                    + f" (method: {cs.method})"
                )
            elif cs.error:
                evidence.append(f"`{cs.function}` call-site scan: {cs.method} ({cs.error})")
            else:
                evidence.append(f"`{cs.function}`: no direct call xrefs found ({cs.method})")
        evidence.extend(dyn)

        findings.append(
            Finding(
                cve_id=cve_id,
                title=prof.get("title", ""),
                severity=prof.get("severity", ""),
                advisory=prof.get("advisory", ""),
                fixed_version=effective_fixed,
                fixed_version_branch=version_branch,
                fixed_version_tracked=branch_tracked,
                library_name=lib.name,
                library_version=lib_version,
                library_fixed=lib_fixed,
                exported_by=exported_by,
                imported_by=imported_by,
                internal_imports=internal_imports,
                call_sites=call_sites,
                dynamic_lookup_evidence=dyn,
                verdict=verdict,
                evidence=evidence,
                notes=prof.get("notes", []),
            )
        )
    return findings, meta


# --------------------------------------------------------------------------- reporting


def render_markdown(
    findings: list[Finding],
    meta: dict,
    profiles: list[dict],
    scan_target: str,
) -> str:
    lines: list[str] = []
    lines.append("# OpenSSL SCA triage report")
    lines.append("")
    lines.append(f"- Tool: `{meta['tool']} {meta['tool_version']}`")
    lines.append(f"- Scan target: `{scan_target}`")
    lines.append(f"- Binaries inspected: {meta['binary_count']}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| CVE | Severity | Bundled OpenSSL | Fixed? (branch) | Exported | Imported by consumer | Verdict |")
    lines.append("|---|---|---|---|---|---|---|")
    for f in findings:
        exp = "yes" if f.exported_by else "no"
        imp = "yes" if f.imported_by else "no"
        fixed = "yes" if f.library_fixed else ("no" if f.library_fixed is False else "n/a")
        if f.fixed_version:
            fixed_cell = f"{fixed} ({f.fixed_version})"
        elif f.fixed_version_tracked is False:
            fixed_cell = f"not tracked ({f.fixed_version_branch})"
        else:
            fixed_cell = "n/a"
        lines.append(
            f"| {f.cve_id} | {f.severity} | {f.library_version or 'n/a'} | {fixed_cell} | "
            f"{exp} | {imp} | `{f.verdict}` |"
        )
    lines.append("")
    lines.append("## Binaries")
    lines.append("")
    lines.append("| Binary | Arch | SHA-256 | OpenSSL | Depends on OpenSSL libs |")
    lines.append("|---|---|---|---|---|")
    for b in meta["binaries"]:
        deps = [d for d in b["imports"] if OPENSSL_LIB_RE.match(d)]
        lines.append(
            f"| `{b['name']}` | {b['arch']} | `{b['sha256']}` | {b['openssl_version'] or '-'} | "
            + (", ".join(f"`{d}`" for d in deps) if deps else "-")
            + " |"
        )
    lines.append("")
    for f in findings:
        lines.append(f"## {f.cve_id} — {f.title}")
        lines.append("")
        lines.append(f"- Severity: {f.severity}")
        if f.advisory:
            lines.append(f"- Advisory: {f.advisory}")
        if f.fixed_version:
            branch_note = f" ({f.fixed_version_branch} branch)" if f.fixed_version_branch else ""
            lines.append(f"- Fixed in OpenSSL: {f.fixed_version}{branch_note}")
        elif f.fixed_version_tracked is False:
            lines.append(f"- Fixed in OpenSSL: not tracked for branch {f.fixed_version_branch} (out of scope)")
        else:
            lines.append("- Fixed in OpenSSL: not assessed")
        lines.append(f"- Verdict: `{f.verdict}`")
        lines.append("")
        lines.append("### Binary evidence")
        lines.append("")
        for e in f.evidence:
            lines.append(f"- {e}")
        lines.append("")
        lines.append("### Reachability gate")
        lines.append("")
        for n in f.notes:
            lines.append(f"- {n}")
        lines.append("")
    return "\n".join(lines)


def finding_to_dict(f: Finding) -> dict:
    return {
        "cve": f.cve_id,
        "title": f.title,
        "severity": f.severity,
        "advisory": f.advisory,
        "fixed_version": f.fixed_version,
        "fixed_version_branch": f.fixed_version_branch,
        "fixed_version_tracked": f.fixed_version_tracked,
        "library": f.library_name,
        "library_version": f.library_version,
        "library_fixed": f.library_fixed,
        "exported": f.exported_by,
        "imported_by_consumer": f.imported_by,
        "internal_imports": f.internal_imports,
        "call_sites": [
            {
                "symbol": c.function,
                "library": c.library,
                "import_rva": c.import_rva,
                "thunk_va": c.thunk_va,
                "call_sites": [hex(s) for s in c.call_sites],
                "method": c.method,
                "error": c.error,
            }
            for c in f.call_sites
        ],
        "dynamic_lookup": f.dynamic_lookup_evidence,
        "verdict": f.verdict,
        "evidence": f.evidence,
        "notes": f.notes,
    }


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evidence-based OpenSSL SCA finding triage for compiled binaries")
    ap.add_argument("target", help="Directory or file containing binaries to scan")
    ap.add_argument("--profiles", default=str(DEFAULT_PROFILES), help="Directory of CVE profile JSON files")
    ap.add_argument("--cve", action="append", default=None, help="Only run these CVE profile IDs (repeatable)")
    ap.add_argument("--out", default=None, help="Write markdown report to this path")
    ap.add_argument("--json", dest="json_out", default=None, help="Write JSON results to this path")
    ap.add_argument("--no-callsites", action="store_true", help="Skip objdump call-site xref analysis")
    ap.add_argument(
        "--label",
        default=None,
        help="Human-readable target label for the report (default: target basename)",
    )
    ap.add_argument("--version", action="version", version=TOOL_VERSION)
    args = ap.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"error: {target} does not exist", file=sys.stderr)
        return 2
    profile_dir = Path(args.profiles)
    profiles = load_profiles(profile_dir, args.cve)
    if not profiles:
        print("error: no profiles loaded", file=sys.stderr)
        return 2

    paths = discover_binaries(target)
    if not paths:
        print("error: no binaries found", file=sys.stderr)
        return 2
    binaries = [load_binary(p) for p in paths]

    findings, meta = analyze(binaries, profiles, enable_callsites=not args.no_callsites)
    label = args.label or target.name
    meta["target_label"] = label
    md = render_markdown(findings, meta, profiles, label)
    print(md)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(md)
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "meta": meta,
                    "findings": [finding_to_dict(f) for f in findings],
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
