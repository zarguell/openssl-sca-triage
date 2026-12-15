"""Build tiny synthetic PE files for tests.

No compiler or real DLL is needed: the builder lays out a minimal PE32/PE32+ header,
one .rdata section, import descriptors (ILT + IAT + hint/name entries), an export
table, and arbitrary strings.
"""

from __future__ import annotations

import struct
from pathlib import Path


class _Rdata:
    def __init__(self, rva: int) -> None:
        self.rva = rva
        self.buf = bytearray()

    @property
    def off(self) -> int:
        return self.rva + len(self.buf)

    def align(self, n: int = 4) -> None:
        while len(self.buf) % n:
            self.buf.append(0)

    def add(self, data: bytes, align: int = 4) -> int:
        self.align(align)
        rva = self.rva + len(self.buf)
        self.buf.extend(data)
        return rva

    def add_cstr(self, text: str) -> int:
        return self.add(text.encode("ascii") + b"\0", align=2)


def build_pe(
    path: Path,
    *,
    arch: str = "x64",
    imports: dict[str, list[str]] | None = None,
    exports: list[str] | None = None,
    strings: list[str] | None = None,
) -> Path:
    """Write a minimal PE file and return its path.

    ``imports`` maps DLL name -> imported symbol names. ``exports`` are named exports
    with sequential ordinals starting at 1. ``strings`` are embedded as NUL-terminated
    ASCII blobs in .rdata.
    """
    imports = imports or {}
    exports = exports or []
    strings = strings or []
    is64 = arch == "x64"
    rva_base = 0x1000
    rdata = _Rdata(rva_base)

    # Strings (e.g. an OpenSSL version banner).
    for text in strings:
        rdata.add_cstr(text)

    # Imports: build hint/name entries, ILT/IAT arrays, and descriptors.
    rdata.align(4)
    desc_size = 20 * (len(imports) + 1)
    rdata.buf.extend(b"\0" * desc_size)

    descriptors = []
    step = 8 if is64 else 4
    for dll, syms in imports.items():
        name_rva = rdata.add_cstr(dll)
        thunk_rvas = []
        for idx, sym in enumerate(syms):
            hn = struct.pack("<H", idx) + sym.encode("ascii") + b"\0"
            thunk_rvas.append(rdata.add(hn, align=2))
        ilt_rva = rdata.add(b"".join(struct.pack("<Q" if is64 else "<I", t) for t in thunk_rvas) + b"\0" * step, align=8 if is64 else 4)
        iat_rva = rdata.add(b"".join(struct.pack("<Q" if is64 else "<I", t) for t in thunk_rvas) + b"\0" * step, align=8 if is64 else 4)
        descriptors.append((ilt_rva, name_rva, iat_rva))
    rdata.align(4)
    import_dir_rva = rdata.off
    for ilt_rva, name_rva, iat_rva in descriptors:
        rdata.add(struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, iat_rva), align=4)
    rdata.add(b"\0" * 20, align=4)

    # Exports.
    export_dir_rva = 0
    if exports:
        dll_name_rva = rdata.add_cstr("synthetic.dll")
        funcs_rva = rdata.add(b"".join(struct.pack("<I", rdata.rva) for _ in exports), align=4)
        name_rvas = [rdata.add_cstr(name) for name in exports]
        names_rva = rdata.add(b"".join(struct.pack("<I", n) for n in name_rvas), align=4)
        ords_rva = rdata.add(b"".join(struct.pack("<H", i) for i in range(len(exports))), align=2)
        rdata.align(4)
        export_dir_rva = rdata.off
        rdata.add(
            struct.pack(
                "<IIHHIIIIIII",
                0,
                0,
                0,
                0,
                dll_name_rva,
                1,
                len(exports),
                len(exports),
                funcs_rva,
                names_rva,
                ords_rva,
            ),
            align=4,
        )

    rdata.align(0x200)
    raw_data = bytes(rdata.buf)

    file_header_off = 0x40
    opt_size = 0xF0 if is64 else 0xE0
    sec_table_off = file_header_off + 24 + opt_size
    raw_off = ((sec_table_off + 40) + 0x1FF) & ~0x1FF

    out = bytearray(raw_off)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, file_header_off)
    out[file_header_off : file_header_off + 4] = b"PE\0\0"
    struct.pack_into("<HH", out, file_header_off + 4, 0x8664 if is64 else 0x14C, 1)
    struct.pack_into("<H", out, file_header_off + 20, opt_size)

    opt = file_header_off + 24
    struct.pack_into("<H", out, opt, 0x20B if is64 else 0x10B)
    if is64:
        struct.pack_into("<Q", out, opt + 24, 0x180000000)
        rva_off = 112
    else:
        struct.pack_into("<I", out, opt + 28, 0x10000000)
        rva_off = 96
    struct.pack_into("<I", out, opt + rva_off - 4, 16)
    struct.pack_into("<II", out, opt + rva_off, export_dir_rva, 40 if exports else 0)
    struct.pack_into("<II", out, opt + rva_off + 8, import_dir_rva, 20 * (len(imports) + 1))

    sec = sec_table_off
    out[sec : sec + 8] = b".rdata\0\0"
    struct.pack_into("<IIII", out, sec + 8, len(raw_data), rva_base, len(raw_data), raw_off)
    struct.pack_into("<I", out, sec + 36, 0x40000040)

    out.extend(raw_data)
    path.write_bytes(bytes(out))
    return path
