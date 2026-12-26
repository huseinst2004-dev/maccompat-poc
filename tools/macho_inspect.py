#!/usr/bin/env python3
"""macho_inspect.py - minimal, dependency-free Mach-O inspector (PoC item 3a).

Validates magic, CPU type, file type; walks load commands and reports
segments, LC_LOAD_DYLIB-family imports, LC_MAIN/UNIXTHREAD entry, build
version, code-signature presence, and dyld-info/chained-fixups presence.
Handles thin 32/64-bit (either endianness) and fat/universal files.

It only READS. It never executes anything from the input.
Usage: python macho_inspect.py <file> [--json]
"""
from __future__ import annotations
import json, struct, sys
from dataclasses import dataclass, field, asdict

# ---- magics -----------------------------------------------------------------
MH_MAGIC, MH_CIGAM = 0xFEEDFACE, 0xCEFAEDFE
MH_MAGIC_64, MH_CIGAM_64 = 0xFEEDFACF, 0xCFFAEDFE
FAT_MAGIC, FAT_CIGAM = 0xCAFEBABE, 0xBEBAFECA
FAT_MAGIC_64, FAT_CIGAM_64 = 0xCAFEBABF, 0xBFBAFECA

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPES = {7: "x86", 7 | CPU_ARCH_ABI64: "x86_64",
             12: "arm", 12 | CPU_ARCH_ABI64: "arm64"}
FILE_TYPES = {1: "OBJECT", 2: "EXECUTE", 3: "FVMLIB", 4: "CORE", 5: "PRELOAD",
              6: "DYLIB", 7: "DYLINKER", 8: "BUNDLE", 9: "DYLIB_STUB",
              10: "DSYM", 11: "KEXT_BUNDLE"}

# ---- load commands ----------------------------------------------------------
LC_REQ_DYLD = 0x80000000
LC = {0x1: "SEGMENT", 0x2: "SYMTAB", 0x4: "THREAD", 0x5: "UNIXTHREAD",
      0xB: "DYSYMTAB", 0xC: "LOAD_DYLIB", 0xD: "ID_DYLIB", 0xE: "LOAD_DYLINKER",
      0x19: "SEGMENT_64", 0x1B: "UUID", 0x1D: "CODE_SIGNATURE",
      0x1E: "SEGMENT_SPLIT_INFO", 0x21: "ENCRYPTION_INFO", 0x22: "DYLD_INFO",
      0x24: "VERSION_MIN_MACOSX", 0x25: "VERSION_MIN_IPHONEOS",
      0x26: "FUNCTION_STARTS", 0x29: "DATA_IN_CODE", 0x2A: "SOURCE_VERSION",
      0x2C: "ENCRYPTION_INFO_64", 0x32: "BUILD_VERSION",
      0x80000018: "LOAD_WEAK_DYLIB", 0x8000001F: "REEXPORT_DYLIB",
      0x80000022: "DYLD_INFO_ONLY", 0x80000028: "MAIN",
      0x8000001A: "LAZY_LOAD_DYLIB" , 0x80000034: "DYLD_EXPORTS_TRIE",
      0x80000033: "DYLD_CHAINED_FIXUPS", 0x8000001C: "RPATH"}
DYLIB_CMDS = {0xC, 0x80000018, 0x8000001F, 0x8000001A}
PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 6: "MacCatalyst",
             7: "iOSSimulator"}


class MachOError(Exception):
    """Raised for structurally invalid input (never for unknown-but-valid)."""


@dataclass
class Segment:
    name: str; vmaddr: int; vmsize: int; fileoff: int; filesize: int
    prot: str; nsects: int


@dataclass
class Image:
    arch: str = "?"; cputype: int = 0; filetype: str = "?"; bits: int = 64
    big_endian: bool = False; flags: int = 0
    segments: list = field(default_factory=list)
    dylibs: list = field(default_factory=list)      # (kind, install_name, cur_ver)
    rpaths: list = field(default_factory=list)
    entry: dict = field(default_factory=dict)
    platform: str = ""; minos: str = ""
    has_code_signature: bool = False
    encrypted: bool = False       # cryptid != 0 -> FairPlay/App Store DRM
    fixups: str = "none"          # none | dyld_info | chained
    dyld_path: str = ""
    undefined: list = field(default_factory=list)   # (symbol, lib_ordinal) imported symbols
    warnings: list = field(default_factory=list)


def _ver(v: int) -> str:
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def _prot(p: int) -> str:
    return ("r" if p & 1 else "-") + ("w" if p & 2 else "-") + ("x" if p & 4 else "-")


def _undefined_symbols(buf, base, e, is64, symoff, nsyms, stroff, strsize):
    """Return [(name, lib_ordinal)] for undefined external symbols (the imports).

    Offsets are relative to the start of this slice. Everything is bounds
    checked: a lying header raises MachOError rather than reading garbage.
    lib_ordinal: 1-based index into the dylib list; 0xFE = flat lookup,
    0xFF = executable itself, 0 = self/unspecified.
    """
    esz = 16 if is64 else 12
    if nsyms > 1_000_000 or base + symoff + nsyms * esz > len(buf):
        raise MachOError("symbol table out of bounds")
    if base + stroff + strsize > len(buf):
        raise MachOError("string table out of bounds")
    out = []
    for i in range(nsyms):
        strx, ntype, _nsect, ndesc = struct.unpack_from(e + "IBBH", buf, base + symoff + i * esz)
        if ntype & 0xE0:               # N_STAB debug entry
            continue
        if (ntype & 0x0E) == 0 and (ntype & 1):      # N_UNDF | N_EXT
            if strx >= strsize:
                raise MachOError("symbol name offset outside string table")
            s = base + stroff + strx
            out.append((_cstr(buf[s: base + stroff + strsize]), (ndesc >> 8) & 0xFF))
    return out


def parse_thin(buf: bytes, base: int = 0) -> Image:
    """Parse one thin Mach-O image located at buf[base:].

    Any struct.error from a truncated/lying structure is reported as MachOError,
    so callers only ever need to handle one exception type.
    """
    try:
        return _parse_thin(buf, base)
    except struct.error as ex:
        raise MachOError(f"truncated or inconsistent structure: {ex}") from None


def _parse_thin(buf: bytes, base: int) -> Image:
    if len(buf) - base < 28:
        raise MachOError("truncated: smaller than a mach_header")
    magic_le = struct.unpack_from("<I", buf, base)[0]
    if magic_le in (MH_MAGIC, MH_MAGIC_64):
        e, big = "<", False
    elif magic_le in (MH_CIGAM, MH_CIGAM_64):
        e, big = ">", True
    else:
        raise MachOError(f"bad magic 0x{magic_le:08X}")
    is64 = magic_le in (MH_MAGIC_64, MH_CIGAM_64)
    hdr_size = 32 if is64 else 28
    if len(buf) - base < hdr_size:
        raise MachOError("truncated: smaller than a mach_header")
    hdr = "7I" if not is64 else "8I"
    vals = struct.unpack_from(e + hdr, buf, base)
    cputype, _sub, ftype, ncmds, sizeofcmds, flags = vals[1:7]
    img = Image(arch=CPU_TYPES.get(cputype, f"cpu0x{cputype:X}"), cputype=cputype,
                filetype=FILE_TYPES.get(ftype, f"type{ftype}"), bits=64 if is64 else 32,
                big_endian=big, flags=flags)
    if cputype not in CPU_TYPES:
        img.warnings.append("unknown CPU type")
    end = base + hdr_size + sizeofcmds
    if end > len(buf):
        raise MachOError("load commands extend past end of file")
    off = base + hdr_size
    for i in range(ncmds):
        if off + 8 > end:
            raise MachOError(f"load command {i} header out of bounds")
        cmd, cmdsize = struct.unpack_from(e + "II", buf, off)
        # cmdsize must cover header, be 4/8-aligned, and stay in bounds.
        if cmdsize < 8 or off + cmdsize > end or cmdsize % 4:
            raise MachOError(f"load command {i} (0x{cmd:X}) has bad cmdsize {cmdsize}")
        body = off
        if cmd in (0x1, 0x19):
            if cmd == 0x19:
                n, va, vs, fo, fs, _mx, ip, ns, _fl = struct.unpack_from(e + "16sQQQQiiII", buf, body + 8)
            else:
                n, va, vs, fo, fs, _mx, ip, ns, _fl = struct.unpack_from(e + "16sIIIIiiII", buf, body + 8)
            img.segments.append(Segment(_cstr(n), va, vs, fo, fs, _prot(ip), ns))
        elif cmd in DYLIB_CMDS:
            name_off, _ts, cur, _compat = struct.unpack_from(e + "IIII", buf, body + 8)
            if name_off >= cmdsize:
                raise MachOError("dylib name offset outside command")
            name = _cstr(buf[body + name_off: body + cmdsize])
            img.dylibs.append((LC[cmd], name, _ver(cur)))
        elif cmd == 0x1C or cmd == 0x8000001C:      # RPATH
            po = struct.unpack_from(e + "I", buf, body + 8)[0]
            img.rpaths.append(_cstr(buf[body + po: body + cmdsize]))
        elif cmd == 0xE:                            # LOAD_DYLINKER
            po = struct.unpack_from(e + "I", buf, body + 8)[0]
            img.dyld_path = _cstr(buf[body + po: body + cmdsize])
        elif cmd == 0x80000028:                     # LC_MAIN
            eo, ss = struct.unpack_from(e + "QQ", buf, body + 8)
            img.entry = {"kind": "LC_MAIN", "entryoff": eo, "stacksize": ss}
        elif cmd == 0x5:                            # UNIXTHREAD (static/legacy)
            img.entry = {"kind": "LC_UNIXTHREAD"}
        elif cmd == 0x32:                           # BUILD_VERSION
            plat, minos, _sdk, _nt = struct.unpack_from(e + "IIII", buf, body + 8)
            img.platform, img.minos = PLATFORMS.get(plat, f"platform{plat}"), _ver(minos)
        elif cmd in (0x24, 0x25):                   # VERSION_MIN_*
            v = struct.unpack_from(e + "I", buf, body + 8)[0]
            img.platform = "macOS" if cmd == 0x24 else "iOS"; img.minos = _ver(v)
        elif cmd == 0x2:                            # SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from(e + "IIII", buf, body + 8)
            img.undefined = _undefined_symbols(buf, base, e, is64, symoff, nsyms, stroff, strsize)
        elif cmd == 0x1D:
            img.has_code_signature = True
        elif cmd in (0x21, 0x2C):                   # ENCRYPTION_INFO(_64)
            cryptid = struct.unpack_from(e + "III", buf, body + 8)[2]
            img.encrypted = cryptid != 0
        elif cmd in (0x22, 0x80000022):
            img.fixups = "dyld_info" if img.fixups == "none" else img.fixups
        elif cmd == 0x80000033:
            img.fixups = "chained"
        off += cmdsize
    if img.filetype == "EXECUTE" and not img.entry:
        img.warnings.append("EXECUTE image without LC_MAIN/LC_UNIXTHREAD")
    if img.platform and img.platform != "macOS":
        img.warnings.append(f"platform {img.platform}: not a macOS binary")
    if img.encrypted:
        img.warnings.append("FairPlay-encrypted: cannot be loaded; out of scope")
    return img


def parse_file(data: bytes) -> list[Image]:
    """Return one Image per architecture slice (fat) or a single Image (thin)."""
    if len(data) < 8:
        raise MachOError("file too small")
    magic = struct.unpack_from(">I", data, 0)[0]   # fat headers are big-endian
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        is64 = magic == FAT_MAGIC_64
        n = struct.unpack_from(">I", data, 4)[0]
        if n == 0 or n > 64:        # Java class files also start 0xCAFEBABE
            raise MachOError("implausible fat arch count (Java .class?)")
        fmt, sz = (">iiQQII", 32) if is64 else (">iiIII", 20)
        out = []
        for i in range(n):
            ct, _st, off, size, *_ = struct.unpack_from(fmt, data, 8 + i * sz)
            if off + size > len(data):
                raise MachOError(f"fat slice {i} out of bounds")
            out.append(parse_thin(data, off))
        return out
    return [parse_thin(data, 0)]


def report(imgs: list[Image]) -> str:
    L = []
    for i, m in enumerate(imgs):
        L.append(f"== slice {i}: {m.arch} {m.bits}-bit {'BE' if m.big_endian else 'LE'} {m.filetype}")
        L.append(f"   platform={m.platform or '?'} minos={m.minos or '?'} fixups={m.fixups} "
                 f"signed={m.has_code_signature} dyld={m.dyld_path or '-'}")
        if m.entry: L.append(f"   entry={m.entry}")
        for s in m.segments:
            L.append(f"   seg {s.name:<12} vm=0x{s.vmaddr:X}+0x{s.vmsize:X} file=0x{s.fileoff:X}+0x{s.filesize:X} {s.prot} sects={s.nsects}")
        for k, n, v in m.dylibs:
            L.append(f"   {k:<16} {n}  ({v})")
        for r in m.rpaths: L.append(f"   rpath {r}")
        for sym, ordn in m.undefined:
            lib = m.dylibs[ordn - 1][1] if 1 <= ordn <= len(m.dylibs) else "?"
            L.append(f"   import {sym}  <- {lib}")
        for w in m.warnings: L.append(f"   WARNING: {w}")
    return "\n".join(L)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        sys.exit(__doc__)
    try:
        with open(args[0], "rb") as f:
            imgs = parse_file(f.read())
    except (MachOError, OSError) as ex:
        sys.exit(f"error: {ex}")
    print(json.dumps([asdict(m) for m in imgs], indent=1) if "--json" in sys.argv else report(imgs))
