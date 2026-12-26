"""Builds synthetic Mach-O files in memory (no Apple binaries needed) and checks the inspector."""
import struct, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "tools"))
import macho_inspect as M

def pad(b, n=8): return b + b"\0" * (-len(b) % n)

def seg64(name, va, vs, fo, fs, prot):
    return struct.pack("<II16sQQQQiiII", 0x19, 72, name.encode(), va, vs, fo, fs, 7, prot, 0, 0)

def dylib(name, cmd=0xC):
    s = pad(name.encode() + b"\0")
    return struct.pack("<IIIIIII", cmd, 24 + len(s), 24, 2, 0x010203, 0x010000, 0)[:24] + s

def build(cmds, cputype=0x0100000C, ftype=2, big=False):
    body = b"".join(cmds)
    hdr = struct.pack("<8I", 0xFEEDFACF, cputype, 0, ftype, len(cmds), len(body), 0x200085, 0)
    return hdr + body

def test_thin_arm64():
    main = struct.pack("<IIQQ", 0x80000028, 24, 0x3F00, 0)
    bv = struct.pack("<IIIIII", 0x32, 24, 1, 0x000E0000, 0x000E0000, 0)[:24]
    data = build([seg64("__TEXT", 0x100000000, 0x4000, 0, 0x4000, 5),
                  dylib("/usr/lib/libSystem.B.dylib"),
                  dylib("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 0x80000018),
                  main, bv, struct.pack("<II", 0x1D, 8)])
    (m,) = M.parse_file(data)
    assert m.arch == "arm64" and m.filetype == "EXECUTE" and m.bits == 64
    assert m.segments[0].name == "__TEXT" and m.segments[0].prot == "r-x"
    assert [d[1] for d in m.dylibs][0] == "/usr/lib/libSystem.B.dylib"
    assert m.dylibs[1][0] == "LOAD_WEAK_DYLIB"
    assert m.entry["entryoff"] == 0x3F00 and m.platform == "macOS" and m.minos == "14.0.0"
    assert m.has_code_signature

def test_fat():
    a = build([dylib("/usr/lib/libSystem.B.dylib")], 0x01000007)
    b = build([dylib("/usr/lib/libSystem.B.dylib")], 0x0100000C)
    off1 = 0x1000; off2 = 0x2000
    fat = struct.pack(">II", 0xCAFEBABE, 2)
    fat += struct.pack(">iiIII", 0x01000007, 3, off1, len(a), 12)
    fat += struct.pack(">iiIII", 0x0100000C, 0, off2, len(b), 14)
    fat = fat.ljust(off1) + a; fat = fat.ljust(off2) + b
    imgs = M.parse_file(fat)
    assert [i.arch for i in imgs] == ["x86_64", "arm64"]

def test_rejects_garbage():
    for bad in (b"MZ\x90\0" + b"\0" * 64, b"\xFE\xED\xFA\xCF" [::-1] + b"\0" * 8, b""):
        try: M.parse_file(bad)
        except M.MachOError: continue
        raise AssertionError("accepted garbage")
    # bad cmdsize must not loop/overrun
    data = bytearray(build([dylib("/x")]))
    struct.pack_into("<I", data, 36, 3)
    try: M.parse_file(bytes(data)); raise AssertionError("accepted bad cmdsize")
    except M.MachOError: pass

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)
