#!/usr/bin/env python3
"""bridge_plan.py - PoC item 3b (planning half): decide, per imported dylib,
whether the compat layer has an implementation, a hook-only stub, or nothing.

The runtime half is bridge/src/lib.rs (symbol registry with hookable stubs).
This tool turns a Mach-O's LC_LOAD_DYLIB list into a coverage report so you
know BEFORE running what will hit a TODO(compat) trap.

Usage: python bridge_plan.py <macho-file>
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import macho_inspect as M

# status: "impl" = real translation exists, "stub" = traps with a logged
# TODO(compat), "vm" = cannot be done in user space -> VM fallback.
COVERAGE = {
    "/usr/lib/libSystem.B.dylib": ("stub", "libc/pthread over BSD-syscall shim; milestone 1"),
    "/usr/lib/libc++.1.dylib": ("impl", "ship LLVM libc++ built for the Mach-O ABI"),
    "/usr/lib/libobjc.A.dylib": ("stub", "use GNUstep libobjc2 as base; TODO(compat) tagged pointers, ARC"),
    "CoreFoundation": ("stub", "Darling/open-source CF is a starting point"),
    "Foundation": ("stub", "GNUstep-base / swift-corelibs-foundation"),
    "AppKit": ("stub", "no usable open implementation; largest cost center"),
    "Metal": ("stub", "MSL->SPIR-V/DXIL + MTL object model; separate project scale"),
    "IOKit": ("vm", "kernel driver model; no user-space equivalent"),
    "Security": ("vm", "code signing / keychain / entitlements trust chain"),
}

def classify(name: str):
    if name in COVERAGE: return COVERAGE[name]
    base = name.rsplit("/", 1)[-1].split(".framework")[0]
    if name.startswith("/System/Library/Frameworks/") and base in COVERAGE:
        return COVERAGE[base]
    if name.startswith(("@rpath", "@executable_path", "@loader_path")):
        return ("stub", "app-local dylib: resolve inside the .app bundle; must itself be Mach-O")
    return ("none", "TODO(compat): unmapped dependency")

def main(path):
    imgs = M.parse_file(open(path, "rb").read())
    img = next((i for i in imgs if i.arch in ("x86_64", "arm64")), imgs[0])
    worst = "impl"; order = ["impl", "stub", "none", "vm"]
    print(f"{path}: {img.arch} {img.filetype}")
    for kind, name, _ in img.dylibs:
        st, note = classify(name)
        if order.index(st) > order.index(worst): worst = st
        print(f"  [{st:4}] {name}\n         {note}")
    print({"impl": "RUNNABLE in user space", "stub": "PARTIAL: needs stub work",
           "none": "UNKNOWN deps", "vm": "NEEDS VM FALLBACK"}[worst])

if __name__ == "__main__":
    main(sys.argv[1]) if len(sys.argv) > 1 else sys.exit(__doc__)
