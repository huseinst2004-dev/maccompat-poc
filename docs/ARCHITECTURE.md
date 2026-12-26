# MacCompat: running macOS software on Windows 10/11

## 1. Feasibility matrix (no hand-waving)

| Class | Realistic? | What it actually takes | Hard blockers |
|---|---|---|---|
| CLI/POSIX Mach-O (x86_64) | **Yes, MVP** | Mach-O loader, dyld stub, libSystem shim, BSD syscalls/Mach traps -> NT, own libc++ | Mach IPC (`mach_msg`) for anything using launchd/XPC; TLS model; `fork` (no NT equivalent) |
| CLI Mach-O (arm64) on Windows x64 | Possible, slow | Add an ARM64 interpreter/JIT (QEMU-user style). On Windows-on-ARM, native | Darwin arm64 ABI quirks (variadic args on stack, x18 reserved, pointer auth `arm64e`), 16K pages vs 4K |
| Dylibs / frameworks | Partial | Resolve `@rpath/@loader_path`, two-level namespace, chained fixups, initializers (`__mod_init_func`) | Frameworks are Apple-private; each must be re-implemented or shimmed |
| GUI Cocoa/SwiftUI | **Very costly** | Objective-C runtime (libobjc2), CoreFoundation, Foundation, AppKit re-implemented over Win32/D3D. Swift runtime + SwiftUI | AppKit/SwiftUI have no open implementation; Apple apps depend on private SPI. Years of work (Darling is the evidence) |
| Metal GPU | Very costly | MTL object model + MSL -> SPIR-V/DXIL compiler + Vulkan/D3D12 backend | Tile memory, argument buffers, and driver behaviour differences |
| DRM/SIP/kernel-dependent, kexts, FairPlay, entitlement-gated | **No in user space** | Only a full macOS VM (see 4) | Apple's licence limits macOS VMs to Apple hardware (Section 7) |

Rule of thumb: the cost is not the CPU, it is **the frameworks**. A loader plus syscall shim is weeks; AppKit is years.

## 2. Layered blueprint

```
 +------------------------------ macOS app (Mach-O, unmodified) ------------------------------+
 | __TEXT/__DATA  |  LC_LOAD_DYLIB deps  |  Obj-C/Swift metadata  |  entitlements/signature   |
 +--------------------------------------------------------------------------------------------+
        | parsed by                                                       | checked by
        v                                                                 v
 +---------------------+  maps segments, applies rebase/bind/chained   +------------------------+
 | L1 LOADER           |  fixups, runs initializers, sets up TLS and   | Policy gate            |
 | Mach-O parser       |  commpage-equivalent, builds apple[] vector   | arch / platform /      |
 | dyld stub           |                                               | encrypted / unsigned   |
 +---------+-----------+                                               +-----------+------------+
           | guest calls (call into __stubs -> bridge) / traps (svc, syscall)       | reject or
           v                                                                        | route to VM
 +-------------------------------------------------------------+                    |
 | L2 TRANSLATION  (bridge/ Registry: hook -> impl -> trap)    |                    |
 |  CPU: native x64 | JIT/interp (arm64 guest)                 |                    |
 |  BSD syscalls (class 2) -> NT/Win32 (CreateFile, VirtualAlloc, ...)               |
 |  Mach traps (class 1)   -> in-process port table (mach_msg, ports, semaphores)    |
 |  errno / signal / fd-number / path translation (/Users -> %USERPROFILE%)          |
 +------+---------------------------+-------------------------+---------------------+
        v                           v                         v
 +--------------+   +--------------------------+   +------------------------+
 | L3a RUNTIME  |   | L3b GRAPHICS             |   | L3c AUDIO / INPUT      |
 | libobjc2,    |   | AppKit-lite -> Win32+D2D |   | CoreAudio -> WASAPI    |
 | CF, Foundation|  | Metal -> Vulkan / D3D12  |   | HID/Events -> Win msgs |
 +--------------+   | (MSL -> SPIR-V / DXIL)   |   +------------------------+
                    +--------------------------+
        |
        |  anything the policy gate marks "vm" (kexts, SIP, DRM, IOKit, FairPlay)
        v
 +-----------------------------------------------------------------------------+
 | L4 SANDBOX / VM FALLBACK                                                    |
 |  Job object + AppContainer for L1-L3 processes (least privilege)            |
 |  Hyper-V / QEMU(WHPX) micro-VM running a *legally obtained* macOS or       |
 |  Darwin; virtio-gpu / paravirt framebuffer, shared folder, vsock telemetry  |
 +-----------------------------------------------------------------------------+
```

## 3. Hard problems each layer must answer

- **ABI**: Darwin x86_64 is SysV-like; Windows x64 differs (shadow space, callee-saved regs, `gs`/`fs` TLS base). Guest code runs on a *separate stack* and crosses via assembly thunks that translate registers, never via plain function-pointer casts. Darwin arm64 differs from AAPCS64 for variadics and reserves x18.
- **dyld**: implement the *consumer* side only: rebases, binds (two-level namespace), lazy binding via `__stub_helper`, `LC_DYLD_CHAINED_FIXUPS` (all binaries from Xcode 13+ use it), `@rpath`, shared-cache absence (system libs are not on disk on modern macOS, so every Apple dylib must be supplied by us).
- **Mach IPC**: `mach_msg`, bootstrap ports, `XPC`, `launchd` lookups. Emulate in-process for single-app cases; real multi-process services need an emulated `launchd`.
- **TLS**: Darwin uses `__thread_vars` + `tlv_get_addr`; Windows uses TEB slots/`__declspec(thread)`. Bridge `_tlv_bootstrap` explicitly; do not assume `fs:`/`gs:` layouts match.
- **Code signing / Gatekeeper / entitlements**: we do not enforce them (no Apple trust chain on Windows). We *parse* `LC_CODE_SIGNATURE` for entitlements to decide whether features (sandbox, keychain, app groups) are requested, and refuse apps whose behaviour depends on a valid signature server-side (App Store receipts, notarization checks).
- **Pages**: arm64 macOS uses 16 KiB pages; Windows allocation granularity is 64 KiB, page 4 KiB. Segment mapping must honour alignment with `VirtualAlloc`/`MapViewOfFile`, and W^X JIT rules (`MAP_JIT`) need dual mapping.

## 4. Strategy choice and why

**Recommended MVP: Hybrid compatibility layer (user-mode HLE of libSystem) + micro-VM fallback.**

- *Pure emulation (QEMU-system of macOS)*: highest compatibility, but needs a macOS image. Apple's licence only permits macOS virtualization on Apple-branded hardware, and Apple Silicon guests can't boot on x86 hosts at all. Also slow GPU (no Metal passthrough).
- *Pure HLE (Wine-style)*: great performance and integration, but each missing private framework call is a hard failure; the long tail (XPC, entitlements, SPI, Metal) never closes. Only viable if you restrict to a **defined app subset**.
- *Hybrid*: HLE for the 90% of well-behaved CLI/Qt/SDL/GLFW-style apps, and a **policy gate** (the `bridge_plan.py` coverage report) that declares "needs VM" up front, instead of crashing mid-run. The VM path remains subject to the licence limits above, so product-wise it may only be offered where the user supplies a legitimately licensed environment.

Start with **x86_64 CLI binaries and open-source-built Mach-O** (e.g. your own builds with osxcross/Darwin toolchains). That is the only tier where success is measurable in weeks.

## 5. Proof of concept in this folder

| Item | File | Verified here? |
|---|---|---|
| 3a Mach-O inspector (thin, fat, BE/LE, LC_LOAD_DYLIB, segments, LC_MAIN, signature, encryption, fixups kind) | `tools/macho_inspect.py` | Yes: `tests/test_macho.py` passes (synthetic images, malformed-input rejection) |
| 3b Import coverage planner | `tools/bridge_plan.py` | Run on synthetic input only |
| 3b Hookable symbol bridge (hook -> impl -> loud trap) | `bridge/src/lib.rs` | **No**: no Rust toolchain on this machine; unit tests written but never compiled |
| 3c Windows workflow | `build.ps1` (Python tasks + `cargo test`) | Python tasks yes |

Not built yet: the loader that maps segments and runs code. The inspector is deliberately read-only.

## 6. Testing, telemetry, failure modes

**Test matrix** (each row = a gate before the next tier):

| Tier | Subject | Pass criterion |
|---|---|---|
| T0 | Inspector on corpus of self-built Mach-O (x86_64, arm64, fat, dylib, bundle) | exact segment/dylib match against `llvm-objdump --macho` |
| T1 | Static `-nostdlib` hello (raw `write`+`exit` syscalls) | prints, exit code 0 |
| T2 | libSystem-linked CLI (`echo`, `cat`-like, own C test suite) | stdout/exit parity with real macOS golden files |
| T3 | Dylib + `@rpath`, initializers, TLS, threads, signals | test suite below passes |
| T4 | Obj-C CLI using Foundation only | needs libobjc2 + CF |
| T5 | Minimal Cocoa window | draws, closes cleanly |
| T6 | Metal clear-screen | pixel-exact first frame |

**Crash/syscall log** (JSON lines, one per event, also emitted by `bridge/src/lib.rs`):
```json
{"ts":1735200000.123,"pid":12,"tid":3,"ev":"syscall","cls":"bsd","nr":4,"name":"write","args":[1,"0x7ff...",13],"ret":13,"errno":0,"us":8}
{"ev":"trap","sym":"_NSApplicationMain","kind":"Unimplemented","pc":"0x100003f20","bt":["0x100003f20","0x100003e00"]}
{"ev":"fault","sig":"SIGSEGV","addr":"0x0","pc":"0x...","image":"app+0x3f20"}
```

**Pitfalls checklist**: endianness of fat headers (always big-endian) vs slices (host-specific); `cmdsize` alignment and bounds (fuzz the parser); 0xCAFEBABE also matches Java class files; Darwin errno values differ from Linux and Windows; syscall numbers have a class prefix (`0x2000000 | n` on x86_64); `.app` is a directory: executable is `Contents/MacOS/<CFBundleExecutable>` from `Info.plist`, frameworks in `Contents/Frameworks`; universal binaries on arm64e require pointer-auth stripping; `__DATA_CONST` is made read-only after fixups; `LC_ENCRYPTION_INFO.cryptid != 0` means FairPlay (unloadable).

## 7. Legal and compliance (not legal advice; consult counsel)

- **macOS system binaries, frameworks, dyld shared cache, and SDK headers are Apple-licensed.** The macOS EULA restricts running macOS on non-Apple hardware, so a bundled VM image is not something to redistribute or to assume users may run. Do not ship Apple dylibs.
- **Clean-room approach**: implement from public documentation, open-source Darwin (Apple's published xnu/dyld/libc source under APSL), and black-box behavioural testing. Keep a written record that contributors did not copy from decompiled Apple code; use a spec-writer / implementer split for private-API behaviour.
- **License mixing**: Darling is GPLv3; libobjc2 and GNUstep are LGPL/MIT-style; APSL-covered Apple source has its own terms. Decide your licence before copying any of them.
- **DRM and signatures**: do not implement circumvention of FairPlay/notarization; the inspector flags and refuses them. DMCA 1201-style rules vary by jurisdiction.
- **Scope**: this is for running software the user is licensed to run (their own builds, open-source, vendor-permitted).

## 8. Next 3 milestones (by risk reduction)

1. **Run a static x86_64 Mach-O hello on Windows x64** (T1): loader maps segments with the right alignment, sets up a guest stack, and the BSD `write`/`exit` syscall class is trapped and translated. This retires the biggest unknown: *can we execute foreign-ABI code safely in-process, and trap it?* (Decide here: in-process thunks vs. a separate guest process/JIT.)
2. **dyld-stub + libSystem subset** (T2/T3): chained-fixup binding through `bridge::Registry`, `@rpath` resolution, TLS (`_tlv_bootstrap`), threads/pthread mapping, errno translation, plus the fuzz harness for the parser. Measures how long the *tail* of libSystem really is, which drives the go/no-go for the framework tier.
3. **Obj-C runtime + Foundation CLI** (T4): bring in libobjc2 and CoreFoundation, and run an Obj-C command-line tool. It is the cheapest honest probe of framework-porting cost before committing to AppKit/Metal; if T4 takes more than a few months, restrict the product to CLI + VM-fallback.
