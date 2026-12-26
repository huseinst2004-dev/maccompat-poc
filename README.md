# MacCompat (proof of concept)

> **Status: did not reach its goal.**
> The goal was a compatibility layer that runs macOS apps on Windows. It does **not** do that.
> There is no loader, so nothing from macOS is executed. What exists is a Mach-O inspector,
> a dependency coverage report, a small GUI, a Rust bridge skeleton (never compiled), and a design document
> explaining why the full goal is out of reach for a single developer.

## What works
- `tools/macho_inspect.py`: reads thin and fat Mach-O files (either byte order). Reports CPU type, segments,
  `LC_LOAD_DYLIB` imports, imported symbols (from `LC_SYMTAB`), entry point, code-signature presence, FairPlay encryption and fixup style.
  Rejects malformed input. Read-only: it never executes the file.
- `tools/bridge_plan.py`: classifies each imported library as implemented / stub / needs VM.
- `MacCompat_GUI.pyw` (`Run.bat`): Tk window around the two tools above. The Run button is disabled on purpose.
- `tests/test_macho.py`: tests on synthetic Mach-O images built in memory, plus a 3000-case mutation fuzz test of the parser.

## What does not work
- Running any macOS program. No loader, no libSystem, no Objective-C runtime, no AppKit, no Metal.
- `bridge/` (Rust) was written but never compiled or tested.
- The GUI was only checked to open and load a file; it was not tested on other machines.

## Why it stops here
The cost is in the frameworks, not the CPU. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md):
AppKit/SwiftUI have no open implementation, Metal needs a shader compiler and GPU backend,
and Apple's licence limits macOS virtualisation to Apple hardware. Projects such as Darling have worked
on this for years with teams.

## Use it
```
python -I tests/test_macho.py
python -I tools/macho_inspect.py <file>
python -I tools/bridge_plan.py <file>
```
Requires Python 3 (standard library only; GUI uses Tk).

## If you want to continue
The next step would be a loader that runs a static x86_64 `hello-world` Mach-O and translates its
`write`/`exit` syscalls. The LLVM test file `hello-world.macho-x86_64` (`llvm-project`,
`llvm/test/Object/Inputs/`) is a good first target; it is not included here. Its imports (checked with the inspector) are only
`_printf` and `dyld_stub_binder` from libSystem, so a first loader needs just those two symbols.

No Apple binaries or code are included.
