<#
 Windows build/run workflow.
   .\build.ps1 test            # Python PoC tests (no extra tooling)
   .\build.ps1 inspect <file>  # inspect a Mach-O you own
   .\build.ps1 plan <file>     # dependency coverage report
   .\build.ps1 bridge          # cargo test (needs Rust: winget install Rustlang.Rustup)
#>
param([Parameter(Position=0)][string]$Task = 'test', [Parameter(Position=1)][string]$File)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
switch ($Task) {
  'test'    { python -I "$root\tests\test_macho.py" }
  'inspect' { python -I "$root\tools\macho_inspect.py" $File }
  'plan'    { python -I "$root\tools\bridge_plan.py" $File }
  'bridge'  {
      if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'cargo not found; install Rust first' }
      Push-Location "$root\bridge"; try { cargo test } finally { Pop-Location } }
  default   { throw "unknown task $Task" }
}
