# Review test (not part of the commit): the model is vacuous for o_no_human_owns_human.
# It has exactly one person, so the premise h1 != h2 never holds and that axiom is satisfied
# by emptiness. Appends a non-vacuity statement (two distinct persons) to the model; it must
# check, but on the current model it fails (exit 1).
param([string]$Lean = "C:\Users\admin\.elan\bin\lean.exe")
$src = Get-Content (Join-Path $PSScriptRoot "..\FreedomKernel\A0FiniteModel.lean") -Raw -Encoding utf8
$extra = Get-Content (Join-Path $PSScriptRoot "review_a0_vacuity.lean.txt") -Raw -Encoding utf8
$f = Join-Path $env:TEMP "a0_vacuity_check.lean"
[IO.File]::WriteAllText($f, $src + "`n" + $extra, (New-Object Text.UTF8Encoding $false))
& $Lean $f
if ($LASTEXITCODE -ne 0) { Write-Host "FAIL: o_no_human_owns_human is vacuous in the model (only one person)"; exit 1 }
Write-Host "ok"
