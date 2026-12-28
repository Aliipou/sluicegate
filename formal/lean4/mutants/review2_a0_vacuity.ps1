# Round-2 corrected review check: second distinct person is Ent.human2 (not Ent.machine).
param([string]$Lean = "C:\Users\admin\.elan\bin\lean.exe")
$src = Get-Content (Join-Path $PSScriptRoot "..\FreedomKernel\A0FiniteModel.lean") -Raw -Encoding utf8
$extra = Get-Content (Join-Path $PSScriptRoot "review2_a0_vacuity.lean.txt") -Raw -Encoding utf8
$f = Join-Path $env:TEMP "a0_vacuity_check2.lean"
[IO.File]::WriteAllText($f, $src + "`n" + $extra, (New-Object Text.UTF8Encoding $false))
& $Lean $f
if ($LASTEXITCODE -ne 0) { Write-Host "FAIL"; exit 1 }
Write-Host "ok"
