$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'eval\run-eval.ps1') -UnitOnly
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$patterns = @(
    '\bLund\b', '\bOkafor\b', '\bBrandt\b', '\bAshby\b', '\bGlasshouse\b', '\bNorthbridge\b',
    '\bGreer\b', '\bMonroe\b', '\bDellow\b', '\bWren\b', '\bNand\b', '\bFenwick\b',
    '\b4417\b', 'pnand', 'hlund', 'Quay\s+Road', 'Brannock', 'Grant''s\s+7:16'
)
$files = @('engines.ps1', 'validators.ps1', 'renderers.ps1', 'server.ps1', 'public\app.js') | ForEach-Object { Join-Path $Root $_ }
$hits = Select-String -Path $files -Pattern ($patterns -join '|') -CaseSensitive:$false
if ($hits) {
    $hits | ForEach-Object { Write-Error "$($_.Filename):$($_.LineNumber): $($_.Line)" }
    exit 1
}

Get-ChildItem -Path (Join-Path $Root 'schemas') -Filter '*.json' | ForEach-Object {
    $null = Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
}
foreach ($ps in @('validators.ps1', 'engines.ps1', 'renderers.ps1', 'server.ps1')) {
    $errs = $null
    $null = [System.Management.Automation.PSParser]::Tokenize((Get-Content (Join-Path $Root $ps) -Raw -Encoding UTF8), [ref]$errs)
    if ($errs.Count -gt 0) {
        $errs | ForEach-Object { Write-Error "$ps`: $($_.Message)" }
        exit 1
    }
}
Write-Output 'CI_GATE_VERIFIED_CLEAN'
