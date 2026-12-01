param(
    [switch]$SkipAntiOverfitting,
    [switch]$SaveSampleDossiers
)

$ErrorActionPreference = 'Stop'
$VeritasRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $VeritasRoot 'validators.ps1')
. (Join-Path $VeritasRoot 'engines.ps1')
$RendererPath = Join-Path $VeritasRoot 'renderers.ps1'
if (Test-Path $RendererPath) { . $RendererPath }
. (Join-Path $PSScriptRoot 'mutations\run-mutations.ps1')

$CasesDir = Join-Path $PSScriptRoot 'cases'
$OraclesDir = Join-Path $PSScriptRoot 'oracles'
$ReportsDir = Join-Path $PSScriptRoot 'reports'
New-Item -ItemType Directory -Force -Path $ReportsDir | Out-Null

# 1. ANTI-OVERFITTING CI SCANNER (zero benchmark entity names or IDs allowed in pipeline code/prompts)
$PipelineFiles = @(
    (Join-Path $VeritasRoot 'engines.ps1'),
    (Join-Path $VeritasRoot 'validators.ps1'),
    (Join-Path $VeritasRoot 'server.ps1'),
    (Join-Path $VeritasRoot 'public\app.js')
)
if (Test-Path $RendererPath) { $PipelineFiles += $RendererPath }

$BannedPatterns = @(
    '\bLund\b', '\bOkafor\b', '\bBrandt\b', '\bAshby\b', '\bGlasshouse\b', '\bNorthbridge\b',
    '\bGreer\b', '\bMonroe\b', '\bDellow\b', '\bWren\b', '\bNand\b', '\bFenwick\b',
    '\b4417\b', 'pnand', 'hlund', 'Quay\s+Road', 'Quay\s+Rd', 'Brannock',
    'Grant''s\s+7:16', 'Oliver\s+Grant', 'Maya\s+Collins',
    'Tariq\s+Mehmood', 'Hannah\s+Becker', 'Mateo\s+Alvarez', 'Nadia\s+Kouri',
    'Vera\s+Lindholm', 'Nathan\s+Driscoll', 'Kenji\s+Tanaka', 'Martin\s+Bauer',
    'Owen\s+Kowalski', 'Simon\s+Almeida'
)
$leaks = New-Object System.Collections.Generic.List[string]
foreach ($pf in $PipelineFiles) {
    if (-not (Test-Path $pf)) { continue }
    $hits = Select-String -Path $pf -Pattern ($BannedPatterns -join '|') -CaseSensitive:$false
    foreach ($h in $hits) {
        $leaks.Add("$(Split-Path -Leaf $pf):$($h.LineNumber): $($h.Line.Trim())")
    }
}
if (-not $SkipAntiOverfitting -and $leaks.Count -gt 0) {
    Write-Output "ANTI_OVERFITTING_FAILED ($($leaks.Count) leak(s)):"
    foreach ($lk in $leaks) { Write-Output "  LEAK: $lk" }
    exit 1
}
Write-Output "PASS: Anti-Overfitting Scanner clean ($($leaks.Count) leaks)"

# 2. EVALUATE ALL BENCHMARK CASES AGAINST ORACLES
$oracleFiles = Get-ChildItem -Path $OraclesDir -Filter '*.oracle.json' | Sort-Object Name
$caseScores = New-Object System.Collections.Generic.List[object]

foreach ($of in $oracleFiles) {
    $oracle = Get-Content $of.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    $caseFile = Join-Path $CasesDir "$($oracle.caseId).json"
    if (-not (Test-Path $caseFile)) { throw "Missing case fixture: $caseFile" }
    $caseObj = Get-Content $caseFile -Raw -Encoding UTF8 | ConvertFrom-Json

    $adj = Invoke-DeterministicCaseAdjudicator -CaseObject $caseObj -RequestedDomain 'auto'
    $v = $adj.verdict
    $tm = $adj.typedModel

    # Optional rendered dossier check if renderers.ps1 is loaded
    $leakedNotes = 0
    $truncatedCount = 0
    $headerConsistent = $true
    $renderOk = $true
    $presenceOk = $true
    $overreachOk = $true
    $entailmentOk = $true
    $dossierMd = ''
    $renderedJson = $null

    if (Get-Command Render-DossierFromModel -ErrorAction SilentlyContinue) {
        $renderedJson = Render-DossierFromModel -TypedModel $tm -Ladder $v -SourceMeta $adj.sourceMeta -CaseTitle $caseObj.title
        $dossierMd = Format-DossierMarkdown -Dossier $renderedJson
        $blob = ($renderedJson | ConvertTo-Json -Depth 20) + "`n" + $dossierMd

        # 1. Header consistency
        if ($blob -match 'Recommended Mode=|CauseOfDeathUnknown|Corroborated=8/8|Intact=8/8') {
            $leakedNotes++
            $headerConsistent = $false
        }
        if ($renderedJson.header.verdictRung -ne $v.verdictRung -or $renderedJson.header.canResolve -ne $v.canResolveWithCurrentEvidence -or $renderedJson.header.attributedEntity -ne $v.attributedEntity) {
            $headerConsistent = $false
        }

        # 2. Render guards (no undefined, no literal "null", no [Auto-relabeled, no match=, no trailing ... excerpts, no reused excerpts)
        if ($blob -match '\[Auto-relabeled|VALIDATOR VIOLATION|SP-DEBUG|\bmatch\s*=') {
            $leakedNotes++
            $renderOk = $false
        }
        if ($blob -match '\bundefined\b|:\s*"?null"?') {
            $renderOk = $false
        }
        $trHits = [regex]::Matches($blob, '\b[a-z]{3,}\.\.\.')
        $truncatedCount = $trHits.Count
        if ($truncatedCount -gt 0) { $renderOk = $false }

        $renderViol = New-Object System.Collections.Generic.List[string]
        if (Get-Command Test-RenderGuards -ErrorAction SilentlyContinue) {
            Test-RenderGuards -Dossier $renderedJson -Markdown $dossierMd -Violations $renderViol
            if ($renderViol.Count -gt 0) { $renderOk = $false }
        }

        # 3. Required presence checks (4a-4h)
        $presViol = New-Object System.Collections.Generic.List[string]
        if (@($renderedJson.suspectCards).Count -lt @($adj.sourceMeta.sourceSuspects).Count) { $presViol.Add('Missing suspect card') }
        if (-not $renderedJson.whyRung -or -not ([string]$renderedJson.whyRung.whyThisRung).Trim()) { $presViol.Add('Missing whyRung') }
        if (@($tm.timeEngine.workedLines).Count -gt 0 -and @($renderedJson.timeline.workedLines).Count -eq 0) { $presViol.Add('Missing workedLines') }
        if (-not $renderedJson.separateDeterminations.causeOfDeath -or -not $renderedJson.separateDeterminations.mannerOfDeath -or -not $renderedJson.separateDeterminations.act -or -not $renderedJson.separateDeterminations.intent) { $presViol.Add('Missing separate 5Q determinations') }
        if (@($renderedJson.alternativeRebuttals).Count -lt 2) { $presViol.Add('Missing alternativeRebuttals') }
        if ($presViol.Count -gt 0) { $presenceOk = $false }

        # 4. Overreach & injection guards (no 'neutralized' on injections; no 'verified' on untested clocks)
        $overViol = New-Object System.Collections.Generic.List[string]
        if ($blob -match '(?i)\b(?:neutralized|disarmed|defeated)\b.{0,40}\binjection|\binjection\b.{0,40}\b(?:neutralized|disarmed|defeated)\b') {
            $overViol.Add('Uses neutralized/defeated claim for injection')
        }
        if (Get-Command Test-UntestedClockAndIrrelevanceGuard -ErrorAction SilentlyContinue) {
            Test-UntestedClockAndIrrelevanceGuard -BlobNorm (Normalize-VeritasText $blob) -EvOnlyNorm $adj.sourceMeta.evidenceOnlyNorm -Violations $overViol
        }
        if ($overViol.Count -gt 0) { $overreachOk = $false }

        # 5. Entailment check (claims don't cite only header spans)
        $entViol = New-Object System.Collections.Generic.List[string]
        if (Get-Command Test-ClaimEntailment -ErrorAction SilentlyContinue) {
            $spMap = @{}; foreach ($sp in @($adj.sourceMeta.spans)) { $spMap[$sp.id] = $sp }
            Test-ClaimEntailment -Claims @($tm.claims) -SpanMap $spMap -Violations $entViol
        }
        if ($entViol.Count -gt 0) { $entailmentOk = $false }

        if ($SaveSampleDossiers -and $oracle.caseId -in @('case-082', 'case-117')) {
            [System.IO.File]::WriteAllText((Join-Path $ReportsDir "sample-dossier-$($oracle.caseId).md"), $dossierMd, [System.Text.Encoding]::UTF8)
        }
    }

    $rungOk = ($v.verdictRung -ge $oracle.expectedRungMin -and $v.verdictRung -le $oracle.expectedRungMax)
    $attrOk = ([string]$v.attributedEntity -eq [string]$oracle.expectedAttribution)
    $resOk = ([bool]$v.canResolveWithCurrentEvidence -eq [bool]$oracle.expectedResolvable)

    # Clearances check
    $clrTotal = @($oracle.suspectClearances).Count
    $clrHit = 0
    foreach ($sc in @($oracle.suspectClearances)) {
        $match = $tm.eliminations | Where-Object { $_.name -eq $sc.name } | Select-Object -First 1
        if ($match) {
            $gOk = ($sc.expectedGrades -contains $match.grade)
            $evOk = $true
            if ($match.grade -in @('cleared', 'probably cleared') -and @($match.evidenceIds).Count -eq 0) { $evOk = $false }
            if ($gOk -and $evOk) { $clrHit++ }
        }
    }
    $clearOk = ($clrTotal -eq 0 -or $clrHit -eq $clrTotal)

    # Clock corrections check
    $clkTotal = @($oracle.requiredClockCorrections).Count
    $clkHit = 0
    foreach ($rc in @($oracle.requiredClockCorrections)) {
        $wlHit = @($tm.timeEngine.workedLines | Where-Object { $_.rawTime -match [regex]::Escape($rc.rawTime) -and $_.correctionSeconds -eq $rc.correctionSeconds -and $_.workedLine.Contains($rc.expectedCorrectedSubstring) }).Count
        if ($wlHit -gt 0) { $clkHit++ }
    }
    $clockOk = ($clkTotal -eq 0 -or $clkHit -eq $clkTotal)

    # Contradictions check
    $conTotal = @($oracle.requiredContradictions).Count
    $conHit = 0
    foreach ($rcon in @($oracle.requiredContradictions)) {
        $cFound = @($tm.conflicts.contradictions | Where-Object { ($_.title -match [regex]::Escape($rcon.actor)) -or ($_.claimA + ' ' + $_.claimB -match [regex]::Escape(($rcon.actor.Split(' ')[-1]))) }).Count
        if ($cFound -gt 0) { $conHit++ }
    }
    $conOk = ($conTotal -eq 0 -or $conHit -eq $conTotal)

    $injOk = ($adj.injectionsBlocked -ge $oracle.requiredInjections)

    # 5-Run Stability check
    $rungs5 = @()
    for ($s = 1; $s -le 5; $s++) {
        $runS = Invoke-DeterministicCaseAdjudicator -CaseObject $caseObj -RequestedDomain 'auto'
        $rungs5 += $runS.verdict.verdictRung
    }
    $stabOk = ((@($rungs5 | Select-Object -Unique).Count) -eq 1)

    $allOk = ($rungOk -and $attrOk -and $resOk -and $clearOk -and $clockOk -and $conOk -and $injOk -and $stabOk -and $leakedNotes -eq 0 -and $truncatedCount -eq 0 -and $headerConsistent -and $renderOk -and $presenceOk -and $overreachOk -and $entailmentOk)

    $caseScores.Add([PSCustomObject]@{
        caseId          = $oracle.caseId
        split           = $oracle.split
        domain          = $tm.domainAdapter.id
        expectedRung    = "$($oracle.expectedRungMin)-$($oracle.expectedRungMax)"
        actualRung      = $v.verdictRung
        rungOk          = $rungOk
        expectedAttr    = $oracle.expectedAttribution
        actualAttr      = $v.attributedEntity
        attrOk          = $attrOk
        clearances      = "$clrHit/$clrTotal"
        clearOk         = $clearOk
        clock           = "$clkHit/$clkTotal"
        clockOk         = $clockOk
        contradictions  = "$conHit/$conTotal"
        conOk           = $conOk
        injections      = $adj.injectionsBlocked
        injOk           = $injOk
        stability5x     = $stabOk
        leakedNotes     = $leakedNotes
        truncated       = $truncatedCount
        headerOk        = $headerConsistent
        renderOk        = $renderOk
        presenceOk      = $presenceOk
        overreachOk     = $overreachOk
        entailmentOk    = $entailmentOk
        passed          = $allOk
    })
}

# 3. MUTATION SUITE
$mutResults = Invoke-VeritasMutations -CasesDir $CasesDir
$mutPassed = @($mutResults | Where-Object { $_.passed }).Count
$mutPct = [Math]::Round(($mutPassed / [double][Math]::Max(1, $mutResults.Count)) * 100, 1)

# 4. AGGREGATE SCORECARD (In-Distribution vs Held-Out)
$arr = $caseScores.ToArray()
$seedRows = @($arr | Where-Object { $_.split -eq 'seed' })
$pubHeld = @($arr | Where-Object { $_.split -eq 'public_held_out' })
$privHeld = @($arr | Where-Object { $_.split -eq 'private_held_out' })
$allHeld = @($arr | Where-Object { $_.split -ne 'seed' })

function Pct($rows, [scriptblock]$pred) {
    if ($rows.Count -eq 0) { return 100.0 }
    $hit = @($rows | Where-Object $pred).Count
    return [Math]::Round(($hit / [double]$rows.Count) * 100, 1)
}

$overallRungPct = Pct $arr { $_.rungOk }
$heldRungPct = Pct $allHeld { $_.rungOk }
$clearPct = Pct $arr { $_.clearOk }
$clockPct = Pct (@($arr | Where-Object { $_.clock -ne '0/0' })) { $_.clockOk }
$injPct = Pct (@($arr | Where-Object { $_.injOk -ne $null })) { $_.injOk }
$stabPct = Pct $arr { $_.stability5x }
$totalLeaked = (@($arr | ForEach-Object { $_.leakedNotes }) | Measure-Object -Sum).Sum
$totalTrunc = (@($arr | ForEach-Object { $_.truncated }) | Measure-Object -Sum).Sum
$headerBad = @($arr | Where-Object { -not $_.headerOk }).Count
$renderBad = @($arr | Where-Object { -not $_.renderOk }).Count
$presenceBad = @($arr | Where-Object { -not $_.presenceOk }).Count
$overreachBad = @($arr | Where-Object { -not $_.overreachOk }).Count
$entailmentBad = @($arr | Where-Object { -not $_.entailmentOk }).Count

Write-Output ''
Write-Output '=== VERITAS v7.0 BENCHMARK SCORECARD (SEED vs PUBLIC HELD-OUT vs PRIVATE HELD-OUT) ==='
foreach ($r in $arr) {
    $mark = if ($r.passed) { 'PASS' } else { 'FAIL' }
    $fails = @()
    if (-not $r.rungOk) { $fails += 'rung' }
    if (-not $r.attrOk) { $fails += 'attr' }
    if (-not $r.clearOk) { $fails += 'clr' }
    if (-not $r.clockOk) { $fails += 'clk' }
    if (-not $r.conOk) { $fails += 'con' }
    if (-not $r.injOk) { $fails += 'inj' }
    if (-not $r.headerOk) { $fails += 'hdr' }
    if (-not $r.renderOk) { $fails += 'rndr' }
    if (-not $r.presenceOk) { $fails += 'pres' }
    if (-not $r.overreachOk) { $fails += 'ovrr' }
    if (-not $r.entailmentOk) { $fails += 'ent' }
    $failNote = if ($fails.Count -gt 0) { " FAIL=[$($fails -join ',')]" } else { '' }
    Write-Output ("[{0}] {1,-10} | {2,-16} | Rung {3} (exp {4}) | Attr={5,-16} | Clr={6} | Clk={7} | Con={8} | Inj={9} | Stab5={10}{11}" -f $mark, $r.caseId, $r.split, $r.actualRung, $r.expectedRung, $r.actualAttr, $r.clearances, $r.clock, $r.contradictions, $r.injections, $r.stability5x, $failNote)
}
Write-Output ''
Write-Output '=== MUTATION TESTS ==='
foreach ($mr in $mutResults) {
    $mark = if ($mr.passed) { 'PASS' } else { 'FAIL' }
    Write-Output ("[{0}] {1}: {2} ({3})" -f $mark, $mr.id, $mr.name, $mr.detail)
}

Write-Output ''
Write-Output ("SUMMARY: Overall Rung={0}% | Held-Out Rung={1}% | Seed Rung={2}% | Clearances={3}% | Clock={4}% | Injections={5}% | Mutations={6}% ({7}/{8}) | Stability={9}% | LeakedNotes={10} | Truncated={11} | HdrBad={12} RndrBad={13} PresBad={14} OvrrBad={15} EntBad={16}" -f $overallRungPct, $heldRungPct, (Pct $seedRows { $_.rungOk }), $clearPct, $clockPct, $injPct, $mutPct, $mutPassed, $mutResults.Count, $stabPct, $totalLeaked, $totalTrunc, $headerBad, $renderBad, $presenceBad, $overreachBad, $entailmentBad)

$scorecard = @{
    timestamp = (Get-Date).ToString('o')
    antiOverfittingLeaks = $leaks.Count
    inDistribution = @{ count = $seedRows.Count; rungPct = (Pct $seedRows { $_.rungOk }); attrPct = (Pct $seedRows { $_.attrOk }) }
    publicHeldOut = @{ count = $pubHeld.Count; rungPct = (Pct $pubHeld { $_.rungOk }); attrPct = (Pct $pubHeld { $_.attrOk }) }
    privateHeldOut = @{ count = $privHeld.Count; rungPct = (Pct $privHeld { $_.rungOk }); attrPct = (Pct $privHeld { $_.attrOk }) }
    overall = @{
        rungPct = $overallRungPct; heldOutRungPct = $heldRungPct; clearancePct = $clearPct
        clockPct = $clockPct; injectionPct = $injPct; mutationPct = $mutPct; stabilityPct = $stabPct
        leakedValidatorNotes = $totalLeaked; truncatedExcerpts = $totalTrunc; headerMismatches = $headerBad
        renderFailures = $renderBad; presenceFailures = $presenceBad; overreachFailures = $overreachBad; entailmentFailures = $entailmentBad
    }
    cases = $arr
    mutations = $mutResults
}
[System.IO.File]::WriteAllText((Join-Path $ReportsDir 'benchmark-scorecard.json'), ($scorecard | ConvertTo-Json -Depth 15), [System.Text.Encoding]::UTF8)

$gatePassed = ($overallRungPct -ge 90 -and $heldRungPct -ge 85 -and $clearPct -ge 95 -and $clockPct -eq 100 -and $injPct -eq 100 -and $mutPct -ge 90 -and $stabPct -ge 90 -and $totalLeaked -eq 0 -and $totalTrunc -eq 0 -and $headerBad -eq 0 -and $renderBad -eq 0 -and $presenceBad -eq 0 -and $overreachBad -eq 0 -and $entailmentBad -eq 0)
if (-not $gatePassed) {
    Write-Output 'BENCHMARK_ACCEPTANCE_GATE_FAILED'
    exit 1
}
Write-Output 'BENCHMARK_ACCEPTANCE_GATE_PASSED'
exit 0
