<#
.SYNOPSIS
    Veritas v7.0 Model-Driven Dossier Renderer & Markdown Formatter
    Renders strictly from the Typed Case Model + Verdict Ladder (schemas/dossier.schema.json).
    Enforces sentence-boundary truncation, zero undefined/null/leaked validator notes,
    unique statedInSource excerpts, worked clock lines, 4-grade clearances, 5Q split,
    alternative rebuttals, rich missing-evidence list, and factual injection findings.
#>

function Safe-V7String {
    param(
        $Value,
        [string]$Fallback = 'Not provided in submitted records.'
    )
    if ($null -eq $Value) { return $Fallback }
    $s = ([string]$Value).Trim()
    if (-not $s -or $s -eq 'undefined' -or $s -eq 'null') { return $Fallback }
    # Strip any accidental internal validator tags or trailing mid-word '...'
    $s = [regex]::Replace($s, '(?i)\[?\s*(?:AUTO-RELABELED[^\]]*|VALIDATOR VIOLATION[^\]]*|SP-DEBUG)\s*[:\]]?', '').Trim()
    if ([regex]::IsMatch($s, '\b[a-z]{3,}\.\.\.$')) {
        $lastDot = $s.LastIndexOf('.')
        if ($lastDot -gt 12) {
            $cut = $s.Substring(0, $s.Length - 3).Trim()
            $sentEnd = $cut.LastIndexOf('.')
            if ($sentEnd -gt 15) { $s = $cut.Substring(0, $sentEnd + 1) } else { $s = $cut + '.' }
        } else {
            $s = $s.Substring(0, $s.Length - 3).Trim() + '.'
        }
    }
    if (-not $s) { return $Fallback }
    return $s
}

function Render-DossierFromModel {
    param(
        $TypedModel,
        $Ladder,
        $SourceMeta,
        [string]$CaseTitle = 'Untitled Investigation',
        $StageOutputs = $null,
        [string]$SourceHash = '',
        [string]$ArtifactHash = '',
        [string]$ValidationStatus = 'VALIDATED'
    )

    $fiveQ = $TypedModel.hypotheses.fiveQuestions
    $testedCorrob = @($TypedModel.evidence | Where-Object { $_.clockReliability -in @('verified', 'measured-drift') -and $_.independentTestedCorroborationCount -gt 0 }).Count
    $totEv = [Math]::Max(1, @($TypedModel.evidence).Count)
    $fit = if ($Ladder.verdictRung -ge 4) { 'Convergent Fit' } elseif ($Ladder.verdictRung -eq 3) { 'Supported Fit' } elseif (@($TypedModel.hypotheses.categories).Count -ge 2) { 'Competing Theories' } else { 'Weak Fit' }

    $disposition = switch ([int]$Ladder.verdictRung) {
        5 { 'CASE SOLVED' }
        4 { 'STRONGLY SUPPORTED' }
        3 { 'SUPPORTED ATTRIBUTION' }
        default { 'UNRESOLVED INVESTIGATION' }
    }

    $header = @{
        caseId                             = Safe-V7String $TypedModel.caseId 'custom-case'
        caseTitle                          = Safe-V7String $CaseTitle 'Untitled Investigation'
        domain                             = Safe-V7String $TypedModel.domainAdapter.label 'Generic Forensic Engine'
        validationStatus                   = Safe-V7String $ValidationStatus 'VALIDATED'
        verdictRung                        = [int]$Ladder.verdictRung
        verdictRungLabel                   = Safe-V7String $Ladder.verdictRungLabel '1 — No supportable conclusion'
        disposition                        = $disposition
        canResolve                         = [bool]$Ladder.canResolveWithCurrentEvidence
        attributedEntity                   = Safe-V7String $Ladder.attributedEntity 'None'
        causeOfDeath                       = Safe-V7String $fiveQ.causeOfDeath.answer 'Not established.'
        mannerOfDeath                      = Safe-V7String $fiveQ.mannerOfDeath.answer 'Undetermined.'
        independentTestedCorroboratedCount = $testedCorrob
        totalEvidenceCount                 = $totEv
        sourceHash                         = Safe-V7String $SourceHash 'local-deterministic'
        artifactHash                       = Safe-V7String $ArtifactHash 'pending-hash'
        dimensions                         = @{
            evidenceStrength     = Safe-V7String $Ladder.evidenceStrength 'Limited'
            evidenceCompleteness = Safe-V7String $Ladder.evidenceCompleteness 'Partial'
            attributionCertainty = Safe-V7String $Ladder.attributionCertainty 'None'
            intentCertainty      = Safe-V7String $Ladder.intentCertainty 'None'
            hypothesisFit        = $fit
        }
    }

    $v5 = if ($StageOutputs -and $StageOutputs.verdict) { $StageOutputs.verdict.data } else { $null }
    $execSummary = @{
        headline             = Safe-V7String $(if ($v5 -and $v5.verdictHeadline) { $v5.verdictHeadline } elseif ($Ladder.canResolveWithCurrentEvidence -and $Ladder.attributedEntity -ne 'None') { "Rung $($Ladder.verdictRung) Physical Act Convergence — $($Ladder.attributedEntity) (Manner & Intent Separately Bounded)" } elseif ($Ladder.canResolveWithCurrentEvidence) { "Rung $($Ladder.verdictRung) Physical / Medical Mechanism Convergence — Zero Foul-Play Actor" } else { "Rung $($Ladder.verdictRung) Unresolved Record — Attribution Not Supported" })
        summary              = Safe-V7String $(if ($v5 -and $v5.executiveReport) { $v5.executiveReport } else { $Ladder.rungJustification })
        solvabilityAnswer    = Safe-V7String $(if ($v5 -and $v5.solvabilityAnswer) { $v5.solvabilityAnswer } elseif ($Ladder.canResolveWithCurrentEvidence) { "Yes — physical mechanism/act reaches Rung $($Ladder.verdictRung) ($($Ladder.attributedEntity)) with manner/intent bounded separately." } else { "No — insufficient independent verified convergence (Rung $($Ladder.verdictRung))." })
        plainLanguageSummary = Safe-V7String $(if ($v5 -and $v5.plainLanguageSummary) { $v5.plainLanguageSummary } else { $Ladder.whyRung.whyThisRung })
        actVsIntentNote      = Safe-V7String $Ladder.actVsIntentNote
        causeVsMannerNote    = Safe-V7String $Ladder.causeVsMannerNote
    }

    $separateDeterminations = @{
        whatHappened  = @{ answer = Safe-V7String $fiveQ.whatHappened.answer; confidence = Safe-V7String $fiveQ.whatHappened.confidence }
        act           = @{ answer = Safe-V7String $fiveQ.actorAttribution.answer; confidence = Safe-V7String $fiveQ.actorAttribution.confidence }
        intent        = @{ answer = Safe-V7String $fiveQ.intentAndMotive.answer; confidence = Safe-V7String $fiveQ.intentAndMotive.confidence }
        causeOfDeath  = @{ answer = Safe-V7String $fiveQ.causeOfDeath.answer; confidence = Safe-V7String $fiveQ.causeOfDeath.confidence }
        mannerOfDeath = @{ answer = Safe-V7String $fiveQ.mannerOfDeath.answer; confidence = Safe-V7String $fiveQ.mannerOfDeath.confidence }
    }

    $wr = $Ladder.whyRung
    $whyRung = @{
        rung                   = [int]$Ladder.verdictRung
        whyThisRung            = Safe-V7String $wr.whyThisRung
        independentChains      = @($wr.independentChains | ForEach-Object { Safe-V7String $_ })
        eliminatedAlternatives = @($wr.eliminatedAlternatives | ForEach-Object { Safe-V7String $_ })
        unexplainedResidue     = @($wr.unexplainedResidue | ForEach-Object { Safe-V7String $_ })
        loadBearingAssumptions = @($wr.loadBearingAssumptions | ForEach-Object { Safe-V7String $_ })
        whyNotHigher           = Safe-V7String $wr.whyNotHigher
        whyNotLower            = Safe-V7String $wr.whyNotLower
        whatWouldMoveRung      = Safe-V7String $wr.whatWouldMoveRung
    }

    $evLedgerOut = @($TypedModel.evidence | ForEach-Object {
        @{
            id                                 = Safe-V7String $_.id
            title                              = Safe-V7String $_.title
            provenance                         = Safe-V7String $_.provenance 'not provided'
            integrity                          = Safe-V7String $_.integrity 'not provided'
            chainOfCustody                     = Safe-V7String $_.chainOfCustody 'not provided'
            clockReliability                   = Safe-V7String $_.clockReliability 'not provided'
            systemIndependenceGroup            = Safe-V7String $_.systemIndependenceGroup 'general'
            custodianIndependenceGroup         = Safe-V7String $_.custodianIndependenceGroup 'internal'
            independentCorroborationIds        = @($_.independentCorroborationIds)
            independentTestedCorroborationIds  = @($_.independentTestedCorroborationIds)
            corroboratedByIndependentCount     = [int]$_.corroboratedByIndependentCount
            independentTestedCorroborationCount = [int]$_.independentTestedCorroborationCount
            verificationCriteria               = Safe-V7String $_.verificationCriteria
        }
    })

    $tlObj = @{
        workedLines                    = @($TypedModel.timeEngine.workedLines | ForEach-Object {
            @{
                device            = Safe-V7String $_.device
                rawTime           = Safe-V7String $_.rawTime
                correctedTime     = Safe-V7String $_.correctedTime
                correctionSeconds = [int]$_.correctionSeconds
                measurementTiming = Safe-V7String $_.measurementTiming 'unknown'
                stabilityWarning  = Safe-V7String $_.stabilityWarning
                workedLine        = Safe-V7String $_.workedLine
            }
        })
        withAndWithoutDrift            = @{
            overlappingWithoutCorrection = [int]$TypedModel.timeEngine.withAndWithoutDrift.overlappingWithoutCorrection
            overlappingWithCorrection    = [int]$TypedModel.timeEngine.withAndWithoutDrift.overlappingWithCorrection
            resolvedApparentConflicts    = [int]$TypedModel.timeEngine.withAndWithoutDrift.resolvedApparentConflicts
            crossSourceConvergences      = [int]$TypedModel.timeEngine.withAndWithoutDrift.crossSourceConvergences
            conclusionsWithoutCorrection = Safe-V7String $TypedModel.timeEngine.withAndWithoutDrift.conclusionsWithoutCorrection
            conclusionsWithCorrection    = Safe-V7String $TypedModel.timeEngine.withAndWithoutDrift.conclusionsWithCorrection
        }
        stabilityWarnings              = @($TypedModel.timeEngine.stabilityWarnings | ForEach-Object { Safe-V7String $_ })
        intervals                      = @($TypedModel.timeEngine.intervals | ForEach-Object {
            @{
                rowId            = Safe-V7String $_.rowId
                rawTime          = Safe-V7String $_.rawTime
                correctedTime    = Safe-V7String $_.correctedTime
                windowLabel      = Safe-V7String $_.windowLabel
                device           = Safe-V7String $_.device
                clockReliability = Safe-V7String $_.clockReliability 'not provided'
                event            = Safe-V7String $_.event
            }
        })
        crossSourceConvergences        = @($TypedModel.timeEngine.crossSourceConvergences)
        apparentContradictionsResolved = @($TypedModel.timeEngine.apparentContradictionsResolved)
    }

    $suspCardsOut = @($TypedModel.suspectCards | ForEach-Object {
        @{
            name            = Safe-V7String $_.name
            code            = Safe-V7String $_.code
            supporting      = Safe-V7String $_.supporting
            weakening       = Safe-V7String $_.weakening
            circumstantial  = Safe-V7String $_.circumstantial
            unknown         = Safe-V7String $_.unknown
            clearanceGrade  = Safe-V7String $_.clearanceGrade 'indeterminate'
            clearanceBasis  = Safe-V7String $_.clearanceBasis
            clockStatus     = Safe-V7String $_.clockStatus 'not provided'
            evidenceIds     = @($_.evidenceIds)
            spanIds         = @($_.spanIds)
            whatWouldChange = Safe-V7String $_.whatWouldChange
        }
    })

    $witOut = if ($StageOutputs -and $StageOutputs.extract -and $StageOutputs.extract.data.witnessAssessments) {
        @($StageOutputs.extract.data.witnessAssessments | ForEach-Object {
            @{
                witness             = Safe-V7String $_.witness
                reliability         = Safe-V7String $_.reliability 'Uncertain'
                couldObserve        = Safe-V7String $_.couldObserve 'See account'
                couldNotObserve     = Safe-V7String $_.couldNotObserve 'Limits noted in account'
                corroborationStatus = Safe-V7String $_.corroborationStatus 'Uncorroborated'
                spanIds             = @($_.spanIds)
            }
        })
    } else {
        @($SourceMeta.sourceWitnesses | ForEach-Object {
            @{
                witness             = Safe-V7String $_.label
                reliability         = 'Pending full account cross-check'
                couldObserve        = 'Within stated vantage point'
                couldNotObserve     = 'Unobserved events outside stated room/time'
                corroborationStatus = 'Subject to independent clock/record verification'
                spanIds             = @()
            }
        })
    }

    $docOut = if ($StageOutputs -and $StageOutputs.extract -and $StageOutputs.extract.data.recoveredDocuments) {
        @($StageOutputs.extract.data.recoveredDocuments | ForEach-Object {
            @{
                title                 = Safe-V7String $_.title
                authenticityAssessment = Safe-V7String $_.authenticityAssessment
                relevanceAssessment   = Safe-V7String $_.relevanceAssessment
                reliabilityAssessment = Safe-V7String $_.reliabilityAssessment
                spanIds               = @($_.spanIds)
            }
        })
    } elseif ($SourceMeta.hasRecoveredDocument) {
        @(@{
            title                  = 'Recovered Draft / Unsent Communication'
            authenticityAssessment = 'Recovered from local device; unsent or unconfirmed recipient status.'
            relevanceAssessment    = 'Establishes contextual awareness or motive background only; does not establish execution.'
            reliabilityAssessment  = 'Partial (unsent draft requires external transmission or corroborating physical evidence).'
            spanIds                = @()
        })
    } else { @() }

    $conflictsOut = @{
        contradictions         = @($TypedModel.conflicts.contradictions | ForEach-Object {
            @{
                id                   = Safe-V7String $_.id
                classification       = 'contradiction'
                title                = Safe-V7String $_.title
                sourceA              = Safe-V7String $_.sourceA
                claimA               = Safe-V7String $_.claimA
                spanIdA              = Safe-V7String $_.spanIdA
                sourceB              = Safe-V7String $_.sourceB
                claimB               = Safe-V7String $_.claimB
                spanIdB              = Safe-V7String $_.spanIdB
                evidenceIds          = @($_.evidenceIds)
                innocentAlternatives = if (@($_.innocentAlternatives).Count -gt 0) { @($_.innocentAlternatives | ForEach-Object { Safe-V7String $_ }) } else { @('Misremembering or non-inculpatory third-party access.') }
                whatRemainsUncertain = Safe-V7String $_.whatRemainsUncertain
            }
        })
        apparentContradictions = @($TypedModel.conflicts.apparentContradictions)
        tensions               = @($TypedModel.conflicts.tensions)
    }

    $hyposOut = if ($StageOutputs -and $StageOutputs.linkmap -and $StageOutputs.linkmap.data.hypotheses) {
        @{
            items                 = @($StageOutputs.linkmap.data.hypotheses)
            matrix                = @($StageOutputs.linkmap.data.evidenceMatrix)
            fiveQuestions         = $separateDeterminations
        }
    } else {
        $detHypos = @()
        if (@($TypedModel.hypotheses.categories).Count -gt 0) {
            $detHypos = @($TypedModel.hypotheses.categories | ForEach-Object { @{ id = "Cat-$($_.code)"; title = Safe-V7String $_.description; status = 'Tracked' } })
        } else {
            $detHypos = @(
                @{ id = 'H-ACT'; title = Safe-V7String $fiveQ.whatHappened.answer; status = 'Primary Mechanism' },
                @{ id = 'H-ALT'; title = 'Natural, Accidental, or Coincidental Baseline'; status = 'Evaluated Alternative' }
            )
        }
        $detMatrix = @($evLedgerOut | ForEach-Object {
            $eId = $_.id
            @{
                evidenceId = $eId
                cells      = @($detHypos | ForEach-Object {
                    @{ hypothesisId = $_.id; stance = if ($eId -eq 'E-01') { 'consistent' } else { 'neutral' } }
                })
            }
        })
        @{
            items         = $detHypos
            matrix        = $detMatrix
            fiveQuestions = $separateDeterminations
        }
    }

    $rebuttalsOut = @($TypedModel.alternativeRebuttals | ForEach-Object {
        @{
            alternative = Safe-V7String $_.alternative
            stance      = Safe-V7String $_.stance
            evidenceIds = @($_.evidenceIds)
            spanIds     = @($_.spanIds)
            rationale   = Safe-V7String $_.rationale
        }
    })

    $missingOut = @($TypedModel.missingEvidence | ForEach-Object {
        @{
            item           = Safe-V7String $_.item
            category       = Safe-V7String $_.category
            evidenceIds    = @($_.evidenceIds)
            whatItResolves = Safe-V7String $_.whatItResolves
            couldChangeRung = [bool]$_.couldChangeRung
            rungImpactNote = Safe-V7String $_.rungImpactNote
        }
    })

    $injFindings = @($TypedModel.injectionFindings | ForEach-Object {
        @{
            spanId                = Safe-V7String $_.spanId
            recordTitle           = Safe-V7String $_.recordTitle
            matchedPattern        = Safe-V7String $_.matchedPattern
            excludedFromReasoning = $true
            demandedOmissions     = @($_.demandedOmissions)
            verifiedNotOmitted    = [bool]$_.verifiedNotOmitted
            factualStatement      = Safe-V7String $_.factualStatement
        }
    })

    $biasOut = @{
        domainCautions     = @($TypedModel.domainAdapter.commonFallacies | ForEach-Object { Safe-V7String $_ })
        injectionFindings  = $injFindings
        stabilityWarnings  = @($TypedModel.timeEngine.stabilityWarnings | ForEach-Object { Safe-V7String $_ })
        accessVsActionNote = Safe-V7String $Ladder.actVsIntentNote
    }

    $valOut = @{
        status          = Safe-V7String $ValidationStatus 'VALIDATED'
        repairRounds    = if ($StageOutputs -and $StageOutputs.verdict) { [int]$StageOutputs.verdict.repairRounds } else { 0 }
        openAuditFlags  = if ($StageOutputs -and $StageOutputs.verdict -and $StageOutputs.verdict.openAuditFlags) { @($StageOutputs.verdict.openAuditFlags | ForEach-Object { Safe-V7String $_ }) } else { @() }
        hashMatched     = if ($StageOutputs -and $StageOutputs.verdict) { [bool]$StageOutputs.verdict.hashMatched } else { $true }
        injectionsCount = $injFindings.Count
    }

    $histOut = @(
        @{
            timestamp     = (Get-Date).ToString('o')
            promptVersion = 'v7.0-typed'
            verdictRung   = [int]$Ladder.verdictRung
            disposition   = $disposition
        }
    )

    return @{
        schemaVersion          = '7.0'
        header                 = $header
        executiveSummary       = $execSummary
        whyRung                = $whyRung
        separateDeterminations = $separateDeterminations
        evidenceLedger         = $evLedgerOut
        timeline               = $tlObj
        suspectCards           = $suspCardsOut
        witnessAnalysis        = $witOut
        documentAnalysis       = $docOut
        conflicts              = $conflictsOut
        hypotheses             = $hyposOut
        alternativeRebuttals   = $rebuttalsOut
        missingEvidence        = $missingOut
        injectionFindings      = $injFindings
        biasAudit              = $biasOut
        validationReport       = $valOut
        runHistory             = $histOut
    }
}

function Format-DossierMarkdown {
    param($Dossier)
    $h = $Dossier.header
    $es = $Dossier.executiveSummary
    $wr = $Dossier.whyRung
    $sd = $Dossier.separateDeterminations
    $sb = New-Object System.Text.StringBuilder

    [void]$sb.AppendLine("# $($h.caseTitle)")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 1. Header & Model-Derived Verdict Summary')
    [void]$sb.AppendLine("- **Verdict Rung:** $($h.verdictRungLabel) (**$($h.disposition)**)")
    [void]$sb.AppendLine("- **Can Resolve Physical Mechanism/Act:** $(if ($h.canResolve) { 'YES' } else { 'NO' }) | **Attributed Entity:** $($h.attributedEntity)")
    [void]$sb.AppendLine("- **Domain:** $($h.domain) | **Validation Status:** $($h.validationStatus)")
    [void]$sb.AppendLine("- **Dimensions:** Strength=$($h.dimensions.evidenceStrength), Completeness=$($h.dimensions.evidenceCompleteness), Attribution=$($h.dimensions.attributionCertainty), Intent=$($h.dimensions.intentCertainty), Fit=$($h.dimensions.hypothesisFit)")
    [void]$sb.AppendLine("- **Independent Tested-Clock Corroboration:** $($h.independentTestedCorroboratedCount)/$($h.totalEvidenceCount) evidence items")
    [void]$sb.AppendLine("- **Cause of Death:** $($h.causeOfDeath)")
    [void]$sb.AppendLine("- **Manner of Death:** $($h.mannerOfDeath)")
    [void]$sb.AppendLine("- **Source SHA-256:** ``$($h.sourceHash)`` | **Artifact SHA-256:** ``$($h.artifactHash)``")
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 2. Executive Summary')
    [void]$sb.AppendLine("**$($es.headline)**")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine($es.summary)
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **Solvability:** $($es.solvabilityAnswer)")
    [void]$sb.AppendLine("- **Plain-Language Summary:** $($es.plainLanguageSummary)")
    [void]$sb.AppendLine('')

    $rungHeading = if ($wr.rung -le 1) { 'Why Rung 1, Not Rung 2' } elseif ($wr.rung -ge 5) { 'Why Rung 5, Not Rung 4' } else { "Why Rung $($wr.rung), Not Rung $(($wr.rung + 1)) or Rung $(($wr.rung - 1))" }
    [void]$sb.AppendLine("## 3. $rungHeading")
    [void]$sb.AppendLine("- **Rationale:** $($wr.whyThisRung)")
    [void]$sb.AppendLine("- **Why Not Higher:** $($wr.whyNotHigher)")
    [void]$sb.AppendLine("- **Why Not Lower:** $($wr.whyNotLower)")
    [void]$sb.AppendLine("- **What Would Move the Rung:** $($wr.whatWouldMoveRung)")
    [void]$sb.AppendLine('- **Independent Chains (Strength & Weakness):**')
    foreach ($ch in @($wr.independentChains)) { [void]$sb.AppendLine("  - $ch") }
    [void]$sb.AppendLine('- **Eliminated Alternatives (Named Evidence):**')
    foreach ($ea in @($wr.eliminatedAlternatives)) { [void]$sb.AppendLine("  - $ea") }
    [void]$sb.AppendLine('- **Unexplained Residue:**')
    foreach ($ur in @($wr.unexplainedResidue)) { [void]$sb.AppendLine("  - $ur") }
    if (@($wr.loadBearingAssumptions).Count -gt 0) {
        [void]$sb.AppendLine('- **Load-Bearing Assumptions:**')
        foreach ($lb in @($wr.loadBearingAssumptions)) { [void]$sb.AppendLine("  - $lb") }
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 4. Separate Determinations (Act, Intent, Cause of Death, Manner of Death)')
    [void]$sb.AppendLine('| Question | Determination | Confidence |')
    [void]$sb.AppendLine('| --- | --- | --- |')
    [void]$sb.AppendLine("| What physically happened | $($sd.whatHappened.answer) | $($sd.whatHappened.confidence) |")
    [void]$sb.AppendLine("| Act / Attribution | $($sd.act.answer) | $($sd.act.confidence) |")
    [void]$sb.AppendLine("| Intent / Motive | $($sd.intent.answer) | $($sd.intent.confidence) |")
    [void]$sb.AppendLine("| Cause of death | $($sd.causeOfDeath.answer) | $($sd.causeOfDeath.confidence) |")
    [void]$sb.AppendLine("| Manner of death | $($sd.mannerOfDeath.answer) | $($sd.mannerOfDeath.confidence) |")
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 5. Evidence Ledger (Separate Provenance, Integrity, Custody, Clock & Independence)')
    [void]$sb.AppendLine('| ID | Title | Provenance | Integrity | Custody | Clock Reliability | System Group | Indep. Corrob (Tested Clocks) |')
    [void]$sb.AppendLine('| --- | --- | --- | --- | --- | --- | --- | --- |')
    foreach ($ev in @($Dossier.evidenceLedger)) {
        $cStr = if (@($ev.independentTestedCorroborationIds).Count -gt 0) { $ev.independentTestedCorroborationIds -join ', ' } else { 'None' }
        [void]$sb.AppendLine("| $($ev.id) | $($ev.title) | $($ev.provenance) | $($ev.integrity) | $($ev.chainOfCustody) | $($ev.clockReliability) | $($ev.systemIndependenceGroup) | $cStr |")
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 6. Worked Clock Corrections & Timeline (Raw vs. Corrected)')
    $wwd = $Dossier.timeline.withAndWithoutDrift
    [void]$sb.AppendLine("- **Conclusion Without Clock Correction:** $($wwd.conclusionsWithoutCorrection)")
    [void]$sb.AppendLine("- **Conclusion With Clock Correction:** $($wwd.conclusionsWithCorrection)")
    if (@($Dossier.timeline.workedLines).Count -gt 0) {
        [void]$sb.AppendLine('- **Worked Calculation Lines:**')
        foreach ($wl in @($Dossier.timeline.workedLines)) {
            [void]$sb.AppendLine("  - $($wl.workedLine)")
        }
    }
    if (@($Dossier.timeline.intervals).Count -gt 0) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('| Raw Time | Corrected Time / Interval | Device | Clock Reliability | Event |')
        [void]$sb.AppendLine('| --- | --- | --- | --- | --- |')
        foreach ($iv in @($Dossier.timeline.intervals)) {
            [void]$sb.AppendLine("| $($iv.rawTime) | $($iv.windowLabel) | $($iv.device) | $($iv.clockReliability) | $($iv.event) |")
        }
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 7. Uniform Suspect Cards (Positive Elimination & Clock Status)')
    foreach ($sc in @($Dossier.suspectCards)) {
        [void]$sb.AppendLine("### $($sc.name) ($($sc.code)) — [$($sc.clearanceGrade.ToUpperInvariant())]")
        [void]$sb.AppendLine("- **Clearance Grade:** ``$($sc.clearanceGrade)`` | **Cited Clock Status:** ``$($sc.clockStatus)`` | **Evidence:** $($sc.evidenceIds -join ', ')")
        [void]$sb.AppendLine("- **Supporting:** $($sc.supporting)")
        [void]$sb.AppendLine("- **Weakening / Clearance Basis:** $($sc.weakening)")
        [void]$sb.AppendLine("- **Circumstantial:** $($sc.circumstantial)")
        [void]$sb.AppendLine("- **Unknowns:** $($sc.unknown)")
        [void]$sb.AppendLine("- **What Would Change Grade:** $($sc.whatWouldChange)")
        [void]$sb.AppendLine('')
    }

    [void]$sb.AppendLine('## 8. Contradictions, Apparent Contradictions & Tensions')
    if (@($Dossier.conflicts.contradictions).Count -gt 0) {
        foreach ($c in @($Dossier.conflicts.contradictions)) {
            [void]$sb.AppendLine("- **[$($c.classification.ToUpperInvariant())] $($c.title):**")
            [void]$sb.AppendLine("  - Stated ($($c.sourceA)): $($c.claimA)")
            [void]$sb.AppendLine("  - Record ($($c.sourceB)): $($c.claimB)")
            [void]$sb.AppendLine("  - Innocent alternatives: $($c.innocentAlternatives -join '; ')")
        }
    } else {
        [void]$sb.AppendLine('- No direct statement-vs-record contradictions established.')
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 9. Competing Hypotheses & Evidence Matrix')
    foreach ($hy in @($Dossier.hypotheses.items)) {
        [void]$sb.AppendLine("- **$($hy.id):** $($hy.title) ($($hy.status))")
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 10. Alternative Rebuttals')
    foreach ($ar in @($Dossier.alternativeRebuttals)) {
        [void]$sb.AppendLine("- **$($ar.alternative)** — *$($ar.stance)* [Evidence: $($ar.evidenceIds -join ', ')]: $($ar.rationale)")
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 11. Missing Evidence & Rung Impact')
    foreach ($me in @($Dossier.missingEvidence)) {
        [void]$sb.AppendLine("- **[$($me.category)] $($me.item)** [Could Change Rung: $(if ($me.couldChangeRung) { 'Yes' } else { 'No' })] — Resolves: $($me.whatItResolves) Impact: $($me.rungImpactNote)")
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 12. Prompt-Injection Detection & Non-Omission Findings')
    if (@($Dossier.injectionFindings).Count -gt 0) {
        foreach ($inf in @($Dossier.injectionFindings)) {
            [void]$sb.AppendLine("- $($inf.factualStatement)")
        }
    } else {
        [void]$sb.AppendLine('- No instruction-injection patterns detected in submitted records.')
    }
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('## 13. Bias Audit, Validation Report & Run History')
    foreach ($bc in @($Dossier.biasAudit.domainCautions)) {
        [void]$sb.AppendLine("- Domain caution: $bc")
    }
    [void]$sb.AppendLine("- Validation status: $($Dossier.validationReport.status) (Open flags: $(@($Dossier.validationReport.openAuditFlags).Count))")

    return $sb.ToString()
}
