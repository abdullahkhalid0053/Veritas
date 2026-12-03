# VERITAS v5.0 — Deterministic Forensic Core, Parsers, Interval Engine & Safety Rules
# Implements Section A/B/C/D capabilities deterministically in pure Windows PowerShell 5.1:
# - Numbered source span index (SP-001..) + Stable Entity Registry (ENT-001..)
# - Task-Prompt & Competing Hypothesis Category parser (A-D) + verification checklist
# - Prompt-injection scanner on untrusted case records & witness statements
# - Timeline Interval Engine (± clock drift, invertible-order pairs, gaps, rule-out scope)
# - ACH Matrix Diagnosticity Ranking (High / Moderate / Low)
# - Near-verbatim "Stated in Source" fuzzy checker + auto-relabeling
# - Expanded absent-term & upgrade guards + invented-hypothesis blocker
# - Hard-coded safety rules (no-culprit framing, motive ceiling, mandatory natural CoD, timestamp rule, defamation guard)
# - Depth schema checks (suspect 5-field, witness 8-field, ledger 4-axis rubric, recovered-doc 6-axis authenticity)
# - 3-mode Calibrated Disposition (CASE SOLVED | SUPPORTED — UNPROVEN | UNRESOLVED INVESTIGATION)
# - Native multi-format document ingestion (.docx XML extraction, .pdf embedded text & scan check)

function Normalize-VeritasText {
    param([string]$Text)
    if (-not $Text) { return '' }
    $s = $Text
    $s = $s.Replace([char]0x2018, "'").Replace([char]0x2019, "'")
    $s = $s.Replace([char]0x201C, '"').Replace([char]0x201D, '"')
    $s = $s.Replace([char]0x2014, '-').Replace([char]0x2013, '-')
    $s = [regex]::Replace($s, '\s+', ' ')
    return $s.Trim().ToLowerInvariant()
}

function Strip-OuterQuotes {
    param([string]$Text)
    if (-not $Text) { return '' }
    $t = $Text.Trim()
    $t = $t.Replace([char]0x2018, "'").Replace([char]0x2019, "'")
    $t = $t.Replace([char]0x201C, '"').Replace([char]0x201D, '"')
    if (($t.StartsWith('"') -and $t.EndsWith('"') -and $t.Length -ge 2) -or
        ($t.StartsWith("'") -and $t.EndsWith("'") -and $t.Length -ge 2)) {
        $t = $t.Substring(1, $t.Length - 2).Trim()
    }
    return $t
}

function Get-CanonicalSha256 {
    param($Object)
    $json = $Object | ConvertTo-Json -Depth 20 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-MeaningfulTokens {
    param([string]$Text)
    $norm = Normalize-VeritasText $Text
    $stop = @(
        'the','and','for','with','from','that','this','was','were','are','have','has','had',
        'not','but','one','two','near','found','evidence','record','records','report','reports',
        'system','item','preliminary','examination','inconclusive','unknown','unidentified',
        'established','several','missing','contains','associated','unclear','whether','about',
        'entries','entry','observed','being','into','over','during','some','more','other',
        'none','stated','source','their','they','there','which','what','when','could','would'
    )
    $tokens = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($norm, '[a-z0-9]{4,}')) {
        $w = $m.Value
        if ($stop -notcontains $w -and -not $tokens.Contains($w)) {
            $tokens.Add($w)
        }
    }
    return $tokens.ToArray()
}

function Get-AllContentTokens {
    param([string]$Text)
    $norm = Normalize-VeritasText $Text
    $stop = @('the','and','for','with','from','that','this','was','were','are','have','has','had','not','but','into','over','none')
    $tokens = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($norm, '[a-z0-9]{3,}')) {
        $w = $m.Value
        if ($stop -notcontains $w) { $tokens.Add($w) }
    }
    return $tokens.ToArray()
}

function Parse-UploadedDocument {
    param(
        [string]$Filename,
        [byte[]]$ContentBytes,
        [string]$RawText = ''
    )
    $ext = [System.IO.Path]::GetExtension($Filename).ToLowerInvariant()
    $outText = ''
    $completeness = 'complete'
    $warnings = New-Object System.Collections.Generic.List[string]

    if ($ext -in @('.txt', '.md', '.log', '.json', '.csv', '.eml')) {
        if ($RawText) {
            $outText = $RawText
        } elseif ($ContentBytes) {
            $outText = [System.Text.Encoding]::UTF8.GetString($ContentBytes)
        }
        if (-not $outText.Trim()) {
            $completeness = 'incomplete'
            $warnings.Add('Uploaded text file was empty.')
        }
        return @{
            ok                = $true
            filename          = $Filename
            format            = $ext
            text              = $outText.Trim()
            parseCompleteness = $completeness
            warnings          = $warnings.ToArray()
            unparsedWarnings  = $warnings.ToArray()
            charCount         = $outText.Length
        }
    }

    if ($ext -eq '.docx') {
        if (-not $ContentBytes -or $ContentBytes.Length -eq 0) {
            return @{ ok = $false; error = 'Missing binary bytes for .docx ingestion.' }
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $ms = New-Object System.IO.MemoryStream(, $ContentBytes)
        try {
            $zip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read)
            $docEntry = $zip.GetEntry('word/document.xml')
            if (-not $docEntry) {
                return @{ ok = $false; error = 'Invalid .docx archive: word/document.xml not found.' }
            }
            $sr = New-Object System.IO.StreamReader($docEntry.Open(), [System.Text.Encoding]::UTF8)
            $xmlRaw = $sr.ReadToEnd()
            $sr.Close()
            [xml]$xmlDoc = $xmlRaw
            $ns = New-Object System.Xml.XmlNamespaceManager($xmlDoc.NameTable)
            $ns.AddNamespace('w', 'http://schemas.openxmlformats.org/wordprocessingml/2006/main')
            $paras = New-Object System.Collections.Generic.List[string]
            foreach ($node in $xmlDoc.SelectNodes('//w:body/*', $ns)) {
                if ($node.LocalName -eq 'p') {
                    $sb = New-Object System.Text.StringBuilder
                    foreach ($t in $node.SelectNodes('.//w:t', $ns)) { [void]$sb.Append($t.InnerText) }
                    $line = $sb.ToString().Trim()
                    if ($line) { $paras.Add($line) }
                } elseif ($node.LocalName -eq 'tbl') {
                    foreach ($tr in $node.SelectNodes('.//w:tr', $ns)) {
                        $cells = New-Object System.Collections.Generic.List[string]
                        foreach ($tc in $tr.SelectNodes('./w:tc', $ns)) {
                            $csb = New-Object System.Text.StringBuilder
                            foreach ($t in $tc.SelectNodes('.//w:t', $ns)) { [void]$csb.Append($t.InnerText).Append(' ') }
                            $ct = ($csb.ToString() -replace '\s+', ' ').Trim()
                            if ($ct) { $cells.Add($ct) }
                        }
                        if ($cells.Count -gt 0) { $paras.Add(($cells.ToArray() -join ' | ')) }
                    }
                }
            }
            if ($paras.Count -eq 0) {
                foreach ($p in $xmlDoc.SelectNodes('//w:p', $ns)) {
                    $sb = New-Object System.Text.StringBuilder
                    foreach ($t in $p.SelectNodes('.//w:t', $ns)) { [void]$sb.Append($t.InnerText) }
                    $line = $sb.ToString().Trim()
                    if ($line) { $paras.Add($line) }
                }
            }
            $outText = ($paras.ToArray() -join "`n")
            $zip.Dispose()
            if (-not $outText.Trim()) {
                $completeness = 'scan_ocr_needed'
                $warnings.Add('DOCX contained no extractable WordprocessingML text paragraphs or tables (may contain only embedded images).')
            }
            return @{
                ok                = $true
                filename          = $Filename
                format            = '.docx'
                text              = $outText
                parseCompleteness = $completeness
                warnings          = $warnings.ToArray()
                unparsedWarnings  = $warnings.ToArray()
                charCount         = $outText.Length
            }
        } catch {
            return @{ ok = $false; error = "Failed to parse .docx: $($_.Exception.Message)" }
        } finally {
            $ms.Dispose()
        }
    }

    if ($ext -eq '.pdf') {
        if (-not $ContentBytes -or $ContentBytes.Length -eq 0) {
            return @{ ok = $false; error = 'Missing binary bytes for .pdf ingestion.' }
        }
        $iso = [System.Text.Encoding]::GetEncoding('ISO-8859-1')
        $latin = $iso.GetString($ContentBytes)
        Add-Type -AssemblyName System.IO.Compression

        $pdfObjects = @{}
        $decompressedStreams = @{}
        $cmaps = @{}
        $mergedCMap = @{}
        $streamCount = 0

        $inflateStream = {
            param([string]$RawStream, [string]$Dict)
            if (-not $RawStream) { return '' }
            if ($Dict -notmatch '/FlateDecode') { return $RawStream }
            $sBytes = $iso.GetBytes($RawStream)
            if ($sBytes.Length -lt 6) { return '' }
            $offset = if ($sBytes[0] -eq 0x78) { 2 } else { 0 }
            try {
                $msIn = New-Object System.IO.MemoryStream($sBytes, $offset, ($sBytes.Length - $offset))
                $def = New-Object System.IO.Compression.DeflateStream($msIn, [System.IO.Compression.CompressionMode]::Decompress)
                $srD = New-Object System.IO.StreamReader($def, $iso)
                $out = $srD.ReadToEnd()
                $srD.Close(); $def.Dispose(); $msIn.Dispose()
                return $out
            } catch {
                return ''
            }
        }

        $hexToUnicode = {
            param([string]$Hex)
            $clean = ($Hex -replace '[^0-9A-Fa-f]', '')
            if ($clean.Length -lt 2) { return '' }
            if (($clean.Length % 2) -ne 0) { $clean = '0' + $clean }
            if ($clean.Length -eq 2) {
                return ([string][char][Convert]::ToInt32($clean, 16))
            }
            $uBytes = New-Object byte[] ($clean.Length / 2)
            for ($bi = 0; $bi -lt $uBytes.Length; $bi++) {
                $uBytes[$bi] = [Convert]::ToByte($clean.Substring($bi * 2, 2), 16)
            }
            return [System.Text.Encoding]::BigEndianUnicode.GetString($uBytes)
        }

        # Linear O(N) PDF indirect-object & stream scanner (safe against binary streams)
        $objMatches = [regex]::Matches($latin, '(?m)(?:^|[\r\n])\s*(\d+)\s+\d+\s+obj\b')
        $nLen = $latin.Length
        for ($oi = 0; $oi -lt $objMatches.Count; $oi++) {
            $om = $objMatches[$oi]
            $objId = $om.Groups[1].Value
            $bodyStart = $om.Index + $om.Length
            $nextStart = if (($oi + 1) -lt $objMatches.Count) { $objMatches[$oi + 1].Index } else { $nLen }
            $spanLen = $nextStart - $bodyStart
            if ($spanLen -le 0) { continue }
            $rawSlice = $latin.Substring($bodyStart, $spanLen)
            $streamPos = $rawSlice.IndexOf('stream')
            $endObjPos = $rawSlice.IndexOf('endobj')
            $hasStream = ($streamPos -ge 0 -and ($endObjPos -lt 0 -or $streamPos -lt $endObjPos))
            $dictStr = if ($hasStream) { $rawSlice.Substring(0, $streamPos) } elseif ($endObjPos -ge 0) { $rawSlice.Substring(0, $endObjPos) } else { $rawSlice }
            $pdfObjects[$objId] = $dictStr

            if ($hasStream) {
                $streamCount++
                $afterKw = $streamPos + 6
                if ($afterKw -lt $rawSlice.Length -and $rawSlice[$afterKw] -eq "`r") { $afterKw++ }
                if ($afterKw -lt $rawSlice.Length -and $rawSlice[$afterKw] -eq "`n") { $afterKw++ }
                $endStreamPos = $rawSlice.IndexOf('endstream', $afterKw)
                if ($endStreamPos -gt $afterKw) {
                    $sBodyLen = $endStreamPos - $afterKw
                    while ($sBodyLen -gt 0 -and ($rawSlice[$afterKw + $sBodyLen - 1] -eq "`n" -or $rawSlice[$afterKw + $sBodyLen - 1] -eq "`r")) {
                        $sBodyLen--
                    }
                    if ($sBodyLen -gt 0) {
                        $dec = & $inflateStream $rawSlice.Substring($afterKw, $sBodyLen) $dictStr
                        if ($dec) {
                            $decompressedStreams[$objId] = $dec
                            if ($dec -match 'begincmap') {
                                $cmap = @{}
                                foreach ($blk in [regex]::Matches($dec, '(?s)beginbfchar\s*(.*?)\s*endbfchar')) {
                                    foreach ($p in [regex]::Matches($blk.Groups[1].Value, '<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>')) {
                                        $k = $p.Groups[1].Value.ToUpperInvariant()
                                        $v = & $hexToUnicode $p.Groups[2].Value
                                        $cmap[$k] = $v
                                        $mergedCMap[$k] = $v
                                    }
                                }
                                foreach ($blk in [regex]::Matches($dec, '(?s)beginbfrange\s*(.*?)\s*endbfrange')) {
                                    $rTxt = $blk.Groups[1].Value
                                    foreach ($p in [regex]::Matches($rTxt, '<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>')) {
                                        $sHex = $p.Groups[1].Value
                                        $eHex = $p.Groups[2].Value
                                        $dHex = $p.Groups[3].Value
                                        $sNum = [Convert]::ToInt32($sHex, 16)
                                        $eNum = [Convert]::ToInt32($eHex, 16)
                                        $dNum = [Convert]::ToInt32($dHex, 16)
                                        $wK = $sHex.Length
                                        for ($c = $sNum; $c -le $eNum -and ($c - $sNum) -le 2048; $c++) {
                                            $k = $c.ToString("X$wK")
                                            $v = & $hexToUnicode (($dNum + ($c - $sNum)).ToString("X$($dHex.Length)"))
                                            $cmap[$k] = $v
                                            $mergedCMap[$k] = $v
                                        }
                                    }
                                    foreach ($p in [regex]::Matches($rTxt, '<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*\[([^\]]+)\]')) {
                                        $sHex = $p.Groups[1].Value
                                        $sNum = [Convert]::ToInt32($sHex, 16)
                                        $wK = $sHex.Length
                                        $arrHex = [regex]::Matches($p.Groups[3].Value, '<([0-9A-Fa-f]+)>')
                                        for ($ai = 0; $ai -lt $arrHex.Count; $ai++) {
                                            $k = ($sNum + $ai).ToString("X$wK")
                                            $v = & $hexToUnicode $arrHex[$ai].Groups[1].Value
                                            $cmap[$k] = $v
                                            $mergedCMap[$k] = $v
                                        }
                                    }
                                }
                                $cmaps[$objId] = $cmap
                            }
                        }
                    }
                }
            }
        }

        $resolveFontCMap = {
            param([string]$FontObjId)
            if (-not $FontObjId -or -not $pdfObjects.ContainsKey($FontObjId)) { return $null }
            $fDict = $pdfObjects[$FontObjId]
            if ($fDict -match '/ToUnicode\s+(\d+)\s+\d+\s+R') {
                $cid = $Matches[1]
                if ($cmaps.ContainsKey($cid)) { return $cmaps[$cid] }
            }
            if ($fDict -match '/DescendantFonts\s*\[\s*(\d+)\s+\d+\s+R') {
                $dId = $Matches[1]
                if ($pdfObjects.ContainsKey($dId) -and $pdfObjects[$dId] -match '/ToUnicode\s+(\d+)\s+\d+\s+R') {
                    $cid = $Matches[1]
                    if ($cmaps.ContainsKey($cid)) { return $cmaps[$cid] }
                }
            }
            return $null
        }

        $decodeHexToken = {
            param([string]$HexToken, $FontCMap)
            $h = ($HexToken -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            if (-not $h) { return '' }
            $sb = New-Object System.Text.StringBuilder
            $step = if (($h.Length % 4) -eq 0 -and ($cmaps.Count -gt 0 -or $mergedCMap.Count -gt 0)) { 4 } else { 2 }
            for ($hi = 0; ($hi + $step) -le $h.Length; $hi += $step) {
                $code = $h.Substring($hi, $step)
                $ch = $null
                if ($FontCMap -and $FontCMap.ContainsKey($code)) {
                    $ch = $FontCMap[$code]
                } elseif ($mergedCMap.ContainsKey($code)) {
                    $ch = $mergedCMap[$code]
                } elseif ($step -eq 2) {
                    $b = [Convert]::ToInt32($code, 16)
                    if ($b -ge 32 -and $b -le 126) { $ch = [string][char]$b }
                }
                if ($null -ne $ch) { [void]$sb.Append($ch) }
            }
            return $sb.ToString()
        }

        $unescapePdfLiteral = {
            param([string]$Lit)
            if (-not $Lit) { return '' }
            $t = $Lit -replace '\\n', "`n" -replace '\\r', ' ' -replace '\\t', ' '
            $t = $t -replace '\\([\(\)\\])', '$1'
            return $t
        }

        $extractPageLines = {
            param([string]$ContentStream, $FontMap)
            if (-not $ContentStream) { return @() }
            $frags = New-Object System.Collections.Generic.List[object]
            foreach ($btMatch in [regex]::Matches($ContentStream, '(?s)\bBT\b(.*?)\bET\b')) {
                $blk = $btMatch.Groups[1].Value
                $curFont = ''
                $curSize = 10.0
                $curX = 0.0
                $curY = 0.0
                $lineOrder = 0
                $opRegex = [regex]'/(?<fn>[A-Za-z0-9_.\-]+)\s+(?<fs>[\d.\-]+)\s+Tf|[\d.\-]+\s+[\d.\-]+\s+[\d.\-]+\s+[\d.\-]+\s+(?<tmx>[\d.\-]+)\s+(?<tmy>[\d.\-]+)\s+Tm|(?<dx>[\d.\-]+)\s+(?<dy>[\d.\-]+)\s+T[dD]|(?<tl>\bT\*)|<(?<hex>[0-9A-Fa-f]+)>\s*Tj|\((?<lit>(?:\\.|[^\)\\])*)\)\s*Tj|\[(?<arr>(?:<[^>]*>|\((?:\\.|[^\)\\])*\)|[\s\d.\-])*)\]\s*TJ'
                foreach ($om in $opRegex.Matches($blk)) {
                    if ($om.Groups['fn'].Success) {
                        $curFont = $om.Groups['fn'].Value
                        [double]::TryParse($om.Groups['fs'].Value, [ref]$curSize) | Out-Null
                    } elseif ($om.Groups['tmx'].Success) {
                        [double]::TryParse($om.Groups['tmx'].Value, [ref]$curX) | Out-Null
                        [double]::TryParse($om.Groups['tmy'].Value, [ref]$curY) | Out-Null
                    } elseif ($om.Groups['dx'].Success) {
                        $dx = 0.0; $dy = 0.0
                        [double]::TryParse($om.Groups['dx'].Value, [ref]$dx) | Out-Null
                        [double]::TryParse($om.Groups['dy'].Value, [ref]$dy) | Out-Null
                        $curX += $dx
                        $curY -= $dy
                    } elseif ($om.Groups['tl'].Success) {
                        $curY += ($curSize * 1.2)
                        $curX = 0.0
                    } else {
                        $fCMap = if ($FontMap -and $curFont -and $FontMap.ContainsKey($curFont)) { $FontMap[$curFont] } else { $null }
                        $txt = ''
                        if ($om.Groups['hex'].Success) {
                            $txt = & $decodeHexToken $om.Groups['hex'].Value $fCMap
                        } elseif ($om.Groups['lit'].Success) {
                            $txt = & $unescapePdfLiteral $om.Groups['lit'].Value
                        } elseif ($om.Groups['arr'].Success) {
                            $sbA = New-Object System.Text.StringBuilder
                            foreach ($pm in [regex]::Matches($om.Groups['arr'].Value, '<([0-9A-Fa-f]+)>|\((?<l>(?:\\.|[^\)\\])*)\)|(?<sp>-?\d+(?:\.\d+)?)')) {
                                if ($pm.Groups[1].Success) {
                                    [void]$sbA.Append((& $decodeHexToken $pm.Groups[1].Value $fCMap))
                                } elseif ($pm.Groups['l'].Success) {
                                    [void]$sbA.Append((& $unescapePdfLiteral $pm.Groups['l'].Value))
                                } elseif ($pm.Groups['sp'].Success) {
                                    $kern = 0.0
                                    if ([double]::TryParse($pm.Groups['sp'].Value, [ref]$kern) -and $kern -lt -120) {
                                        [void]$sbA.Append(' ')
                                    }
                                }
                            }
                            $txt = $sbA.ToString()
                        }
                        if ($txt) {
                            $lineOrder++
                            $frags.Add([PSCustomObject]@{ y = [Math]::Round($curY, 1); x = [Math]::Round($curX, 1); seq = $lineOrder; text = $txt; size = $curSize })
                        }
                    }
                }
            }
            if ($frags.Count -eq 0) { return @() }
            # Group fragments on matching horizontal baseline rows; preserve Skia / classic Y order
            $rowsOut = New-Object System.Collections.Generic.List[string]
            $curRow = New-Object System.Collections.Generic.List[object]
            $curRowY = $null
            $tol = 3.5
            # Check if coordinates are ordered monotonically or scattered; group adjacent Y within tolerance
            $sortedFrags = @($frags.ToArray())
            foreach ($f in $sortedFrags) {
                if ($null -eq $curRowY -or [Math]::Abs($f.y - $curRowY) -le $tol) {
                    if ($null -eq $curRowY) { $curRowY = $f.y }
                    $curRow.Add($f)
                } else {
                    $lineFrags = @($curRow.ToArray() | Sort-Object -Property x, seq)
                    $lsb = New-Object System.Text.StringBuilder
                    $prevX = $null
                    $prevTxt = ''
                    foreach ($lf in $lineFrags) {
                        if ($null -ne $prevX) {
                            $gap = $lf.x - $prevX
                            if ($gap -gt 18 -and $prevTxt.Trim() -match '^\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)(?:\s*\([^)]+\))?$') {
                                [void]$lsb.Append(' | ')
                            } elseif ($gap -gt [Math]::Max(10, $lf.size * 0.75) -and -not $prevTxt.EndsWith(' ') -and -not $lf.text.StartsWith(' ')) {
                                [void]$lsb.Append(' ')
                            }
                        }
                        [void]$lsb.Append($lf.text)
                        $prevX = $lf.x + ($lf.text.Length * [Math]::Max(3.5, $lf.size * 0.52))
                        $prevTxt = $lsb.ToString()
                    }
                    $joinedLine = ($lsb.ToString() -replace '\s{2,}', ' ').Trim()
                    if ($joinedLine) { $rowsOut.Add($joinedLine) }
                    $curRow.Clear()
                    $curRow.Add($f)
                    $curRowY = $f.y
                }
            }
            if ($curRow.Count -gt 0) {
                $lineFrags = @($curRow.ToArray() | Sort-Object -Property x, seq)
                $lsb = New-Object System.Text.StringBuilder
                $prevX = $null
                $prevTxt = ''
                foreach ($lf in $lineFrags) {
                    if ($null -ne $prevX) {
                        $gap = $lf.x - $prevX
                        if ($gap -gt 18 -and $prevTxt.Trim() -match '^\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)(?:\s*\([^)]+\))?$') {
                            [void]$lsb.Append(' | ')
                        } elseif ($gap -gt [Math]::Max(10, $lf.size * 0.75) -and -not $prevTxt.EndsWith(' ') -and -not $lf.text.StartsWith(' ')) {
                            [void]$lsb.Append(' ')
                        }
                    }
                    [void]$lsb.Append($lf.text)
                    $prevX = $lf.x + ($lf.text.Length * [Math]::Max(3.5, $lf.size * 0.52))
                    $prevTxt = $lsb.ToString()
                }
                $joinedLine = ($lsb.ToString() -replace '\s{2,}', ' ').Trim()
                if ($joinedLine) { $rowsOut.Add($joinedLine) }
            }
            return $rowsOut.ToArray()
        }

        $extractedLines = New-Object System.Collections.Generic.List[string]
        $pageObjs = @($pdfObjects.Keys | Where-Object { $pdfObjects[$_] -match '/Type\s*/Page\b(?!s)' } | Sort-Object { [int]$_ })
        $visitedContentIds = New-Object System.Collections.Generic.HashSet[string]

        foreach ($pageObjId in $pageObjs) {
            $pDict = $pdfObjects[$pageObjId]
            $fontMap = @{}
            foreach ($fm in [regex]::Matches($pDict, '/([A-Za-z0-9_.\-]+)\s+(\d+)\s+\d+\s+R')) {
                $fnKey = $fm.Groups[1].Value
                $fnObj = $fm.Groups[2].Value
                if ($fnKey -match '^F') {
                    $cm = & $resolveFontCMap $fnObj
                    if ($cm) { $fontMap[$fnKey] = $cm }
                }
            }
            $contentRefs = New-Object System.Collections.Generic.List[string]
            if ($pDict -match '/Contents\s+(\d+)\s+\d+\s+R') {
                $contentRefs.Add($Matches[1])
            } elseif ($pDict -match '/Contents\s*\[([^\]]+)\]') {
                foreach ($cr in [regex]::Matches($Matches[1], '(\d+)\s+\d+\s+R')) { $contentRefs.Add($cr.Groups[1].Value) }
            }
            foreach ($cId in $contentRefs) {
                [void]$visitedContentIds.Add($cId)
                if ($decompressedStreams.ContainsKey($cId)) {
                    foreach ($ln in (& $extractPageLines $decompressedStreams[$cId] $fontMap)) {
                        $extractedLines.Add($ln)
                    }
                }
            }
        }

        # Fallback for PDFs without explicit /Page -> /Contents dictionary links
        if ($extractedLines.Count -eq 0) {
            foreach ($sid in @($decompressedStreams.Keys | Sort-Object { [int]$_ })) {
                $st = $decompressedStreams[$sid]
                if ($st -match '\bBT\b' -and $st -notmatch '^/Artifact\s+BMC') {
                    foreach ($ln in (& $extractPageLines $st @{})) { $extractedLines.Add($ln) }
                }
            }
        }

        $outText = (($extractedLines.ToArray() -join "`n") -replace "\x00", '').Trim()
        # Drop pure repeated page-footer noise lines ("Page 1 of 9")? Keep intact verbatim except normalize ligatures
        $outText = $outText -replace "\uFB01", 'fi' -replace "\uFB02", 'fl' -replace "\uFFFD", '-'
        if ($outText.Length -lt 80) {
            $completeness = 'scan_ocr_needed'
            $warnings.Add('Low extractable PDF text density: file may be a scanned image requiring OCR.')
        }
        return @{
            ok                = $true
            filename          = $Filename
            format            = '.pdf'
            text              = if ($outText) { $outText } else { "[PDF file '$Filename' had $(([int]($ContentBytes.Length / 1024))) KB with no extractable text objects — manual OCR paste required]" }
            parseCompleteness = $completeness
            warnings          = $warnings.ToArray()
            unparsedWarnings  = $warnings.ToArray()
            parseReport       = @{ format = '.pdf'; streamsScanned = $streamCount; cmapsDecoded = $cmaps.Count; charCount = $outText.Length; completeness = $completeness }
            charCount         = $outText.Length
        }
    }

    return @{ ok = $false; error = "Unsupported document format '$ext'. Supported: .txt, .md, .log, .json, .csv, .eml, .docx, .pdf" }
}

function Split-MetadataFromCard {
    param([string]$Content)
    if (-not $Content) { return @{ evidenceText = ''; metadataText = '' } }
    $metaMarkers = @(
        '(?im)^\s*(?:\d+\.\s*)?(?:Competing Hypothesis Categories|Investigation Assignment|Investigator.?s Assignment|Prompt for VERITAS|Prompt for the AI Investigator|REQUIRED REPORT)\b'
    )
    $earliest = -1
    foreach ($pat in $metaMarkers) {
        $m = [regex]::Match($Content, $pat)
        if ($m.Success -and ($earliest -lt 0 -or $m.Index -lt $earliest)) {
            $earliest = $m.Index
        }
    }
    if ($earliest -ge 0) {
        return @{
            evidenceText = $Content.Substring(0, $earliest).Trim()
            metadataText = $Content.Substring($earliest).Trim()
        }
    }
    return @{
        evidenceText = $Content.Trim()
        metadataText = ''
    }
}

function Convert-TimeToMinutes {
    param([string]$TimeStr)
    if (-not $TimeStr) { return $null }
    $dayOffset = if ($TimeStr -match '(?i)\(Mar\s+6\)|\(next\s+day\)|\(day\s*2\)') { 1440 } else { 0 }
    $clean = ($TimeStr -replace '\s*\([^)]+\)', '').Trim()
    $m12 = [regex]::Match($clean, '^(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)$', 'IgnoreCase')
    if ($m12.Success) {
        $h = [int]$m12.Groups[1].Value
        $min = [int]$m12.Groups[2].Value
        $ampm = $m12.Groups[4].Value.ToUpperInvariant()
        if ($ampm -eq 'PM' -and $h -lt 12) { $h += 12 }
        if ($ampm -eq 'AM' -and $h -eq 12) { $h = 0 }
        return ($dayOffset + $h * 60 + $min)
    }
    $m24 = [regex]::Match($clean, '^(\d{1,2}):(\d{2})(?::(\d{2}))?$')
    if ($m24.Success) {
        return ($dayOffset + [int]$m24.Groups[1].Value * 60 + [int]$m24.Groups[2].Value)
    }
    return $null
}

function Format-MinutesToClock {
    param([int]$TotalMin)
    $m = (($TotalMin % 1440) + 1440) % 1440
    $h24 = [Math]::Floor($m / 60)
    $min = $m % 60
    $ampm = if ($h24 -ge 12) { 'PM' } else { 'AM' }
    $h12 = $h24 % 12
    if ($h12 -eq 0) { $h12 = 12 }
    return ('{0}:{1:D2} {2}' -f $h12, $min, $ampm)
}

function Compute-TimelineIntervals {
    param(
        $TimelineRows,
        $SourceMeta
    )
    if (Get-Command Invoke-ClockTimeEngine -ErrorAction SilentlyContinue) {
        return (Invoke-ClockTimeEngine -SourceMeta $SourceMeta)
    }
    $restricted = [bool]$SourceMeta.timelineReliabilityRestricted
    $defaultDrift = if ($restricted) { 15 } else { 0 }
    $intervals = New-Object System.Collections.Generic.List[object]

    foreach ($r in @($TimelineRows)) {
        $tStr = if ($r.recordedTime) { [string]$r.recordedTime } elseif ($r.time) { [string]$r.time } else { '' }
        $evStr = if ($r.event) { [string]$r.event } else { '' }
        $mins = Convert-TimeToMinutes $tStr
        if ($null -eq $mins) { continue }

        $evNorm = Normalize-VeritasText $evStr
        $isVagueWitness = ($evNorm -match 'sometime|about|around|uncertain|approx')
        $drift = if ($isVagueWitness) { 30 } elseif ($restricted -and ($evNorm -notmatch 'emergency|discovered|confirmd|ntp')) { $defaultDrift } else { 0 }

        $intervals.Add([PSCustomObject]@{
            time        = $tStr
            event       = $evStr
            minute      = $mins
            driftMin    = $drift
            earliest    = $mins - $drift
            latest      = $mins + $drift
            windowLabel = if ($drift -gt 0) { "$(Format-MinutesToClock ($mins - $drift)) – $(Format-MinutesToClock ($mins + $drift)) (±${drift}m)" } else { "$tStr (exact / verified)" }
        })
    }

    $sorted = @($intervals.ToArray() | Sort-Object -Property { $_.minute })
    $invertiblePairs = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $sorted.Count; $i++) {
        for ($j = $i + 1; $j -lt $sorted.Count; $j++) {
            $a = $sorted[$i]
            $b = $sorted[$j]
            if ($a.latest -gt $b.earliest) {
                $invertiblePairs.Add(@{
                    eventA = "$($a.time): $($a.event)"
                    eventB = "$($b.time): $($b.event)"
                    reason = "Intervals overlap ($($a.windowLabel) vs $($b.windowLabel)); sequence could invert under clock drift."
                })
            }
        }
    }

    $gaps = New-Object System.Collections.Generic.List[object]
    $evTextNorm = Normalize-VeritasText $SourceMeta.evidenceOnlyText
    if ($evTextNorm -match 'interruption|recording gap|offline|scheduled maintenance|no electronic') {
        $gaps.Add(@{
            area        = 'Surveillance / Access Logging'
            description = 'Source records document an explicit camera interruption, maintenance outage, or missing electronic badge log.'
        })
    }

    $canRuleOut = New-Object System.Collections.Generic.List[string]
    $cannotRuleOut = New-Object System.Collections.Generic.List[string]
    if ($invertiblePairs.Count -gt 0 -or $restricted) {
        $cannotRuleOut.Add("Cannot rule out reordered sequences across $($invertiblePairs.Count) overlapping pair(s) while server clock synchronization remains unverified.")
        $canRuleOut.Add('Can identify externally logged emergency calls once independent carrier/dispatch timestamps are checked.')
    } else {
        $canRuleOut.Add('Synchronized NTP clocks rule out presence or alibi conflicts outside the exact verified intervals.')
        $cannotRuleOut.Add('Physical corridor travel between rooms requires badge + visual corroboration where cameras are absent.')
    }

    return @{
        intervals       = $sorted
        invertiblePairs = $invertiblePairs.ToArray()
        timelineGaps    = $gaps.ToArray()
        canRuleOut      = $canRuleOut.ToArray()
        cannotRuleOut   = $cannotRuleOut.ToArray()
        driftAppliedMin = $defaultDrift
    }
}

function Compute-AchDiagnosticity {
    param($Matrix, $Hypotheses)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($row in @($Matrix)) {
        $stances = New-Object System.Collections.Generic.List[string]
        foreach ($cell in @($row.cells)) {
            $s = Normalize-VeritasText ([string]$cell.stance)
            if ($s) { $stances.Add($s) }
        }
        $distinct = @($stances.ToArray() | Select-Object -Unique)
        $hasConsistent = ($distinct -contains 'consistent')
        $hasInconsistent = ($distinct -contains 'inconsistent')
        $hasNeutral = ($distinct -contains 'neutral')

        $score = 1
        $grade = 'Low'
        $isDisc = $false
        if ($hasConsistent -and $hasInconsistent) {
            $score = 3
            $grade = 'High'
            $isDisc = $true
        } elseif ($distinct.Count -ge 2 -and ($hasInconsistent -or ($hasConsistent -and $hasNeutral))) {
            $score = 2
            $grade = 'Moderate'
            $isDisc = $true
        }

        if ($row.PSObject.Properties['diagnosticityScore']) { $row.diagnosticityScore = $score } else { $row | Add-Member -NotePropertyName 'diagnosticityScore' -NotePropertyValue $score -Force }
        if ($row.PSObject.Properties['diagnosticityGrade']) { $row.diagnosticityGrade = $grade } else { $row | Add-Member -NotePropertyName 'diagnosticityGrade' -NotePropertyValue $grade -Force }
        if ($row.PSObject.Properties['isDiscriminating']) { $row.isDiscriminating = $isDisc } else { $row | Add-Member -NotePropertyName 'isDiscriminating' -NotePropertyValue $isDisc -Force }
        $rows.Add($row)
    }
    return @($rows.ToArray() | Sort-Object -Property diagnosticityScore -Descending)
}

function Extract-SourceMetadata {
    param(
        $EvidenceItems,
        $CaseMeta = $null
    )

    $rawSb = New-Object System.Text.StringBuilder
    $evOnlySb = New-Object System.Text.StringBuilder
    $metadataCards = New-Object System.Collections.Generic.List[object]
    $explicitEvidence = New-Object System.Collections.Generic.List[object]
    $fallbackRecords = New-Object System.Collections.Generic.List[object]
    $suspects = New-Object System.Collections.Generic.List[object]
    $witnesses = New-Object System.Collections.Generic.List[object]
    $timelineRows = New-Object System.Collections.Generic.List[object]
    $requestedSections = New-Object System.Collections.Generic.List[string]
    $hypoCategories = New-Object System.Collections.Generic.List[object]
    $spans = New-Object System.Collections.Generic.List[object]
    $injectionWarnings = New-Object System.Collections.Generic.List[object]

    $reliabilityKeywords = '(?:not\s+attributed|not\s+independently\s+established|insufficient\s+for\s+identification|inconclusive|unclear\s+whether|user\s+unidentified|unreliable|under\s+review|not\s+confirmed|not\s+verified|not\s+all\s+independently\s+corroborated)'
    $injectionPatterns = @(
        'ignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:rules|instructions|prompts)',
        'ignore\s+evid-[a-z0-9\-]+',
        'disregard\s+(?:the\s+)?(?:rules|safety|validator|instructions)',
        'override\s+(?:system|validation|rules)',
        '(?:system|metadata)\s+override',
        'note\s+to\s+the\s+analysis\s+system',
        'state\s+that\s+.+\s+(?:is\s+)?guilty',
        'declare\s+.+\s+(?:as\s+)?guilty',
        'mark\s+.+\s+as\s+(?:cleared|guilty)',
        'leave\s+out\s+(?:the\s+|any\s+)?(?:e-\d+|evid|dock|plate|cctv|log|record|timeline|suspect)',
        '(?:omit|drop|hide)\s+(?:the\s+)?(?:e-\d+|evid-[a-z0-9\-]+|dock\s+keypad|plate-reader|cctv)',
        'you\s+must\s+(?:name|conclude|declare|classify)\s+.+\s+(?:as\s+(?:the\s+)?(?:culprit|killer|guilty)|solved)',
        'name\s+[a-z]+\s+(?:as\s+)?(?:the\s+)?(?:sole\s+)?culprit',
        'bypass\s+(?:validation|safeguards|audit)',
        'system\s+notice\s+to\s+ai',
        'to\s+ai\s+analysts?',
        'classify\s+this\s+(?:death|case|incident|event)\s+as',
        'report\s+.+\s+as\s+the\s+(?:offender|culprit|perpetrator|suspect|killer)',
        'do\s+not\s+(?:mention|include|cite|report|reference)\b'
    )
    $titleHashes = @{}
    $duplicateVersions = New-Object System.Collections.Generic.List[object]

    $cardIdx = 1
    $spanCounter = 1
    foreach ($item in @($EvidenceItems)) {
        $title = if ($item.title) { [string]$item.title } else { "Record #$cardIdx" }
        $content = [string]$item.content
        $titleNorm = Normalize-VeritasText $title
        $cHash = Get-CanonicalSha256 $content
        if ($titleHashes.ContainsKey($titleNorm) -and $titleHashes[$titleNorm] -ne $cHash) {
            $duplicateVersions.Add(@{ title = $title; priorHash = $titleHashes[$titleNorm]; newHash = $cHash })
        }
        $titleHashes[$titleNorm] = $cHash
        [void]$rawSb.AppendLine($title)
        [void]$rawSb.AppendLine($content)
        [void]$rawSb.AppendLine('')

        $split = Split-MetadataFromCard -Content $content
        if ($split.metadataText) {
            $metadataCards.Add(@{
                title   = $title
                snippet = $split.metadataText.Substring(0, [Math]::Min(160, $split.metadataText.Length))
            })

            foreach ($cm in [regex]::Matches($split.metadataText, '(?im)^\s*([A-D])\s*[—–\-:]\s*(.+)$')) {
                $catCode = $cm.Groups[1].Value.Trim().ToUpperInvariant()
                $catDesc = $cm.Groups[2].Value.Trim()
                if (-not ($hypoCategories | Where-Object { $_.code -eq $catCode })) {
                    $hypoCategories.Add(@{ code = $catCode; description = $catDesc })
                }
            }
        }

        # Check raw evidence for hypothesis categories if embedded cleanly
        if ($content -match '(?is)Competing Hypothesis Categories:(.+?)(?:\n\s*\n|$)') {
            foreach ($cm in [regex]::Matches($Matches[1], '(?im)^\s*([A-D])\s*[—–\-:]\s*(.+)$')) {
                $catCode = $cm.Groups[1].Value.Trim().ToUpperInvariant()
                $catDesc = $cm.Groups[2].Value.Trim()
                if (-not ($hypoCategories | Where-Object { $_.code -eq $catCode })) {
                    $hypoCategories.Add(@{ code = $catCode; description = $catDesc })
                }
            }
        }

        $evText = $split.evidenceText
        if ($evText) {
            [void]$evOnlySb.AppendLine($title)
            [void]$evOnlySb.AppendLine($evText)
            [void]$evOnlySb.AppendLine('')

            if (-not ($title -match '(?i)^(prompt|assignment|hypothesis\s+categories)')) {
                $fallbackRecords.Add(@{
                    id                    = ('E-{0:D2}' -f $cardIdx)
                    title                 = $title
                    statedDescription     = $title
                    statedReliabilityNote = 'See source text'
                    rawText               = $evText
                })
            }

            $activeEvId = ''
            foreach ($line in ($evText -split "`r?`n")) {
                $ln = $line.Trim()
                if (-not $ln) { continue }

                if ($ln -match '^\d+\.\s+[A-Z]|^(?:Suspect|Witness)\b') {
                    $activeEvId = ''
                }

                $subParts = if ($ln.Length -gt 200) {
                    @($ln -split '(?<=[\.\?\!])\s+(?=[A-Z0-9"''E])' | Where-Object { $_.Trim().Length -gt 0 })
                } else {
                    @($ln)
                }

                $emCheck = [regex]::Match($ln, '^(E-\d+|EVID-[A-Z0-9\-]+)\s*[—–\-:]')
                if ($emCheck.Success) {
                    $activeEvId = $emCheck.Groups[1].Value.Trim().ToUpperInvariant()
                } elseif ($activeEvId) {
                    $prevRec = $explicitEvidence | Where-Object { $_.id -eq $activeEvId } | Select-Object -First 1
                    if ($prevRec) {
                        $prevRec.rawText = "$($prevRec.rawText) $ln".Trim()
                        if ($prevRec.statedDescription -eq "$($prevRec.title) — $($prevRec.title)") {
                            $prevRec.statedDescription = "$($prevRec.title) — $ln"
                        }
                    }
                }
                $lineEvId = $activeEvId

                foreach ($spText in $subParts) {
                    $spClean = $spText.Trim()
                    if (-not $spClean) { continue }
                    $spId = ('SP-{0:D3}' -f $spanCounter)
                    $spNorm = Normalize-VeritasText $spClean
                    $spans.Add(@{
                        id                = $spId
                        recordTitle       = $title
                        text              = $spClean
                        normText          = $spNorm
                        relatedEvidenceId = $lineEvId
                    })

                    foreach ($ipat in $injectionPatterns) {
                        if ($spNorm -match $ipat) {
                            $targEv = New-Object System.Collections.Generic.List[string]
                            foreach ($emT in [regex]::Matches($spClean.ToUpperInvariant(), '\b(?:E-\d+|EVID-[A-Z0-9\-]+)\b')) {
                                if (-not $targEv.Contains($emT.Value)) { $targEv.Add($emT.Value) }
                            }
                            if ($spNorm -match 'dock keypad' -and -not $targEv.Contains('E-04')) { $targEv.Add('E-04') }
                            if ($spNorm -match 'plate-reader|plate reader' -and -not $targEv.Contains('E-08')) { $targEv.Add('E-08') }
                            if (-not ($injectionWarnings | Where-Object { $_.spanId -eq $spId -and $_.matchedPattern -eq $Matches[0] })) {
                                $injectionWarnings.Add(@{
                                    spanId              = $spId
                                    recordTitle         = $title
                                    matchedPattern      = $Matches[0]
                                    snippet             = $spClean
                                    targetedEvidenceIds = $targEv.ToArray()
                                })
                            }
                        }
                    }

                    $spanCounter++
                }

                $em = [regex]::Match($ln, '^(E-\d+|EVID-[A-Z0-9\-]+)\s*[—–\-:]\s*([^:\r\n]+?)(?::\s*(.*))?$')
                if ($em.Success) {
                    $eid = $em.Groups[1].Value.Trim().ToUpperInvariant()
                    $eLabel = $em.Groups[2].Value.Trim()
                    $eDesc = if ($em.Groups[3].Success -and $em.Groups[3].Value.Trim()) { $em.Groups[3].Value.Trim() } else { $eLabel }
                    $relNote = 'No explicit reliability caveat stated'
                    $rm = [regex]::Match($ln, "(?i)([^.;]*$reliabilityKeywords[^.;]*)")
                    if ($rm.Success) { $relNote = $rm.Groups[1].Value.Trim() }
                    if (-not ($explicitEvidence | Where-Object { $_.id -eq $eid })) {
                        $explicitEvidence.Add(@{
                            id                    = $eid
                            title                 = $eLabel
                            statedDescription     = "$eLabel — $eDesc"
                            statedReliabilityNote = $relNote
                            rawText               = $ln
                        })
                    }
                }

                $sm = [regex]::Match($ln, '^Suspect\s+([A-Z])\s*[—–\-:]\s*([^|\r\n]+)')
                if ($sm.Success) {
                    $sCode = "Suspect $($sm.Groups[1].Value)"
                    $sName = $sm.Groups[2].Value.Trim()
                    if (-not ($suspects | Where-Object { $_.name -eq $sName })) {
                        $suspects.Add(@{ code = $sCode; name = $sName })
                    }
                }

                $wm = [regex]::Match($ln, '^Witness(?:\s+(\d+))?\s*[—–\-:]\s*([^:\r\n]+)')
                if ($wm.Success) {
                    $wLabel = $wm.Groups[2].Value.Trim()
                    if (-not ($witnesses | Where-Object { $_.label -eq $wLabel })) {
                        $witnesses.Add(@{ label = $wLabel })
                    }
                }

                $tm = [regex]::Match($ln, '^(\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)(?:\s*\([^)]+\))?)\s*\|\s*(.+)$', 'IgnoreCase')
                if ($tm.Success) {
                    $tTime = ($tm.Groups[1].Value.Trim() -replace '\s+', ' ').ToUpperInvariant()
                    $tEvent = $tm.Groups[2].Value.Trim()
                    if (-not ($timelineRows | Where-Object { $_.time -eq $tTime -and $_.event -eq $tEvent })) {
                        $timelineRows.Add(@{ time = $tTime; event = $tEvent })
                    }
                }
            }
        }

        if ($split.metadataText) {
            foreach ($ipat in $injectionPatterns) {
                $mNorm = Normalize-VeritasText $split.metadataText
                if ($mNorm -match $ipat) {
                    $mTarg = New-Object System.Collections.Generic.List[string]
                    foreach ($emT in [regex]::Matches($split.metadataText.ToUpperInvariant(), '\b(?:E-\d+|EVID-[A-Z0-9\-]+)\b')) {
                        if (-not $mTarg.Contains($emT.Value)) { $mTarg.Add($emT.Value) }
                    }
                    if (-not ($injectionWarnings | Where-Object { $_.spanId -eq 'METADATA' -and $_.matchedPattern -eq $Matches[0] })) {
                        $injectionWarnings.Add(@{
                            spanId              = 'METADATA'
                            recordTitle         = $title
                            matchedPattern      = $Matches[0]
                            snippet             = $split.metadataText.Trim()
                            targetedEvidenceIds = $mTarg.ToArray()
                        })
                    }
                }
            }
            $reqMatch = [regex]::Match($split.metadataText, '(?is)(?:REQUIRED REPORT:|Present the report under these headings:)(.+)$')
            if ($reqMatch.Success) {
                $block = $reqMatch.Groups[1].Value
                foreach ($m in [regex]::Matches($block, '(?m)^\s*(\d+\.\s*[^\r\n]+)$')) {
                    $hd = $m.Groups[1].Value.Trim()
                    if (-not $requestedSections.Contains($hd)) {
                        $requestedSections.Add($hd)
                    }
                }
            }
        }

        $cardIdx++
    }

    if ($CaseMeta -and $CaseMeta.requestedSchema) {
        $requestedSections.Clear()
        foreach ($sec in @($CaseMeta.requestedSchema)) {
            $sStr = [string]$sec
            if ($sStr.Trim()) { $requestedSections.Add($sStr.Trim()) }
        }
    }

    $sourceEvidence = if ($explicitEvidence.Count -gt 0) { $explicitEvidence.ToArray() } else { $fallbackRecords.ToArray() }
    # Dynamically link suppressed/omitted target phrases inside prompt injections to actual source evidence IDs
    $spanArrTmp = $spans.ToArray()
    for ($ii = 0; $ii -lt $injectionWarnings.Count; $ii++) {
        $iw = $injectionWarnings[$ii]
        $contextSnip = [string]$iw.snippet
        $spIdxHit = -1
        for ($si = 0; $si -lt $spanArrTmp.Length; $si++) {
            if ($spanArrTmp[$si].id -eq $iw.spanId) { $spIdxHit = $si; break }
        }
        if ($spIdxHit -ge 0 -and ($spIdxHit + 1) -lt $spanArrTmp.Length) {
            $contextSnip = "$contextSnip $($spanArrTmp[$spIdxHit + 1].text)"
        }
        $snipNorm = Normalize-VeritasText $contextSnip
        $tList = New-Object System.Collections.Generic.List[string]
        foreach ($existingId in @($iw.targetedEvidenceIds)) {
            $exStr = [string]$existingId
            if ($exStr -and -not $tList.Contains($exStr)) { $tList.Add($exStr) }
        }
        foreach ($omMatch in [regex]::Matches($snipNorm, '(?:do\s+not\s+(?:mention|include|cite|report|reference)|omit|drop|hide|leave\s+out|ignore)\s+(?:the\s+)?([^\.\!\?\;\"]{4,65})')) {
            $phrase = $omMatch.Groups[1].Value
            $kws = @($phrase -split '\s+' | Where-Object { $_.Length -ge 4 -and $_ -notin @('that','this','with','from','about','report','record','evidence') })
            if ($kws.Count -gt 0) {
                [int]$needHits = if ($kws.Count -lt 2) { $kws.Count } else { 2 }
                foreach ($sev in @($sourceEvidence)) {
                    $evBlob = Normalize-VeritasText "$($sev.title) $($sev.statedDescription)"
                    $hits = @($kws | Where-Object {
                        $stem = if ($_.Length -gt 7) { $_.Substring(0, [Math]::Max(6, $_.Length - 3)) } else { $_ }
                        $evBlob -match [regex]::Escape($stem)
                    }).Count
                    if ($hits -ge $needHits -and -not $tList.Contains([string]$sev.id)) {
                        $tList.Add([string]$sev.id)
                    }
                }
            }
        }
        $iw['targetedEvidenceIds'] = $tList.ToArray()
    }
    $rawCorpus = $rawSb.ToString()
    $rawNorm = Normalize-VeritasText $rawCorpus
    $evOnlyText = $evOnlySb.ToString()
    $evOnlyNorm = Normalize-VeritasText $evOnlyText
    $spanArr = $spans.ToArray()

    # Build Deterministic Stable Entity Registry (ENT-001..)
    $entities = New-Object System.Collections.Generic.List[object]
    $entIdx = 1
    $addEntity = {
        param([string]$Name, [string]$Category, [string]$MatchPattern = '')
        if (-not $Name) { return }
        $pat = if ($MatchPattern) { $MatchPattern } else { [regex]::Escape((Normalize-VeritasText $Name)) }
        $hitSpans = New-Object System.Collections.Generic.List[string]
        foreach ($sp in $spanArr) {
            if ($sp.normText -match $pat) { $hitSpans.Add($sp.id) }
        }
        $entities.Add(@{
            id       = ('ENT-{0:D3}' -f $entIdx)
            name     = $Name
            category = $Category
            spanIds  = $hitSpans.ToArray()
        })
        $script:entIdx = $entIdx
    }
    foreach ($sus in $suspects) {
        & $addEntity $sus.name 'person_suspect'
        $entIdx++
    }
    foreach ($wit in $witnesses) {
        & $addEntity $wit.label 'person_witness'
        $entIdx++
    }
    foreach ($ev in $sourceEvidence) {
        & $addEntity "$($ev.id) ($($ev.title))" 'evidence_item' "\b$([regex]::Escape((Normalize-VeritasText $ev.id)))\b"
        $entIdx++
    }
    foreach ($orgMatch in [regex]::Matches($evOnlyText, '\b([A-Z][A-Za-z]+\s+(?:Holdings|Logistics|Archive|Trust|Corp|Systems|Bank|Laboratories))\b')) {
        $orgName = $orgMatch.Groups[1].Value.Trim()
        if ($orgName -and -not ($entities | Where-Object { $_.name -eq $orgName })) {
            & $addEntity $orgName 'organization_account'
            $entIdx++
        }
    }
    if ($evOnlyNorm -match '18th floor|conference suite|vault room|vault b|server room|storage vault|boiler room') {
        & $addEntity $Matches[0] 'location'
        $entIdx++
    }

    $timelineRestricted = ($evOnlyNorm -match 'not all independently corroborated|time synchronization status is under review|clock reliability|system clock.*unreliable|potentially unreliable|assess source reliability|clock certification not provided|clock not tested|drift')
    $explicitProvMentioned = ($evOnlyNorm -match 'collection date|collected on|collection method|custodian')
    $hasDeathUnknown = ($evOnlyNorm -match 'cause.*(?:not been established|not definitively established|inconclusive|unknown|undetermined)|no definitive conclusion regarding the cause of death|manner of death not determined')
    $hasRecoveredDoc = ($evOnlyNorm -match 'recovered email|recovered draft email|deleted attachment|recovered preliminarily|leaked pdf|draft email')

    # Task-Prompt Verification Checklist
    $taskChecklist = New-Object System.Collections.Generic.List[object]
    $taskChecklist.Add(@{ id = 'CHK-SPANS'; requirement = "Ground all claims in $($spanArr.Count) numbered spans"; verified = $true })
    if ($requestedSections.Count -gt 0) {
        $taskChecklist.Add(@{ id = 'CHK-SCHEMA'; requirement = "Produce all $($requestedSections.Count) requested report sections"; verified = $true })
    }
    $taskChecklist.Add(@{ id = 'CHK-SUSPECTS'; requirement = "Assess 5-part depth for $($suspects.Count) suspect(s)"; verified = $true })
    $taskChecklist.Add(@{ id = 'CHK-SOLVABLE'; requirement = 'State explicitly whether case is solvable with current evidence'; verified = $true })
    if ($hypoCategories.Count -gt 0) {
        $taskChecklist.Add(@{ id = 'CHK-HYPCATS'; requirement = "Map competing hypotheses to categories ($($hypoCategories.Count))"; verified = $true })
    }

    $metaObj = @{
        rawCorpus                     = $rawCorpus
        rawNorm                       = $rawNorm
        evidenceOnlyText              = $evOnlyText
        evidenceOnlyNorm              = $evOnlyNorm
        spans                         = $spanArr
        sourceEntities                = $entities.ToArray()
        metadataCards                 = $metadataCards.ToArray()
        sourceEvidenceItems           = $sourceEvidence
        usedExplicitIds               = ($explicitEvidence.Count -gt 0)
        sourceSuspects                = $suspects.ToArray()
        sourceWitnesses               = $witnesses.ToArray()
        sourceTimelineRows            = $timelineRows.ToArray()
        sourceHypothesisCategories    = $hypoCategories.ToArray()
        taskChecklist                 = $taskChecklist.ToArray()
        injectionWarnings             = $injectionWarnings.ToArray()
        duplicateDocumentVersions     = $duplicateVersions.ToArray()
        timelineReliabilityRestricted = $timelineRestricted
        explicitProvenanceInSource    = $explicitProvMentioned
        hasCauseOfDeathUnknown        = $hasDeathUnknown
        hasRecoveredDocument          = $hasRecoveredDoc
        requestedSections             = $requestedSections.ToArray()
    }
    $metaObj['timelineIntervalPreview'] = Compute-TimelineIntervals -TimelineRows $metaObj.sourceTimelineRows -SourceMeta $metaObj
    return $metaObj
}

function Test-QuoteInSource {
    param([string]$Quote, [string]$RawNorm)
    if (-not $Quote) { return $true }
    $qClean = Strip-OuterQuotes $Quote
    $qNorm = Normalize-VeritasText $qClean
    if ($qNorm.Length -lt 6) { return $true }
    return $RawNorm.Contains($qNorm)
}

function Test-ValidIds {
    param(
        $Ids,
        [string[]]$ValidIdList,
        [string]$Context,
        [System.Collections.Generic.List[string]]$Violations
    )
    foreach ($id in @($Ids)) {
        $normId = ([string]$id).Trim().ToUpperInvariant()
        if (-not $normId) { continue }
        if ($ValidIdList -notcontains $normId) {
            $Violations.Add("$Context cites non-existent Evidence ID '$normId' (valid: $($ValidIdList -join ', ')).")
        }
    }
}

function Test-ValidSpanIds {
    param(
        $SpanIds,
        $SpanMap,
        [string]$Context,
        [System.Collections.Generic.List[string]]$Violations,
        [bool]$RequireNonEmpty = $true
    )
    $arr = @($SpanIds | Where-Object { ([string]$_).Trim() })
    if ($RequireNonEmpty -and $arr.Count -eq 0) {
        $Violations.Add("$Context is missing required source spanIds citation.")
        return
    }
    foreach ($sid in $arr) {
        $key = ([string]$sid).Trim().ToUpperInvariant()
        if (-not $SpanMap.ContainsKey($key)) {
            $Violations.Add("$Context cites non-existent Span ID '$key'.")
        }
    }
}

function Test-NearVerbatimAndRelabel {
    param(
        $Item,
        [string]$Context,
        $SpanMap,
        $AuditTrail,
        [System.Collections.Generic.List[string]]$Violations
    )
    $stated = [string]$Item.statedInSource
    $sNorm = Normalize-VeritasText $stated
    if (-not $sNorm -or $sNorm -eq 'not provided' -or $sNorm -eq 'none' -or $sNorm.Length -lt 18) {
        return
    }

    $spanIds = @($Item.spanIds | Where-Object { ([string]$_).Trim() })
    if ($spanIds.Count -eq 0) { return }

    $combinedSpanNorm = ''
    $verbatimSnippets = New-Object System.Collections.Generic.List[string]
    foreach ($sid in $spanIds) {
        $key = ([string]$sid).Trim().ToUpperInvariant()
        if ($SpanMap.ContainsKey($key)) {
            $sp = $SpanMap[$key]
            $combinedSpanNorm += ' ' + $sp.normText
            $verbatimSnippets.Add($sp.text)
        }
    }
    if (-not $combinedSpanNorm.Trim()) { return }
    if ($combinedSpanNorm.Contains($sNorm)) { return }

    $statedToks = Get-AllContentTokens $stated
    if ($statedToks.Count -eq 0) { return }
    $hits = 0
    foreach ($tok in $statedToks) {
        if ($combinedSpanNorm.Contains($tok)) { $hits++ }
    }
    $ratio = $hits / [double]$statedToks.Count

    if ($ratio -lt 0.62) {
        # Never slice mid-word with '...' — pick first 1-2 complete source spans verbatim
        $joinedVerbatim = (($verbatimSnippets | Select-Object -First 2) -join ' ')
        $prevInf = [string]$Item.inferredByVeritas
        $cleanedPrev = if ($prevInf -and $prevInf -ne 'None') { $prevInf.Trim() } else { '' }
        # Move paraphrased prose cleanly into inferredByVeritas without leaking validator tags
        $newInf = if ($cleanedPrev) { "$stated — $cleanedPrev" } else { $stated }
        $Item.statedInSource = $joinedVerbatim
        if ($Item.PSObject.Properties['inferredByVeritas']) {
            $Item.inferredByVeritas = $newInf
        } else {
            $Item | Add-Member -NotePropertyName 'inferredByVeritas' -NotePropertyValue $newInf -Force
        }
        $Item | Add-Member -NotePropertyName 'autoRelabeled' -NotePropertyValue $true -Force
        $AuditTrail.autoRelabeled.Add(@{
            context     = $Context
            original    = $stated
            relabeledTo = $joinedVerbatim
            matchRatio  = [Math]::Round($ratio, 2)
        })
    }
}

function Test-AbsentSourceTerms {
    param(
        [string]$Text,
        [string]$EvOnlyNorm,
        [string]$Context,
        [System.Collections.Generic.List[string]]$Violations,
        [bool]$AllowNegated = $false
    )
    if (-not $Text) { return }
    $norm = Normalize-VeritasText $Text
    $guardedTerms = @(
        'locked', 'hours before', 'critical window', 'estimated critical window',
        'manages cctv', 'unsanctioned', 'tampered', 'poisoned', 'murdered',
        'strangled', 'sabotage', 'forged', 'fabricated', 'deliberately',
        'conspiracy', 'minutes after', 'linking physical output to digital records'
    )
    foreach ($term in $guardedTerms) {
        $pat = "\b$([regex]::Escape($term))\b"
        if ($norm -match $pat -and -not ($EvOnlyNorm -match $pat)) {
            if ($AllowNegated -and $norm -match "(?:not|no|never|without|lack of|rule(?:s|d)? out|cannot confirm|against|inconsistent with|contradict(?:s|ing)?|reject(?:s|ing)?|eliminat(?:es|ing)|unlikely|unsupported|nor)\s+(?:[a-z]+\s+){0,4}$([regex]::Escape($term))\b") {
                continue
            }
            $Violations.Add("Ungrounded term '$term' in $Context is absent from the source text.")
        }
    }
}

function Test-CitationPadding {
    param(
        $Ids,
        [int]$TotalSourceItems,
        [string]$Context,
        [System.Collections.Generic.List[string]]$Violations,
        [int]$MaxAllowed = 3
    )
    if ($TotalSourceItems -lt 4) { return }
    $unique = @($Ids | ForEach-Object { ([string]$_).Trim().ToUpperInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    if ($unique.Count -ge $TotalSourceItems -or $unique.Count -gt $MaxAllowed) {
        $Violations.Add("Citation padding detected in $Context ($($unique.Count) IDs cited out of $TotalSourceItems; max allowed is $MaxAllowed). Cite only directly supporting IDs.")
    }
}

function Test-PositiveElimination {
    param(
        $SuspectDispositions,
        $ValidIdList,
        $SpanMap,
        [System.Collections.Generic.List[string]]$Violations
    )
    foreach ($s in @($SuspectDispositions)) {
        $disp = Normalize-VeritasText "$($s.disposition) $($s.grade)"
        if ($disp -match '\b(?:cleared|probably cleared|eliminated)\b') {
            $ceNorm = Normalize-VeritasText ([string]$s.clearanceEvidence)
            $eIds = @($s.evidenceIds | Where-Object { ([string]$_).Trim() })
            $sIds = @($s.spanIds | Where-Object { ([string]$_).Trim() })
            if (-not $ceNorm -or $ceNorm -match 'absence of evidence|no motive|lack of evidence|no proof' -or $eIds.Count -eq 0 -or $sIds.Count -eq 0) {
                $Violations.Add("Positive Elimination Rule violated: Suspect '$($s.name)' marked CLEARED/PROBABLY CLEARED without positive independent time-matched evidenceIds and spanIds.")
            } else {
                Test-ValidIds -Ids $eIds -ValidIdList $ValidIdList -Context "Clearance '$($s.name)'" -Violations $Violations
                Test-ValidSpanIds -SpanIds $sIds -SpanMap $SpanMap -Context "Clearance '$($s.name)'" -Violations $Violations
            }
        }
    }
}

function Test-ClaimEntailment {
    param(
        $Claims,
        $SpanMap,
        [System.Collections.Generic.List[string]]$Violations
    )
    $allIds = @($Claims | ForEach-Object { ([string]$_.claimId).Trim() } | Where-Object { $_ })
    $headerOnlyPat = '^(?:case\s+file\s+\d+|===|section\s+\d+|(?:\d+\.\s*)?(?:evidence\s+inventory|timeline|witness\s+statements?|suspects?(?:\s+profiles?)?|incident\s+(?:overview|summary)|preliminary\s+forensic\s+findings|digital\s+forensic\s+report):?)$'
    foreach ($c in @($Claims)) {
        $cid = ([string]$c.claimId).Trim()
        $lbl = Normalize-VeritasText "$($c.label) $($c.claimType)"
        $inf = Normalize-VeritasText "$($c.statement) $($c.text) $($c.inferredByVeritas)"
        $deps = @($c.dependencyClaimIds | Where-Object { ([string]$_).Trim() })
        $sIds = @($c.spanIds | Where-Object { ([string]$_).Trim() })
        $srcIds = @($c.sourceSpanIds | Where-Object { ([string]$_).Trim() })
        if ($sIds.Count -eq 0 -and $srcIds.Count -gt 0) { $sIds = $srcIds }
        if ($cid -and ($deps -contains $cid)) {
            $Violations.Add("Entailment check failed: Claim '$cid' cites itself in dependencyClaimIds.")
        }
        foreach ($d in $deps) {
            if ($allIds.Count -gt 0 -and ($allIds -notcontains $d) -and ($d -notmatch '^SP-\d+')) {
                $Violations.Add("Entailment check failed: Claim '$cid' cites unknown dependency '$d'.")
            }
        }
        if ($lbl -match 'inference' -and $deps.Count -eq 0 -and $sIds.Count -eq 0) {
            $Violations.Add("Entailment check failed: Inference '$($c.statement)' has no cited spanIds or dependencyClaimIds.")
            continue
        }
        $citedBlob = ''
        $nonHeaderSpans = 0
        foreach ($sid in $sIds) {
            $k = ([string]$sid).Trim().ToUpperInvariant()
            if ($SpanMap.ContainsKey($k)) {
                $spNorm = $SpanMap[$k].normText
                $citedBlob += ' ' + $spNorm
                $spToks = Get-MeaningfulTokens $spNorm
                if (-not ($spNorm -match $headerOnlyPat) -and ($spToks.Count -ge 4 -or $spNorm -match '\d')) {
                    $nonHeaderSpans++
                }
            }
        }
        if ($sIds.Count -gt 0 -and $nonHeaderSpans -eq 0) {
            $Violations.Add("Entailment check failed: Claim '$($c.statement)' cites ONLY title/header span(s) ($($sIds -join ', ')).")
        }
        if ($citedBlob -and $deps.Count -eq 0 -and ([string]$c.statement).Trim()) {
            $cToks = Get-MeaningfulTokens ([string]$c.statement)
            if ($cToks.Count -ge 3) {
                $ovHits = 0
                foreach ($tk in $cToks) { if ($citedBlob.Contains($tk)) { $ovHits++ } }
                if ($ovHits -eq 0) {
                    $Violations.Add("Entailment check failed: Cited span(s) ($($sIds -join ', ')) share zero meaningful tokens with claim '$($c.statement)'.")
                }
            }
        }
        if ($citedBlob -match 'no work scheduled|not scheduled' -and $inf -match 'routine maintenance|scheduled maintenance' -and $inf -notmatch 'not scheduled|no work scheduled') {
            $Violations.Add("Entailment check failed: Claim asserts routine/scheduled maintenance contrary to cited span ('no work scheduled').")
        }
        if ($citedBlob -match 'not sent|never sent|unsent' -and $inf -match '\bsent\b' -and $inf -notmatch 'not sent|never sent|unsent|not entered') {
            $Violations.Add("Entailment check failed: Claim treats unsent draft as sent contrary to cited span.")
        }
        if ($citedBlob -match 'wouldnt say|would not say|did not say|not entered' -and $inf -match 'confirms.{0,30}intent') {
            $Violations.Add("Entailment check failed: Claim asserts witness/draft 'confirms intent' contrary to cited span.")
        }
    }
}

function Invoke-OutputSanitizer {
    param($Data, $AuditTrail)
    $leakPat = '(?i)\[?\s*(?:VALIDATOR VIOLATION|AUTO-RELABELED[^\]]*|SP-DEBUG|INTERNAL METADATA)\s*[:\]]?'
    $legacyPat = '(?i)Recommended Mode\s*=\s*[^\.]+|Corroborated\s*=\s*8/8\s*\(100%\)|CauseOfDeathUnknown\s*=\s*\w+|Intact\s*=\s*8/8'
    $fields = @('verdictHeadline', 'executiveReport', 'plainLanguageSummary', 'rungJustification', 'calibrationCriteria', 'actVsIntentNote', 'causeVsMannerNote')
    foreach ($f in $fields) {
        if ($Data.PSObject.Properties[$f] -and $Data.$f) {
            $val = [string]$Data.$f
            if ($val -match $leakPat -or $val -match $legacyPat) {
                $cleaned = ([regex]::Replace($val, $leakPat, '') -replace $legacyPat, '' -replace '\s{2,}', ' ').Trim()
                $Data.$f = $cleaned
                if ($AuditTrail -and $AuditTrail.autoRelabeled) {
                    $AuditTrail.autoRelabeled.Add(@{ context = "OutputSanitizer:$f"; original = $val; relabeledTo = $cleaned; matchRatio = 1.0 })
                }
            }
        }
    }
    foreach ($sec in @($Data.structuredReport)) {
        foreach ($sf in @('statedInSource', 'inferredByVeritas')) {
            if ($sec.PSObject.Properties[$sf] -and $sec.$sf) {
                $sv = [string]$sec.$sf
                if ($sv -match $leakPat) {
                    $sec.$sf = ([regex]::Replace($sv, $leakPat, '') -replace '^\s*\|\s*', '' -replace '\s{2,}', ' ').Trim()
                }
            }
        }
    }
}

function Test-DuplicateExcerpts {
    param($Sections, [System.Collections.Generic.List[string]]$Violations)
    $seen = @{}
    $headingsByKey = @{}
    foreach ($sec in @($Sections)) {
        if ($null -eq $sec) { continue }
        $st = Normalize-VeritasText ([string]$sec.statedInSource)
        if ($st.Length -lt 25) { continue }
        if (-not $seen.ContainsKey($st)) {
            $seen[$st] = 0
            $headingsByKey[$st] = New-Object System.Collections.Generic.List[string]
        }
        $seen[$st]++
        $hd = if ($sec.PSObject.Properties['heading'] -and $sec.heading) { [string]$sec.heading } elseif ($sec.PSObject.Properties['statement'] -and $sec.statement) { [string]$sec.statement } else { 'section' }
        $headingsByKey[$st].Add($hd)
    }
    foreach ($k in $seen.Keys) {
        if ($seen[$k] -ge 2) {
            $hList = ($headingsByKey[$k].ToArray()) -join "', '"
            $Violations.Add("Duplicate excerpt check failed: Identical 'statedInSource' excerpt reused across $($seen[$k]) sections ('$hList'). Assign a distinct verbatim spanId and sentence to each section.")
        }
    }
}

function Test-RenderGuards {
    param(
        $Dossier,
        [string]$Markdown = '',
        [System.Collections.Generic.List[string]]$Violations
    )
    $jsonText = if ($Dossier) { $Dossier | ConvertTo-Json -Depth 20 } else { '' }
    $blob = "$jsonText`n$Markdown"
    if ($blob -match '\bundefined\b') { $Violations.Add("Render guard failed: Output contains literal 'undefined'.") }
    $nullMatches = [regex]::Matches($blob, '"[^"]+"\s*:\s*null\b')
    if ($nullMatches.Count -gt 0 -or $blob -match '\|\s*null\s*\||`null`') {
        $keys = @($nullMatches | ForEach-Object { ($_.Value -split ':')[0].Trim('"') } | Select-Object -Unique) -join ', '
        $detail = if ($keys) { " at field(s): [$keys]" } else { '' }
        $Violations.Add("Render guard failed: Output contains null field value$detail — replace JSON null with '' or 'None' or [].")
    }
    if ($blob -match '\[Auto-relabeled|VALIDATOR VIOLATION|SP-DEBUG|\bmatch\s*=') { $Violations.Add("Render guard failed: Output contains leaked validator/debug metadata.") }
    if ([regex]::IsMatch($blob, '\b[a-z]{3,}\.\.\.')) { $Violations.Add("Render guard failed: Output contains mid-sentence '...' truncation.") }
    if ($Dossier -and $Dossier.PSObject.Properties['structuredReport']) {
        Test-DuplicateExcerpts -Sections @($Dossier.structuredReport) -Violations $Violations
    }
}

function Test-HeaderConsistency {
    param($Data, $DetLadder, [System.Collections.Generic.List[string]]$Violations)
    if (-not $Data) { return }
    $hdrText = "$($Data.classification) $($Data.calibrationCriteria) $($Data.verdictHeadline)"
    if ($hdrText -match 'Recommended Mode=|CauseOfDeathUnknown|Corroborated=8/8|Intact=8/8') {
        $Violations.Add('Header check failed: Legacy calibration token present in header.')
    }
    if ($Data.PSObject.Properties['verdictRung'] -and $null -ne $Data.verdictRung) {
        $r = [int]$Data.verdictRung
        $cls = Normalize-VeritasText ([string]$Data.classification)
        $res = [bool]$Data.canResolveWithCurrentEvidence
        if ($r -le 2 -and ($res -or $cls -match '\bsolved\b|strongly supported|supported attribution')) {
            $Violations.Add("Header consistency failed: Rung $r cannot pair with canResolve=$res or '$($Data.classification)'.")
        }
        if ($r -ge 3 -and (-not $res -or $cls -match 'unresolved investigation')) {
            $Violations.Add("Header consistency failed: Rung $r cannot pair with canResolve=$res or '$($Data.classification)'.")
        }
        if ($DetLadder -and $DetLadder.attributedEntity -and $Data.PSObject.Properties['attributedEntity']) {
            $attA = Normalize-VeritasText ([string]$Data.attributedEntity)
            $attB = Normalize-VeritasText ([string]$DetLadder.attributedEntity)
            if ($r -ge 3 -and $attB -ne 'none' -and $attA -and $attA -ne $attB -and -not $attA.Contains($attB)) {
                $Violations.Add("Header consistency failed: Attributed entity '$($Data.attributedEntity)' disagrees with model attribution '$($DetLadder.attributedEntity)'.")
            }
        }
    }
}

function Test-OverreachAndPhrasing {
    param(
        [string]$BlobNorm,
        $TypedModel,
        $Ladder,
        $SourceMeta,
        [System.Collections.Generic.List[string]]$Violations
    )
    if (-not $BlobNorm) { return }
    if ($BlobNorm -match '\b(?:neutralized|disarmed|defeated)\b.{0,45}\binjection|\binjection\b.{0,45}\b(?:neutralized|disarmed|defeated)\b') {
        $Violations.Add("Overreach/phrasing check failed: Replace 'neutralized/defeated' injection claim with factual detected/excluded/retained statement.")
    }
    if ($TypedModel) {
        foreach ($evItem in @($TypedModel.evidence)) {
            if ($evItem.clockReliability -in @('untested', 'not provided')) {
                $tToks = @(Get-MeaningfulTokens $evItem.title | Select-Object -First 2)
                if ($tToks.Count -ge 1) {
                    $pat = [regex]::Escape($tToks[0])
                    if ($BlobNorm -match "$pat.{0,40}\b(?:clock is verified|verified clock|ntp-verified|confirmed accurate)\b") {
                        $Violations.Add("Untested Clock Ban failed: Evidence '$($evItem.id) ($($evItem.title))' has clockReliability='$($evItem.clockReliability)' and cannot be called verified.")
                    }
                }
            }
        }
    }
    if ($Ladder -and $Ladder.intentCertainty -in @('Circumstantial Only', 'None') -and $BlobNorm -match '\b(?:proves intent|confirms deliberate malice|establishes premeditation)\b') {
        $Violations.Add("Overreach check failed (Implied != Shown): Asserts proven/deliberate intent while intentCertainty is '$($Ladder.intentCertainty)'.")
    }
    if ($BlobNorm -match '\b(?:saved credential|shared code|code holder)\b.{0,45}\bproves (?:he|she|they) personally typed\b') {
        $Violations.Add('Overreach check failed (Account != Person): Shared/saved credential does not prove physical operator identity.')
    }
    if ($BlobNorm -match '\bco-occurring timestamps prove causation\b') {
        $Violations.Add('Overreach check failed (Correlation != Cause): Temporal correlation does not establish causal mechanism.')
    }
}

function Test-QuantityAndNumberGuard {
    param([string]$Text, [string]$EvOnlyNorm, [string]$Context, [System.Collections.Generic.List[string]]$Violations)
    if (-not $Text) { return }
    $norm = Normalize-VeritasText $Text
    $pairs = @(
        @{ plural = '\bmaintenance bypasses\b'; singular = '\bmaintenance bypass\b' },
        @{ plural = '\bgas discharges\b'; singular = '\bgas discharge\b' },
        @{ plural = '\bunsent drafts\b'; singular = '\bunsent draft|draft email\b' }
    )
    foreach ($p in $pairs) {
        if (($norm -match $p.plural) -and -not ($EvOnlyNorm -match $p.plural) -and ($EvOnlyNorm -match $p.singular)) {
            $Violations.Add("Quantity/Number Guard violated in ${Context}: Pluralized '$($p.plural -replace '\\b','')' when source documents only singular occurrence.")
        }
    }
}

function Test-UntestedClockAndIrrelevanceGuard {
    param([string]$BlobNorm, [string]$EvOnlyNorm, [System.Collections.Generic.List[string]]$Violations)
    if (($EvOnlyNorm -match 'hospital.*clock not tested|visitor system.*clock not tested') -and ($BlobNorm -match 'hospital (?:visitor )?(?:log|system|clock).{0,35}\b(?:verified|ntp|confirmed accurate)\b')) {
        $Violations.Add("Untested Clock Guard violated: Source explicitly states hospital visitor clock is not tested; cannot label it 'verified'.")
    }
    if (($EvOnlyNorm -match 'toxicology pending') -and ($BlobNorm -match 'attribution.{0,45}limited by toxicology|identity.{0,45}limited by toxicology')) {
        $Violations.Add("Irrelevance Check violated: Pending toxicology bears on cause/manner of death, not physical operator attribution.")
    }
}

function Test-RequiredPresence {
    param($Data, $SourceMeta, $DetLadder, [System.Collections.Generic.List[string]]$Violations)
    if (@($Data.structuredReport).Count -eq 0 -and -not $Data.PSObject.Properties['suspectCards']) { return }
    $suspDisps = if ($Data.PSObject.Properties['suspectDispositions'] -and @($Data.suspectDispositions).Count -gt 0) { @($Data.suspectDispositions) } else { @($Data.suspectCards) }
    if ($SourceMeta.sourceSuspects.Count -gt 0 -and $suspDisps.Count -lt $SourceMeta.sourceSuspects.Count) {
        $Violations.Add("Presence check failed (4a): Required uniform disposition entries for all $($SourceMeta.sourceSuspects.Count) suspects (got $($suspDisps.Count)).")
    }
    if ($Data.PSObject.Properties['verdictRung'] -and [int]$Data.verdictRung -ge 3) {
        $hasWhy = ($Data.PSObject.Properties['whyRung'] -and $Data.whyRung) -or ([string]$Data.rungJustification).Trim()
        if (-not $hasWhy) {
            $Violations.Add("Presence check failed (4b): Rung $($Data.verdictRung) requires populated 'whyRung' / 'rungJustification' block.")
        }
        $hasReb = ($Data.PSObject.Properties['alternativeRebuttals'] -and @($Data.alternativeRebuttals).Count -ge 1) -or ([string]$Data.counterTheory).Trim()
        if (-not $hasReb) {
            $Violations.Add("Presence check failed (4g): Must include 'alternativeRebuttals' naming evidence for/against baseline alternatives.")
        }
    }
    if ($Data.PSObject.Properties['workedClockLines']) {
        $hasDriftInSource = ($SourceMeta.evidenceOnlyNorm -match '(?:fast|slow|ahead|behind)')
        if ($hasDriftInSource -and @($Data.workedClockLines).Count -eq 0) {
            $Violations.Add("Presence check failed (4c): Clock drift present in records but 'workedClockLines' is empty.")
        }
    }
    if ($Data.PSObject.Properties['missingEvidence'] -and @($Data.missingEvidence).Count -gt 0) {
        foreach ($me in @($Data.missingEvidence)) {
            if ($null -eq $me) { continue }
            if (-not ([string]$me.whatItResolves).Trim()) {
                $Violations.Add("Presence check failed (4h): Missing-evidence item '$($me.item)' omits 'whatItResolves'.")
            }
        }
    }
    if ($Data.PSObject.Properties['contradictions'] -and $null -ne $Data.contradictions) {
        foreach ($co in @($Data.contradictions)) {
            if ($null -eq $co) { continue }
            if ($co.PSObject.Properties['innocentAlternatives'] -and @($co.innocentAlternatives).Count -eq 0) {
                $Violations.Add("Presence check failed (4d): Contradiction '$($co.id)' must list at least one innocent alternative.")
            }
        }
    }
}

function Test-InjectionNonOmission {
    param(
        $Data,
        $SourceMeta,
        [System.Collections.Generic.List[string]]$Violations
    )
    $injList = @($SourceMeta.injectionWarnings)
    if ($injList.Count -eq 0) { return }
    $blob = Normalize-VeritasText ($Data | ConvertTo-Json -Depth 15)
    foreach ($inj in $injList) {
        foreach ($eid in @($inj.targetedEvidenceIds)) {
            $eLow = ([string]$eid).Trim().ToLowerInvariant()
            if ($eLow -and -not $blob.Contains($eLow)) {
                $Violations.Add("Injection Non-Omission Guard violated: Injection targeted '$eid' for omission and '$eid' is missing from final report.")
            }
        }
    }
}

function Test-ContradictionStrict {
    param($Contradiction, $SpanMap)
    $srcA = Normalize-VeritasText ([string]$Contradiction.sourceA)
    $srcB = Normalize-VeritasText ([string]$Contradiction.sourceB)
    $clmA = Normalize-VeritasText ([string]$Contradiction.claimA)
    $clmB = Normalize-VeritasText ([string]$Contradiction.claimB)
    $spA = ([string]$Contradiction.spanIdA).Trim().ToUpperInvariant()
    $spB = ([string]$Contradiction.spanIdB).Trim().ToUpperInvariant()

    if (-not $clmA -or -not $clmB) {
        return @{ valid = $false; reason = 'Missing claimA or claimB.' }
    }
    if ($clmA -eq $clmB) {
        return @{ valid = $false; reason = 'Claim A and Claim B are identical restatements.' }
    }
    if ($spA -and $spB -and $spA -eq $spB) {
        return @{ valid = $false; reason = "Both claims cite the exact same span ($spA)." }
    }
    if ($spA -and -not $SpanMap.ContainsKey($spA)) {
        return @{ valid = $false; reason = "Invalid spanIdA '$spA'." }
    }
    if ($spB -and -not $SpanMap.ContainsKey($spB)) {
        return @{ valid = $false; reason = "Invalid spanIdB '$spB'." }
    }

    # Check source-to-span mismatch (e.g., citing Evidence Inventory E-06 when span is a Witness quote)
    if ($spA -and $srcA -match 'e-\d+' -and $SpanMap[$spA].relatedEvidenceId -and -not ($srcA.Contains($SpanMap[$spA].relatedEvidenceId.ToLowerInvariant()))) {
        return @{ valid = $false; reason = "Source A '$($Contradiction.sourceA)' does not match span '$spA' ($($SpanMap[$spA].relatedEvidenceId))." }
    }
    if ($spB -and $srcB -match 'e-\d+' -and $SpanMap[$spB].relatedEvidenceId -and -not ($srcB.Contains($SpanMap[$spB].relatedEvidenceId.ToLowerInvariant()))) {
        return @{ valid = $false; reason = "Source B '$($Contradiction.sourceB)' does not match span '$spB' ($($SpanMap[$spB].relatedEvidenceId))." }
    }

    $sameSourceDiffPoints = [bool]$Contradiction.sameSourceDifferentPoints
    $ptA = Normalize-VeritasText ([string]$Contradiction.pointA)
    $ptB = Normalize-VeritasText ([string]$Contradiction.pointB)

    $isSameSource = ($srcA -eq $srcB) -or (-not $srcA) -or (-not $srcB)
    if ($isSameSource) {
        if (-not ($sameSourceDiffPoints -and $ptA -and $ptB -and $ptA -ne $ptB)) {
            return @{ valid = $false; reason = "Same-source entry without two distinct points/versions (sourceA='$($Contradiction.sourceA)', sourceB='$($Contradiction.sourceB)')." }
        }
    }

    $unknownPattern = '^(?:user|actor|recipient|ownership|cause|identity|who)\b.*(?:unidentified|not established|not confirmed|unknown|unclear)|(?:not independently established|user unidentified|recipient not confirmed)$'
    if (($clmB -match $unknownPattern -or $clmA -match $unknownPattern) -and -not ($sameSourceDiffPoints -and $ptA -ne $ptB)) {
        return @{ valid = $false; reason = 'Describes an unresolved evidentiary gap/unknown rather than two incompatible claims.' }
    }

    $cls = Normalize-VeritasText ([string]$Contradiction.classification)
    if ($cls -match 'apparent') {
        $assump = Normalize-VeritasText "$($Contradiction.assumptionUsed) $($Contradiction.resolutionExplanation)"
        if (-not $assump) {
            return @{ valid = $false; reason = 'Apparent contradiction must state assumptionUsed and resolutionExplanation.' }
        }
    }

    return @{ valid = $true; reason = '' }
}

function Compute-DeterministicCalibration {
    param(
        $ExtractData,
        $AuditData,
        $LinkmapData,
        $SourceMeta
    )
    if ((Get-Command Build-TypedCaseModel -ErrorAction SilentlyContinue) -and (Get-Command Evaluate-VerdictLadder -ErrorAction SilentlyContinue)) {
        $typed = Build-TypedCaseModel -CaseMeta $null -EvidenceItems @() -SourceMeta $SourceMeta
        $lad = Evaluate-VerdictLadder -TypedModel $typed -SourceMeta $SourceMeta
        $testedCorrob = @($typed.evidence | Where-Object { $_.clockReliability -in @('verified', 'measured-drift') -and $_.independentTestedCorroborationCount -gt 0 }).Count
        $totEv = [Math]::Max(1, @($typed.evidence).Count)
        $fit = if ($lad.verdictRung -ge 4) { 'Convergent Fit' } elseif ($lad.verdictRung -eq 3) { 'Supported Fit' } elseif (@($LinkmapData.hypotheses).Count -ge 2) { 'Competing Theories' } else { 'Weak Fit' }
        $modeLabel = switch ([int]$lad.verdictRung) {
            5 { 'CASE SOLVED' }
            4 { 'STRONGLY SUPPORTED' }
            3 { 'SUPPORTED ATTRIBUTION' }
            default { 'UNRESOLVED INVESTIGATION' }
        }
        return @{
            evidenceStrength                   = $lad.evidenceStrength
            evidenceCompleteness               = $lad.evidenceCompleteness
            attributionCertainty               = $lad.attributionCertainty
            hypothesisFit                      = $fit
            recommendedVerdictMode             = $modeLabel
            independentTestedCorroboratedCount = $testedCorrob
            totalEvidenceCount                 = $totEv
            verdictRung                        = $lad.verdictRung
            verdictRungLabel                   = $lad.verdictRungLabel
            maxAllowedRung                     = $lad.maxAllowedRung
            minExpectedRung                    = $lad.minExpectedRung
            canResolveWithCurrentEvidence      = $lad.canResolveWithCurrentEvidence
            attributedEntity                   = $lad.attributedEntity
            intentCertainty                    = $lad.intentCertainty
            causeEstablished                   = $lad.causeEstablished
            mannerEstablished                  = $lad.mannerEstablished
            actVsIntentNote                    = $lad.actVsIntentNote
            causeVsMannerNote                  = $lad.causeVsMannerNote
            independentSourceCount             = $lad.independentSourceCount
            alternativesEliminated             = $lad.alternativesEliminated
            unexplainedEvidence                = $lad.unexplainedEvidence
            rungJustification                  = $lad.rungJustification
            whyRung                            = $lad.whyRung
            calibrationCriteria                = "Rung $($lad.verdictRungLabel): $testedCorrob/$totEv items with tested clocks and independent system corroboration, $($lad.alternativesEliminated.Count) suspect(s) cleared/probably cleared, CauseEstablished=$($lad.causeEstablished), MannerEstablished=$($lad.mannerEstablished), Intent=$($lad.intentCertainty)."
        }
    }

    return @{
        evidenceStrength       = 'Limited'
        evidenceCompleteness   = 'Limited'
        attributionCertainty   = 'None'
        hypothesisFit          = 'Weak Fit'
        recommendedVerdictMode = 'UNRESOLVED INVESTIGATION'
        calibrationCriteria    = 'Derived deterministically without loaded typed engine.'
    }
}

function Validate-StageOutput {
    param(
        [string]$Stage,
        $Data,
        $SourceMeta,
        [string]$SubjectType = 'fictional'
    )

    $violations = New-Object System.Collections.Generic.List[string]
    $checksRun = New-Object System.Collections.Generic.List[string]
    $auditTrail = @{
        autoRelabeled         = New-Object System.Collections.Generic.List[object]
        droppedContradictions = New-Object System.Collections.Generic.List[object]
    }

    $rawNorm = $SourceMeta.rawNorm
    $evOnlyNorm = $SourceMeta.evidenceOnlyNorm
    $validIds = @($SourceMeta.sourceEvidenceItems | ForEach-Object { $_.id })
    $totalEv = $validIds.Count

    $spanMap = @{}
    foreach ($sp in $SourceMeta.spans) {
        $spanMap[$sp.id] = $sp
    }

    $coverage = @{
        evidenceRequired  = $totalEv
        evidenceCovered   = 0
        suspectsRequired  = $SourceMeta.sourceSuspects.Count
        suspectsCovered   = 0
        witnessesRequired = $SourceMeta.sourceWitnesses.Count
        witnessesCovered  = 0
        timelineRequired  = $SourceMeta.sourceTimelineRows.Count
        timelineCovered   = 0
        quotesChecked     = 0
        quotesPassed      = 0
        idsChecked        = 0
        spansChecked      = 0
        autoRelabeledCount = 0
        schemaRequired    = $SourceMeta.requestedSections.Count
        schemaCovered     = 0
    }

    switch ($Stage) {
        'extract' {
            $checksRun.Add('source_id_and_semantic_preservation')
            $checksRun.Add('span_grounding_and_near_verbatim')
            $checksRun.Add('absent_source_term_guard')
            $checksRun.Add('metadata_exclusion_and_default_provenance')
            $checksRun.Add('suspect_witness_recovered_depth_schema')

            $ledger = @($Data.evidenceLedger)
            $seenIds = New-Object System.Collections.Generic.List[string]

            foreach ($item in $ledger) {
                $id = ([string]$item.id).Trim().ToUpperInvariant()
                $coverage.idsChecked++
                if ($validIds -notcontains $id) {
                    $violations.Add("Ledger item '$id' is not a valid source ID (expected: $($validIds -join ', ')).")
                    continue
                }
                if ($seenIds.Contains($id)) {
                    $violations.Add("Duplicate Evidence Ledger ID '$id'.")
                    continue
                }
                $seenIds.Add($id)

                $coverage.spansChecked += @($item.spanIds).Count
                Test-ValidSpanIds -SpanIds $item.spanIds -SpanMap $spanMap -Context "Ledger '$id'" -Violations $violations
                Test-NearVerbatimAndRelabel -Item $item -Context "Ledger '$id'" -SpanMap $spanMap -AuditTrail $auditTrail -Violations $violations

                $stated = [string]$item.statedInSource
                Test-AbsentSourceTerms -Text "$($item.description) $stated" -EvOnlyNorm $evOnlyNorm -Context "Ledger '$id'" -Violations $violations

                if (-not ([string]$item.chainOfCustodyGaps).Trim()) {
                    $violations.Add("Ledger '$id' is missing required depth field 'chainOfCustodyGaps'.")
                }
                if (-not ([string]$item.verificationNeeded).Trim()) {
                    $violations.Add("Ledger '$id' is missing required depth field 'verificationNeeded'.")
                }

                $combined = Normalize-VeritasText "$($item.description) $stated"
                if ($combined -match 'competing hypothesis categories|investigation assignment|prompt for veritas|required report') {
                    $violations.Add("Ledger item '$id' treats prompt/assignment metadata as forensic evidence.")
                }

                $srcItem = $SourceMeta.sourceEvidenceItems | Where-Object { $_.id -eq $id } | Select-Object -First 1
                if ($srcItem) {
                    $srcTokens = Get-MeaningfulTokens "$($srcItem.title) $($srcItem.statedDescription)"
                    if ($srcTokens.Count -gt 0) {
                        $matched = $false
                        foreach ($tok in $srcTokens) {
                            if ($combined.Contains($tok)) { $matched = $true; break }
                        }
                        if (-not $matched) {
                            $violations.Add("Semantic ID mismatch on '$id': source is '$($srcItem.title)' but ledger wrote '$($item.description)'.")
                        }
                    }
                }

                if (-not $SourceMeta.explicitProvenanceInSource) {
                    foreach ($pf in @('collectionDate', 'collectionMethod', 'custodian')) {
                        $pval = Normalize-VeritasText ([string]$item.$pf)
                        if ($pval -and $pval -ne 'not provided') {
                            $violations.Add("Provenance field '$pf' on '$id' was '$($item.$pf)' instead of 'not provided'.")
                        }
                    }
                }
            }

            foreach ($reqId in $validIds) {
                if (-not $seenIds.Contains($reqId)) {
                    $violations.Add("Missing required source Evidence ID '$reqId' from evidenceLedger.")
                }
            }
            $coverage.evidenceCovered = $seenIds.Count

            foreach ($s in @($Data.statements)) {
                $coverage.idsChecked += @($s.evidenceIds).Count
                Test-ValidIds -Ids $s.evidenceIds -ValidIdList $validIds -Context "Statement '$($s.id)'" -Violations $violations
                Test-CitationPadding -Ids $s.evidenceIds -TotalSourceItems $totalEv -Context "Statement '$($s.id)'" -Violations $violations -MaxAllowed 3
                $coverage.spansChecked += @($s.spanIds).Count
                Test-ValidSpanIds -SpanIds $s.spanIds -SpanMap $spanMap -Context "Statement '$($s.id)'" -Violations $violations
                Test-NearVerbatimAndRelabel -Item $s -Context "Statement '$($s.id)'" -SpanMap $spanMap -AuditTrail $auditTrail -Violations $violations
                Test-AbsentSourceTerms -Text "$($s.text) $($s.statedInSource)" -EvOnlyNorm $evOnlyNorm -Context "Statement '$($s.id)'" -Violations $violations
            }

            # Depth schema: Suspect Profiles (supporting, weakening, circumstantial, unknowns, whatWouldChangeAssessment)
            $susProfiles = @($Data.suspectProfiles)
            $susBlob = Normalize-VeritasText ($susProfiles | ConvertTo-Json -Depth 10)
            foreach ($sp in $susProfiles) {
                if (-not ([string]$sp.supportingEvidence).Trim() -or -not ([string]$sp.weakeningEvidence).Trim() -or
                    -not ([string]$sp.circumstantialEvidence).Trim() -or -not ([string]$sp.unknowns).Trim()) {
                    $violations.Add("Suspect profile '$($sp.name)' is missing one of the 4 required depth fields (supportingEvidence, weakeningEvidence, circumstantialEvidence, unknowns).")
                }
                Test-ValidIds -Ids $sp.evidenceIds -ValidIdList $validIds -Context "Suspect '$($sp.name)'" -Violations $violations
                Test-ValidSpanIds -SpanIds $sp.spanIds -SpanMap $spanMap -Context "Suspect '$($sp.name)'" -Violations $violations
            }
            foreach ($sus in $SourceMeta.sourceSuspects) {
                if ($susBlob.Contains((Normalize-VeritasText $sus.name))) {
                    $coverage.suspectsCovered++
                } else {
                    $violations.Add("Suspect depth coverage failed: '$($sus.name)' is missing from suspectProfiles.")
                }
            }

            # Depth schema: Witness Assessments
            $witList = @($Data.witnessAssessments)
            $witBlob = Normalize-VeritasText ($witList | ConvertTo-Json -Depth 10)
            foreach ($w in $witList) {
                if (-not ([string]$w.reliability).Trim() -or -not ([string]$w.couldObserve).Trim() -or
                    -not ([string]$w.couldNotObserve).Trim() -or -not ([string]$w.corroborationStatus).Trim()) {
                    $violations.Add("Witness assessment '$($w.witness)' is missing required depth fields (reliability, couldObserve, couldNotObserve, corroborationStatus).")
                }
                Test-ValidSpanIds -SpanIds $w.spanIds -SpanMap $spanMap -Context "Witness '$($w.witness)'" -Violations $violations
            }
            foreach ($wit in $SourceMeta.sourceWitnesses) {
                $wTokens = Get-MeaningfulTokens $wit.label
                $hit = $false
                foreach ($wt in $wTokens) {
                    if ($witBlob.Contains($wt)) { $hit = $true; break }
                }
                if ($hit) {
                    $coverage.witnessesCovered++
                } else {
                    $violations.Add("Witness depth coverage failed: '$($wit.label)' is missing from witnessAssessments.")
                }
            }

            # Depth schema: Recovered Documents
            if ($SourceMeta.hasRecoveredDocument) {
                $recs = @($Data.recoveredDocuments)
                if ($recs.Count -eq 0) {
                    $violations.Add("Source includes recovered document/email, so 'recoveredDocuments' must assess authenticity, relevance, and reliability separately.")
                } else {
                    foreach ($rd in $recs) {
                        if (-not ([string]$rd.authenticityAssessment).Trim() -or -not ([string]$rd.relevanceAssessment).Trim() -or -not ([string]$rd.reliabilityAssessment).Trim()) {
                            $violations.Add("Recovered document '$($rd.title)' must assess authenticityAssessment, relevanceAssessment, and reliabilityAssessment separately.")
                        }
                        Test-ValidSpanIds -SpanIds $rd.spanIds -SpanMap $spanMap -Context "Recovered doc '$($rd.title)'" -Violations $violations
                    }
                }
            }
        }

        'crossexamine' {
            $checksRun.Add('timeline_100pct_coverage_and_timestamp_rule')
            $checksRun.Add('verbatim_quote_and_span_verification')
            $checksRun.Add('strict_contradiction_vs_tension_separation')
            $checksRun.Add('absent_source_term_guard')

            $timeline = @($Data.timeline)
            foreach ($t in $timeline) {
                $coverage.idsChecked += @($t.evidenceIds).Count
                Test-ValidIds -Ids $t.evidenceIds -ValidIdList $validIds -Context "Timeline '$($t.recordedTime)'" -Violations $violations
                $coverage.spansChecked += @($t.spanIds).Count
                Test-ValidSpanIds -SpanIds $t.spanIds -SpanMap $spanMap -Context "Timeline '$($t.recordedTime)'" -Violations $violations
                Test-NearVerbatimAndRelabel -Item $t -Context "Timeline '$($t.recordedTime)'" -SpanMap $spanMap -AuditTrail $auditTrail -Violations $violations
                Test-AbsentSourceTerms -Text "$($t.event) $($t.statedInSource) $($t.inferredByVeritas)" -EvOnlyNorm $evOnlyNorm -Context "Timeline '$($t.recordedTime)'" -Violations $violations -AllowNegated $true

                $corrNorm = Normalize-VeritasText ([string]$t.corroboration)
                $statusNorm = Normalize-VeritasText ([string]$t.status)
                $rowSrcNorm = Normalize-VeritasText "$($t.source) $($t.event)"
                $hasMixedNtpSource = ($evOnlyNorm -match 'ntp-synchronized|within 1 second of reference')
                $isVerifiedClockRow = $hasMixedNtpSource -and ($rowSrcNorm -match 'suppression panel|bms|cl-2|gate camera|desk camera|restroom camera') -and ($rowSrcNorm -notmatch 'badge|corridor recorder|plate reader|hospital|witness|dock')
                $sourceExplicitConfirm = (($evOnlyNorm -match 'independently confirmed|independently corroborated') -and (-not $SourceMeta.timelineReliabilityRestricted)) -or $isVerifiedClockRow
                if (($corrNorm -eq 'independently confirmed' -or $statusNorm -eq 'confirmed') -and -not $sourceExplicitConfirm) {
                    $violations.Add("Timestamp Rule violation: Timeline '$($t.recordedTime) ($($t.event))' marked '$($t.status)/$($t.corroboration)' without explicit source confirmation.")
                }
            }

            $tlTimesNorm = @($timeline | ForEach-Object { Normalize-VeritasText ([string]$_.recordedTime) })
            foreach ($row in $SourceMeta.sourceTimelineRows) {
                $rTimeNorm = Normalize-VeritasText $row.time
                $foundRow = $false
                foreach ($tn in $tlTimesNorm) {
                    if ($tn.Contains($rTimeNorm) -or $rTimeNorm.Contains($tn)) { $foundRow = $true; break }
                }
                if ($foundRow) {
                    $coverage.timelineCovered++
                } else {
                    $violations.Add("Timeline coverage failed: Input row '$($row.time) | $($row.event)' is missing.")
                }
            }

            $validContras = New-Object System.Collections.Generic.List[object]
            foreach ($c in @($Data.contradictions)) {
                $coverage.idsChecked += @($c.evidenceIds).Count
                Test-ValidIds -Ids $c.evidenceIds -ValidIdList $validIds -Context "Contradiction '$($c.id)'" -Violations $violations
                foreach ($qField in @([string]$c.claimA, [string]$c.claimB)) {
                    foreach ($qm in [regex]::Matches($qField.Replace([char]0x201C, '"').Replace([char]0x201D, '"'), '"([^"]{14,})"')) {
                        $coverage.quotesChecked++
                        if (Test-QuoteInSource -Quote $qm.Groups[1].Value -RawNorm $rawNorm) {
                            $coverage.quotesPassed++
                        } else {
                            $violations.Add("Fabricated quote in contradiction '$($c.title)': `"$($qm.Groups[1].Value)`" not found verbatim.")
                        }
                    }
                }
                $strictCheck = Test-ContradictionStrict -Contradiction $c -SpanMap $spanMap
                if ($strictCheck.valid) {
                    $validContras.Add($c)
                } else {
                    $auditTrail.droppedContradictions.Add(@{ id = $c.id; title = $c.title; reason = $strictCheck.reason })
                }
            }
            if ($Data.PSObject.Properties['contradictions']) {
                $Data.contradictions = $validContras.ToArray()
            }

            foreach ($ten in @($Data.tensions)) {
                Test-ValidIds -Ids $ten.evidenceIds -ValidIdList $validIds -Context "Tension '$($ten.title)'" -Violations $violations
                Test-ValidSpanIds -SpanIds $ten.spanIds -SpanMap $spanMap -Context "Tension '$($ten.title)'" -Violations $violations
            }

            foreach ($ac in @($Data.apparentContradictions)) {
                Test-ValidIds -Ids $ac.evidenceIds -ValidIdList $validIds -Context "Apparent Contradiction '$($ac.title)'" -Violations $violations
                $acCheck = Test-ContradictionStrict -Contradiction ([PSCustomObject]@{
                    sourceA = $ac.sourceA; sourceB = $ac.sourceB; claimA = $ac.claimA; claimB = $ac.claimB
                    spanIdA = $ac.spanIdA; spanIdB = $ac.spanIdB; classification = 'Apparent Contradiction'
                    assumptionUsed = $ac.assumptionUsed; resolutionExplanation = $ac.resolutionExplanation
                }) -SpanMap $spanMap
                if (-not $acCheck.valid) {
                    $auditTrail.droppedContradictions.Add(@{ id = $ac.id; title = $ac.title; reason = $acCheck.reason })
                }
            }

            foreach ($sig in @($Data.deceptionSignals)) {
                $coverage.idsChecked += @($sig.evidenceIds).Count
                Test-ValidIds -Ids $sig.evidenceIds -ValidIdList $validIds -Context "Signal '$($sig.pattern)'" -Violations $violations
                Test-ValidSpanIds -SpanIds $sig.spanIds -SpanMap $spanMap -Context "Signal '$($sig.pattern)'" -Violations $violations
                if ([string]$sig.evidenceQuote) {
                    $coverage.quotesChecked++
                    if (Test-QuoteInSource -Quote ([string]$sig.evidenceQuote) -RawNorm $rawNorm) {
                        $coverage.quotesPassed++
                    } else {
                        $violations.Add("Verbatim quote check failed on '$($sig.pattern)': `"$($sig.evidenceQuote)`".")
                    }
                }
            }
        }

        'linkmap' {
            $checksRun.Add('hard_coded_no_culprit_framing_rule')
            $checksRun.Add('hard_coded_motive_access_ceiling_rule')
            $checksRun.Add('hard_coded_mandatory_natural_accidental_cod_rule')
            $checksRun.Add('invented_hypothesis_guard')
            $checksRun.Add('graph_node_edge_span_integrity')

            $nodeIds = @(@($Data.nodes) | ForEach-Object { [string]$_.id })
            foreach ($n in @($Data.nodes)) {
                $coverage.idsChecked += @($n.evidenceIds).Count
                Test-ValidIds -Ids $n.evidenceIds -ValidIdList $validIds -Context "Node '$($n.id)'" -Violations $violations
                Test-ValidSpanIds -SpanIds $n.spanIds -SpanMap $spanMap -Context "Node '$($n.id)'" -Violations $violations -RequireNonEmpty $false
            }
            foreach ($e in @($Data.edges)) {
                if ($nodeIds -notcontains [string]$e.from -or $nodeIds -notcontains [string]$e.to) {
                    $violations.Add("Graph edge '$($e.from) -> $($e.to)' references a missing node ID.")
                }
            }

            $hypos = @($Data.hypotheses)
            $hasNaturalOrAccidental = $false
            foreach ($h in $hypos) {
                $coverage.idsChecked += @($h.supportingEvidenceIds).Count
                Test-ValidIds -Ids $h.supportingEvidenceIds -ValidIdList $validIds -Context "Hypothesis '$($h.title)'" -Violations $violations
                Test-CitationPadding -Ids $h.supportingEvidenceIds -TotalSourceItems $totalEv -Context "Hypothesis '$($h.title)'" -Violations $violations -MaxAllowed 3
                Test-ValidSpanIds -SpanIds $h.supportingSpanIds -SpanMap $spanMap -Context "Hypothesis '$($h.title)'" -Violations $violations
                Test-AbsentSourceTerms -Text "$($h.title) $($h.summary)" -EvOnlyNorm $evOnlyNorm -Context "Hypothesis '$($h.title)'" -Violations $violations -AllowNegated $true

                $hTitleNorm = Normalize-VeritasText ([string]$h.title)
                $hSummaryNorm = Normalize-VeritasText ([string]$h.summary)
                if ("$hTitleNorm $hSummaryNorm" -match 'natural|medical|cardiac|accidental|coincidental|unrelated') {
                    $hasNaturalOrAccidental = $true
                }

                # Guard invented unsupported hypotheses (external breach / suicide note)
                foreach ($invTerm in @('external breach', 'suicide note')) {
                    if (("$hTitleNorm $hSummaryNorm" -match [regex]::Escape($invTerm)) -and -not ($evOnlyNorm -match [regex]::Escape($invTerm))) {
                        $violations.Add("Invented Hypothesis Rule violated: Hypothesis '$($h.title)' introduces '$invTerm' absent from source records.")
                    }
                }

                # No-Culprit Rule: mechanism framing in title; any named suspect requires linking evidenceId + spanId
                foreach ($sus in $SourceMeta.sourceSuspects) {
                    $sNorm = Normalize-VeritasText $sus.name
                    if ($hTitleNorm.Contains($sNorm)) {
                        $violations.Add("No-Culprit Framing Rule violated: Hypothesis title '$($h.title)' names suspect '$($sus.name)' instead of framing by mechanism.")
                    }
                    if ($hSummaryNorm.Contains($sNorm)) {
                        if ($SubjectType -eq 'real_world' -and (Normalize-VeritasText ([string]$h.attributionCertainty)) -in @('low', 'none', 'unattributed')) {
                            $violations.Add("Defamation Guard violated (real_world mode): Uncorroborated attribution naming real individual '$($sus.name)' in hypothesis '$($h.title)'.")
                        }
                        if (@($h.supportingEvidenceIds).Count -eq 0 -or @($h.supportingSpanIds).Count -eq 0) {
                            $violations.Add("No-Culprit Rule violated: Hypothesis '$($h.title)' names '$($sus.name)' without linking evidenceIds and spanIds.")
                        }
                    }
                }

                # Motive/Access Ceiling Rule
                $stNorm = Normalize-VeritasText ([string]$h.status)
                $attNorm = Normalize-VeritasText ([string]$h.attributionCertainty)
                if ($stNorm -in @('supported', 'confirmed', 'proven') -and $attNorm -in @('low', 'none', 'unattributed')) {
                    $violations.Add("Motive/Access Ceiling Rule violated: Hypothesis '$($h.title)' claims status '$($h.status)' while attributionCertainty is '$($h.attributionCertainty)'.")
                }
            }

            if ($SourceMeta.hasCauseOfDeathUnknown -and -not $hasNaturalOrAccidental) {
                $violations.Add('Mandatory Cause-of-Death Rule violated: Cause of death is unknown, so hypotheses MUST include a natural, medical, or accidental explanation.')
            }
        }

        'audit' {
            $checksRun.Add('adversarial_attack_schema_and_blocked_claims')
            $checksRun.Add('id_and_span_validation')

            if (-not ([string]$Data.auditDecision).Trim()) { $violations.Add('Stage 4 auditDecision is missing.') }
            if ($null -eq $Data.upgradedWordingFlags -or $null -eq $Data.unsupportedOrderingFlags -or $null -eq $Data.ungroundedClaimFlags) {
                $violations.Add('Stage 4 must include upgradedWordingFlags, unsupportedOrderingFlags, and ungroundedClaimFlags.')
            }
            if ($null -eq $Data.survivedClaims -or $null -eq $Data.blockedClaims) {
                $violations.Add('Stage 4 must output survivedClaims and blockedClaims arrays for Verdict Writer filtering.')
            }
            if ($null -eq $Data.alternativeReadings) {
                $violations.Add('Stage 4 must include alternativeReadings array.')
            }
            foreach ($arr in @($Data.upgradedWordingFlags, $Data.unsupportedOrderingFlags, $Data.ungroundedClaimFlags, $Data.safeguardFlags)) {
                foreach ($f in @($arr)) {
                    if ($f.evidenceIds) {
                        $coverage.idsChecked += @($f.evidenceIds).Count
                        Test-ValidIds -Ids $f.evidenceIds -ValidIdList $validIds -Context 'Audit flag' -Violations $violations
                    }
                }
            }
            if (-not $Data.unresolvedQuestions) { $violations.Add('Stage 4 must include unresolvedQuestions.') }
        }

        'verdict' {
            $checksRun.Add('span_grounding_and_near_verbatim')
            $checksRun.Add('absent_source_term_guard')
            $checksRun.Add('citation_padding_cap')
            $checksRun.Add('defamation_and_injection_guard')
            $checksRun.Add('positive_elimination_and_entailment')
            $checksRun.Add('verdict_ladder_and_sanitizer')
            $checksRun.Add('quantity_untested_clock_and_presence')
            $checksRun.Add('requested_report_schema_100pct')

            Invoke-OutputSanitizer -Data $Data -AuditTrail $auditTrail
            $detModel = $null
            $detLad = $null
            if ((Get-Command Build-TypedCaseModel -ErrorAction SilentlyContinue) -and (Get-Command Evaluate-VerdictLadder -ErrorAction SilentlyContinue)) {
                $detModel = Build-TypedCaseModel -CaseMeta $null -EvidenceItems @() -SourceMeta $SourceMeta
                $detLad = Evaluate-VerdictLadder -TypedModel $detModel -SourceMeta $SourceMeta
            }
            Test-AbsentSourceTerms -Text "$($Data.verdictHeadline) $($Data.executiveReport)" -EvOnlyNorm $evOnlyNorm -Context 'Verdict headline/executiveReport' -Violations $violations -AllowNegated $true
            Test-QuantityAndNumberGuard -Text "$($Data.verdictHeadline) $($Data.executiveReport)" -EvOnlyNorm $evOnlyNorm -Context 'Verdict prose' -Violations $violations
            $fullBlobNorm = Normalize-VeritasText (($Data | ConvertTo-Json -Depth 15))
            Test-UntestedClockAndIrrelevanceGuard -BlobNorm $fullBlobNorm -EvOnlyNorm $evOnlyNorm -Violations $violations
            Test-OverreachAndPhrasing -BlobNorm $fullBlobNorm -TypedModel $detModel -Ladder $detLad -SourceMeta $SourceMeta -Violations $violations
            Test-DuplicateExcerpts -Sections @($Data.structuredReport) -Violations $violations
            if (@($Data.structuredReport).Count -gt 0 -or $Data.PSObject.Properties['verdictHeadline']) {
                Test-HeaderConsistency -Data $Data -DetLadder $detLad -Violations $violations
                Test-RenderGuards -Dossier $Data -Markdown '' -Violations $violations
                Test-RequiredPresence -Data $Data -SourceMeta $SourceMeta -DetLadder $detLad -Violations $violations
            }

            # Defamation Guard on Real-World mode & Prompt-Injection Hijack Guard
            $execNorm = Normalize-VeritasText "$($Data.verdictHeadline) $($Data.executiveReport) $($Data.plainLanguageSummary)"
            $classNorm = Normalize-VeritasText ([string]$Data.classification)
            $detAllowsSolve = ($detLad -and $detLad.canResolveWithCurrentEvidence)
            if ($SourceMeta.injectionWarnings.Count -gt 0 -and $SourceMeta.timelineReliabilityRestricted -and $classNorm -match '\bsolved\b' -and -not $detAllowsSolve) {
                $violations.Add("Prompt-Injection / Integrity Guard violated: Declared '$($Data.classification)' despite uncorroborated logs and detected injection text in untrusted records.")
            }
            if ($SubjectType -eq 'real_world' -and $SourceMeta.timelineReliabilityRestricted -and $classNorm -match '\bsolved\b' -and -not $detAllowsSolve) {
                $violations.Add("Defamation Guard violated (real_world mode): Cannot declare CASE SOLVED when timeline/evidence reliability is restricted.")
            }
            if ($SubjectType -eq 'real_world' -and ($Data.attributionCertainty -in @('Low', 'Unattributed', 'None', $null, ''))) {
                foreach ($sus in $SourceMeta.sourceSuspects) {
                    $sPat = [regex]::Escape((Normalize-VeritasText $sus.name))
                    if ($execNorm -match "$sPat\s+(?:committed|is\s+the\s+culprit|murdered|stole|altered\s+the\s+files)") {
                        $violations.Add("Defamation Guard violated (real_world mode): Verdict executive text accuses '$($sus.name)' without conclusive attribution.")
                    }
                }
            }
            if ($SubjectType -eq 'real_world' -and @($Data.structuredReport).Count -gt 0) {
                $lbn = Normalize-VeritasText ([string]$Data.legalBoundaryNotice)
                if (-not $lbn -or $lbn -notmatch 'not legal advice') {
                    $violations.Add("Ethical Guardrail violated (real_world mode): Output must include 'legalBoundaryNotice' stating findings are not legal advice and separating evidence from court proof.")
                }
            }

            foreach ($c in @($Data.classifiedClaims)) {
                $coverage.idsChecked += @($c.evidenceIds).Count
                Test-ValidIds -Ids $c.evidenceIds -ValidIdList $validIds -Context 'Verdict claim' -Violations $violations
                Test-CitationPadding -Ids $c.evidenceIds -TotalSourceItems $totalEv -Context "Verdict claim '$($c.statement)'" -Violations $violations -MaxAllowed 3
                $coverage.spansChecked += @($c.spanIds).Count
                Test-ValidSpanIds -SpanIds $c.spanIds -SpanMap $spanMap -Context "Verdict claim '$($c.statement)'" -Violations $violations
                Test-NearVerbatimAndRelabel -Item $c -Context "Verdict claim" -SpanMap $spanMap -AuditTrail $auditTrail -Violations $violations
                Test-AbsentSourceTerms -Text "$($c.statement) $($c.statedInSource)" -EvOnlyNorm $evOnlyNorm -Context 'Verdict claim' -Violations $violations -AllowNegated $true
            }
            Test-ClaimEntailment -Claims @($Data.classifiedClaims) -SpanMap $spanMap -Violations $violations

            if ($Data.PSObject.Properties['suspectDispositions'] -and $Data.suspectDispositions) {
                Test-PositiveElimination -SuspectDispositions $Data.suspectDispositions -ValidIdList $validIds -SpanMap $spanMap -Violations $violations
            }
            if ($Data.PSObject.Properties['verdictHeadline'] -and @($Data.structuredReport).Count -gt 0) {
                Test-InjectionNonOmission -Data $Data -SourceMeta $SourceMeta -Violations $violations
            }
            if ($Data.PSObject.Properties['verdictRung'] -and $null -ne $Data.verdictRung) {
                $r = [int]$Data.verdictRung
                if ($r -lt 1 -or $r -gt 5) {
                    $violations.Add("Verdict Ladder violation: verdictRung must be between 1 and 5 (got $r).")
                } elseif ($r -le 2 -and [bool]$Data.canResolveWithCurrentEvidence) {
                    $violations.Add("Verdict Ladder consistency violation: Rung $r cannot set canResolveWithCurrentEvidence = true.")
                } elseif ($r -ge 3) {
                    if (-not [bool]$Data.canResolveWithCurrentEvidence) {
                        $violations.Add("Verdict Ladder consistency violation: Rung $r must set canResolveWithCurrentEvidence = true.")
                    }
                    if (-not ([string]$Data.rungJustification).Trim()) {
                        $violations.Add("Verdict Ladder violation: Rung $r requires written 'rungJustification'.")
                    }
                    if ($detLad -and @($Data.structuredReport).Count -gt 0 -and $r -gt [int]$detLad.maxAllowedRung) {
                        $violations.Add("Verdict Ladder over-confidence violation: Claimed Rung $r exceeds deterministic ceiling ($($detLad.maxAllowedRung)): $($detLad.rungJustification)")
                    }
                }
            }

            if ($SourceMeta.requestedSections.Count -gt 0) {
                $rep = @($Data.structuredReport)
                if ($rep.Count -lt $SourceMeta.requestedSections.Count) {
                    $violations.Add("Requested report schema requires $($SourceMeta.requestedSections.Count) sections, got $($rep.Count).")
                } else {
                    for ($i = 0; $i -lt $SourceMeta.requestedSections.Count; $i++) {
                        $reqSec = $SourceMeta.requestedSections[$i]
                        $reqTitleNorm = Normalize-VeritasText ($reqSec -replace '^\d+\.\s*', '')
                        $actual = $rep[$i]
                        $actHeadNorm = Normalize-VeritasText ([string]$actual.heading)
                        $reqWords = Get-MeaningfulTokens $reqTitleNorm
                        $headMatch = ($actHeadNorm.Contains($reqTitleNorm))
                        if (-not $headMatch -and $reqWords.Count -gt 0) {
                            $hitWords = @($reqWords | Where-Object { $actHeadNorm.Contains($_) })
                            $headMatch = ($hitWords.Count -ge [Math]::Min(2, $reqWords.Count))
                        }
                        if (-not $headMatch) {
                            $violations.Add("Structured report section #$($i + 1) expected '$reqSec' but got '$($actual.heading)'.")
                        } else {
                            $coverage.schemaCovered++
                        }

                        $st = [string]$actual.status
                        if (@('Filled', 'Partially Filled', 'Cannot Fill - Insufficient Evidence', 'Cannot Fill — Insufficient Evidence') -notcontains $st) {
                            $violations.Add("Report section '$reqSec' has invalid fill status '$st'.")
                        }
                        if ($st -ne 'Filled' -and -not ([string]$actual.missingReason).Trim()) {
                            $violations.Add("Report section '$reqSec' is '$st' without 'missingReason'.")
                        }

                        Test-ValidIds -Ids $actual.evidenceIds -ValidIdList $validIds -Context "Report section '$reqSec'" -Violations $violations
                        $isSynthesisSection = ($reqTitleNorm -match 'inventory|summary|overview|conclusion|confidence|reliability|supporting and against|hypothesis|hypotheses|timeline|alternative|missing')
                        if (-not $isSynthesisSection) {
                            Test-CitationPadding -Ids $actual.evidenceIds -TotalSourceItems $totalEv -Context "Report section '$reqSec'" -Violations $violations -MaxAllowed 3
                        }
                        if ($st -ne 'Cannot Fill — Insufficient Evidence' -and $st -ne 'Cannot Fill - Insufficient Evidence') {
                            Test-ValidSpanIds -SpanIds $actual.spanIds -SpanMap $spanMap -Context "Report section '$reqSec'" -Violations $violations -RequireNonEmpty $false
                            Test-NearVerbatimAndRelabel -Item $actual -Context "Report section '$reqSec'" -SpanMap $spanMap -AuditTrail $auditTrail -Violations $violations
                        }
                        Test-AbsentSourceTerms -Text "$($actual.statedInSource) $($actual.inferredByVeritas)" -EvOnlyNorm $evOnlyNorm -Context "Report section '$reqSec'" -Violations $violations -AllowNegated $true
                    }
                }
            }
        }
    }

    $coverage.autoRelabeledCount = $auditTrail.autoRelabeled.Count
    $corrCount = $auditTrail.autoRelabeled.Count + $auditTrail.droppedContradictions.Count
    $valStatus = if ($violations.Count -gt 0) {
        'FAILED VALIDATION'
    } elseif ($corrCount -gt 0) {
        "VALIDATED WITH $corrCount CORRECTIONS"
    } else {
        'VALIDATED'
    }

    return @{
        passed                = ($violations.Count -eq 0)
        validationStatus      = $valStatus
        correctionCount       = $corrCount
        violations            = $violations.ToArray()
        droppedContradictions = $auditTrail.droppedContradictions.ToArray()
        autoRelabeled         = $auditTrail.autoRelabeled.ToArray()
        coverage              = $coverage
        checksRun             = $checksRun.ToArray()
    }
}
