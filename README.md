# Veritas v7.0

Veritas is a multi-stage forensic investigation engine built on Windows PowerShell 5.1 (`System.Net.HttpListener`) and vanilla HTML/CSS/JavaScript with Google Gemini models. It separates deterministic evidence parsing, clock calibration, identity-chain analysis, and structural validation in code from language-model drafting so every claim remains traceable to source spans and conclusions track actual evidence weight without inventing facts or dropping records.

## Architecture

Uploaded case records (`.txt`, `.md`, `.log`, `.json`, `.csv`, `.eml`, `.docx`, `.pdf`, including compressed FlateDecode PDF streams and WordprocessingML tables) are compiled deterministically into a **Typed Case Model (`v7.0`)** before any model is called ([engines.ps1](engines.ps1), [validators.ps1](validators.ps1), [renderers.ps1](renderers.ps1)):

1. **Deterministic Ingestion & Span Index:** Splits case records into numbered spans (`SP-001`..), extracts entities (`ENT-001`..), isolates instruction-injection text inside `<UNTRUSTED_CASE_DATA>`, and preserves original evidence IDs (`E-01`.. or `EVID-*`).
2. **8-Dimension Evidence Independence Ledger:** Records `provenance`, `integrity`, `chainOfCustody`, `clockReliability`, `systemIndependenceGroup`, `custodianIndependenceGroup`, `independentTestedCorroborationIds` (counting corroboration strictly from independent systems with tested clocks), and `verificationCriteria`.
3. **Per-Device Clock & Interval Engine:** Applies `corrected_time = raw_time + correction_seconds`, prints worked calculation lines, flags post-event drift stability assumptions, and contrasts conclusions with and without clock correction.
4. **4-Grade Positive Elimination & Identity Chains:** Models account/terminal, vehicle/LPR, keypad, biometric/CCTV, and physical stature links separately from operator attribution. Evaluates every suspect uniformly across four grades (`cleared`, `probably cleared`, `not cleared`, `indeterminate`) with cited evidence IDs and clock reliability status. Absence of evidence never clears a suspect.
5. **5-Rung Verdict Ladder & Model-Driven Renderer:** Separates `what physically happened`, `act`, `intent`, `cause of death`, and `manner of death` confidences, generates the `"Why Rung N, not N+1 or N-1"` block, evaluates baseline alternative rebuttals, lists missing evidence with rung-impact flags, and renders the 15-section canonical dossier via `Render-DossierFromModel` and `Format-DossierMarkdown`.
6. **Per-Role Configurable Pipeline & 3-Round Repair Loop:** Stages `extract`, `crossexamine`, `linkmap`, `audit` (distinct stronger model), `verdict`, and `reaudit` can be bound per role via environment variables (`VERITAS_MODEL_*`). Flagged outputs undergo up to 3 targeted repair rounds, strip internal validator metadata, verify SHA-256 hashes, and emit honest validation statuses (`VALIDATED`, `VALIDATED WITH N CORRECTIONS`, `VALIDATED WITH N UNRESOLVED FLAGS`, or `FAILED VALIDATION`).

## Code-Enforced Safeguards

- **Header & Render Guards (`Test-HeaderConsistency`, `Test-RenderGuards`):** Rebuilds the header solely from the typed case model and verdict ladder; rejects legacy calibration tokens, `undefined`, `null`, empty required fields, `[Auto-relabeled]`, `match=`, mid-sentence `...` truncations, and duplicate `statedInSource` excerpts across sections.
- **Overreach & Phrasing Check (`Test-OverreachAndPhrasing`):** Enforces distinctions between presence and action, account and operator, correlation and cause, and implied vs. shown intent. Prohibits labeling untested-clock sources as `verified` and reports prompt injections factually (detected span, excluded from reasoning, demanded omissions verified retained).
- **Span Entailment & Presence Checks (`Test-ClaimEntailment`, `Test-RequiredPresence`):** Rejects title/header-only span citations, checks token overlap and factual conflicts against cited spans, and enforces presence of uniform suspect cards, worked clock lines, contradiction innocent alternatives, alternative rebuttals, and missing-evidence impact entries.
- **Anti-Overfitting CI Gate (`benchmarks/run-benchmarks.ps1`):** Scans all runtime pipeline files and prompts to fail any run containing benchmark entity names, IDs, or handles. Benchmark case fixtures, oracles, reports, and `data/runs/` are excluded from Git via `.gitignore`.

## Repository Structure

```text
veritas/
├── server.ps1              # HTTP server, role routing, JSON retry, 3-round repair & hash re-audit, /api/runs
├── engines.ps1             # Domain adapters, clock engine, 8-dim ledger, identity chains, elimination, 5-rung ladder
├── validators.ps1          # Parsers, render/header/overreach/entailment/presence guards, calibration
├── renderers.ps1           # Model-driven 15-section JSON & Markdown dossier renderer
├── schemas/                # Canonical JSON Schemas (case-model, dossier, oracle)
├── docs/                   # Architecture, schema, domain adapter, benchmark, and metrics documentation
├── eval/run-eval.ps1       # 64 offline unit, mutation, safety-rule, and domain-adapter checks
├── benchmarks/             # Anti-overfitting scanner, mutation suite, and local benchmark harness
├── .github/workflows/ci.yml# Windows CI workflow (unit tests, schemas, anti-overfitting scanner)
└── public/                 # Tabbed investigation workbench UI (HTML/CSS/JS)
```

## Setup & Execution

Requirements: Windows PowerShell 5.1+ and a Google Gemini API key. No Node.js or Python installation is required.

1. Copy `.env.example` to `.env` and set your key (`.env` is gitignored):
   ```env
   GEMINI_API_KEY=your-gemini-api-key-here
   GCP_PROJECT_ID=your-gcp-project-id
   ```
2. Start the workbench:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -Port 8765 -OpenBrowser
   ```
3. Open `http://localhost:8765/`.

## Evaluation & Verification

Run the offline unit, mutation, and validator suite:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1 -UnitOnly
```

Run the benchmark, mutation, render-guard, and anti-overfitting harness (uses local `benchmarks/cases/` and `benchmarks/oracles/`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\benchmarks\run-benchmarks.ps1 -SaveSampleDossiers
```
