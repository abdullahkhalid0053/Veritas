# Veritas

Veritas is a multi-stage forensic and fraud investigation workbench implemented in Windows PowerShell (`System.Net.HttpListener`) and vanilla HTML/CSS/JavaScript using Google Gemini models. It separates structured evidence extraction and deterministic verification from language-model analysis so claims stay anchored to source spans, independent corroboration counts are not inflated by dependent logs, and conclusions track verifiable convergence without inventing facts or forcing unresolved defaults.

## Architecture

Submitted records (`.txt`, `.md`, `.log`, `.json`, `.csv`, `.eml`, `.docx`, `.pdf`, including WordprocessingML tables and scan-density warnings) are compiled deterministically into a canonical **Typed Case Model (`v6.0`)** before any model is invoked (`engines.ps1`, `validators.ps1`):

1. **Source Ledger & Span Index:** Splits case text into numbered spans (`SP-001`..), entity records (`ENT-001`..), timeline rows, hypothesis categories (`A`–`D`), and requested report sections, while preserving exact evidence IDs (`E-01`.. or `EVID-*`).
2. **8-Dimension Evidence Independence Ledger:** Scores `provenance`, `integrity`, `chainOfCustody`, `clockReliability`, `systemIndependenceGroup`, `custodianIndependenceGroup`, `independentCorroborationIds` (distinct system and custodian only), and `verificationCriteria` without collapsing missing fields (`not provided`).
3. **Per-Device Clock & Interval Engine:** Applies `corrected_time = raw_time + correction_seconds` (negative for fast clocks, positive for slow clocks), distinguishes pre-event vs. post-event drift stability assumptions, detects cross-source convergences, and resolves apparent contradictions under stated assumptions.
4. **Identity-Chain & Positive Elimination Engines:** Models `account -> terminal -> session -> person`, `code -> keypad -> typist`, `vehicle -> registration -> driver`, and biometric/CCTV links with explicit weaknesses. Requires positive, independent, time-matched evidence to mark a suspect `CLEARED` (absence of evidence is never clearance).
5. **Domain Adapters & Baseline Alternatives:** Supports specialized adapters (`homicide`, `fraud`, `cyber_intrusion`, `accident_reconstruction`, `missing_person`, `insider_theft`, `document_forgery`) plus a generic fallback engine with an explicit caution banner.
6. **5-Rung Ordinal Verdict Ladder:** Adjudicates across `1 — No supportable conclusion` through `5 — Established`, tracking `Evidence Strength`, `Completeness`, `Attribution`, `Intent`, `Act vs. Intent`, and `Cause vs. Manner` independently.

| Stage | Role | Default Model Chain | Responsibilities & Verification |
|---|---|---|---|
| `1. extract` | Extractor | `gemini-flash-lite-latest` | Verbatim span extraction, 8-dimension ledger, custody gaps, suspect/witness depth, and recovered document authenticity. |
| `2. crossexamine` | Cross-Examiner | `gemini-flash-latest` / fallback | Complete timeline coverage, clock-drift interval audit, strict contradictions vs. role tensions vs. apparent contradictions. |
| `3. linkmap` | Mechanism & Matrix Analyst | `gemini-flash-latest` / fallback | Mechanism-framed competing hypotheses, ACH diagnosticity matrix, pairwise separating tests, access conflicts, and identity chains. |
| `4. audit` | Independent Adversary & Red Team | `gemini-3-flash-preview` / fallback | Challenges wording upgrades, ordering shortcuts, clock stability, and builds a coherent Red-Team alternative case. |
| `5. verdict` | Verdict Writer & Hash Re-Audit | `gemini-3-flash-preview` / fallback | Synthesizes survived claims onto the 5-rung Verdict Ladder with up to 3 repair rounds and SHA-256 verification (`VALIDATED`, `VALIDATED WITH N CORRECTIONS`, or `FAILED VALIDATION`). |

## Safeguards & Validators

- **Span Grounding, Entailment & Auto-Relabeling:** Verifies `Stated in source` text against cited spans, checks inference dependencies and lexical entailment conflicts, strips internal debug tokens via `Invoke-OutputSanitizer`, and prevents duplicate restatements.
- **Absent-Term & Safety Rules:** Blocks absent terms (`locked`, `hours before`, `critical window`, `manages cctv`, `unsanctioned`, `tampered`, `sabotage`), prohibits suspect names in hypothesis titles, caps citation counts (`<= 3`), and requires a natural/accidental baseline hypothesis when cause of death is undetermined.
- **Prompt-Injection Isolation & Non-Omission Check:** Quarantines instruction-like strings inside `<UNTRUSTED_CASE_DATA>` as rejected claims (`CLM-Qxx`), excludes them from reasoning, and confirms targeted evidence IDs (such as `E-04` and `E-08`) are not dropped.
- **Real-World Subject Guardrails:** In `real_world` subject mode, blocks uncorroborated attribution of named individuals and requires an explicit non-legal-advice notice separating investigative analysis from judicial proof.

## Repository Structure

```text
veritas/
├── server.ps1              # HTTP listener, model routing, typed prompt builder, and repair/re-audit loop
├── engines.ps1             # Domain adapters, typed model, clock engine, identity chains, elimination, and verdict ladder
├── validators.ps1          # Document parsers, span/entity extraction, entailment, sanitization, and stage validators
├── start-veritas.bat       # Windows launcher
├── .env.example            # Environment variable template
├── DESIGN.md               # UI tokens, cockpit layout, and component inventory
├── data/
│   ├── cases.json          # Built-in reference cases (Case File 117 & Case File 082)
│   └── eval-cases.json     # Canonical benchmark, trap, and domain regression suite (CASE-201..206)
├── eval/
│   └── run-eval.ps1        # Offline 62-check unit, 8-case benchmark, 5-mutation & 5x stability CI gate
└── public/
    ├── index.html          # Tabbed workbench markup
    ├── styles.css          # Dark BMW M4 cockpit & daylight cluster themes
    ├── app.js              # Client state, typed parse preview, ladder view, and source traceability rail
    └── assets/             # Background image asset
```

## Setup & Execution

Requirements: Windows PowerShell 5.1+ and a Google Gemini API key. No Node.js or Python installation is required.

1. Create a local `.env` file from `.env.example` (`.env` is excluded by `.gitignore`):
   ```env
   GEMINI_API_KEY=your-gemini-api-key-here
   GCP_PROJECT_ID=your-gcp-project-id
   ```
2. Start the server via `start-veritas.bat` or PowerShell:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -Port 8765 -OpenBrowser
   ```
3. Open `http://localhost:8765/`.

## Evaluation & Testing

Run the 62 offline unit, 8-case benchmark (`CASE-082`, `CASE-117`, `CASE-201`–`CASE-206`), 5-mutation, and 5x stability checks without making API calls:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1 -UnitOnly
```

Run the full live regression and calibration suite:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1
```
