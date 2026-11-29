# Veritas

Veritas is a multi-stage forensic and fraud document analysis application implemented in Windows PowerShell (`System.Net.HttpListener`) and vanilla HTML/CSS/JavaScript using Google Gemini models. It separates source text extraction from analytical inference, enforces deterministic validation checks between model calls, and verifies final outputs against a SHA-256 hash before marking a dossier as validated.

## Architecture

Submitted records (`.txt`, `.md`, `.log`, `.json`, `.csv`, `.eml`, `.docx`, `.pdf`) are indexed deterministically into numbered spans (`SP-001`..), entity records (`ENT-001`..), evidence inventories, and timeline rows prior to LLM inference.

| Stage | Role | Default Model | Output & Enforcement |
|---|---|---|---|
| `1. extract` | Extractor | `gemini-flash-lite-latest` | Preserved source IDs (`E-01`..), 4-axis ledger quality rubric, 5-part suspect depth, 8-field witness reliability, and recovered document authenticity. |
| `2. crossexamine` | Cross-Examiner | `gemini-flash-lite-latest` | Chronology coverage, deterministic timeline interval drift analysis, strict cross-source contradictions, and non-contradictory role/statement tensions. |
| `3. linkmap` | Mechanism & ACH Analyst | `gemini-flash-lite-latest` | Mechanism-framed competing hypotheses, ACH diagnosticity matrix, pairwise discriminating-evidence tests, and access conflict register. |
| `4. audit` | Independent Adversary | `gemini-3-flash-preview` | Challenges Stages 1–3 for upgraded wording, unsupported ordering, bias, and ungrounded claims; filters claims into `survivedClaims` and `blockedClaims`. |
| `5. verdict` | Verdict Writer & Re-Audit | `gemini-3-flash-preview` | Synthesizes survived claims with up to 3 repair rounds and a SHA-256 hash-locked post-draft re-audit (`VALIDATED` only when zero flags remain). |

## Validation & Safeguards

- **Span Grounding & Auto-Relabeling:** `Stated in source` fields are checked against cited `spanIds` via token overlap; non-verbatim text is automatically relabeled as `Inferred`.
- **Absent-Term & Upgrade Guards:** Rejects ungrounded terms absent from source records (such as `locked`, `hours before`, `estimated critical window`, `manages cctv`, `unsanctioned`, or `tampered`) and blocks unsupported invented hypotheses (`external breach`, `suicide note`).
- **Rule Enforcement in Code:** Prohibits suspect names in hypothesis titles, caps citation counts to prevent ID padding, restricts unsupported `Confirmed` timestamps under clock-sync caveats, and requires a natural or accidental hypothesis when cause of death is undetermined.
- **Prompt-Injection Isolation:** Wraps submitted records inside `<UNTRUSTED_CASE_DATA>` tags, scans witness statements and metadata for instruction-hijack strings, and rejects verdicts inconsistent with flagged records.
- **Defamation Guard & Verdict Calibration:** Computes `Evidence Strength`, `Hypothesis Fit`, `Evidence Completeness`, and `Attribution Certainty` from the evidence ledger (`CASE SOLVED`, `SUPPORTED — UNPROVEN`, or `UNRESOLVED INVESTIGATION`). `Real-World` subject mode blocks uncorroborated culprit attribution.

## Repository Structure

```text
veritas/
├── server.ps1              # HTTP server, Gemini API orchestration, and repair/re-audit loop
├── validators.ps1          # Span extractor, entity registry, interval engine, and deterministic validators
├── start-veritas.bat       # Windows launcher
├── .env.example            # Environment variable template
├── DESIGN.md               # UI tokens and layout architecture
├── data/
│   ├── cases.json          # Built-in forensic and fraud reference cases
│   └── eval-cases.json     # Benchmark and trap evaluation cases
├── eval/
│   └── run-eval.ps1        # Offline unit/mutation checks and live regression suite
└── public/
    ├── index.html          # Tabbed workbench markup
    ├── styles.css          # Dark automotive cockpit & daylight cluster themes
    ├── app.js              # Client state, parse preview, and source traceability panel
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

Run the 30 offline unit, mutation, prompt-injection, and validator checks without making API calls:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1 -UnitOnly
```

Run the full live regression and calibration suite:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1
```
