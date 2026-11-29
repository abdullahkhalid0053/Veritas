# VERITAS v5.0 — Span-Grounded Forensic Investigation Workbench

Built for **Antigravity Agent Buildathon: The Great Detective**, powered by **Google Gemini** (`gemini-flash-lite-latest` + `gemini-3-flash-preview`) and pure Windows PowerShell (`HttpListener`).

Veritas separates **verbatim source evidence** from **analytical inferences**, verifies every claim against numbered source spans (`SP-001`..), runs deterministic safety & grounding validators between every stage, challenges drafts with an independent strong-model adversary, and verifies the shipped dossier artifact via SHA-256 hash-locked post-draft re-audit.

---

## Five-Stage Verified Pipeline

1. **Stage 1 · Extractor (`extract`):** Splits submitted records into numbered spans (`SP-001`..), preserves source evidence IDs (`E-01`..), builds a stable Entity Registry (`ENT-001`..), scores a 4-axis Evidence Quality Rubric (`provenance`, `integrity`, `corroboration`, `custody`), requires 5-part suspect depth (`whatWouldChangeAssessment`), 8-field witness reliability, and 6-axis recovered-document authenticity.
2. **Stage 2 · Cross-Examiner (`crossexamine`):** Audits chronology via the deterministic **Timeline Interval Engine** (± clock-drift windows, overlapping invertible pairs, explicit surveillance gaps, and rule-out bounds), filters restatements out of strict contradictions, and logs non-contradictory role/statement **Tensions**.
3. **Stage 3 · Mechanism & ACH Analyst (`linkmap`):** Maps mechanism-framed hypotheses to source categories (`A`–`D`), enforces hard-coded safety rules (no single-culprit framing, motive/access ceiling, mandatory natural/accidental CoD when cause of death is unknown, invented-hypothesis guard, citation padding cap), ranks the **Evidence × Hypothesis ACH Matrix** by deterministic diagnosticity, and builds the pairwise separating-evidence planner + access conflict register.
4. **Stage 4 · Independent Adversary (`audit`):** Uses a distinct stronger Gemini model to attack Stages 1–3 for upgraded wording, unsupported ordering, bias, and ungrounded claims, filtering output into `survivedClaims`, `blockedClaims`, and `alternativeReadings`.
5. **Stage 5 · Verdict Writer & Re-Audit Loop (`verdict`):** Receives only `survivedClaims` and depth tables; runs up to **3 repair rounds** plus a **SHA-256 hash-locked post-draft re-audit** (`auditedArtifactHash === shippedArtifactHash`). Outputs `VALIDATED` only when zero violations and zero open flags remain, calibrated across 3 verdict modes (`CASE SOLVED` | `SUPPORTED — UNPROVEN` | `UNRESOLVED INVESTIGATION`).

---

## Key Safeguards & Operations

- **Prompt-Injection Defense:** Wraps all submitted records inside `<UNTRUSTED_CASE_DATA>` and scans witness text/metadata for hijack strings (`injectionWarnings`).
- **Real-World Defamation Guard:** Toggleable `subjectType` (`Fictional / Benchmark` vs. `Real-World [Defamation Guard]`) blocks uncorroborated culprit accusations against real individuals.
- **Zero-Install Multi-Format Ingestion:** Native `.docx` (`word/document.xml`), `.pdf` (embedded text & low-density scan warning), `.txt`, `.md`, `.log`, `.csv`, `.eml`, and `.json` parsing via `POST /api/ingest`.
- **Black BMW M4 Cockpit UI:** Smoked carbon telemetry workspace over a studio **BMW M4 Competition (G82)** backdrop with a `Daylight cluster` toggle, Physical Case-Folder Tabs (`00`–`08`), Visual Vertical Chronology Rail, Source Traceability Rail, Print/PDF export, Markdown/JSON export, and `POST /api/stability`.

---

## Setup & Running Locally

1. Copy `.env.example` to `.env` and add your Gemini API key:
   ```env
   GEMINI_API_KEY=your-gemini-api-key-here
   GCP_PROJECT_ID=your-gcp-project-id
   ```
   *(Never commit `.env` — `.gitignore` excludes it automatically.)*
2. Double-click `start-veritas.bat` or run:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -Port 8765 -OpenBrowser
   ```
3. Open `http://localhost:8765/` in your browser.

---

## Evaluation & Regression Harness

Run deterministic unit, mutation, prompt-injection, defamation-guard, and interval-engine tests (`30/30`):
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1 -UnitOnly
```

Run the full suite including live Gemini API regression against **Case File 082: The Glasshouse Ledger**:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1
```
