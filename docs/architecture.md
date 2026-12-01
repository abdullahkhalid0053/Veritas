# Veritas v7.0 Architecture

Veritas separates deterministic forensic modeling and code-level verification from LLM drafting across five execution stages plus hash-locked post-draft re-audit.

## Data Flow

1. **Ingestion (`Parse-UploadedDocument`):** Reads `.txt`, `.md`, `.log`, `.json`, `.csv`, `.eml`, `.docx` (WordprocessingML paragraphs and tables), and `.pdf` (including native `.NET` `DeflateStream` `/FlateDecode` stream extraction and scan-density checks).
2. **Deterministic Typed Compilation (`Extract-SourceMetadata` -> `Build-TypedCaseModel`):**
   - Splits raw records from assignment/hypothesis metadata via `Split-MetadataFromCard`.
   - Builds numbered spans (`SP-001`..), entities (`ENT-001`..), timeline rows, and quarantines prompt injections (`Build-InjectionFindings`).
   - Resolves domain profile via `Resolve-DomainAdapter` (`homicide`, `fraud`, `cyber_intrusion`, `accident_reconstruction`, `missing_person`, `insider_theft`, `document_forgery`, or `generic` fallback).
   - Evaluates per-device clock calibration (`Invoke-ClockTimeEngine`), 8-dimension independence profiles (`Build-EvidenceIndependenceLedger`), 5-family identity chains (`Invoke-IdentityChainEngine`), 4-grade clearances (`Evaluate-PositiveElimination`), strict vs. tension vs. apparent conflicts (`Detect-DeterministicContradictions`), baseline rebuttals (`Build-AlternativesRebuttal`), and missing-evidence rung impact (`Build-MissingEvidenceList`).
3. **5-Rung Adjudication (`Evaluate-VerdictLadder`):** Outputs the rung (`1`–`5`), `canResolveWithCurrentEvidence`, `attributedEntity`, independent confidences across the five core questions, and the structured `whyRung` justification.
4. **Model-Driven Rendering (`Render-DossierFromModel` / `Format-DossierMarkdown`):** Compiles the 15-section JSON and Markdown dossier strictly from the validated typed structures.
5. **Multi-Model Pipeline & Repair Loop (`server.ps1`):** Executes `extract` -> `crossexamine` -> `linkmap` -> `audit` (enforced distinct stronger model) -> `verdict` + `reaudit`, running deterministic validators + up to 3 repair rounds before computing canonical SHA-256 hashes and archiving to `data/runs/`.
