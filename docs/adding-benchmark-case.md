# Adding a Benchmark Case & Oracle

Veritas evaluates generalization across three disjoint splits stored locally in `benchmarks/cases/` and `benchmarks/oracles/` (both gitignored so private/held-out cases stay local):

- `seed`: In-distribution reference cases used during design.
- `public_held_out`: Diverse non-seed domains verifying transfer across fraud, cyber intrusion, forgery, medical/natural deaths, and ambiguous pairs.
- `private_held_out`: Blind generalization cases reserved strictly for final acceptance evaluation.

## Procedure

1. Place the synthetic case JSON in `benchmarks/cases/<caseId>.json` with `id`, `title`, `mode`, `requestedSchema` (optional), and `evidence[]` (`title`, `type`, `content`).
2. Create the matching answer key in `benchmarks/oracles/<caseId>.oracle.json` conforming to `schemas/oracle.schema.json`.
3. Never reference the new case's names, IDs, or handles in `engines.ps1`, `validators.ps1`, `renderers.ps1`, `server.ps1`, or `public/app.js`.
4. Run `powershell -NoProfile -ExecutionPolicy Bypass -File .\benchmarks\run-benchmarks.ps1` to verify the Anti-Overfitting Scanner reports `0` leaks and the acceptance gate passes.
