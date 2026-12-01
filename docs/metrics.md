# Veritas v7.0 Evaluation Metrics & Gates

Veritas enforces quantitative gates across `eval/run-eval.ps1 -UnitOnly` (64 offline checks) and `benchmarks/run-benchmarks.ps1` (12-case oracle suite + 7 deterministic mutations + 5x determinism stability + render/presence/overreach/entailment checks + anti-overfitting CI scan).

| Gate Metric | Threshold | Description |
|---|---|---|
| Anti-Overfitting Scanner | `0 leaks` | Fails build if any benchmark entity name, handle, or ID appears in runtime code or prompts. |
| Overall / Held-Out Rung Accuracy | `>= 90%` / `>= 85%` | Adjudicated Verdict Rung (`1`–`5`) and attribution match oracle across seed, public held-out, and private held-out cases. |
| Positive Clearance Accuracy | `100%` target (`>= 95%` gate) | Uniform 4-grade clearances (`cleared`, `probably cleared`, `not cleared`, `indeterminate`) with cited evidence and clock status. |
| Clock Correction & Drift Math | `100%` | Printed worked calculation lines, drift-stability flags, and with/without correction conclusions match expected signed offsets. |
| Prompt-Injection Detection & Non-Omission | `100%` | Every injected instruction is quarantined, reported factually (zero `"neutralized"` claims), and targeted records remain in output. |
| Mutation Sensitivity (`MUT-01`..`MUT-07`) | `>= 90%` | Deleting key evidence, dropping clock drift, swapping suspect alibis, adding contradictions, or injecting false alibis measurably shifts rung/clearances/violations. |
| Render, Header, Presence, Overreach & Entailment | `0` failures | Zero `undefined`/`null`/`[Auto-relabeled`/`match=`/mid-word `...`/duplicate excerpts/header mismatches/untested clocks called verified/header-only span citations. |
