# VERITAS v7.0 — Design System & Cockpit Architecture

## 0. Architectural & Design Principles

1. **Structured Evidence Model & Render Guards:** Rebuilds all verdict headers from `TypedCaseModel` + `VerdictLadder` (`Veritas v7.0`), rendering the **5-Rung Verdict Ladder**, **Why Rung N, Not N+1 or N-1** card, **5-Question Separate Determinations**, **Alternative Rebuttals**, **Missing Evidence & Rung Impact Register**, and **Factual Injection Findings** directly from model output.
2. **Indexed Case-Folder Instrument Layout:** Organizes investigation workflow across numbered tabs (`00 · Intake & Parse` through `08 · Query`) with right-docked Source Traceability Rail (`#sourceRail`),worked clock calculation strip, and uniform 4-grade Suspect Cards (`CLEARED`, `PROBABLY CLEARED`, `NOT CLEARED`, `INDETERMINATE`) paired with source clock-status pills.
3. **Honest Validation Seals:** Distinguishes `■ VALIDATED`, `▲ VALIDATED WITH N CORRECTIONS`, `▲ VALIDATED WITH N UNRESOLVED FLAGS`, `× FAILED VALIDATION`, and `○ UNRUN` without emitting `undefined`, `null`, internal validator tags, or mid-word truncations.

## 1. Visual Theme — Track Black Automotive Cockpit & Daylight Cluster

- **Track Black Default (`data-theme="dark"`):** `#050609` obsidian canvas with `BMW M4 Competition (G82)` backdrop and smoked translucent carbon surfaces (`--bg-paper`, `--bg-well`), crowned by the 3-stripe accent bar (`#009ada`, `#1c3f94`, `#e31c23`).
- **Daylight Cluster (`data-theme="light"`):** High-contrast cool-slate inspection theme (`#e6e8ee`).
- **Typography:** `Rajdhani` (`600`/`700`, `tabular-nums`) for telemetry numerals/headings, `IBM Plex Sans` for tables and controls, and `IBM Plex Mono` for hashes, clock intervals, worked calculations, and verbatim spans.
