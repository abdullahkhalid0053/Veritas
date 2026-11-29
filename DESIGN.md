# VERITAS v6.0 — Design System & Cockpit Architecture

## 0. Architectural & Design Principles

1. **Structured Evidence Model Over Unconstrained Prose:** Replaced single-metric confidence rings with a **5-Rung Ordinal Verdict Ladder (`1`–`5`)**, separate **Act vs. Intent** and **Cause vs. Manner** panels, and a **5-Dimension Calibration Strip** (`Evidence Strength`, `Hypothesis Fit`, `Completeness`, `Attribution`, `Intent`).
2. **Indexed Case-Folder Instrument Layout:** Organized the workspace into numbered tabs (`00 · Intake & Parse` through `08 · Query`) pairing the collapsible Records Binder, Typed Parse Preview, 8-Dimension Evidence Ledger, Per-Device Clock Table & Chronology Rail, Identity-Chain Convergence Cards, Positive-Elimination Suspect Folios, and a right-docked Source Traceability Rail.
3. **Strict Epistemic & Verification Differentiation:** Claims render with six distinct visual classifications (`■ Verified fact`, `□ Reported claim`, `◆ Inference`, `▲ Assumption / Unverified`, `○ Unknown`, `× Contradicted`), plus 3-state release seals (`■ VALIDATED`, `▲ VALIDATED WITH N CORRECTIONS`, `× FAILED VALIDATION`).

---

## 1. Visual Theme — Black BMW M4 Automotive Cockpit

- **Track Black Default (`data-theme="dark"`):** Deep obsidian desk (`#050609`) with the fixed **BMW M4 Competition (G82)** backdrop ([public/assets/bmw-m4-bg.jpg](public/assets/bmw-m4-bg.jpg)) beneath smoked translucent carbon panels and the 3-color motorsport top bar (`#009ada`, `#1c3f94`, `#e31c23`).
- **Daylight Cluster (`data-theme="light"`):** High-contrast cool-slate mode (`#e6e8ee`) with muted backdrop opacity (`0.26`).
- **Typography:** `Rajdhani` (`600`/`700`, `tabular-nums`) for instrument headings/numerals, `IBM Plex Sans` (`13.5px`) for controls and tables, and `IBM Plex Mono` (`11–12.5px`, `tabular-nums`) for hashes, span IDs, clock intervals, and verbatim quotes.

---

## 2. Design Token Set

| Token | Track Black (`dark` default) | Daylight Cluster (`light`) | Role |
|---|---|---|---|
| `--bg-desk` | `#050609` | `#e6e8ee` | Deep viewport backing under M4 backdrop |
| `--bg-sheet` | `rgba(7, 9, 13, 0.42)` | `rgba(246, 248, 252, 0.82)` | Center translucent cockpit folio |
| `--bg-paper` | `rgba(10, 12, 18, 0.74)` | `rgba(235, 238, 245, 0.86)` | Reading blocks & folio cards |
| `--bg-margin` | `rgba(8, 10, 14, 0.80)` | `rgba(230, 234, 242, 0.88)` | Masthead, left binder rail & right source rail |
| `--bg-well` | `rgba(14, 17, 25, 0.74)` | `rgba(238, 241, 247, 0.88)` | Marginalia wells & table inset strips |
| `--bg-highlight` | `rgba(0, 154, 218, 0.26)` | `rgba(0, 154, 218, 0.18)` | Highlighted source span hit |
| `--ink` | `#f1f4f9` | `#0f131a` | Primary instrument text |
| `--ink-muted` | `#a1abbc` | `#4b5566` | Secondary metadata & labels |
| `--accent` | `#e31c23` | `#d41620` | BMW M Crimson badge, active folder rule & primary CTA |
| `--accent-blue` | `#009ada` | `#009ada` | Focus ring & telemetry hover border |
| `--status-fact` | `#34d399` | `#0e7a56` | `■ Verified fact` / `CLEARED` |
| `--status-claim` | `#60a5fa` | `#16599c` | `□ Reported claim` |
| `--status-inference` | `#f59e0b` | `#a66208` | `◆ Inference` / `INSUFFICIENT DATA` |
| `--status-assumption` | `#c084fc` | `#7e2e8e` | `▲ Assumption / Unverified` |
| `--status-unknown` | `#94a3b8` | `#515a68` | `○ Unknown` |
| `--status-contradicted` | `#fb5b68` | `#c8192b` | `× Contradicted` / `ACTIVE SUSPECT` |

---

## 3. Core Component Inventory

- **Double-Bar Telemetry Masthead & M Stripe:** Case seal, Source/Artifact SHA-256 hashes, 3-state release seal, theme toggle, source drawer toggle (`s`), and Print / MD / JSON exports.
- **5-Rung Verdict Ladder & Separation Cards (`01`):** Highlights the active adjudication rung alongside `Can resolve with current evidence`, `Attributed Entity`, `Act vs. Intent`, `Cause vs. Manner`, and real-world legal boundary notices.
- **8-Dimension Evidence Table & Per-Device Clock Table (`02`, `03`):** Displays distinct system/custodian corroboration IDs, signed clock corrections (`corrected = raw + correction`), drift-stability assumptions, and cross-source convergences.
- **Identity-Chain Convergence & Positive-Elimination Folios (`04`, `06`):** Groups per-suspect credential, LPR, keypad, and CCTV chains alongside positive time-matched clearance criteria (`CLEARED · POSITIVE EVIDENCE`, `ACTIVE SUSPECT`, `INSUFFICIENT DATA`).
- **Right-Docked Source Traceability Rail (`#sourceRail`):** Slides cleanly on medium viewports or docks as a sticky third column on widescreens (`> 1220px`), highlighting exact spans and listing citing verdict claims.
