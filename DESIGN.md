# VERITAS v5.0 — Design System & Cockpit Architecture

## 0. Three Ways Forensic Dashboards Look Generic or AI-Made (and How We Avoided Each)

1. **The "Cyan/Purple Gradient Blob + Percentage Ring" Trap:** Generated investigation apps routinely slap arbitrary `87% AI Confidence` gauges over purple/cyan glows. **How Veritas avoids it:** Replaced arbitrary percentages with a 4-dimension **Derived Calibration Strip** (`Evidence Strength`, `Hypothesis Fit`, `Evidence Completeness`, `Attribution Certainty`) computed deterministically from the ledger, rendered with crisp tachometer-style ticks (`▪▪▫▫`) and explicit formula criteria.
2. **The "Empty Vertical Wall / Chatbot Bubbles" Trap:** Dumping stacked blank cards or wrapping findings in chat bubbles hides provenance and breaks cross-checking. **How Veritas avoids it:** Organized the workspace into indexed **Case-Folder Tabs** (`00 · Intake & Parse` through `08 · Query`), pairing a collapsible Records Binder with an immediately populated **Deterministic Parse Preview**, a **Visual Chronology Rail** with horizontal clock-drift brackets, monogrammed suspect folios, and a right-docked **Source Traceability Rail**.
3. **The "Undifferentiated Epistemic Soup" Trap:** Letting verified facts and inferences look identical invites false accusations. **How Veritas avoids it:** Every claim uses a six-state **shape + label + color** system (`■ Verified fact`, `□ Reported claim`, `◆ Inference`, `▲ Assumption / Unverified`, `○ Unknown`, `× Contradicted`) enforced by post-LLM code validators.

---

## 1. Visual Theme — Black BMW M4 Automotive Cockpit

- **Track Black Default (`data-theme="dark"`):** Deep obsidian desk (`#050609`) with a fixed full-viewport **BMW M4 Competition (G82)** studio photograph ([public/assets/bmw-m4-bg.jpg](public/assets/bmw-m4-bg.jpg)) shining behind smoked translucent carbon panels (`rgba(7, 9, 13, 0.42)` sheet, selective `backdrop-filter: blur(5px)` on reading cards), crowned by a 3-color motorsport top bar (`#009ada`, `#1c3f94`, `#e31c23`).
- **Daylight Cluster (`data-theme="light"`):** High-contrast gunmetal/cool-slate cluster (`#e6e8ee`) with muted backdrop opacity (`0.26`) for bright daylight reading.
- **Typography:**
  - **Display Headings & KPI Numerals:** `Rajdhani` (`600`/`700`, `tabular-nums`) for motorsport instrument authority.
  - **UI Controls & Tables:** `IBM Plex Sans` (`13.5px`).
  - **Hashes, Span IDs, Timestamps & Verbatim Quotes:** `IBM Plex Mono` (`11–12.5px`, `tabular-nums`).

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
| `--status-fact` | `#34d399` | `#0e7a56` | `■ Verified fact` |
| `--status-claim` | `#60a5fa` | `#16599c` | `□ Reported claim` |
| `--status-inference` | `#f59e0b` | `#a66208` | `◆ Inference` |
| `--status-assumption` | `#c084fc` | `#7e2e8e` | `▲ Assumption / Unverified` |
| `--status-unknown` | `#94a3b8` | `#515a68` | `○ Unknown` |
| `--status-contradicted` | `#fb5b68` | `#c8192b` | `× Contradicted` |

---

## 3. Core Component Inventory

- **Double-Bar Telemetry Masthead & M Stripe:** Case seal, Source/Artifact SHA-256 hashes, gated `VALIDATED` / `FAILED VALIDATION` seal, theme toggle, source drawer toggle (`s`), and Print / MD / JSON exports.
- **Physical Folder Tabs (`00`–`08`) + Left Binder Counters:** Synchronized with numeric `1–9` keyboard shortcuts and `@media print` full-dossier pagination.
- **Visual Chronology Rail (`03`):** Continuous spine with confirmed/gap indicators, horizontal clock-drift brackets, Timeline Interval Engine rule-out summary, and order-sensitivity highlighting.
- **Right-Docked Source Traceability Rail (`#sourceRail`):** Slides cleanly at `right: 0` on medium viewports or docks as a sticky third column on widescreens (`> 1220px`), highlighting exact spans and listing citing verdict claims.
