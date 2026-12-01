# Veritas Design System (v7.0 — Sky Blue & White)

## Visual Theme
Strict 2-color forensic dossier cockpit built exclusively around **Sky Blue** and **White** surfaces, rules, typography, and interactive controls.

### Default Mode (`data-theme="sky"`)
- **Canvas & Surfaces:** Clean white (`#ffffff`), sky mist (`#f0f9ff`), soft sky panel (`#e0f2fe`), and frosted sky tint (`rgba(224, 242, 254, 0.78)`).
- **Primary Ink & Accents:** Deep sky ink (`#0c4a6e`), muted sky slate (`#0369a1`), primary sky blue (`#0284c7`), vivid sky blue (`#0ea5e9`), and luminous sky borders (`#38bdf8`, `#7dd3fc`, `#bae6fd`).
- **Top Stripe (`.m-stripe`):** Pure 3-stop sky-blue gradient bar (`#38bdf8`, `#0ea5e9`, `#0284c7`).

### Vivid Toggle Mode (`data-theme="sky-vivid"`)
- **Canvas & Surfaces:** Deep sky-blue primary backdrop (`#0284c7` -> `#0369a1` -> `#0c4a6e`) paired with crisp white ink (`#ffffff`) and frosted translucent sky panels (`rgba(12, 74, 110, 0.72)`), toggled via `#themeToggle`.
- **Interactive Accents:** Crisp white pills (`#ffffff` background with `#0369a1` ink) and sky-blue fills (`#38bdf8` / `#0ea5e9`).

### Status & Epistemic Distinction (Strict 2-Color Rule)
All epistemic badges (`.ep-fact`, `.ep-claim`, `.ep-inference`, `.ep-assumption`, `.ep-unknown`, `.ep-contradicted`), clearance grades, and clock statuses stay strictly within Sky Blue and White using border geometry (`solid`, `dashed`, `dotted`, `double`) and fill inversion rather than extra hues.
