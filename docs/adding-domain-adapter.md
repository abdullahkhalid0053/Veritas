# Adding a Domain Adapter

Domain adapters live inside `Resolve-DomainAdapter` in `engines.ps1`. Each adapter is completely generic (zero case-specific entity names, handles, or IDs).

## Adapter Contract

Every entry in `$adapters` defines:

- `id`: Stable lowercase identifier (must also appear in `public/index.html` `#domainAdapterSelect` if selectable in UI).
- `label`: Human-readable domain title.
- `isGenericFallback`: `$false` for domain profiles (`$true` only on `generic`).
- `cautionNote`: Non-empty caveat surfaced in the UI banner when `generic` fallback activates.
- `typicalEvidenceTypes`: Expected physical and digital source classes.
- `standardAlternatives`: Baseline non-inculpatory mechanisms that must be rebutted or conceded.
- `commonFallacies`: Domain-specific reasoning traps surfaced in the Bias Audit.
- `verificationSteps`: Default laboratory/telemetry steps when key records are incomplete.

## Checklist

1. Add the adapter hashtable entry in `Resolve-DomainAdapter` (`engines.ps1`).
2. Add a deterministic keyword classification branch using **generic domain vocabulary only**.
3. Run `benchmarks/run-benchmarks.ps1` (with the Anti-Overfitting Scanner enabled) and confirm `0` leaks and 100% gate pass.
