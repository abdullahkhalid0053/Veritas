# Veritas v7.0 JSON Schemas

Canonical schemas are stored in `schemas/`:

1. **[case-model.schema.json](../schemas/case-model.schema.json):** Validates the deterministic typed representation (`schemaVersion: "7.0"`, `domainAdapter`, `spans`, `entities`, `events`, `claims`, `quarantinedClaims`, `evidence` with 8 independence dimensions, `timeEngine`, `identityChains`, `eliminations`, `conflicts`, `hypotheses`).
2. **[dossier.schema.json](../schemas/dossier.schema.json):** Validates the 15-section rendered dossier (`header`, `executiveSummary`, `whyRung`, `evidenceLedger`, `timeline`, `suspectCards`, `witnessAnalysis`, `documentAnalysis`, `conflicts`, `hypotheses`, `alternativeRebuttals`, `missingEvidence`, `biasAudit`, `validationReport`, `runHistory`), including valid `validationStatus` values (`VALIDATED`, `VALIDATED WITH N CORRECTIONS`, `VALIDATED WITH N UNRESOLVED FLAGS`, `FAILED VALIDATION`).
3. **[oracle.schema.json](../schemas/oracle.schema.json):** Defines offline evaluation fixtures (`caseId`, `split`: `seed | public_held_out | private_held_out`, `expectedRungMin/Max`, `expectedResolvable`, `expectedAttribution`, `suspectClearances`, `requiredClockCorrections`, `requiredContradictions`, `requiredInjections`).
