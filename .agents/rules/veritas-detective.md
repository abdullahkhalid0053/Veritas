# Veritas Detective Agent — Workspace Rules

- **Project Goal:** Veritas v2 is an evidence-grounded, bias-audited AI Detective Agent (**Case & Contradiction Investigation** + **Scam & Fraud Forensics**) built for *Antigravity Agent Buildathon: The Great Detective*.
- **Architecture:** Zero-dependency Windows PowerShell `HttpListener` backend (`server.ps1`) + static HTML/CSS/JS Detective Desk (`public/`) + built-in presets (`data/cases.json`).
- **5-Stage Adversarial Forensic Pipeline:**
  1. `extract` — **Evidence Analyst**: Builds the structured Evidence Ledger (`E-01`, `E-02`, ...) and classifies statements (`Verified Fact`, `Inference`, `Unverified Claim`, `Unknown`) without assigning guilt.
  2. `crossexamine` — **Timeline & Contradiction Analyst**: Reconstructs a provisional timeline (`Recorded` != `Verified`), classifies contradictions, and interprets deception signals alongside benign alternatives.
  3. `linkmap` — **Alternative Hypothesis & Evidence Graph Analyst**: Maps filterable evidence nodes/links and builds competing hypotheses with explicit weakening evidence.
  4. `audit` — **Bias & Reasoning Safeguards Auditor**: Independently challenges Stages 1–3 against 5 safeguards (`Motive != Guilt`, `Technical Access != Action`, `Suspicion != Lying`, `Inconsistent Statement != Crime`, `Evidence Association != Responsibility`) and lists unresolved questions.
  5. `verdict` — **Lead Investigator**: Produces an evidence-qualified dossier with 4 calibrated confidence dimensions (never inventing fake percentages or forcing `CASE SOLVED` when evidence is incomplete).
- **Security:** NEVER print, log, commit, or expose `GEMINI_API_KEY` from `.env` to any frontend file or client API response. All Gemini API calls run strictly server-side in `server.ps1`.
- **Extending Veritas in Antigravity IDE:**
  - Add new presets to `data/cases.json`.
  - Tune stage schemas, safeguards, or model fallback order in `server.ps1`.
  - Customize the filterable Red-String Evidence Board, Evidence Ledger, or Markdown Dossier export in `public/app.js` and `public/styles.css`.
