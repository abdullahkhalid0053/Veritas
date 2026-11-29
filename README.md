# Veritas

I built Veritas for the **Antigravity Agent Buildathon (The Great Detective)** after noticing how easily normal AI models make things up when analyzing messy case files. Give a regular chatbot a bunch of logs and witness statements, and it tends to invent details that weren't in the text, treat someone having a motive as proof they did it, and slap a random "90% confident" badge on a guess.

Veritas tries to stop that from happening by checking every claim with plain code instead of trusting one big prompt.

## What it does

When you load a case (`.txt`, `.md`, `.docx`, `.pdf`, `.eml`, `.csv`, `.json`), Veritas splits the text into numbered spans (`SP-001`, `SP-002`, ...) and pulls out evidence IDs, people, and timestamps before any AI model touches it.

From there it runs a 5-step pipeline using Google Gemini:

1. **Extractor (`gemini-flash-lite-latest`):** Reads the records and catalogs evidence items, chain-of-custody gaps, suspect notes, witness limits, and recovered documents. Every item has to point back to exact span IDs.
2. **Cross-Examiner:** Checks the timeline and looks for real contradictions across different sources, separating actual conflicting facts from general tensions or missing info. It also runs an interval check for unverified server clocks so events that could flip order under clock drift stay marked as provisional.
3. **Hypothesis & Matrix Analyst:** Maps competing explanations by mechanism (not by picking a favorite suspect) and scores evidence in an Analysis of Competing Hypotheses matrix so you can see which items actually separate one theory from another.
4. **Adversary (`gemini-3-flash-preview`):** Uses a stronger model to pick apart the draft from the first three stages and block overstated wording or unsupported jumps.
5. **Verdict Writer & Re-Audit:** Only sees what survived the adversary. It writes the final report alongside a plain-language summary and a counter-theory explaining why the leading idea could still be wrong, then runs up to 3 repair passes if the validators catch anything. The final JSON is SHA-256 hashed before and after re-auditing so `VALIDATED` only shows up when zero flags remain.

## Built-in safeguards

- Keeps `"Stated in source"` separate from `"Inferred"` and automatically flips non-verbatim quotes to inferred.
- Blocks common hallucinated words unless they actually appear in the case text (like turning a closed door into "locked", or adding "tampered" and "critical window").
- Requires a natural or accidental hypothesis whenever cause of death hasn't been established.
- Wraps case text as untrusted data so prompt-injection lines hidden inside witness quotes can't hijack the verdict.
- Includes a Real-World Subject Guard toggle to stop unverified accusations against real people.

## Running it locally

No Node.js or Python dependencies are needed. Everything runs on Windows PowerShell (`HttpListener`) and vanilla HTML/CSS/JS.

1. Copy `.env.example` to `.env` and put in your Gemini key:
   ```env
   GEMINI_API_KEY=your-gemini-api-key-here
   GCP_PROJECT_ID=your-gcp-project-id
   ```
   (`.env` is in `.gitignore`, so it won't be pushed.)
2. Double-click `start-veritas.bat`, or start it from PowerShell:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -Port 8765 -OpenBrowser
   ```
3. Visit `http://localhost:8765`.

The UI uses a dark automotive cockpit layout with a BMW M4 background image (`public/assets/bmw-m4-bg.jpg`), plus a daylight toggle in the top bar.

## Tests

You can run the 30 offline unit, mutation, prompt-injection, and validator checks anytime without spending API credits:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1 -UnitOnly
```

To run the full live regression check against Case File 082:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\eval\run-eval.ps1
```
