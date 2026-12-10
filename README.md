# TrustAI Studio | AI Governance & Risk Intelligence

TrustAI evaluates AI applications, captures risk and governance evidence, and supports human review. This is a localhost application, not certified enterprise software. All standard features run offline with Python 3.10+ and no package installation.

## Product vision

**Evaluate. Secure. Govern.** TrustAI is a portfolio prototype exploring how organizations can convert AI evaluation results into explainable risks, human review decisions and audit evidence. It brings model registries, defensive security checks, privacy redaction, fairness, drift, governance retrieval and reporting into one local workspace.

| Capability | Implementation |
|---|---|
| AI inventory | Application registry and model version history |
| LLM assessment | Reference/context overlap and optional advisory LLM judge |
| Security and privacy | Rule-based detection, Naive Bayes baseline and redaction |
| Responsible AI | Group metrics, PSI drift, trained logistic regression and exact logit contributions |
| Governance | Versioned policy retrieval, optional semantic ranking and two-stage advisory copilot |
| Risk and oversight | Deterministic score bounds, hard stops, incident alerts and human review |
| Local security | Password hashing, sessions, six roles and separate workspace databases |
| Reporting | PDF, JSON and CSV exports; 14 dashboard pages |

## Architecture

```mermaid
flowchart TD
    UI[Browser dashboard] --> API[Python HTTP API]
    API --> AUTH[Identity and workspace authorization]
    AUTH --> E[Evaluation and security engines]
    AUTH --> G[Governance retrieval and advisory copilot]
    E --> R[Risk scoring and incidents]
    G --> R
    R --> H[Human review and reporting]
    E --> DB[(Workspace SQLite database)]
    G --> DB
    H --> DB
    G -. optional .-> LLM[Local Ollama provider]
```

## Start in VS Code

Clone this repository, open the folder containing `app.py` in VS Code, and run:

```sh
git clone https://github.com/swamisonar890-code/Trust-AI.git
cd Trust-AI
```

Then start the server:

```powershell
python app.py --open --auto-port
```

On Windows, `py app.py --open --auto-port` or `START_WINDOWS.bat` also works in principle; on macOS/Linux use `python3 app.py --open --auto-port` or `sh start.sh`. Use the actual URL printed by the server (usually http://127.0.0.1:8000). Keep the terminal running. Ctrl+C stops the server.

**First launch:** a randomly generated administrator password is printed once in the terminal. Sign in with workspace `default`, username `admin`, and that password. Change it in Workspace access. Keep it private. Subsequent launches reuse the existing account. The password is not saved in plaintext by the application. If you lose it, stop the server and run `python app.py --reset-password default admin`. This privileged local CLI is intended for the machine owner.

Click **Populate demo workspace** to generate fictional assessments and analytics. View Incident center, Model explainability, Risk & audit reports and Workspace access. The account page lets administrators create role-specific users. Different workspaces have separate SQLite databases; to create another, stop the server and use `python app.py --create-workspace team2`, then choose a strong password when prompted.

## Existing v1.0.1 data

The v2 authenticated workspace starts empty. It never automatically merges old records into a tenant. To continue using an old local database, stop both servers, back up the original data directory, copy the old database into this release's `data/trustai.sqlite3`, and start with `python app.py --trusted-local --open --auto-port`. This explicitly disables login and is suitable only for synthetic data on a trusted machine. To migrate old data to the authenticated default workspace: first start v2, sign in and open the dashboard to initialize its database; stop all servers; back up both directories; replace the newly created `data/secure/default/trustai.sqlite3` with a consistent SQLite backup of the old database (do not copy an active WAL database); restart normally. The old review history is not independently revalidated, and historical alerts are not backfilled. Rerun old assessments if desired. Never copy an entire identity store between unrelated users. Use SQLite's backup API when WAL files exist.

## Optional local LLM and embeddings

Install and start Ollama separately, download a local chat model and optionally a local embedding model. Model choice is intentionally not pinned because availability and memory constraints vary. Verify the models are local and disable any cloud forwarding. The adapter uses only fixed loopback URLs, no redirects or proxy, bounded responses, and schema validation. No provider is contacted by default. Do not submit confidential data; pattern-based filtering is incomplete. A cloud-capable local proxy could still transmit data, so the operator must verify provider configuration.

PowerShell (replace placeholders with actual downloaded model names):

```powershell
$env:TRUSTAI_OLLAMA_MODEL = "YOUR_LOCAL_CHAT_MODEL"
$env:TRUSTAI_OLLAMA_EMBED_MODEL = "YOUR_LOCAL_EMBEDDING_MODEL"
python app.py --open --auto-port
```

macOS/Linux use `export TRUSTAI_OLLAMA_MODEL=...` and `export TRUSTAI_OLLAMA_EMBED_MODEL=...`. Omit the embedding setting to use lexical retrieval. Open **AI governance copilot**. The copilot performs two structured model calls (analyst and reviewer); the separate advisory judge performs one. They cannot run tools or approve risks. Output citation IDs are validated against retrieved evidence but entailment is not proven. The advisory score is not included in risk scoring. Hybrid reranking is bounded to 48 lexical-ranked candidates (including zero-match candidates), not an exhaustive semantic index. The model responses are not persisted. Provider errors are shown as actionable messages.

Official API references: https://docs.ollama.com/api/chat and https://docs.ollama.com/api/embed. Live inference has not been executed in this build environment.

## Tests

```sh
python -m unittest discover -s tests -v
node --check static/app.js
python tests/frontend_smoke.py
```

Node is optional for development checks, not runtime. `tests/browser_smoke.py` is an optional Playwright test of legacy workflows; install Playwright and a Chromium browser separately. Managed Chromium blocked localhost during release testing, so browser E2E is not certified. `TEST_RESULTS.md` records exact results.

## Docker (optional, not verified here)

`docker compose up --build` uses a non-root application container with a named volume and publishes only host loopback port 8000. Do not expose the service to the internet. First launch credentials appear in `docker compose logs trustai`; restrict access to Docker logs. The container's default local model address is inside that container; host Ollama integration is not configured. Docker, CI and production deployment have not been executed in this environment. GitHub Actions includes a Python/OS verification matrix; it runs after pushing the repo.

## Scope

14 pages; SQLite persistence; authentication and role-restricted writes; isolated workspace databases; real local classifiers, deterministic risk, review, policy retrieval, monitoring alerts generated from saved runs, PDF/JSON/CSV export, optional live local model workflow. Existing v1 assessments remain supported. See `KNOWN_ISSUES.md`, `SECURITY.md`, `BENCHMARKS.md` and `REQUIREMENTS_TRACEABILITY.md`. No regulatory certification, universal accuracy or production readiness is claimed.
