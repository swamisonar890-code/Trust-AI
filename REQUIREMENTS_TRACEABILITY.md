# Master specification traceability — 2.0

| Module | Local implementation | Remaining full enterprise scope |
|---|---|---|
| M01 registry | Apps, versions, owners, purpose, persisted history | Full model cards, lifecycle states and deployment approvals |
| M02 LLM evaluation | Lexical metrics, batch CSV, optional advisory local judge | Factuality, calibrated judge, human labels, latency/token/cost benchmarking |
| M03 security | Rules, trained synthetic Naive Bayes, hard stop, alerts | Representative benchmarks, contextual attack detection, production gateway |
| M04 privacy | Pattern detection/redaction | NER, comprehensive PII and retention controls |
| M05 fairness | Group metrics with denominator caveats | Real benchmark, uncertainty, mitigation |
| M06 explainability | Synthetic and fitted logistic logit contributions | SHAP, other model types, counterfactuals |
| M07 monitoring | PSI CSV, event-driven alerts | Continuous external telemetry, concept drift, latency/cost alerts |
| M08 agents | Deterministic workflow; optional bounded analyst/reviewer model calls | Eight specialized agents, LangGraph, checkpointing and comparative benchmarks |
| M09 governance | Versioned policy text, TF-IDF and optional hybrid reranking, citation IDs | Verified complete policy corpus, applicability logic, entailment and semantic index |
| M10 risk | Weighted bounds, evidence completeness, hard stops | Calibrated risk policies, validated evidence linking |
| M11 reports | PDF/JSON/CSV, snapshots and review history | Full provenance for every evaluation, protected centralized audit store |
| M12 dashboard | 14 pages, persistent computed results, account and incident pages | Full browser accessibility, pagination and production usability testing |

Cross-cutting: authentication and role-restricted writes implemented; separate SQLite workspace files tested for tenant isolation. PostgreSQL, FastAPI, Next.js, LangGraph, MLflow, production SSO/TLS, cloud deployment and comprehensive threat testing remain out of scope for this local release. Docker/CI config added but not executed. No numerical target is a claim of measured universal accuracy.
