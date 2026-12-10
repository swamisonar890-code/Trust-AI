# Changelog

## 1.0.1-local — audit maintenance release

Fixed constant-baseline PSI, sensitive fairness-label collisions, quoted credential detection, PDF provenance and text overflow, Unicode JSON request limits and malformed input handling, startup navigation gating, CSV byte/character limits, and database integrity conflict handling. Added regression tests and audit documentation. No schema changes or dependencies.

## 1.0.0-local

Added dashboard refinements, model version history, custom CSV analytics, trained advisory classifier, benchmark dashboard, versioned local policy import and TF-IDF retrieval, manual evidence, approval gate, review history, native PDF reports, launch automation, sample files and new tests. Retained dependency-free runtime and compatibility with the initial SQLite schema.

## 2.0.0
- Default authenticated local workspace; per-workspace SQLite data, roles, user creation, password change/reset, expiring sessions.
- Incident center with transactional alerts, role-checked acknowledgment and review actor attribution.
- Fitted logistic regression baseline with exact logit attribution and held-out metrics.
- Optional Ollama chat/embedding adapters, bounded two-stage evidence workflow, advisory evaluator, hybrid reranking, source IDs and validation.
- 14 dashboard pages, Docker and CI configuration, expanded regression tests. No new mandatory dependencies. Live provider, browser and Docker verification remain outstanding.
