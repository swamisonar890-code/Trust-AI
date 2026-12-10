# Decisions

- Dependency-free local runtime prioritizes reproducibility and installation simplicity over original production stack.
- Advisory classifier does not replace deterministic hard-stop rules.
- Missing evidence widens risk bounds; manual evidence is explicitly labeled unverified.
- Approval is a human local demonstration action only, constrained by complete evidence and a conservative risk threshold.
- No external model calls or network-facing deployment in this release.

## v2 decisions
- Default authenticated local mode; separate workspace SQLite files to provide practical tenant separation without mandatory PostgreSQL setup. Trusted-local is explicit compatibility mode.
- Preserve deterministic risk gate; optional LLM judge and governance model output remain advisory, not persisted or used as evidence of correctness.
- Use bounded event-driven incidents instead of claiming external continuous monitoring; use exact fitted linear explanations rather than claiming SHAP.
- Optional model providers remain local-only, no arbitrary URLs or tools. Docker and CI supplied as unverified configurations.
