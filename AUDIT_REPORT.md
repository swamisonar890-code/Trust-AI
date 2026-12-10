# TrustAI Studio — source audit and maintenance release

Scope: all 33 files in the distributed v1.0 ZIP, including Python modules, frontend assets, launch scripts, tests, sample datasets and documentation; compared against the original master project requirements. Audited the distributed archive, not the user's live VS Code filesystem. Baseline: 19/19 tests passed. No production certification or claim of exhaustive absence of defects.

## Confirmed defects and targeted changes

| Finding | Impact | Resolution |
|---|---|---|
| Constant-valued baseline put every equal or higher observation in the same PSI bin | A shift from 5 to 50 produced PSI 0 and no alert | Separate below/equal/above bins for constant baselines; regression tests for both directions and unchanged data |
| Fairness group names were redacted before grouping | Distinct sensitive names collapsed into a single group, corrupting results | Reject labels matching sensitive patterns; require anonymized labels; test distinct groups |
| Quoted credentials were only partially masked, JSON-style keys were missed | Synthetic quoted secrets could remain visible and avoid the credential hard stop | Match quoted values and quoted keys; regressions for privacy and hard stop |
| PDF lacked policy IDs, version, checksum and review status; fixed character wrapping allowed wide text to overflow | Weak evidence traceability and potential clipping | Include provenance and initial workflow trace; conservative wrapping; independently parse stress fixture and check page bounds |
| 150 KB HTTP body limit contradicted field character limits for non-ASCII text | Valid bounded requests rejected | Bounded 1.5 MB body limit; field limits retained; invalid Unicode and malformed/deep JSON return 400; HTTP regression test |
| UI navigation available before session/state initialization | Early interaction could encounter incomplete state | Gate interactions until session and state load |
| CSV file byte limit was smaller than allowed UTF-8 character limit | Valid multibyte CSV files could be rejected | Check bounded bytes then decoded character count |
| Concurrent duplicate inserts could surface as generic database errors; document quota check not atomic | Poor error handling and quota race | Handle integrity conflicts as client errors and serialize document insert quota checks |
| Request logs recorded arbitrary path components | Client-supplied sensitive strings could enter logs | Log method only; omit path and query |

No change to original architecture, scoring weights, approval threshold, classifier training corpus, database schema or runtime dependency count. Historical records are preserved, not silently recalculated. Rerun old assessments where the corrected logic matters and review previously recorded approvals. Existing stored text is not retrospectively redacted. Back up and use synthetic data.

## Requirements still outstanding (not ordinary defects)

- Authentication, RBAC, tenant isolation, TLS and production-grade protected audit records.
- Live LLM/provider integration, factuality and semantic evaluation, calibrated judges and broader independent benchmarks.
- Embedding/hybrid retrieval, authoritative policy lifecycle and applicability mapping, real LangGraph agent tools, checkpointing and controlled execution.
- SHAP on trained ML models, continuous telemetry and alert management, real inference cost/latency tracking.
- Production deployment, CI/CD, load tests, monitoring, independent governance and security review.
- Additional administration, full pagination and lifecycle management.

These are explicit scope gaps compared with the master specification; they are not represented as complete. No reason to add them silently in a targeted maintenance audit. Local single-workspace usage only.

## Verification

24/24 Python unit/live HTTP tests passed; original 19 retained, 5 added. Python compilation, JavaScript syntax, 10 page templates and 3 analytics result templates passed. PDF parsed independently and stress text remained within horizontal page bounds. Chromium test blocked by administrator policy at localhost navigation; no full browser pass. Launch scripts inspected, Windows/macOS not executed. See TEST_RESULTS.md.
