# Release verification — TrustAI 2.0

Executed in Linux with Python 3.13 and Node. `python -m unittest discover -s tests -v`: 32 tests passed. All 24 previous audited tests preserved in explicit trusted-local compatibility mode, plus 8 new secure/AI tests. Secure end-to-end HTTP test exercises authentication, same-origin login, CSRF, tenant isolation, role enforcement, recorded review actor, alert acknowledgment, password rotation and logout. Model tests cover reproducibility, exact logit contributions, bounded two-call workflow, invalid citation abstention, no-evidence abstention, hybrid vector validation/ranking, advisory judge score validation. Provider tests use simulated responses, not live LLMs.

`python -m py_compile *.py`: passed. `node --check static/app.js`: passed. `python tests/frontend_smoke.py`: passed 14 dashboard templates, 3 analytics templates, evidence references and HTML escaping (Node VM, not real browser). Browser smoke attempted using installed Chromium; navigation blocked with `net::ERR_BLOCKED_BY_ADMINISTRATOR` at loopback. No browser end-to-end pass claimed. Docker and Ollama not installed; configurations and API adapter contracts reviewed, not executed against real services. CI matrix configured but not run remotely. No production or cross-platform readiness certification.

## Raw test output

```
test_end_to_end (test_api.APITests.test_end_to_end) ... ok
test_invalid_requests (test_api.APITests.test_invalid_requests) ... ok
test_scan_lab_governance (test_api.APITests.test_scan_lab_governance) ... ok
test_static_assets (test_api.APITests.test_static_assets) ... ok
test_studio_extensions (test_api.APITests.test_studio_extensions) ... ok
test_unicode_payload_and_malformed_json (test_api.APITests.test_unicode_payload_and_malformed_json) ... ok
test_governance (test_engine.EngineTests.test_governance) ... ok
test_hard_stop (test_engine.EngineTests.test_hard_stop) ... ok
test_injection (test_engine.EngineTests.test_injection) ... ok
test_lab (test_engine.EngineTests.test_lab) ... ok
test_missing_evidence (test_engine.EngineTests.test_missing_evidence) ... ok
test_overlap (test_engine.EngineTests.test_overlap) ... ok
test_redaction (test_engine.EngineTests.test_redaction) ... ok
test_advisory_judge (test_enterprise.ModelTests.test_advisory_judge) ... ok
test_bounded_workflow (test_enterprise.ModelTests.test_bounded_workflow) ... ok
test_hybrid_ranking_and_validation (test_enterprise.ModelTests.test_hybrid_ranking_and_validation) ... ok
test_invalid_evidence_abstains (test_enterprise.ModelTests.test_invalid_evidence_abstains) ... ok
test_no_model_for_missing_evidence (test_enterprise.ModelTests.test_no_model_for_missing_evidence) ... ok
test_reproducibility (test_enterprise.ModelTests.test_reproducibility) ... ok
test_model_lab (test_enterprise.SecureAPI.test_model_lab) ... ok
test_secure_workflow (test_enterprise.SecureAPI.test_secure_workflow) ... ok
test_constant_baseline_detects_both_tails (test_regressions.AuditRegressionTests.test_constant_baseline_detects_both_tails) ... ok
test_pdf_contains_reference_provenance (test_regressions.AuditRegressionTests.test_pdf_contains_reference_provenance) ... ok
test_quoted_credentials_fully_redacted (test_regressions.AuditRegressionTests.test_quoted_credentials_fully_redacted) ... ok
test_sensitive_groups_rejected_not_merged (test_regressions.AuditRegressionTests.test_sensitive_groups_rejected_not_merged) ... ok
test_attested_risk (test_studio.StudioTests.test_attested_risk) ... ok
test_batch (test_studio.StudioTests.test_batch) ... ok
test_classifier_benchmark (test_studio.StudioTests.test_classifier_benchmark) ... ok
test_drift (test_studio.StudioTests.test_drift) ... ok
test_fairness (test_studio.StudioTests.test_fairness) ... ok
test_pdf_structure (test_studio.StudioTests.test_pdf_structure) ... ok
test_retrieval (test_studio.StudioTests.test_retrieval) ... ok

----------------------------------------------------------------------
Ran 32 tests in 6.958s

OK
```

Clean first-launch smoke: passed random credential bootstrap, login and empty initialized workspace via HTTP.
