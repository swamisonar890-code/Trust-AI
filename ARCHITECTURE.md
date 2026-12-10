# Local architecture

```mermaid
flowchart LR
  U[Local browser] --> A[Loopback API]
  A --> E[Assessment engine]
  A --> M[Batch, classifier, fairness, drift]
  A --> G[Policy chunk retrieval]
  A --> R[PDF report writer]
  A --> D[(SQLite)]
  E --> H[Deterministic risk and review policy]
```

The HTTP service validates requests and hosts static assets. The engine computes lexical evaluation, security indicators, privacy counts, risk uncertainty bounds and workflow trace. The analytics module trains multinomial Naive Bayes on a small fixed synthetic corpus, runs binary group metrics and PSI, and parses bounded CSV data. Retrieval indexes curated and imported policy chunks using TF-IDF. Reports use assessment snapshots, not current model version. Reviews append history while maintaining current review status. The browser renders persisted values and explicitly marks missing evidence. No network model calls or arbitrary agent tool execution.

Trust boundary: the browser and server are on the same machine; all clients with local access are within the assumed workspace trust boundary. Host/Origin and mutation-token checks reduce browser cross-origin risks but do not authenticate users. No production deployment is supported by this architecture.

## v2 secure local flow

Browser -> local HTTP origin/host checks -> identity session + CSRF -> role gate -> authenticated workspace SQLite -> domain engines -> persisted assessment and transactional alert -> human review/report. Separate identity database stores hashes and sessions; workspace path is server-selected. Optional Ollama loopback adapter: retrieval -> optional bounded hybrid reranking -> analyst -> citation validation -> reviewer -> citation validation -> human review. No tool permissions or automatic approvals. Docker/CI are optional deployment artifacts, not verified production infrastructure.
