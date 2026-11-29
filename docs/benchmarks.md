# Historical V1 benchmark evidence

The V1 report was generated on 2026-11-22 from a Windows `context-engine.exe`. The measurements are tied to that binary and the recorded local test environment. The report does not specify a CPU or RAM configuration, so it supplies no cross-hardware baseline.

| Recorded result | Scope |
| --- | --- |
| 77.69% median tool-output byte reduction | Noisy target fixtures in the 23-fixture compression and recovery matrix |
| 58.91% median paired net token reduction | The 20-task corpus in `evals/tasks.jsonl`, with follow-up retrieval tokens counted |
| 22/22 exact recoveries | Authorized fixture retrievals compared by SHA-256 |

The task corpus spans compiler diagnostics, tests, Git, search, structured data, logs, binary output, and runbook text. Some small fixtures and tasks grew after reduction or retrieval. Exact recovery concerns retained complete streams whose raw bytes were preserved. Redaction, quarantine, capture bounds, and pruning can change what is retrievable.

- [Original V1 benchmark report and fixture tables](../evals/reports/v1-benchmark-report.md)
- [V1 metrics JSON](../evals/reports/v1-benchmark-metrics.json)
- [Paired task corpus](../evals/tasks.jsonl)
