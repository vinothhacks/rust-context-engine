# rust-context-engine architecture

[![Capture feeds SecretGuard. Reducers return a compact view, sanitized text enters FTS5, and a scoped artifact ID retrieves retained ranges from the zstd store.](assets/architecture.png)](assets/architecture.svg)

Execution policy checks workspace scope and permitted commands before spawning. Bounded capture feeds `SecretGuard`, deterministic reduction, workspace-scoped storage, and sanitized FTS5. Journal checkpoints and token telemetry track the work.

```mermaid
flowchart LR
    A[CLI or stdio MCP] -->|run allowed command| E[context-execution]
    E -->|bound stdout and stderr| C[context-capture]
    A -->|index a document| G[SecretGuard]
    C --> G
    G -->|sanitize| R[context-reducers]
    G -->|retain eligible bytes| S[(context-store zstd blobs)]
    R -->|compact ArtifactEnvelope| A
    R -->|sanitized text| F[(context-search FTS5)]
    R -->|record events| J[(context-journal)]
    A -->|get workspace plus artifact ID| S
```

## Workspace crate responsibilities

| Crate | Responsibility |
| :--- | :--- |
| `context-core` | `ArtifactEnvelope` v1 contract, server-bound `WorkspaceScopeId` (`ws_<32-hex>`), opaque `ArtifactId` (`a_<64-hex>`), `ReductionBudget`, `TransformationLedger`, and `SecretGuard`. |
| `context-execution` | Direct `argv` execution gate (no shell by default), 18-tool dev allowlist, destructive flag denylist, env var scrubbing, symlink/NTFS junction escape rejection, and post-open TOCTOU file checks. |
| `context-capture` | Concurrent bounded `stdout`/`stderr` streaming (`16 MiB` default per stream), deadline timeouts, `kill_on_drop(true)`, and cooperative MCP cancellation. |
| `context-store` | Crash-safe atomic `zstd` blob persistence (`blobs/<2-hex>/<sha256>.zst`), scoped manifests, owner-only Windows `icacls` DACLs / Unix `0700` permissions, and TTL + LRU byte-quota pruning. |
| `context-reducers` | Deterministic single-pass reducers: `strip_ansi@1`, `cargo_test@1`, `pytest_jest@1`, `compiler_diag@1`, `git_reducer@1`, `structured_json@1`, `log_dedup@1`, `search_hits@1`, and `unknown_safe@1`. |
| `context-search` | Per-workspace SQLite WAL + FTS5 (`porter unicode61`, `bm25()`) over sanitized line-addressed chunks with defense-in-depth post-redaction assertions. |
| `context-journal` | Append-only session event ledger, deterministic `context_resume` checkpoints (`ResumePack`), and honest net token/byte accounting (`exposed = view + retrieved`). |
| `context-mcp` | Workspace-scoped MCP JSON-RPC 2.0 server supporting both newline-delimited stdio and auto-detected `Content-Length` framing across all 7 `context_*` tools. |
| `context-cli` | Unified `context-engine` binary (`run`, `index`, `search`, `get`, `resume`, `stats`, `prune`, `doctor`, `mcp`, `setup`) with all 23 adapter assets embedded at compile time. |

- [API contract](api-contract.md)
- [Operations runbook](operations.md)
- [Security and retention](security-and-retention.md)
- [Fixture recovery](examples.md)
