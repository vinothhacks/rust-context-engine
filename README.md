# rust-context-engine

![Noisy streams become a compact view with a separate trace back to a stored byte range.](docs/assets/banner.png)

[![CI on master](https://github.com/vinothhacks/rust-context-engine/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/vinothhacks/rust-context-engine/actions/workflows/ci.yml)
[![License Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)

rust-context-engine is a self-hosted Rust CLI and stdio MCP server. The `context-engine` binary turns command output into compact views with workspace-scoped references to retained bytes.

## Problem

Build, test, Git, and search output can overwhelm a coding agent’s context. A short summary can also omit the exact error or original bytes needed to verify a diagnosis.

## Solution

Capture bounded streams, apply secret policy, and return a deterministic compact view. Use the scoped artifact ID to get the lines or byte ranges that were retained.

## Key features

- **Capture.** Run allowed local commands with bounded stdout, stderr, and timeouts, or ingest existing output.
- **Reduce and search.** Apply deterministic reducers and search secret-redacted text in SQLite FTS5.
- **Retrieve.** Page scoped artifacts by line or byte range and resume from journal checkpoints.
- **Integrate.** Use the CLI directly or configure workspace-local stdio MCP and opt-in client hooks.

## Architecture

[![Capture feeds SecretGuard. Reducers return a compact view, sanitized text enters FTS5, and a scoped artifact ID retrieves retained ranges from the zstd store.](docs/assets/architecture.png)](docs/assets/architecture.svg)

Execution policy checks workspace scope and permitted commands before spawning. Bounded capture feeds `SecretGuard`, deterministic reduction, workspace-scoped storage, and sanitized FTS5. Journal checkpoints and token telemetry track the work.

[Architecture and Mermaid diagram](docs/architecture.md)

## Workflow

[![Pipe known fixture bytes into index --stdin, use the returned artifact ID with get, and compare the retained byte range.](docs/assets/workflow.png)](docs/assets/workflow.svg)

1. Capture a permitted command or index an existing stream.
2. Read the compact envelope and keep its artifact ID.
3. Use the same workspace to retrieve the needed lines or byte range.
4. Confirm exact retention before making byte-for-byte comparisons.

[Worked example](docs/examples.md)

## Installation

### Build or verify a release archive

The portable release workflow targets Linux x86-64 GNU. PR CI runs the archive checks on Ubuntu 22.04 and the release binary checks on Windows x64. An extracted local Windows x64 GNU candidate ZIP passed startup, stdio MCP, and byte recovery on Windows build 26300. Published clean-install verification is pending for both platforms. macOS and ARM are outside the verified platform scope.

For a source build, use current stable Rust with Cargo and a native C toolchain. On Windows x64, use the MSVC toolchain and Visual Studio C++ Build Tools. Build from the repository root.

```sh
cargo build --locked --release -p context-cli
```

The default build outputs are `target/release/context-engine` on Linux and `target\release\context-engine.exe` on Windows. Run the binary with `--version` as a read-only first check. For version `0.1.0`, the expected output is `context-engine 0.1.0`.

When a Linux release is published, download the `.tar.gz` archive and its `SHA256SUMS` from the same release and verify the archive before extracting it. The runbook has the exact commands and a fixture recovery check. [GitHub Releases](https://github.com/vinothhacks/rust-context-engine/releases) · [Operations runbook](docs/operations.md#1-installation-and-first-use)

### Connect an MCP client over stdio

Use an absolute binary path and an absolute path to a disposable workspace for the first connection. This example uses a client’s project configuration with `mcpServers`.

```json
{
  "mcpServers": {
    "context-engine": {
      "command": "/home/me/tools/context-engine",
      "args": ["mcp", "--workspace", "/home/me/projects/test-workspace"]
    }
  }
}
```

For Codex, use the project’s `.codex/config.toml`.

```toml
[mcp_servers.context_engine]
command = 'C:\tools\context-engine.exe'
args = ['mcp', '--workspace', 'C:\projects\test-workspace']
```

Confirm the MCP client lists `context_run`, `context_index`, `context_search`, `context_get`, `context_resume`, `context_stats`, and `context_doctor`. Starting the server opens workspace-local state in `.context-engine/`.

### Opt-in agent integrations

`context-engine setup` defaults to `--dry-run`. Preview the rendered files before opting in with `--write-project`. The examples use a binary kept at `C:\tools\context-engine.exe` and a project at `D:\path\to\project`.

```powershell
$engine = 'C:\tools\context-engine.exe'
```

#### 1. Claude Code

```powershell
# Preview rendered .mcp.json, SKILL.md, and optional PostToolUse hook (writes 0 files):
& $engine setup --client claude-code --workspace "D:\path\to\project" --binary $engine --dry-run

# Opt in for a single project workspace:
& $engine setup --client claude-code --workspace "D:\path\to\project" --binary $engine --write-project
```

- Installs project-local `.mcp.json`, `.claude/skills/context-engine/SKILL.md`, `.claude/context-engine.CLAUDE.snippet.md`, and optional Node 24 `.claude/hooks/post-tool-reduce.mjs`.

#### 2. Cursor IDE

```powershell
# Preview first:
& $engine setup --client cursor --workspace "D:\path\to\project" --binary $engine --dry-run

# Opt in for a single project workspace:
& $engine setup --client cursor --workspace "D:\path\to\project" --binary $engine --write-project
```

- Merges `"context-engine"` into `<project>/.cursor/mcp.json` and writes `<project>/.cursor/rules/context-engine.mdc` (plus optional `afterShellExecution` capture hooks).

#### 3. OpenCode

```powershell
& $engine setup --client opencode --workspace "D:\path\to\project" --binary $engine --write-project
```

- Merges MCP registration, tool permissions, and `.opencode/plugin/context-engine-plugin.mjs` into `<project>/opencode.json`.

#### 4. OpenAI Codex CLI

```powershell
& $engine setup --client codex --workspace "D:\path\to\project" --binary $engine --write-project
```

- Merges `[mcp_servers.context_engine]` into `<project>/.codex/config.toml` and emits `.codex/context-engine.AGENTS.snippet.md`.

#### 5. Windsurf, Cline, Roo Code, Continue & Zed (`generic-mcp`)

```powershell
& $engine setup --client windsurf --workspace "D:\path\to\project" --binary $engine --write-project
```

- Renders `<project>/.mcp.stdio.json` (also compatible with `--client cline`, `--client continue`, `--client roo-code`, `--client zed`, or `--client generic`) alongside `ce-run` CLI wrappers.

#### 6. Any Shell Coding Agent (`ce-run` — Zero MCP Required)

Agents without MCP support (Aider, SWE-agent, custom CLI loops, CI scripts) can invoke `context-engine` directly or via the zero-interpolation `ce-run` wrappers generated under `<project>/.context-engine/bin/`:

```powershell
# Windows PowerShell (preserves exact child exit code)
.\.context-engine\bin\ce-run.ps1 cargo test --locked --workspace
.\.context-engine\bin\ce-run.ps1 git diff

# Search and read stored lines without rerunning cargo test.
& $engine search "assertion failed" --workspace .
& $engine get 'ARTIFACT_ID' --workspace . --stream stdout --lines 1:80
```

```sh
# POSIX shell wrapper
./.context-engine/bin/ce-run.sh pytest -q
```

### Coexistence with `headroom`, `caveman`, and Global Tooling

1. **Project-Local Only:** Global configurations (`~/.claude/settings.json`, `~/.cursor/mcp.json`, `user-headroom` MCP, global `caveman` skills/hooks) are never read for mutation or modified.
2. **Never Touches User Prompts:** Unlike prompt-rewriting hooks, `context-engine` never intercepts `UserPromptSubmit` or alters user instructions.
3. **Mutual Marker Detection (Zero Double-Compression):**
   - Outputs reduced by `context-engine` carry `view.transformations` ledgers and `[context-engine:v1 artifact=... transforms=...]` banners.
   - All opt-in `context-engine` hooks and plugins explicitly skip payloads already carrying `[headroom`, `"headroom_ref"`, `"smart_crusher"`, `"kompress"`, `CCR-`, `[caveman`, `<!-- caveman`, or `caveman-compress` markers, and never wrap direct `headroom` or `caveman` CLI invocations.
4. **Instant Opt-Out:** Set `CONTEXT_ENGINE_DISABLE_HOOK=1` in the environment to bypass any installed post-tool hook immediately with zero config edits.

## Usage example

In a disposable workspace, pipe known bytes into `index --stdin --json`. Pass the returned `artifact_id` to `get --stream document --bytes <start:end> --json` and decode `base64_bytes`. The example uses the same workspace for both calls.

[Copyable fixture and output checks](docs/examples.md).

## Results

The historical Windows V1 evaluation recorded **77.69% median output-byte reduction** on its noisy target fixtures, **58.91% median paired net token reduction** on 20 benchmark tasks including retrieval, and **22/22 exact authorized fixture recoveries**. These measurements apply to the report’s Windows executable, host, and corpus. [Scope and caveats](docs/benchmarks.md) · [Original V1 report](evals/reports/v1-benchmark-report.md)

## Limitations

The native binary uses local stdio. Optional agent hooks may need additional runtimes, and commands launched through the capture tool run with local process permissions. Byte-exact recovery applies to retained, complete streams whose original bytes were preserved. Capture limits, secret redaction, quarantine, and pruning can affect what is recoverable.

The Linux release workflow targets x86-64 GNU. Published first-use verification is pending, and macOS and ARM are outside the verified platform scope. Token savings vary by task and follow-up retrieval cost.

## Documentation

- [Architecture and Mermaid](docs/architecture.md)
- [Fixture recovery](docs/examples.md)
- [V1 benchmark notes](docs/benchmarks.md)
- [Apache-2.0 license](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

- **[API Contract (`docs/api-contract.md`)](docs/api-contract.md):** Complete v1 `ArtifactEnvelope` schema, CLI flags & exit codes, MCP stdio framing modes (`NewlineDelimited` & `Content-Length`), error codes, and JSON request/response examples for all 7 MCP tools.
- **[Security & Retention (`docs/security-and-retention.md`)](docs/security-and-retention.md):** Confinement boundaries, `SecretGuard` 15-rule table, `ExecutionGate` allowlist/denylist, SQLite WAL + FTS5 isolation, retention/quota pruning, CycloneDX 1.5 SBOM license audit, and PE32+ binary hardening verification.
- **[Operations Runbook (`docs/operations.md`)](docs/operations.md):** Portable deployment, `doctor` diagnostics, `prune`/backup/upgrade procedures, rollback switches, and REA MCP (`npx rea-agents@6.10.1 doctor`) troubleshooting.
- **[Threat Model (`docs/threat-model.md`)](docs/threat-model.md) & [ADRs (`docs/adrs/`)](docs/adrs/):** STRIDE analysis and architectural decision records (`0001`–`0004`).
- **[Provenance & Licenses (`research/provenance-and-licenses.md`)](research/provenance-and-licenses.md) & [`NOTICE`](NOTICE):** Upstream Apache-2.0 / MIT attributions and clean-room `Elastic-2.0` exclusion record.
- **Historical V1 evaluations** document the fixtures and measurements from the original development run. [Benchmark report](evals/reports/v1-benchmark-report.md)
