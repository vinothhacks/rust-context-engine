# Retrieve a retained fixture range

[![Pipe known fixture bytes into index --stdin, use the returned artifact ID with get, and compare the retained byte range.](assets/workflow.png)](assets/workflow.svg)

Place the `context-engine` binary on `PATH`. The following POSIX shell commands use an isolated workspace and a short ASCII document with no secrets.

```sh
workspace=$(mktemp -d)
printf 'first line\nsecond line\n' > "$workspace/fixture.log"
context-engine index --stdin --workspace "$workspace" --label fixture --json < "$workspace/fixture.log"
```

Copy `artifact_id` from that envelope, then request the 23 bytes of the two-line document.

```sh
artifact_id='<paste artifact_id here>'
context-engine get "$artifact_id" --workspace "$workspace" --stream document --bytes 0:23 --json
```

Decode `base64_bytes` and compare with the fixture file. Check `exact_raw_preserved` when validating original bytes. The committed CLI test exercises `index --stdin`, checks a line-range `get` for a known marker, and verifies child exit-code passthrough. The operations runbook includes a Windows PowerShell fixture that verifies byte equality by comparing SHA-256 digests.

[CLI stdio smoke fixture](../crates/context-cli/tests/cli_stdio_smoke.rs) · [Windows byte-recovery check](operations.md#13-check-stdio-and-recover-a-fixture)
