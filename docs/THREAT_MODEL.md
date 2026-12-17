# `pact` Threat Model

## Protected Assets & Goals
1. Prevent undeclared side effects (`E002`) and out-of-scope file/tool access (`E003`).
2. Prevent untrusted data (external files, web/mail reads, `model.reason`, `memory.read`) from reaching sensitive sinks without sink-compatible `validate()` (`E005`, `E007`).
3. Prevent silent authorization via global approval flags, parameter tampering, or approval replay.
4. Bound worst-case tool calls and estimated cost across `if/else`, `repeat`, and `spawn` trees (`E004`, `E006`).

## Trust Assumptions & Known Boundaries
- **Not an OS/container sandbox:** Default execution is a single-process simulator. `--isolate` strips secret environment variables in a worker subprocess, and `--sandbox-root` uses `resolve()` + `O_NOFOLLOW` on POSIX, but Windows lacks `O_NOFOLLOW` and intermediate-directory TOCTOU races are not eliminated without OS/WASI containers.
- **Static vs. LLM behavior:** `pact` governs declared `.pact` programs and treats `model.*` outputs as `Tainted`. It does not claim to detect arbitrary semantic prompt injections inside validated strings.
- **Estimated vs. real billing:** `ESTIMATED_TOOL_COST_USD` uses fixed prototype weights, not provider-reported API billing.
