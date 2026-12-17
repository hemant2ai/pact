# `pact` Architecture & Long-Term Roadmap

> **Core Proposition:** *Write once. Govern everywhere.* `pact` separates probabilistic model reasoning from deterministic capability, budget, taint, and approval enforcement.

---

## Current Baseline: Phase 1 Complete (v0.3 Research Prototype)
Implemented and verified in CI (`python -m unittest` + `node tests/test_browser_parity.mjs`):
- **Frontend & Packaging:** Lexer, recursive-descent parser, `pyproject.toml` (`pact` CLI), `if/else`, statically bounded `repeat N`, and `E008` return type checking.
- **Security Verifier (`E001`–`E007`):** Canonicalized capability scopes, dynamic-scope rejection, sink-typed `validate(expr, contract)` (disallowing generic `sanitize()`), taint propagation across `spawn`, aggregate static call budgets, and cycle detection.
- **Runtime & Parity:** Deterministic simulator, `--sandbox-root` `fs.read` (`O_NOFOLLOW` on POSIX), opt-in `--allow-real-shell` (`shell=False`), operation-bound `approval_id` gates with replay/child-inheritance blocking, and 1:1 Python/JS browser parity across 22 shared fixtures.

---

## Phase 2 — Rust Compiler & Typed IR (Next)
- Port the frontend (`Lexer → Parser → AST → Type & Effect Checker`) to **Rust**.
- Introduce explicit effect types (`Effect<FsRead, PayTransfer>`), structured data schemas, modules/imports, and a versioned **Typed Agent IR**.
- Retain Python bindings via PyO3/SDK so existing Python workflows remain interoperable.

## Phase 3 — WASI & Durable Agent Runtime
- Target the **WebAssembly Component Model (WASI)** for true capability-based OS/memory isolation and portable browser/server execution.
- Add model-provider adapters (`model`, `prompt`, `plan`, `reason`) treating all LLM outputs as `Tainted` by default.
- Add durable workflow checkpointing/resumption so interrupted multi-step runs resume without re-executing irreversible payments or emails.

## Phase 4 — Multi-Agent Contracts
- Typed inter-agent message passing, scoped shared/private memory, and explicit delegation contracts.

## Phase 5 — Developer Ecosystem
- VS Code extension, Language Server Protocol (LSP), step debugger, and package registry.

## Phase 6 — Public Evaluation Benchmark
- Reproducible benchmark measuring task completion, indirect prompt-injection resistance, data-exfiltration rate, budget overruns, and crash recovery against existing agent frameworks.
