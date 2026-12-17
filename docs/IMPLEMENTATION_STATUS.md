# `pact` Implementation Status

Last verified at commit `68225c6` (updated alongside the current milestone).

| Component | Classification | Evidence / Notes |
|---|---|---|
| Lexer (`pact/lexer.py`, `pact-rs`) | `IMPLEMENTED AND TESTED` | Tokenizes keywords, strings, numbers (`1.2.3` rejected), operators, comments. |
| Parser (`pact/parser.py`, `pact-rs`) | `IMPLEMENTED AND TESTED` | Parses `agent`, `cap`, `budget`, `fn`, `let`, `if/else`, `repeat N`, `require_human`, `emit`, `spawn`, `return`; rejects duplicates and invalid `when` ops. |
| Canonicalized Scopes (`E003`) | `IMPLEMENTED AND TESTED` | URL-decode, Unicode NFKC, `../`, `~`, empty scope, boundary-prefix (`/public2`), dynamic scope rejection. |
| Taint & Sink-Typed `validate()` (`E005`, `E007`) | `IMPLEMENTED AND TESTED` | Disallows generic `sanitize()`; enforces contracts (`identifier`, `int`, `amount`, `json`, `url`) per sink; propagates across `spawn` and `model.reason`. |
| Operation-Bound `require_human` | `IMPLEMENTED AND TESTED` | Binds `approval_id` to `(agent, prompt, context, next_operation)`, blocks replay and child inheritance. |
| Aggregate Static & Runtime Budgets (`E004`, `E006`) | `IMPLEMENTED AND TESTED` | Sums static `calls` and `estimated_cost_usd` across `if/else`, `repeat`, and `spawn` chains; enforces at runtime. |
| Static Return Type Checking (`E008`) | `IMPLEMENTED BUT PARTIALLY TESTED` | Checks `Str`, `Int`, `Float`, `Bool`, `Json`, `Result` on `return`; `Json` schemas not deeply validated. |
| Typed Versioned IR (`pact/ir.py`) | `IMPLEMENTED AND TESTED` | `pact check --emit-ir` emits `ir_version: "0.3"` JSON. |
| Browser Playground (`index.html` + `web/pact_engine.js`) | `IMPLEMENTED AND TESTED` | 1:1 JS port verified against 24 shared fixtures (`node tests/test_browser_parity.mjs`). |
| Rust Compiler Frontend (`pact-rs/`) | `IMPLEMENTED BUT PARTIALLY TESTED` | Zero-dependency Rust lexer/parser/checker passing `cargo test`; full 24-fixture parity test pending. |
| `--sandbox-root` `fs.read` | `IMPLEMENTED BUT PARTIALLY TESTED` | Uses `os.open(..., O_NOFOLLOW)` on POSIX; symlink test skipped on unprivileged Windows; no intermediate-dir `openat`. |
| `--allow-real-shell` & `--isolate` | `IMPLEMENTED AND TESTED` | `shell=False` allowlisted subprocesses + stripped-env worker (`OPENAI_API_KEY` removed). |
| Durable Checkpointing (`--checkpoint`) | `IMPLEMENTED AND TESTED` | Resumes from `AWAITING_HUMAN` without re-executing prior `fs.read` / `pay.transfer` calls. |
| Model Adapter (`pact/model_adapter.py`) | `IMPLEMENTED BUT PARTIALLY TESTED` | `DeterministicMockModelAdapter` tested; `OpenAICompatibleAdapter` implemented (requires live `OPENAI_API_KEY`). |
| `net.*`, `pay.*`, `db.*` Real Adapters | `NOT IMPLEMENTED` | Currently deterministic simulator placeholders (`sim:...`). |
| WASI / Container Isolation & LSP | `DESIGNED BUT NOT IMPLEMENTED` | Planned in [ROADMAP.md](ROADMAP.md) Phases 2–5. |
