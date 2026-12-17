# Changelog

## v0.3.0 (Current)
- Added `if/else` branching, statically bounded `repeat N` loops, and `E008` return type checking.
- Added `pact/ir.py` (`--emit-ir`, `ir_version: "0.3"`), `pact/model_adapter.py` (`Tainted` LLM outputs), durable `--checkpoint` resume, `--allow-real-shell`, and `--isolate` stripped-env worker.
- Added zero-dependency `pact-rs` Rust compiler frontend (`E001`–`E008`).
- Added `benchmarks/run_benchmark.py` and `editors/vscode-pact/`.

## v0.2.0
- Replaced generic `sanitize()` with sink-typed `validate(expr, contract)` (`E007`).
- Bound `require_human` to operation-specific `approval_id` with replay and child-inheritance protection.
- Replaced regex browser checker with 1:1 `web/pact_engine.js` verified against `tests/shared_fixtures.json`.
