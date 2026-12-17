# `pact` Architecture

`pact` separates **probabilistic model reasoning** from **deterministic policy, capability, and budget enforcement**:

```
.pact Source
   ├──► Python Frontend (pact/lexer.py → parser.py → checker.py)
   │       ├──► Typed Versioned IR (pact/ir.py, ir_version: "0.3")
   │       └──► Runtime (pact/runtime.py)
   │               ├── Simulator (default: net.*, pay.*, db.* → sim:...)
   │               ├── Sandboxed fs.read (--sandbox-root, O_NOFOLLOW on POSIX)
   │               ├── Allowlisted shell.exec (--allow-real-shell, shell=False)
   │               ├── Stripped-Env Worker (--isolate via pact/sandbox_worker.py)
   │               ├── Durable Checkpointing (--checkpoint)
   │               └── Model Adapter (pact/model_adapter.py → Tainted outputs)
   ├──► Browser JS Engine (web/pact_engine.js + index.html)
   │       └── 1:1 parity verified via tests/shared_fixtures.json
   └──► Rust Compiler Frontend (pact-rs/src/lib.rs + main.rs)
           └── Zero-dependency lexer, parser, and static checker (E001–E008)
```
