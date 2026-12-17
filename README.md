# pact (`hemant2ai/pact`) — Static Capability & Taint-Flow Verifier Prototype for Agent DSLs

**`hemant2ai/pact` is a prototype static capability, budget, and taint-flow verifier + sandboxed simulator for AI agent workflows, built in zero-dependency Python with an interactive browser playground.**

> **Name Disambiguation:** `hemant2ai/pact` is an independent static-analysis & DSL prototype. It is **not** Kadena's `pact` smart-contract language, ACM's *Pact (Programmatic Agent Control Types)*, Gabriel Lars Sabadin's *PACT*, or `kikotvit/pact-lang`.

---

## Honest Scope: Static Verifier + Simulator (Not a Production Compiler)
- **What is enforced statically (`pact/checker.py`):**
  - **`E001` / `E004` (`budget`):** Requires `calls <= N` / `cost_usd <= X` and checks static call counts.
  - **`E002` / `E003` (`cap` + Canonicalized Scopes):** Rejects undeclared side effects (`fs.*`, `net.*`, `shell.*`, `pay.*`, `db.*`), rejects **non-literal** dynamic scope arguments, and resolves `../`, `%2e%2e`, Unicode NFKC, and `~` before checking scopes.
  - **`E005` (Taint Flow):** Tracks untrusted sources (`fs.read`, `net.get`, `web.fetch`, `mail.read`) and blocks flows into sensitive sinks unless passed through `sanitize()` or gated by `require_human()` on that variable.
  - **`E006` (`spawn`):** Blocks child agents whose budgets exceed parent bounds.
- **Simulator vs. Real Sandbox (`pact/runtime.py`):**
  - By default, `pact run` runs in **`mode: "simulator"`** (returns `sim:...` placeholders while enforcing shared `calls` and `cost_usd` budgets and `require_human` checkpoints).
  - Pass `--sandbox-root <dir>` to enable real, path-canonicalized `fs.read` inside that directory. Type annotations (`Json`, `Result`) are currently syntactic documentation, and general loops/arbitrary `if` branching are not yet implemented.

---

## Related Work
- **SIGIL** — Capability-secure language design for agent-authored code.
- **Scala 3 Capture Checking** — Tracked capabilities in type systems for safe agent execution.
- **Corvid** — Compile-time budgets over model calls.
- **Kadena Pact / ACM Pact / PACT Toolkit** — Distinct smart-contract and typed agent-contract languages.

---

## Quick Start

```bash
# 1. Verify a safe agent (passes static capability, scope & budget checks)
python scripts/pact_cli.py check examples/invoice_agent.pact

# 2. Try verifying a rogue agent (blocked at compile time with E002 + E003!)
python scripts/pact_cli.py check examples/unsafe_exfiltrate.pact

# 3. Run the safe agent (pauses at require_human when amount > 5000)
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}'
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}' --approve

# 4. Run tests (including adversarial traversal & taint tests)
python -m unittest discover -s tests -v
```

## License
[Apache-2.0](LICENSE)
