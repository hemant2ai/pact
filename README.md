# pact — A Safety-Oriented Research Language for AI Agents

> **Research Prototype:** Static capability, canonicalized scope, budget, taint-flow, and scoped human-approval verifier + deterministic simulator (with optional local `fs.read` sandbox).

**Live Browser Playground (1:1 JS port of the Python compiler):** https://hemant2ai.github.io/pact/  
**Specification & Threat Model:** [docs/SPECIFICATION.md](docs/SPECIFICATION.md) · **Long-Term Roadmap:** [docs/ROADMAP.md](docs/ROADMAP.md)

---

## What `pact` Explores

`pact` treats agent safety boundaries as explicit source-level declarations checked before execution:

1. **Capability & Scope Declarations (`E002`, `E003`):** Side-effecting calls (`fs.`, `net.`, `shell.`, `pay.`, `db.`) must match a declared `cap`, with literal scope arguments checked after URL-decoding, Unicode NFKC normalization, `~` blocking, and POSIX path canonicalization.
2. **Resource Budgets (`E001`, `E004`, `E006`):** Every agent must declare a `budget` (`calls <= N`, optional `cost_usd <= X`). Static analysis bounds per-function calls; runtime execution meters shared calls and **estimated** tool cost across parent and `spawn`ed child agents.
3. **Taint Tracking & Sink-Typed Validation (`E005`, `E007`):** Untrusted sources (`fs.read`, `net.get`, `web.fetch`, `mail.read`, `Tainted` params) cannot flow into sensitive sinks (`shell.`, `pay.`, `db.write`, `db.delete`, `net.post`) or non-`Tainted` `spawn` params. Generic `sanitize()` is disallowed (`E007`); callers must use sink-compatible `validate(expr, "identifier"|"int"|"amount"|"json"|"url")`.
4. **Scoped Human Approval (`require_human`):** Pauses with `AWAITING_HUMAN`, emitting an `approval_request` (`approval_id`, `agent`, `prompt`, `context`). `--approve-id` binds approval to that exact gate; `--approve` authorizes at most one gate.

---

## Honest Scope & Limitations

- **Control Flow & Static Type Checking (`E008`):** Supports `if <cond> { ... } else { ... }` branching, statically bounded `repeat <N> { ... }` loops (so static call budgets remain decidable), and return type checking for `Str`, `Int`, `Float`, `Bool`, `Json`, `Result`, and `Tainted`.
- **Opt-In Sandboxed Adapters:** Default runs execute in **`simulator` mode** (`sim:...` placeholders). Real local file reads are available via `--sandbox-root <dir>`, and allowlisted subprocess execution (`shell=False`) via `--allow-real-shell`.
- **Installable CLI (`pyproject.toml`):** Run `pip install -e .` to use the `pact check` / `pact run` commands directly.
- **Estimated Costs:** `estimated_cost_usd` uses fixed per-tool prototype weights, **not** provider-reported API billing.
- **Remaining Scope Limits:** No unbounded `while` loops (by design, to keep static call budgets decidable) and no OS/container isolation or real `net.*`/`pay.*`/`db.*` adapters yet. `Json` structural schemas are not deeply validated at compile time.
- **Name Disambiguation:** This repo is **not** Kadena's smart-contract language (`Pact`), ACM's `Pact` (Programmatic Agent Control Types), Gabriel Lars Sabadin's `PACT` toolkit, or `pact-lang`.
- **Related Work:** Unlike **CaMeL** (capability-based LLM execution in Python) or **Corvid** (compile-time model call budgets) and **ACM Pact** (typed imperative DSL for LLM/human/tool interaction), `pact` is a minimal zero-dependency static verifier + deterministic simulator designed to test canonicalized scopes, sink-typed `validate()` contracts, and operation-bound `approval_id` gates with 1:1 Python/JS parity.

---

## Quick Start

```bash
# 1. Static check only
python scripts/pact_cli.py check examples/invoice_agent.pact
python scripts/pact_cli.py check examples/unsafe_exfiltrate.pact   # fails E002 + E003

# 2. Run simulator (pauses at require_human with approval_id)
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}'

# 3. Approve a single gate or exact approval_id (or read real files inside --sandbox-root)
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}' --approve
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}' --approve --sandbox-root .

# 4. Run multi-agent spawn with shared budget
python scripts/pact_cli.py run examples/multi_agent_spawn.pact

# 5. Run Python unit/adversarial tests + Browser JS parity suite
python -m unittest discover -s tests -v
node tests/test_browser_parity.mjs
```
