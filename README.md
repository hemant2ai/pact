# pact — Capability-Safe, Agent-Native Programming Language

**`pact` is a capability-safe programming language for AI agents: just as Rust enforces memory safety at compile time, `pact` enforces agent tool permissions, path/domain scopes, call/cost budgets, and human-approval gates before a single line executes.**

- **Interactive Browser Playground:** Open `index.html` (or deploy to GitHub Pages) to test safe vs. rogue agents with zero install.

---

## Why `pact`? (Beyond Python, TypeScript, and Rust)
Traditional languages let any function call `fs.read("/etc/passwd")`, `net.post(...)`, or burn unlimited API spend without the compiler knowing. `pact` makes safety a first-class syntax invariant:

- **`cap` Declarations (`E002`, `E003`):** Every side-effecting call (`fs.*`, `net.*`, `shell.*`, `pay.*`, `db.*`) must be declared with an explicit scope—or compilation fails closed.
- **`budget` Bounds (`E001`, `E004`):** Agents cannot compile without an explicit `calls <= N` / `cost_usd <= X` budget.
- **Compile-Time Taint Flow (`E005`):** Data from untrusted sources (`fs.read`, `net.get`, `web.fetch`, `mail.read`) cannot flow into sensitive sinks (`shell.*`, `pay.*`, `db.write`, `net.post`) without `sanitize()` or `require_human()`.
- **Multi-Agent `spawn` with Shared Budgets (`E006`):** Parent agents can `spawn` child agents; child budgets cannot exceed parent bounds and share the runtime call counter.
- **`require_human` Gates:** Built-in pause/resume checkpointing (`AWAITING_HUMAN` → `COMPLETED`) with SHA-256 execution trace hashes.

---

## Quick Start

```bash
# 1. Verify a safe agent (passes static capability & budget checks)
python scripts/pact_cli.py check examples/invoice_agent.pact

# 2. Try verifying a rogue agent (blocked at compile time with E002 + E003!)
python scripts/pact_cli.py check examples/unsafe_exfiltrate.pact

# 3. Run the safe agent (pauses at require_human when amount > 5000)
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}'
python scripts/pact_cli.py run examples/invoice_agent.pact --inputs '{"doc":{"amount":7500}}' --approve

# 4. Run tests
python -m unittest discover -s tests -v
```

## License
[Apache-2.0](LICENSE)
