# `pact` Language Specification & Threat Model (v0.2 Research Prototype)

## 1. Positioning & Honest Scope
`pact` is a **safety-oriented research prototype** exploring how AI agent workflows can declare explicit capabilities, resource budgets, sink-typed data validation, and scoped human-approval gates.

It currently consists of:
- A zero-dependency **lexer, recursive-descent parser, and static verifier** (`pact/lexer.py`, `pact/parser.py`, `pact/checker.py`).
- A **deterministic simulator** (`pact/runtime.py`) with an optional **local `fs.read` sandbox** (`--sandbox-root`).
- A **1:1 JavaScript port** (`web/pact_engine.js`) powering the browser playground, verified against Python via `tests/shared_fixtures.json`.

**What it is NOT:** `pact` is not a general-purpose systems language, not a production runtime, and does not isolate real `net.*`, `shell.*`, `pay.*`, or `db.*` side effects (all non-`fs.read` tool calls return `sim:...` placeholders).

---

## 2. Grammar (Implemented Subset)

```ebnf
program      := agent_decl+
agent_decl   := "agent" IDENT "{" (cap_decl | budget_decl | fn_decl)* "}"
cap_decl     := "cap" dotted_ident "(" STRING ")"
budget_decl  := "budget" budget_item ("," budget_item)*
budget_item  := ("calls" | "cost_usd") "<=" NUMBER
fn_decl      := "fn" IDENT "(" param_list? ")" ("->" IDENT)? "{" stmt* "}"
param_list   := param ("," param)*
param        := IDENT ":" IDENT
stmt         := "let" IDENT "=" expr
              | "if" expr CMP_OP expr "{" stmt* "}" ("else" "{" stmt* "}")?
              | "repeat" INT "{" stmt* "}"
              | "require_human" "(" STRING ")" ("when" expr CMP_OP expr)?
              | "emit" IDENT "(" arg_list? ")"
              | "spawn" IDENT "(" arg_list? ")"
              | "return" expr
              | expr
CMP_OP       := ">" | "<" | ">=" | "<=" | "==" | "!="
expr         := STRING | NUMBER | "true" | "false" | dotted_ident ("(" arg_list? ")")?
```

Parser invariants:
- Duplicate `agent` names, duplicate `fn` names within an agent, and duplicate `budget` blocks within an agent raise `ParseError`.
- `calls` must be a positive integer; `cost_usd` must be non-negative.
- `when` clauses reject non-comparison operators.

---

## 3. Static Diagnostics (`E001`–`E007`)

| Code | Rule |
|---|---|
| `E001` | Every `agent` must declare a `budget` block. |
| `E002` | Every side-effecting call (`fs.`, `net.`, `shell.`, `pay.`, `db.`) must match a declared `cap`. |
| `E003` | Scope argument must be a literal string inside the declared `cap` scope after URL-decoding, Unicode NFKC normalization, `~` blocking, and POSIX path canonicalization. Empty scopes are rejected. |
| `E004` | Static call count in a function exceeds `budget calls`. |
| `E005` | Untrusted data (`fs.read`, `net.get`, `net.fetch`, `web.fetch`, `mail.read`, or `Tainted`/`Untrusted` params) flows into a sensitive sink (`shell.`, `pay.`, `db.write`, `db.delete`, `net.post`) or a non-`Tainted` `spawn` parameter without `validate()` or scoped `require_human`. |
| `E006` | `spawn` targets an unknown agent, or child `calls`/`cost_usd` budget exceeds parent budget. |
| `E007` | Generic `sanitize()` is used (disallowed), `validate(expr, contract)` uses an invalid contract, or the contract is incompatible with the destination sink. |
| `E008` | Static return type mismatch (`Str`, `Int`, `Float`, `Bool`, `Json`, `Result`). |

---

## 4. Sink-Typed Validation (`validate(expr, contract)`)

Generic `sanitize()` is rejected (`E007`) because safety depends on the destination sink:

| Contract | Runtime Check | Allowed Sinks |
|---|---|---|
| `"identifier"` | `^[A-Za-z0-9_-]{1,64}$` | `shell.`, `pay.`, `db.write`, `db.delete`, `net.post` |
| `"int"` | Strict integer (rejects `bool`) | `shell.`, `pay.`, `db.write`, `db.delete` |
| `"amount"` | Finite float `> 0` (rejects `bool`) | `pay.` |
| `"json"` | Valid JSON object/array | `db.write`, `net.post` |
| `"url"` | `https://` with no whitespace | `net.post` |

---

## 5. Budgets: Static vs. Runtime vs. Estimated Cost

1. **Static max call analysis (`E004`):** Counts side-effecting calls per function body against `budget calls`.
2. **Runtime call counting:** Counts executed side-effecting calls across parent + `spawn`ed child agents against the root agent's `max_calls`.
3. **Estimated cost accounting:** Assigns fixed prototype weights (`fs.` = `$0.01`, `db.` = `$0.02`, `net.` = `$0.05`, `pay.`/`shell.` = `$0.10`) to compute `estimated_cost_usd`. This is **not** provider-reported API billing.

---

## 6. Scoped Human Approval (`require_human`)

- When a `require_human` condition evaluates to `true`, the runtime computes a deterministic `approval_id` bound to `(agent, message, resolved_context)` and pauses with `AWAITING_HUMAN` + `approval_request`.
- `--approve-id <id>` authorizes only that exact gate.
- `--approve` authorizes **at most one** gate so a single flag cannot silently bypass downstream gates or spawned agents.

---

## 7. Threat Model & Known Limitations

- **Assumes** `.pact` programs are statically checked before execution; `pact` does not yet constrain free-form LLM tool selection outside `.pact` source.
- **No general loops, arbitrary `if/else` branching, or static type checking** of `Json`/`Result` annotations yet.
- **No process/container isolation:** All execution runs in one Python (or browser JS) process; `trace_hash` is an unsigned SHA-256 digest, not a cryptographic signature.
- **Non-`fs.read` tools are simulated** (`sim:...`).
