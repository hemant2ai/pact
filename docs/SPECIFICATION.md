# `pact` Language Specification & Threat Model (v0.4 Verification Integrity)

## 1. Positioning & Honest Scope
`pact` is a **safety-oriented research prototype** exploring how AI agent workflows can declare explicit capabilities, resource budgets, sink-typed data validation, and operation-bound human-approval gates.

It currently consists of:
- A zero-dependency **lexer, recursive-descent parser, static verifier, and typed IR emitter** (`pact/lexer.py`, `pact/parser.py`, `pact/checker.py`, `pact/ir.py`).
- A **deterministic simulator** (`pact/runtime.py`) with optional `--sandbox-root` (`fs.read` with `O_NOFOLLOW` on POSIX), `--allow-real-shell` (`shell=False`), `--isolate` (stripped-env worker subprocess — **not** an OS/container security sandbox), and `--checkpoint` durable pause/resume.
- A **1:1 JavaScript port** (`web/pact_engine.js`) powering the browser playground and a zero-dependency **Rust compiler frontend** (`pact-rs/`), both verified against Python via `tests/shared_fixtures.json` and `spec/pact_policy.json`.

**What it is NOT:** `pact` is not a production OS/container sandbox, and `net.*`, `pay.*`, `db.*`, and `memory.*` execute as simulator placeholders (`sim:...`).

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
3. **Estimated cost accounting (integer micro-USD):** Uses `spec/pact_policy.json` (`fs.` = `$0.01`, `memory.` = `$0.01`, `db.` = `$0.02`, `model.` = `$0.03`, `net.` = `$0.05`, `pay.`/`shell.` = `$0.10`) in integer micro-USD (`1_000_000` = `$1.00`) to avoid floating-point rounding drift. This is **not** provider-reported API billing.

---

## 6. Scoped Human Approval (`require_human`)

- `require_human` **never clears taint** on variables for subsequent statements; it only authorizes the single immediately-following statement's gated variables (`one_shot_approved`), while keeping variables tainted for all later sinks.
- At runtime, `require_human` computes an `approval_id` bound to `(agent, message, resolved_context, next_operation)`, plus a `run_id`, `nonce`, and `expires_at` (`300s` default TTL).
- Consumed `approval_id` tokens are discarded to block replay, `--checkpoint` enforces expiry and `source_hash` integrity, and spawned child agents never inherit `--approve`.

---

## 7. Threat Model & Known Limitations

- **Assumes** `.pact` programs are statically checked before execution; `pact` treats `model.reason` / `model.plan` and `memory.read` outputs as `Tainted` (`E005`).
- **No unbounded `while` loops** (by design, to keep static call/cost budgets decidable); `Json` structural schemas are not deeply checked at compile time.
- **`--isolate` is not an OS/container sandbox:** It strips secret environment variables in a worker subprocess, but shares the OS user and lacks network/syscall/cgroups isolation; Windows lacks `O_NOFOLLOW` for intermediate-directory TOCTOU protection.
- **Simulated tools:** `net.*`, `pay.*`, `db.*`, and `memory.*` return `sim:...` placeholders.
