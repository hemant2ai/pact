"""CLI for pact: check (compile-time verify) and run .pact agent programs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pact.checker import verify_agents  # noqa: E402
from pact.ir import emit_ir  # noqa: E402
from pact.parser import parse  # noqa: E402
from pact.runtime import PactCompileError, run_source  # noqa: E402


DIAG_EXPLANATIONS = {
    "E001": "Missing budget: every agent must declare `budget calls <= N` (and optional `cost_usd <= X`).",
    "E002": "Undeclared capability: add `cap <tool.name>(\"<scope>\")` to the agent header.",
    "E003": "Scope violation or dynamic scope: pass a literal string inside the canonicalized `cap` scope.",
    "E004": "Static budget overflow: worst-case call count or estimated cost_usd exceeds the declared budget.",
    "E005": "Taint flow violation: untrusted data reaches a sensitive sink or non-Tainted spawn without validate().",
    "E006": "Spawn violation: unknown agent, cyclic spawn, or child budget exceeding parent budget.",
    "E007": "Invalid validator: generic sanitize() is disallowed; use sink-compatible validate(expr, contract).",
    "E008": "Static type mismatch: return expression type does not match declared function return type.",
}

STARTER_TEMPLATE = """// Starter capability-safe agent in pact
agent StarterAgent {
  cap fs.read("/workspace/data")
  budget calls <= 3, cost_usd <= 0.10

  fn process(doc: Json) -> Str {
    let raw = fs.read("/workspace/data/input.txt")
    return validate(raw, "identifier")
  }
}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="pact — Capability-Safe Agent Language CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Statically verify capabilities and budgets")
    p_check.add_argument("file", type=Path)
    p_check.add_argument("--emit-ir", action="store_true", help="Emit typed versioned JSON IR if verification passes")

    p_run = sub.add_parser("run", help="Verify and execute a .pact file")
    p_run.add_argument("file", type=Path)
    p_run.add_argument("--fn", default="process")
    p_run.add_argument("--inputs", default="{}")
    p_run.add_argument("--approve", action="store_true", help="Approve a single require_human gate")
    p_run.add_argument("--approve-id", action="append", default=[], help="Scoped approval_id from AWAITING_HUMAN output")
    p_run.add_argument("--sandbox-root", type=Path, default=None, help="Optional local directory for real fs.read")
    p_run.add_argument("--allow-real-shell", action="store_true", help="Allow declared cap shell.exec binaries via subprocess (shell=False)")
    p_run.add_argument("--checkpoint", type=Path, default=None, help="Save/resume durable workflow state at require_human gates")
    p_run.add_argument("--isolate", action="store_true", help="Run sandboxed tools in a stripped-env subprocess worker")

    p_explain = sub.add_parser("explain", help="Explain a pact diagnostic code (E001-E008)")
    p_explain.add_argument("code")

    p_init = sub.add_parser("init", help="Create a starter .pact agent file")
    p_init.add_argument("file", type=Path)

    args = parser.parse_args()
    source = args.file.read_text(encoding="utf-8")

    if args.cmd == "check":
        diags = verify_agents(parse(source))
        if diags:
            for d in diags:
                print(f"[{d.code}] line {d.line}: {d.message}", file=sys.stderr)
            sys.exit(1)
        if args.emit_ir:
            print(json.dumps(emit_ir(source), indent=2))
        else:
            print("OK: All capabilities, scopes, and budgets verified.")
    elif args.cmd == "run":
        try:
            res = run_source(
                source,
                fn_name=args.fn,
                inputs=json.loads(args.inputs),
                human_approved=args.approve,
                approved_ids=args.approve_id,
                sandbox_root=args.sandbox_root,
                allow_real_shell=args.allow_real_shell,
                checkpoint_path=args.checkpoint,
                isolated=args.isolate,
            )
            print(json.dumps(res, indent=2))
        except PactCompileError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
    elif args.cmd == "explain":
        code = args.code.upper()
        print(f"{code}: {DIAG_EXPLANATIONS.get(code, 'Unknown diagnostic code.')}")
    elif args.cmd == "init":
        if args.file.exists():
            print(f"Refusing to overwrite existing file: {args.file}", file=sys.stderr)
            sys.exit(1)
        args.file.write_text(STARTER_TEMPLATE, encoding="utf-8")
        print(f"Created {args.file}")


if __name__ == "__main__":
    main()
