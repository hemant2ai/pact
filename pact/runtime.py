"""Deterministic sandboxed runtime for verified pact programs."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pact.checker import verify_agents
from pact.parser import AgentDecl, parse


class PactCompileError(RuntimeError):
    def __init__(self, diagnostics: list[Any]) -> None:
        self.diagnostics = diagnostics
        msg = "\n".join(f"[{d.code}] line {d.line}: {d.message}" for d in diagnostics)
        super().__init__(msg)


def _eval_expr(expr: dict[str, Any], env: dict[str, Any], trace: list[dict[str, Any]]) -> Any:
    t = expr["type"]
    if t in ("str", "num", "bool"):
        return expr["value"]
    if t == "var":
        name = expr["name"]
        parts = name.split(".")
        cur: Any = env.get(parts[0])
        for p in parts[1:]:
            cur = cur.get(p) if isinstance(cur, dict) else getattr(cur, p, None)
        return cur
    if t == "call":
        target = expr["target"]
        args = [_eval_expr(a, env, trace) for a in expr["args"]]
        trace.append({"op": "call", "target": target, "args": args})
        return f"ok:{target}({','.join(map(str, args))})"
    return None


def _eval_cond(cond: dict[str, Any] | None, env: dict[str, Any], trace: list[dict[str, Any]]) -> bool:
    if cond is None:
        return True
    lval = _eval_expr(cond["left"], env, trace)
    rval = _eval_expr(cond["right"], env, trace)
    op = cond["op"]
    if op == ">":
        return lval > rval
    if op == "<":
        return lval < rval
    if op == ">=":
        return lval >= rval
    if op == "<=":
        return lval <= rval
    if op == "==":
        return lval == rval
    if op == "!=":
        return lval != rval
    return False


def run_source(
    source: str,
    *,
    fn_name: str = "process",
    inputs: dict[str, Any] | None = None,
    human_approved: bool = False,
) -> dict[str, Any]:
    agents: list[AgentDecl] = parse(source)
    diags = verify_agents(agents)
    if diags:
        raise PactCompileError(diags)

    ag = agents[0]
    fn = next((f for f in ag.functions if f.name == fn_name), None)
    if not fn:
        raise RuntimeError(f"Function '{fn_name}' not found in agent '{ag.name}'")

    env: dict[str, Any] = dict(inputs or {})
    trace: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    return_val: Any = None

    for stmt in fn.body:
        if stmt.kind == "let":
            env[stmt.data["name"]] = _eval_expr(stmt.data["expr"], env, trace)
        elif stmt.kind == "require_human":
            if _eval_cond(stmt.data["cond"], env, trace) and not human_approved:
                trace.append({"op": "require_human", "message": stmt.data["message"], "status": "PAUSED"})
                return {
                    "status": "AWAITING_HUMAN",
                    "agent": ag.name,
                    "prompt": stmt.data["message"],
                    "trace": trace,
                    "events": events,
                }
            trace.append({"op": "require_human", "message": stmt.data["message"], "status": "APPROVED"})
        elif stmt.kind == "emit":
            vals = [_eval_expr(a, env, trace) for a in stmt.data["args"]]
            ev = {"event": stmt.data["event"], "args": vals}
            events.append(ev)
            trace.append({"op": "emit", **ev})
        elif stmt.kind == "return":
            return_val = _eval_expr(stmt.data["expr"], env, trace)
            break
        elif stmt.kind == "expr":
            _eval_expr(stmt.data["expr"], env, trace)

    trace_hash = hashlib.sha256(json.dumps(trace, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return {
        "status": "COMPLETED",
        "agent": ag.name,
        "result": return_val,
        "events": events,
        "trace": trace,
        "trace_hash": trace_hash,
    }
