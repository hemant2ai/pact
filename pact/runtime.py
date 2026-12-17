"""Deterministic simulator and sandboxed fs.read runtime for verified pact programs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pact.checker import verify_agents
from pact.parser import AgentDecl, parse

TOOL_COST_USD = {
    "fs.": 0.01,
    "db.": 0.02,
    "net.": 0.05,
    "pay.": 0.10,
    "shell.": 0.10,
}


class PactCompileError(RuntimeError):
    def __init__(self, diagnostics: list[Any]) -> None:
        self.diagnostics = diagnostics
        msg = "\n".join(f"[{d.code}] line {d.line}: {d.message}" for d in diagnostics)
        super().__init__(msg)


def _tool_cost(target: str) -> float:
    for prefix, cost in TOOL_COST_USD.items():
        if target.startswith(prefix):
            return cost
    return 0.01


def _eval_expr(
    expr: dict[str, Any],
    env: dict[str, Any],
    trace: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
) -> Any:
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
        args = [_eval_expr(a, env, trace, budget_state, sandbox_root) for a in expr["args"]]
        if target == "sanitize":
            val = args[0] if args else ""
            trace.append({"op": "sanitize", "value": val})
            return f"sanitized:{val}"

        if budget_state["max_calls"] is not None:
            budget_state["calls"] += 1
            if budget_state["calls"] > budget_state["max_calls"]:
                raise RuntimeError(f"Shared call budget exceeded: {budget_state['calls']} > {budget_state['max_calls']}")

        cost = _tool_cost(target)
        if budget_state["max_cost_usd"] is not None:
            budget_state["cost_usd"] = round(budget_state["cost_usd"] + cost, 6)
            if budget_state["cost_usd"] > budget_state["max_cost_usd"]:
                raise RuntimeError(
                    f"Shared cost_usd budget exceeded: {budget_state['cost_usd']} > {budget_state['max_cost_usd']}"
                )

        if target == "fs.read" and sandbox_root is not None and args:
            rel = str(args[0]).lstrip("/")
            resolved = (sandbox_root / rel).resolve()
            root_resolved = sandbox_root.resolve()
            if not resolved.is_relative_to(root_resolved):
                raise RuntimeError(f"Sandbox escape blocked: {resolved}")
            content = resolved.read_text(encoding="utf-8") if resolved.exists() else ""
            trace.append({"op": "call", "target": target, "args": args, "cost_usd": cost, "mode": "sandbox"})
            return content

        trace.append({"op": "call", "target": target, "args": args, "cost_usd": cost, "mode": "simulator"})
        return f"sim:{target}({','.join(map(str, args))})"
    return None


def _eval_cond(
    cond: dict[str, Any] | None,
    env: dict[str, Any],
    trace: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
) -> bool:
    if cond is None:
        return True
    lval = _eval_expr(cond["left"], env, trace, budget_state, sandbox_root)
    rval = _eval_expr(cond["right"], env, trace, budget_state, sandbox_root)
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


def _exec_agent(
    ag: AgentDecl,
    by_name: dict[str, AgentDecl],
    fn_name: str,
    inputs: dict[str, Any],
    human_approved: bool,
    trace: list[dict[str, Any]],
    events: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
) -> dict[str, Any]:
    fn = next((f for f in ag.functions if f.name == fn_name), None)
    if not fn:
        raise RuntimeError(f"Function '{fn_name}' not found in agent '{ag.name}'")

    env: dict[str, Any] = dict(inputs)
    return_val: Any = None

    for stmt in fn.body:
        if stmt.kind == "let":
            env[stmt.data["name"]] = _eval_expr(stmt.data["expr"], env, trace, budget_state, sandbox_root)
        elif stmt.kind == "require_human":
            if _eval_cond(stmt.data["cond"], env, trace, budget_state, sandbox_root) and not human_approved:
                trace.append({"op": "require_human", "agent": ag.name, "message": stmt.data["message"], "status": "PAUSED"})
                return {
                    "status": "AWAITING_HUMAN",
                    "agent": ag.name,
                    "prompt": stmt.data["message"],
                    "trace": trace,
                    "events": events,
                }
            trace.append({"op": "require_human", "agent": ag.name, "message": stmt.data["message"], "status": "APPROVED"})
        elif stmt.kind == "spawn":
            child_name = stmt.data["agent"]
            child = by_name[child_name]
            child_args = [_eval_expr(a, env, trace, budget_state, sandbox_root) for a in stmt.data.get("args", [])]
            trace.append({"op": "spawn", "parent": ag.name, "child": child_name, "args": child_args})
            child_inputs = dict(inputs)
            if child.functions and child.functions[0].params and child_args:
                child_inputs[child.functions[0].params[0][0]] = child_args[0]
            sub_res = _exec_agent(
                child, by_name, "process", child_inputs, human_approved, trace, events, budget_state, sandbox_root
            )
            if sub_res["status"] == "AWAITING_HUMAN":
                return sub_res
        elif stmt.kind == "emit":
            vals = [_eval_expr(a, env, trace, budget_state, sandbox_root) for a in stmt.data["args"]]
            ev = {"event": stmt.data["event"], "args": vals}
            events.append(ev)
            trace.append({"op": "emit", **ev})
        elif stmt.kind == "return":
            return_val = _eval_expr(stmt.data["expr"], env, trace, budget_state, sandbox_root)
            break
        elif stmt.kind == "expr":
            _eval_expr(stmt.data["expr"], env, trace, budget_state, sandbox_root)

    return {"status": "COMPLETED", "result": return_val}


def run_source(
    source: str,
    *,
    fn_name: str = "process",
    inputs: dict[str, Any] | None = None,
    human_approved: bool = False,
    sandbox_root: Path | None = None,
) -> dict[str, Any]:
    agents: list[AgentDecl] = parse(source)
    diags = verify_agents(agents)
    if diags:
        raise PactCompileError(diags)

    by_name = {ag.name: ag for ag in agents}
    ag = agents[0]
    trace: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    budget_state: dict[str, Any] = {
        "calls": 0,
        "max_calls": ag.budget.max_calls if ag.budget else None,
        "cost_usd": 0.0,
        "max_cost_usd": ag.budget.max_cost_usd if ag.budget else None,
    }

    res = _exec_agent(
        ag, by_name, fn_name, dict(inputs or {}), human_approved, trace, events, budget_state, sandbox_root
    )
    if res["status"] == "AWAITING_HUMAN":
        return res

    trace_hash = hashlib.sha256(json.dumps(trace, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return {
        "status": "COMPLETED",
        "mode": "sandbox" if sandbox_root else "simulator",
        "agent": ag.name,
        "result": res["result"],
        "shared_calls_used": budget_state["calls"],
        "shared_cost_usd": budget_state["cost_usd"],
        "events": events,
        "trace": trace,
        "trace_hash": trace_hash,
    }
