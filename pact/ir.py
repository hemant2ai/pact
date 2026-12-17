"""Typed, versioned Intermediate Representation (IR) emitter for pact."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from pact.checker import _static_fn_calls, verify_agents
from pact.parser import AgentDecl, parse

IR_VERSION = "0.3"


def emit_ir(source: str) -> dict[str, Any]:
    """Compile .pact source into a typed, versioned JSON IR after static verification."""
    agents: list[AgentDecl] = parse(source)
    diags = verify_agents(agents)
    if diags:
        raise ValueError("\n".join(f"[{d.code}] line {d.line}: {d.message}" for d in diags))

    by_name = {ag.name: ag for ag in agents}
    ir_agents: list[dict[str, Any]] = []
    for ag in agents:
        fns_ir: list[dict[str, Any]] = []
        for fn in ag.functions:
            worst_calls, _ = _static_fn_calls(fn, by_name, {ag.name})
            fns_ir.append(
                {
                    "name": fn.name,
                    "params": [{"name": n, "type": t} for n, t in fn.params],
                    "return_type": fn.return_type,
                    "worst_case_calls": worst_calls,
                    "body": [asdict(s) for s in fn.body],
                }
            )
        ir_agents.append(
            {
                "name": ag.name,
                "capabilities": [{"capability": c.capability, "scope": c.scope} for c in ag.caps],
                "effects": sorted({c.capability for c in ag.caps}),
                "budget": {
                    "max_calls": ag.budget.max_calls if ag.budget else None,
                    "max_cost_usd": ag.budget.max_cost_usd if ag.budget else None,
                },
                "functions": fns_ir,
            }
        )

    return {
        "ir_version": IR_VERSION,
        "agents": ir_agents,
    }
