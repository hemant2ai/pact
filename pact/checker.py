"""Static capability & budget verifier (the 'Agent Borrow Checker') for pact."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pact.parser import AgentDecl, Stmt

SIDE_EFFECT_PREFIXES = ("fs.", "net.", "shell.", "pay.", "db.")


@dataclass(frozen=True, slots=True)
class CheckDiagnostic:
    code: str
    message: str
    line: int


def _collect_calls(expr: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]], int]]:
    calls: list[tuple[str, list[dict[str, Any]], int]] = []
    if expr.get("type") == "call":
        calls.append((expr["target"], expr.get("args", []), int(expr.get("line", 0))))
        for arg in expr.get("args", []):
            calls.extend(_collect_calls(arg))
    return calls


def _stmt_calls(stmt: Stmt) -> list[tuple[str, list[dict[str, Any]], int]]:
    out: list[tuple[str, list[dict[str, Any]], int]] = []
    for key in ("expr",):
        if key in stmt.data and isinstance(stmt.data[key], dict):
            out.extend(_collect_calls(stmt.data[key]))
    for arg in stmt.data.get("args", []):
        out.extend(_collect_calls(arg))
    return out


def verify_agents(agents: list[AgentDecl]) -> list[CheckDiagnostic]:
    diags: list[CheckDiagnostic] = []
    for ag in agents:
        if ag.budget is None:
            diags.append(
                CheckDiagnostic(
                    "E001",
                    f"Agent '{ag.name}' must declare a 'budget' block (fail-closed cost/call bound).",
                    ag.line,
                )
            )
        declared_caps: dict[str, list[str]] = {}
        for cap in ag.caps:
            declared_caps.setdefault(cap.capability, []).append(cap.scope)

        for fn in ag.functions:
            call_count = 0
            for stmt in fn.body:
                for target, args, line in _stmt_calls(stmt):
                    if target.startswith(SIDE_EFFECT_PREFIXES):
                        call_count += 1
                        if target not in declared_caps:
                            diags.append(
                                CheckDiagnostic(
                                    "E002",
                                    f"Undeclared capability '{target}' in '{ag.name}.{fn.name}'. Add `cap {target}(\"...\")`.",
                                    line or stmt.line,
                                )
                            )
                        elif args and args[0].get("type") == "str":
                            arg_val = str(args[0]["value"])
                            if not any(arg_val.startswith(scope) for scope in declared_caps[target]):
                                diags.append(
                                    CheckDiagnostic(
                                        "E003",
                                        f"Scope violation for '{target}': '{arg_val}' is outside declared scopes {declared_caps[target]}.",
                                        line or stmt.line,
                                    )
                                )
            if ag.budget and ag.budget.max_calls is not None and call_count > ag.budget.max_calls:
                diags.append(
                    CheckDiagnostic(
                        "E004",
                        f"Static call count ({call_count}) in '{ag.name}.{fn.name}' exceeds budget calls <= {ag.budget.max_calls}.",
                        fn.line,
                    )
                )
    return diags
