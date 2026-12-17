"""Static capability, budget, canonicalized scope, taint-flow, and spawn verifier for pact."""

from __future__ import annotations

import posixpath
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any

from pact.parser import AgentDecl, Stmt

SIDE_EFFECT_PREFIXES = ("fs.", "net.", "shell.", "pay.", "db.")
UNTRUSTED_SOURCES = ("fs.read", "net.get", "net.fetch", "web.fetch", "mail.read")
SENSITIVE_SINKS = ("shell.", "pay.", "db.write", "db.delete", "net.post")
VALIDATOR_CONTRACTS = {"identifier", "int", "amount", "json", "url"}
SINK_ALLOWED_CONTRACTS: dict[str, set[str]] = {
    "shell.": {"identifier", "int"},
    "pay.": {"amount", "int", "identifier"},
    "db.write": {"identifier", "int", "json"},
    "db.delete": {"identifier", "int"},
    "net.post": {"json", "identifier", "url"},
}


@dataclass(frozen=True, slots=True)
class CheckDiagnostic:
    code: str
    message: str
    line: int


def canonicalize_scope_arg(raw: str) -> str:
    """Decode URL-encoding, normalize Unicode, and resolve ../ segments fail-closed."""
    decoded = urllib.parse.unquote(raw)
    nfkc = unicodedata.normalize("NFKC", decoded).replace("\\", "/")
    if nfkc.startswith("~"):
        return "/__HOME_BLOCKED__/" + nfkc
    norm = posixpath.normpath(nfkc)
    return norm


def scope_allows(scope: str, target_arg: str) -> bool:
    c_scope = canonicalize_scope_arg(scope)
    c_arg = canonicalize_scope_arg(target_arg)
    if c_arg == c_scope:
        return True
    prefix = c_scope.rstrip("/") + "/"
    return c_arg.startswith(prefix)


def _collect_calls(expr: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]], int]]:
    calls: list[tuple[str, list[dict[str, Any]], int]] = []
    if expr.get("type") == "call":
        calls.append((expr["target"], expr.get("args", []), int(expr.get("line", 0))))
        for arg in expr.get("args", []):
            calls.extend(_collect_calls(arg))
    return calls


def _stmt_calls(stmt: Stmt) -> list[tuple[str, list[dict[str, Any]], int]]:
    out: list[tuple[str, list[dict[str, Any]], int]] = []
    if "expr" in stmt.data and isinstance(stmt.data["expr"], dict):
        out.extend(_collect_calls(stmt.data["expr"]))
    for arg in stmt.data.get("args", []):
        out.extend(_collect_calls(arg))
    return out


def _expr_vars(expr: dict[str, Any]) -> set[str]:
    t = expr.get("type")
    if t == "var":
        return {expr["name"].split(".")[0]}
    if t == "call":
        out: set[str] = set()
        for a in expr.get("args", []):
            out |= _expr_vars(a)
        return out
    return set()


def _expr_is_tainted(expr: dict[str, Any], tainted_vars: set[str]) -> bool:
    t = expr.get("type")
    if t == "var":
        return expr["name"].split(".")[0] in tainted_vars
    if t == "call":
        target = expr["target"]
        if target == "validate":
            args = expr.get("args", [])
            if len(args) == 2 and args[1].get("type") == "str" and args[1].get("value") in VALIDATOR_CONTRACTS:
                return False
            return True
        if target.startswith(UNTRUSTED_SOURCES):
            return True
        return any(_expr_is_tainted(a, tainted_vars) for a in expr.get("args", []))
    return False


def _static_fn_calls(fn: Any, by_name: dict[str, AgentDecl], visiting: set[str]) -> tuple[int, bool]:
    """Return (worst_case_calls, has_cycle) for a function including spawned child agents."""
    total = 0
    for stmt in fn.body:
        for target, _, _ in _stmt_calls(stmt):
            if target.startswith(SIDE_EFFECT_PREFIXES):
                total += 1
        if stmt.kind == "spawn":
            child_name = stmt.data["agent"]
            if child_name in visiting:
                return total, True
            child = by_name.get(child_name)
            if child:
                child_fn = next((f for f in child.functions if f.name == "process"), None)
                if child_fn:
                    sub_calls, cyc = _static_fn_calls(child_fn, by_name, visiting | {child_name})
                    total += sub_calls
                    if cyc:
                        return total, True
    return total, False
def _allowed_contracts_for_sink(target: str) -> set[str] | None:
    for prefix, allowed in SINK_ALLOWED_CONTRACTS.items():
        if target.startswith(prefix):
            return allowed
    return None


def _expr_contract(expr: dict[str, Any], validated_contracts: dict[str, str]) -> str | None:
    t = expr.get("type")
    if t == "var":
        return validated_contracts.get(expr["name"].split(".")[0])
    if t == "call" and expr.get("target") == "validate":
        args = expr.get("args", [])
        if len(args) == 2 and args[1].get("type") == "str":
            return str(args[1]["value"])
    return None


def verify_agents(agents: list[AgentDecl]) -> list[CheckDiagnostic]:
    diags: list[CheckDiagnostic] = []
    by_name = {ag.name: ag for ag in agents}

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
            if not cap.scope.strip():
                diags.append(
                    CheckDiagnostic(
                        "E003",
                        f"Empty capability scope for '{cap.capability}' in agent '{ag.name}' is disallowed.",
                        cap.line,
                    )
                )
            declared_caps.setdefault(cap.capability, []).append(cap.scope)

        for fn in ag.functions:
            call_count = 0
            tainted_vars = {p_name for p_name, p_type in fn.params if p_type.lower() in ("tainted", "untrusted")}
            validated_contracts: dict[str, str] = {}

            for stmt in fn.body:
                if stmt.kind == "require_human":
                    # Only clear taint on variables explicitly inspected in the require_human condition
                    cond = stmt.data.get("cond")
                    if cond:
                        gated_vars = _expr_vars(cond["left"]) | _expr_vars(cond["right"])
                        tainted_vars -= gated_vars

                if stmt.kind == "let":
                    expr = stmt.data["expr"]
                    var_name = stmt.data["name"]
                    if _expr_is_tainted(expr, tainted_vars):
                        tainted_vars.add(var_name)
                        validated_contracts.pop(var_name, None)
                    else:
                        tainted_vars.discard(var_name)
                        c = _expr_contract(expr, validated_contracts)
                        if c:
                            validated_contracts[var_name] = c
                        else:
                            validated_contracts.pop(var_name, None)

                if stmt.kind == "spawn":
                    child_name = stmt.data["agent"]
                    child = by_name.get(child_name)
                    if not child:
                        diags.append(CheckDiagnostic("E006", f"Unknown spawned agent '{child_name}'.", stmt.line))
                    else:
                        if child_name == ag.name:
                            diags.append(CheckDiagnostic("E006", f"Cyclic self-spawn in agent '{ag.name}' is disallowed.", stmt.line))
                        else:
                            child_fn = next((f for f in child.functions if f.name == "process"), None)
                            if child_fn:
                                sub_calls, cyc = _static_fn_calls(child_fn, by_name, {ag.name, child_name})
                                if cyc:
                                    diags.append(CheckDiagnostic("E006", f"Cyclic spawn chain involving '{child_name}' is disallowed.", stmt.line))
                                call_count += sub_calls
                        if ag.budget and child.budget:
                            if (
                                ag.budget.max_calls is not None
                                and child.budget.max_calls is not None
                                and child.budget.max_calls > ag.budget.max_calls
                            ):
                                diags.append(
                                    CheckDiagnostic(
                                        "E006",
                                        f"Spawned agent '{child_name}' budget (calls <= {child.budget.max_calls}) exceeds parent '{ag.name}' budget (calls <= {ag.budget.max_calls}).",
                                        stmt.line,
                                    )
                                )
                            if (
                                ag.budget.max_cost_usd is not None
                                and child.budget.max_cost_usd is not None
                                and child.budget.max_cost_usd > ag.budget.max_cost_usd
                            ):
                                diags.append(
                                    CheckDiagnostic(
                                        "E006",
                                        f"Spawned agent '{child_name}' budget (cost_usd <= {child.budget.max_cost_usd}) exceeds parent '{ag.name}' budget (cost_usd <= {ag.budget.max_cost_usd}).",
                                        stmt.line,
                                    )
                                )
                        child_fn = next((f for f in child.functions if f.name == "process"), None)
                        child_params = child_fn.params if child_fn else []
                        for idx, sarg in enumerate(stmt.data.get("args", [])):
                            param_tainted = idx < len(child_params) and child_params[idx][1].lower() in (
                                "tainted",
                                "untrusted",
                            )
                            if _expr_is_tainted(sarg, tainted_vars) and not param_tainted:
                                bad_vars = sorted(_expr_vars(sarg) & tainted_vars) or ["untrusted_expr"]
                                diags.append(
                                    CheckDiagnostic(
                                        "E005",
                                        f"Tainted data ({', '.join(bad_vars)}) passed to spawn '{child_name}' without validate() or Tainted parameter.",
                                        stmt.line,
                                    )
                                )

                for target, args, line in _stmt_calls(stmt):
                    if target == "sanitize":
                        diags.append(
                            CheckDiagnostic(
                                "E007",
                                "Generic sanitize() is disallowed; use sink-typed validate(expr, \"identifier\"|\"int\"|\"amount\"|\"json\"|\"url\").",
                                line or stmt.line,
                            )
                        )
                    elif target == "validate":
                        if len(args) != 2 or args[1].get("type") != "str" or args[1].get("value") not in VALIDATOR_CONTRACTS:
                            diags.append(
                                CheckDiagnostic(
                                    "E007",
                                    f"validate(expr, contract) requires a literal contract in {sorted(VALIDATOR_CONTRACTS)}.",
                                    line or stmt.line,
                                )
                            )

                    if target.startswith(SENSITIVE_SINKS):
                        allowed_contracts = _allowed_contracts_for_sink(target)
                        for a in args:
                            if _expr_is_tainted(a, tainted_vars):
                                bad_vars = sorted(_expr_vars(a) & tainted_vars) or ["untrusted_expr"]
                                diags.append(
                                    CheckDiagnostic(
                                        "E005",
                                        f"Tainted data ({', '.join(bad_vars)}) flows into sensitive sink '{target}' without validate() or require_human().",
                                        line or stmt.line,
                                    )
                                )
                            else:
                                used_contract = _expr_contract(a, validated_contracts)
                                if used_contract and allowed_contracts and used_contract not in allowed_contracts:
                                    diags.append(
                                        CheckDiagnostic(
                                            "E007",
                                            f"Validator contract '{used_contract}' is incompatible with sink '{target}' (allowed: {sorted(allowed_contracts)}).",
                                            line or stmt.line,
                                        )
                                    )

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
                        elif not args or args[0].get("type") != "str":
                            diags.append(
                                CheckDiagnostic(
                                    "E003",
                                    f"Non-literal scope argument for '{target}' cannot be statically verified (pass a literal string path/scope).",
                                    line or stmt.line,
                                )
                            )
                        else:
                            arg_val = str(args[0]["value"])
                            if not any(scope_allows(scope, arg_val) for scope in declared_caps[target]):
                                diags.append(
                                    CheckDiagnostic(
                                        "E003",
                                        f"Scope violation for '{target}': '{arg_val}' (canonical: '{canonicalize_scope_arg(arg_val)}') is outside {declared_caps[target]}.",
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
