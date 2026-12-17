"""Deterministic simulator and sandboxed fs.read runtime for verified pact programs."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any

from pact.checker import ESTIMATED_COST_MICRO_USD, verify_agents
from pact.parser import AgentDecl, parse
from pact.sandbox_worker import run_isolated_tool, stripped_env

_IDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class PactCompileError(RuntimeError):
    def __init__(self, diagnostics: list[Any]) -> None:
        self.diagnostics = diagnostics
        msg = "\n".join(f"[{d.code}] line {d.line}: {d.message}" for d in diagnostics)
        super().__init__(msg)


def _tool_cost_micro(target: str) -> int:
    for prefix, cost in ESTIMATED_COST_MICRO_USD.items():
        if target.startswith(prefix):
            return cost
    raise RuntimeError(f"Unknown tool cost category for '{target}' (fail-closed)")


def _sign_approval_token(claims: dict[str, Any], secret: bytes) -> str:
    body = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return f"{body.hex()}.{sig}"


def _verify_approval_token(token: str, secret: bytes) -> dict[str, Any]:
    if "." not in token:
        raise RuntimeError("Malformed approval token")
    body_hex, sig = token.split(".", 1)
    body = bytes.fromhex(body_hex)
    expected_sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise RuntimeError("Invalid approval token signature")
    return json.loads(body.decode("utf-8"))


def _approval_claims_match(
    claims: dict[str, Any],
    *,
    run_id: str,
    source_hash: str,
    agent: str,
    op_digest: str,
    consumed_nonces: set[str],
) -> bool:
    nonce = str(claims.get("nonce", ""))
    if not nonce or nonce in consumed_nonces:
        return False
    if claims.get("run_id") != run_id or claims.get("source_hash") != source_hash:
        return False
    if claims.get("agent") != agent or claims.get("op_digest") != op_digest:
        return False
    if time.time() > float(claims.get("expires_at", 0)):
        raise RuntimeError("Approval token expired")
    return True


def _tool_cost(target: str) -> float:
    return _tool_cost_micro(target) / 1_000_000


def _validate_contract(val: Any, contract: str) -> Any:
    if contract == "identifier":
        s = str(val)
        if not _IDENT_RE.match(s):
            raise RuntimeError(f"Validation failed for contract 'identifier': {s!r}")
        return s
    if contract == "int":
        if isinstance(val, bool):
            raise RuntimeError("Validation failed for contract 'int': boolean not allowed")
        try:
            return int(val)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Validation failed for contract 'int': {val!r}") from exc
    if contract == "amount":
        if isinstance(val, bool):
            raise RuntimeError("Validation failed for contract 'amount': boolean not allowed")
        try:
            num = float(val)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Validation failed for contract 'amount': {val!r}") from exc
        if not math.isfinite(num) or num <= 0:
            raise RuntimeError(f"Validation failed for contract 'amount': must be finite > 0, got {val!r}")
        return num
    if contract == "json":
        if isinstance(val, (dict, list)):
            return val
        try:
            return json.loads(str(val))
        except Exception as exc:
            raise RuntimeError(f"Validation failed for contract 'json': {val!r}") from exc
    if contract == "url":
        s = str(val)
        if not s.startswith("https://") or any(ch.isspace() for ch in s):
            raise RuntimeError(f"Validation failed for contract 'url': {s!r}")
        return s
    raise RuntimeError(f"Unknown validator contract '{contract}'")


def _eval_expr(
    expr: dict[str, Any],
    env: dict[str, Any],
    trace: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
    allow_real_shell: bool = False,
    model_adapter: Any = None,
    isolated: bool = False,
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
        args = [
            _eval_expr(a, env, trace, budget_state, sandbox_root, allow_real_shell, model_adapter, isolated)
            for a in expr["args"]
        ]
        if target == "validate":
            val = args[0] if args else ""
            contract = str(args[1]) if len(args) > 1 else ""
            validated = _validate_contract(val, contract)
            trace.append({"op": "validate", "contract": contract, "ok": True})
            return validated

        if budget_state["max_calls"] is not None:
            budget_state["calls"] += 1
            if budget_state["calls"] > budget_state["max_calls"]:
                raise RuntimeError(f"Shared call budget exceeded: {budget_state['calls']} > {budget_state['max_calls']}")

        cost_micro = _tool_cost_micro(target)
        cost = cost_micro / 1_000_000
        if budget_state["max_cost_micro_usd"] is not None:
            budget_state["cost_micro_usd"] += cost_micro
            budget_state["cost_usd"] = budget_state["cost_micro_usd"] / 1_000_000
            if budget_state["cost_micro_usd"] > budget_state["max_cost_micro_usd"]:
                raise RuntimeError(
                    f"Shared cost_usd budget exceeded: {budget_state['cost_usd']} > {budget_state['max_cost_usd']}"
                )
        else:
            budget_state["cost_micro_usd"] += cost_micro
            budget_state["cost_usd"] = budget_state["cost_micro_usd"] / 1_000_000

        if target == "fs.read" and sandbox_root is not None and args:
            if isolated:
                res = run_isolated_tool("fs.read", [str(args[0])], sandbox_root=sandbox_root)
                content = str(res.get("output", ""))
                mode_name = "isolated_sandbox_fs_read"
            else:
                rel = str(args[0]).lstrip("/")
                resolved = (sandbox_root / rel).resolve()
                root_resolved = sandbox_root.resolve()
                if not resolved.is_relative_to(root_resolved):
                    raise RuntimeError(f"Sandbox escape blocked: {resolved}")
                if not resolved.exists():
                    content = ""
                else:
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(resolved, flags)
                    with os.fdopen(fd, "r", encoding="utf-8") as fh:
                        content = fh.read()
                mode_name = "sandbox"
            trace.append({"op": "call", "target": target, "args": args, "cost_usd": cost, "mode": mode_name})
            return content

        if target == "shell.exec" and allow_real_shell and args:
            cmd = [str(a) for a in args]
            if isolated:
                res = run_isolated_tool("shell.exec", cmd, sandbox_root=sandbox_root)
                trace.append(
                    {
                        "op": "call",
                        "target": target,
                        "args": args,
                        "cost_usd": cost,
                        "mode": "isolated_sandbox_shell",
                        "returncode": res.get("returncode", 0),
                    }
                )
                return str(res.get("output", ""))
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
                env=stripped_env(),
                cwd=str(sandbox_root) if sandbox_root else None,
            )
            trace.append(
                {
                    "op": "call",
                    "target": target,
                    "args": args,
                    "cost_usd": cost,
                    "mode": "sandbox_shell",
                    "returncode": proc.returncode,
                }
            )
            if proc.returncode != 0:
                raise RuntimeError(f"shell.exec failed ({proc.returncode}): {proc.stderr.strip()}")
            return proc.stdout.strip()

        if target.startswith("model.") and model_adapter is not None:
            prompt = str(args[0]) if args else ""
            ctx = args[1] if len(args) > 1 else None
            out = model_adapter.reason(prompt, ctx)
            trace.append({"op": "call", "target": target, "args": args, "cost_usd": cost, "mode": "model_adapter"})
            return out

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


def _collect_cond_context(
    cond: dict[str, Any] | None,
    env: dict[str, Any],
    trace: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
) -> dict[str, Any]:
    if not cond:
        return {}
    ctx: dict[str, Any] = {}
    for side in ("left", "right"):
        expr = cond[side]
        if expr.get("type") == "var":
            ctx[expr["name"]] = _eval_expr(expr, env, trace, budget_state, sandbox_root)
    return ctx


def _preview_expr(expr: dict[str, Any], env: dict[str, Any]) -> Any:
    t = expr.get("type")
    if t in ("str", "num", "bool"):
        return expr["value"]
    if t == "var":
        parts = expr["name"].split(".")
        cur: Any = env.get(parts[0])
        for p in parts[1:]:
            cur = cur.get(p) if isinstance(cur, dict) else getattr(cur, p, None)
        return cur
    if t == "call":
        return {"call": expr["target"], "args": [_preview_expr(a, env) for a in expr.get("args", [])]}
    return None


def _preview_next_operation(stmt: Any, env: dict[str, Any]) -> dict[str, Any] | None:
    if stmt is None:
        return None
    if stmt.kind in ("let", "return", "expr"):
        expr = stmt.data.get("expr", {})
        if expr.get("type") == "call":
            return {
                "stmt": stmt.kind,
                "target": expr["target"],
                "args": [_preview_expr(a, env) for a in expr.get("args", [])],
            }
        return {"stmt": stmt.kind, "expr": _preview_expr(expr, env)}
    if stmt.kind == "spawn":
        return {
            "stmt": "spawn",
            "agent": stmt.data["agent"],
            "args": [_preview_expr(a, env) for a in stmt.data.get("args", [])],
        }
    return {"stmt": stmt.kind}


def _exec_block(
    stmts: list[Any],
    ag: AgentDecl,
    by_name: dict[str, AgentDecl],
    env: dict[str, Any],
    inputs: dict[str, Any],
    approval_state: dict[str, Any],
    trace: list[dict[str, Any]],
    events: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
    allow_real_shell: bool,
    model_adapter: Any = None,
    start_idx: int = 0,
    isolated: bool = False,
) -> dict[str, Any]:
    return_val: Any = None
    for idx in range(start_idx, len(stmts)):
        stmt = stmts[idx]
        if stmt.kind == "let":
            env[stmt.data["name"]] = _eval_expr(
                stmt.data["expr"], env, trace, budget_state, sandbox_root, allow_real_shell, model_adapter, isolated
            )
        elif stmt.kind == "if":
            branch = stmt.data["then"] if _eval_cond(stmt.data["cond"], env, trace, budget_state, sandbox_root) else stmt.data["else"]
            sub = _exec_block(
                branch, ag, by_name, env, inputs, approval_state, trace, events, budget_state, sandbox_root, allow_real_shell, model_adapter, 0, isolated
            )
            if sub["status"] == "AWAITING_HUMAN" or sub.get("returned"):
                return sub
        elif stmt.kind == "repeat":
            for _ in range(int(stmt.data["count"])):
                sub = _exec_block(
                    stmt.data["body"], ag, by_name, env, inputs, approval_state, trace, events, budget_state, sandbox_root, allow_real_shell, model_adapter, 0, isolated
                )
                if sub["status"] == "AWAITING_HUMAN" or sub.get("returned"):
                    return sub
        elif stmt.kind == "require_human":
            if _eval_cond(stmt.data["cond"], env, trace, budget_state, sandbox_root):
                ctx = _collect_cond_context(stmt.data["cond"], env, trace, budget_state, sandbox_root)
                next_stmt = stmts[idx + 1] if idx + 1 < len(stmts) else None
                operation = _preview_next_operation(next_stmt, env)
                payload = {
                    "agent": ag.name,
                    "message": stmt.data["message"],
                    "context": ctx,
                    "operation": operation,
                }
                approval_id = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:12]

                op_digest = hashlib.sha256(
                    json.dumps({"context": ctx, "operation": operation}, sort_keys=True).encode("utf-8")
                ).hexdigest()[:16]
                nonce = secrets.token_hex(6)
                expires_at = int(time.time()) + approval_state["ttl_seconds"]

                approved = False
                for tok in list(approval_state["approved_tokens"]):
                    claims = _verify_approval_token(tok, approval_state["secret"])
                    if _approval_claims_match(
                        claims,
                        run_id=approval_state["run_id"],
                        source_hash=approval_state["source_hash"],
                        agent=ag.name,
                        op_digest=op_digest,
                        consumed_nonces=approval_state["consumed_nonces"],
                    ):
                        approval_state["consumed_nonces"].add(str(claims["nonce"]))
                        approval_state["approved_tokens"].remove(tok)
                        approved = True
                        break
                if not approved and approval_id in approval_state["approved_ids"]:
                    approval_state["approved_ids"].discard(approval_id)
                    approved = True
                elif not approved and approval_state["single_approve_remaining"] > 0:
                    approval_state["single_approve_remaining"] -= 1
                    approved = True

                if not approved:
                    token_claims = {
                        "approval_id": approval_id,
                        "run_id": approval_state["run_id"],
                        "source_hash": approval_state["source_hash"],
                        "nonce": nonce,
                        "expires_at": expires_at,
                        "agent": ag.name,
                        "op_digest": op_digest,
                    }
                    req = {
                        "approval_id": approval_id,
                        "approval_token": _sign_approval_token(token_claims, approval_state["secret"]),
                        "run_id": approval_state["run_id"],
                        "nonce": nonce,
                        "expires_at": expires_at,
                        "agent": ag.name,
                        "prompt": stmt.data["message"],
                        "context": ctx,
                        "operation": operation,
                    }
                    trace.append({"op": "require_human", "status": "PAUSED", **req})
                    return {
                        "status": "AWAITING_HUMAN",
                        "agent": ag.name,
                        "prompt": stmt.data["message"],
                        "approval_request": req,
                        "resume_idx": idx,
                        "env": env,
                        "trace": trace,
                        "events": events,
                    }
                trace.append(
                    {
                        "op": "require_human",
                        "status": "APPROVED",
                        "approval_id": approval_id,
                        "agent": ag.name,
                        "context": ctx,
                        "operation": operation,
                    }
                )
            else:
                trace.append({"op": "require_human", "agent": ag.name, "message": stmt.data["message"], "status": "SKIPPED_CONDITION_FALSE"})
        elif stmt.kind == "spawn":
            child_name = stmt.data["agent"]
            child = by_name[child_name]
            child_args = [
                _eval_expr(a, env, trace, budget_state, sandbox_root, allow_real_shell, model_adapter, isolated) for a in stmt.data.get("args", [])
            ]
            trace.append({"op": "spawn", "parent": ag.name, "child": child_name, "args": child_args})
            child_inputs = dict(inputs)
            if child.functions and child.functions[0].params and child_args:
                child_inputs[child.functions[0].params[0][0]] = child_args[0]
            # Child agents never inherit the parent's --approve flag; they require their own explicit approval_id.
            child_approval_state = {
                "approved_ids": approval_state["approved_ids"],
                "approved_tokens": approval_state["approved_tokens"],
                "consumed_nonces": approval_state["consumed_nonces"],
                "secret": approval_state["secret"],
                "source_hash": approval_state["source_hash"],
                "single_approve_remaining": 0,
                "run_id": approval_state["run_id"],
                "ttl_seconds": approval_state["ttl_seconds"],
            }
            sub_res = _exec_agent(
                child, by_name, "process", child_inputs, child_approval_state, trace, events, budget_state, sandbox_root, allow_real_shell, model_adapter, 0, isolated
            )
            if sub_res["status"] == "AWAITING_HUMAN":
                return sub_res
        elif stmt.kind == "emit":
            vals = [
                _eval_expr(a, env, trace, budget_state, sandbox_root, allow_real_shell, model_adapter, isolated) for a in stmt.data["args"]
            ]
            ev = {"event": stmt.data["event"], "args": vals}
            events.append(ev)
            trace.append({"op": "emit", **ev})
        elif stmt.kind == "return":
            return_val = _eval_expr(stmt.data["expr"], env, trace, budget_state, sandbox_root, allow_real_shell, model_adapter, isolated)
            return {"status": "COMPLETED", "result": return_val, "returned": True}
        elif stmt.kind == "expr":
            _eval_expr(stmt.data["expr"], env, trace, budget_state, sandbox_root, allow_real_shell, model_adapter, isolated)

    return {"status": "COMPLETED", "result": return_val, "returned": False}


def _exec_agent(
    ag: AgentDecl,
    by_name: dict[str, AgentDecl],
    fn_name: str,
    inputs: dict[str, Any],
    approval_state: dict[str, Any],
    trace: list[dict[str, Any]],
    events: list[dict[str, Any]],
    budget_state: dict[str, Any],
    sandbox_root: Path | None,
    allow_real_shell: bool = False,
    model_adapter: Any = None,
    start_idx: int = 0,
    isolated: bool = False,
) -> dict[str, Any]:
    fn = next((f for f in ag.functions if f.name == fn_name), None)
    if not fn:
        raise RuntimeError(f"Function '{fn_name}' not found in agent '{ag.name}'")

    env: dict[str, Any] = dict(inputs)
    return _exec_block(
        fn.body, ag, by_name, env, inputs, approval_state, trace, events, budget_state, sandbox_root, allow_real_shell, model_adapter, start_idx, isolated
    )


def run_source(
    source: str,
    *,
    fn_name: str = "process",
    inputs: dict[str, Any] | None = None,
    human_approved: bool = False,
    approved_ids: set[str] | list[str] | None = None,
    approved_tokens: list[str] | None = None,
    approval_secret: bytes | None = None,
    sandbox_root: Path | None = None,
    allow_real_shell: bool = False,
    model_adapter: Any = None,
    checkpoint_path: Path | None = None,
    isolated: bool = False,
    approval_ttl_seconds: int = 300,
) -> dict[str, Any]:
    agents: list[AgentDecl] = parse(source)
    diags = verify_agents(agents)
    if diags:
        raise PactCompileError(diags)

    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    by_name = {ag.name: ag for ag in agents}
    ag = agents[0]
    start_idx = 0
    env_inputs: dict[str, Any] = dict(inputs or {})
    trace: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    max_cost_usd = ag.budget.max_cost_usd if ag.budget else None
    budget_state: dict[str, Any] = {
        "calls": 0,
        "max_calls": ag.budget.max_calls if ag.budget else None,
        "cost_usd": 0.0,
        "cost_micro_usd": 0,
        "max_cost_usd": max_cost_usd,
        "max_cost_micro_usd": round(max_cost_usd * 1_000_000) if max_cost_usd is not None else None,
    }
    run_id = secrets.token_hex(6)
    consumed_nonces: set[str] = set()
    secret = approval_secret or secrets.token_bytes(32)

    if checkpoint_path is not None and checkpoint_path.exists():
        ckpt = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        if ckpt.get("source_hash") != source_hash:
            raise RuntimeError("Checkpoint source_hash mismatch: program changed since checkpoint was created")
        if ckpt.get("expires_at") is not None and time.time() > float(ckpt["expires_at"]):
            raise RuntimeError("Checkpoint approval expired")
        run_id = str(ckpt.get("run_id", run_id))
        consumed_nonces = set(ckpt.get("consumed_nonces", []))
        start_idx = int(ckpt.get("resume_idx", 0))
        env_inputs = dict(ckpt.get("env", env_inputs))
        budget_state = dict(ckpt.get("budget_state", budget_state))
        trace = list(ckpt.get("trace", []))
        events = list(ckpt.get("events", []))

    approval_state: dict[str, Any] = {
        "approved_ids": set(approved_ids or ()),
        "approved_tokens": list(approved_tokens or ()),
        "consumed_nonces": consumed_nonces,
        "secret": secret,
        "source_hash": source_hash,
        "single_approve_remaining": 1 if (human_approved and not approved_ids and not approved_tokens) else 0,
        "run_id": run_id,
        "ttl_seconds": approval_ttl_seconds,
    }

    res = _exec_agent(
        ag, by_name, fn_name, env_inputs, approval_state, trace, events, budget_state, sandbox_root, allow_real_shell, model_adapter, start_idx, isolated
    )
    if res["status"] == "AWAITING_HUMAN":
        if checkpoint_path is not None and "resume_idx" in res:
            ckpt_data = {
                "source_hash": source_hash,
                "run_id": run_id,
                "consumed_nonces": sorted(consumed_nonces),
                "expires_at": res["approval_request"]["expires_at"],
                "agent": ag.name,
                "resume_idx": res["resume_idx"],
                "env": res.get("env", env_inputs),
                "budget_state": budget_state,
                "trace": trace,
                "events": events,
            }
            checkpoint_path.write_text(json.dumps(ckpt_data, indent=2), encoding="utf-8")
        return {k: v for k, v in res.items() if k not in ("resume_idx", "env")}

    if checkpoint_path is not None and checkpoint_path.exists():
        checkpoint_path.unlink()

    trace_hash = hashlib.sha256(json.dumps(trace, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    modes = []
    if sandbox_root:
        modes.append("sandbox_fs_read")
    if allow_real_shell:
        modes.append("sandbox_shell")
    if model_adapter is not None:
        modes.append("model_adapter")
    mode_label = "+".join(modes) + "+simulator" if modes else "simulator"
    return {
        "status": "COMPLETED",
        "mode": mode_label,
        "agent": ag.name,
        "result": res["result"],
        "shared_calls_used": budget_state["calls"],
        "estimated_cost_usd": budget_state["cost_usd"],
        "events": events,
        "trace": trace,
        "trace_hash": trace_hash,
    }
