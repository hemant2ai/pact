"""Recursive-descent parser for pact."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pact.lexer import Token, tokenize


class ParseError(SyntaxError):
    pass


@dataclass
class CapDecl:
    capability: str
    scope: str
    line: int


@dataclass
class BudgetDecl:
    max_calls: int | None = None
    max_cost_usd: float | None = None
    line: int = 0


@dataclass
class Stmt:
    kind: str
    data: dict[str, Any]
    line: int


@dataclass
class FnDecl:
    name: str
    params: list[tuple[str, str]]
    return_type: str
    body: list[Stmt]
    line: int


@dataclass
class AgentDecl:
    name: str
    caps: list[CapDecl] = field(default_factory=list)
    budget: BudgetDecl | None = None
    functions: list[FnDecl] = field(default_factory=list)
    line: int = 0


class Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Token:
        return self.tokens[self.pos]

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, kind: str) -> Token:
        tok = self.peek()
        if tok.kind != kind:
            raise ParseError(f"Expected '{kind}', got '{tok.value or tok.kind}' at line {tok.line}:{tok.col}")
        return self.advance()

    def parse_program(self) -> list[AgentDecl]:
        agents: list[AgentDecl] = []
        seen_agents: set[str] = set()
        while self.peek().kind != "EOF":
            ag = self.parse_agent()
            if ag.name in seen_agents:
                raise ParseError(f"Duplicate agent declaration '{ag.name}' at line {ag.line}")
            seen_agents.add(ag.name)
            agents.append(ag)
        return agents

    def parse_agent(self) -> AgentDecl:
        tok = self.expect("agent")
        name = self.expect("IDENT").value
        self.expect("{")
        ag = AgentDecl(name=name, line=tok.line)
        seen_fns: set[str] = set()
        while self.peek().kind not in ("}", "EOF"):
            k = self.peek().kind
            if k == "cap":
                ag.caps.append(self.parse_cap())
            elif k == "budget":
                if ag.budget is not None:
                    bad = self.peek()
                    raise ParseError(f"Duplicate 'budget' declaration in agent '{name}' at line {bad.line}:{bad.col}")
                ag.budget = self.parse_budget()
            elif k == "fn":
                fn = self.parse_fn()
                if fn.name in seen_fns:
                    raise ParseError(f"Duplicate function '{fn.name}' in agent '{name}' at line {fn.line}")
                seen_fns.add(fn.name)
                ag.functions.append(fn)
            else:
                bad = self.peek()
                raise ParseError(f"Unexpected '{bad.value}' in agent body at line {bad.line}:{bad.col}")
        self.expect("}")
        return ag

    def parse_dotted_ident(self) -> str:
        parts = [self.expect("IDENT").value]
        while self.peek().kind == ".":
            self.advance()
            parts.append(self.expect("IDENT").value)
        return ".".join(parts)

    def parse_cap(self) -> CapDecl:
        tok = self.expect("cap")
        cap_name = self.parse_dotted_ident()
        self.expect("(")
        scope = self.expect("STRING").value
        self.expect(")")
        return CapDecl(capability=cap_name, scope=scope, line=tok.line)

    def parse_budget(self) -> BudgetDecl:
        tok = self.expect("budget")
        b = BudgetDecl(line=tok.line)
        while True:
            field_name = self.expect("IDENT").value
            self.expect("<=")
            raw_num = self.expect("NUMBER").value
            if field_name == "calls":
                if "." in raw_num or int(raw_num) <= 0:
                    raise ParseError(f"Budget 'calls' must be a positive integer, got '{raw_num}' at line {tok.line}")
                b.max_calls = int(raw_num)
            elif field_name == "cost_usd":
                val = float(raw_num)
                if val < 0:
                    raise ParseError(f"Budget 'cost_usd' must be non-negative at line {tok.line}")
                b.max_cost_usd = val
            else:
                raise ParseError(f"Unknown budget field '{field_name}' at line {tok.line}")
            if self.peek().kind == ",":
                self.advance()
                continue
            break
        return b

    def parse_fn(self) -> FnDecl:
        tok = self.expect("fn")
        name = self.expect("IDENT").value
        self.expect("(")
        params: list[tuple[str, str]] = []
        while self.peek().kind != ")":
            pname = self.expect("IDENT").value
            self.expect(":")
            ptype = self.expect("IDENT").value
            params.append((pname, ptype))
            if self.peek().kind == ",":
                self.advance()
        self.expect(")")
        ret = "Void"
        if self.peek().kind == "->":
            self.advance()
            ret = self.expect("IDENT").value
        self.expect("{")
        body: list[Stmt] = []
        while self.peek().kind not in ("}", "EOF"):
            body.append(self.parse_stmt())
        self.expect("}")
        return FnDecl(name=name, params=params, return_type=ret, body=body, line=tok.line)

    def parse_expr(self) -> dict[str, Any]:
        tok = self.peek()
        if tok.kind == "STRING":
            self.advance()
            return {"type": "str", "value": tok.value}
        if tok.kind == "NUMBER":
            self.advance()
            v = float(tok.value) if "." in tok.value else int(tok.value)
            return {"type": "num", "value": v}
        if tok.kind in ("true", "false"):
            self.advance()
            return {"type": "bool", "value": tok.kind == "true"}
        if tok.kind == "IDENT":
            name = self.parse_dotted_ident()
            if self.peek().kind == "(":
                self.advance()
                args: list[dict[str, Any]] = []
                while self.peek().kind != ")":
                    args.append(self.parse_expr())
                    if self.peek().kind == ",":
                        self.advance()
                self.expect(")")
                return {"type": "call", "target": name, "args": args, "line": tok.line}
            return {"type": "var", "name": name}
        raise ParseError(f"Unexpected expression token '{tok.value}' at line {tok.line}:{tok.col}")

    def parse_cond(self) -> dict[str, Any]:
        left = self.parse_expr()
        op_tok = self.advance()
        if op_tok.kind not in (">", "<", ">=", "<=", "==", "!="):
            raise ParseError(
                f"Invalid comparison operator '{op_tok.value}' in condition at line {op_tok.line}:{op_tok.col}"
            )
        right = self.parse_expr()
        return {"left": left, "op": op_tok.kind, "right": right}

    def parse_block(self) -> list[Stmt]:
        self.expect("{")
        body: list[Stmt] = []
        while self.peek().kind not in ("}", "EOF"):
            body.append(self.parse_stmt())
        self.expect("}")
        return body

    def parse_stmt(self) -> Stmt:
        tok = self.peek()
        if tok.kind == "let":
            self.advance()
            var_name = self.expect("IDENT").value
            self.expect("=")
            expr = self.parse_expr()
            return Stmt("let", {"name": var_name, "expr": expr}, tok.line)
        if tok.kind == "if":
            self.advance()
            cond = self.parse_cond()
            then_body = self.parse_block()
            else_body: list[Stmt] = []
            if self.peek().kind == "else":
                self.advance()
                else_body = self.parse_block()
            return Stmt("if", {"cond": cond, "then": then_body, "else": else_body}, tok.line)
        if tok.kind == "repeat":
            self.advance()
            count_tok = self.expect("NUMBER")
            if "." in count_tok.value or int(count_tok.value) <= 0:
                raise ParseError(f"repeat count must be a positive integer, got '{count_tok.value}' at line {tok.line}")
            count = int(count_tok.value)
            body = self.parse_block()
            return Stmt("repeat", {"count": count, "body": body}, tok.line)
        if tok.kind == "require_human":
            self.advance()
            self.expect("(")
            msg = self.expect("STRING").value
            self.expect(")")
            cond = None
            if self.peek().kind == "when":
                self.advance()
                cond = self.parse_cond()
            return Stmt("require_human", {"message": msg, "cond": cond}, tok.line)
        if tok.kind == "emit":
            self.advance()
            event = self.expect("IDENT").value
            self.expect("(")
            args = []
            while self.peek().kind != ")":
                args.append(self.parse_expr())
                if self.peek().kind == ",":
                    self.advance()
            self.expect(")")
            return Stmt("emit", {"event": event, "args": args}, tok.line)
        if tok.kind == "spawn":
            self.advance()
            target_agent = self.expect("IDENT").value
            self.expect("(")
            args = []
            while self.peek().kind != ")":
                args.append(self.parse_expr())
                if self.peek().kind == ",":
                    self.advance()
            self.expect(")")
            return Stmt("spawn", {"agent": target_agent, "args": args}, tok.line)
        if tok.kind == "return":
            self.advance()
            expr = self.parse_expr()
            return Stmt("return", {"expr": expr}, tok.line)
        expr = self.parse_expr()
        return Stmt("expr", {"expr": expr}, tok.line)


def parse(source: str) -> list[AgentDecl]:
    return Parser(tokenize(source)).parse_program()
