// 1:1 JavaScript port of pact/lexer.py, pact/parser.py, pact/checker.py, and pact/runtime.py
// Tested against tests/shared_fixtures.json for exact parity with the Python implementation.

const KEYWORDS = new Set([
  "agent", "cap", "budget", "fn", "let", "if", "else", "repeat", "require_human",
  "emit", "when", "return", "spawn", "true", "false"
]);

const SIDE_EFFECT_PREFIXES = ["fs.", "net.", "shell.", "pay.", "db.", "model.", "memory."];
const UNTRUSTED_SOURCES = ["fs.read", "net.get", "net.fetch", "web.fetch", "mail.read", "model.reason", "model.plan", "memory.read"];
const SENSITIVE_SINKS = ["shell.", "pay.", "db.write", "db.delete", "net.post", "memory.write"];
export const VALIDATOR_CONTRACTS = new Set(["identifier", "int", "amount", "json", "url"]);
const SINK_ALLOWED_CONTRACTS = {
  "shell.": new Set(["identifier", "int"]),
  "pay.": new Set(["amount", "int", "identifier"]),
  "db.write": new Set(["identifier", "int", "json"]),
  "db.delete": new Set(["identifier", "int"]),
  "net.post": new Set(["json", "identifier", "url"]),
  "memory.write": new Set(["identifier", "int", "json"]),
};

export const ESTIMATED_COST_MICRO_USD = {
  "fs.": 10000,
  "db.": 20000,
  "memory.": 10000,
  "model.": 30000,
  "net.": 50000,
  "pay.": 100000,
  "shell.": 100000,
};

export class LexError extends SyntaxError {}
export class ParseError extends SyntaxError {}
export class PactCompileError extends Error {
  constructor(diagnostics) {
    super(diagnostics.map((d) => `[${d.code}] line ${d.line}: ${d.message}`).join("\n"));
    this.diagnostics = diagnostics;
  }
}

export function tokenize(source) {
  const tokens = [];
  let i = 0;
  let line = 1;
  let col = 1;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    if (ch === " " || ch === "\t" || ch === "\r") {
      i += 1;
      col += 1;
      continue;
    }
    if (ch === "\n") {
      i += 1;
      line += 1;
      col = 1;
      continue;
    }
    if (source.slice(i, i + 2) === "//") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if ("{}()[],:;".includes(ch)) {
      tokens.push({ kind: ch, value: ch, line, col });
      i += 1;
      col += 1;
      continue;
    }
    const two = source.slice(i, i + 2);
    if (two === "<=" || two === ">=" || two === "==" || two === "!=" || two === "->") {
      tokens.push({ kind: two, value: two, line, col });
      i += 2;
      col += 2;
      continue;
    }
    if ("<>=.+-*/".includes(ch)) {
      tokens.push({ kind: ch, value: ch, line, col });
      i += 1;
      col += 1;
      continue;
    }
    if (ch === '"') {
      const startCol = col;
      i += 1;
      col += 1;
      const buf = [];
      while (i < n && source[i] !== '"') {
        if (source[i] === "\\" && i + 1 < n) {
          buf.push(source[i + 1]);
          i += 2;
          col += 2;
          continue;
        }
        if (source[i] === "\n") {
          throw new LexError(`Unterminated string at line ${line}:${startCol}`);
        }
        buf.push(source[i]);
        i += 1;
        col += 1;
      }
      if (i >= n) {
        throw new LexError(`Unterminated string at line ${line}:${startCol}`);
      }
      i += 1;
      col += 1;
      tokens.push({ kind: "STRING", value: buf.join(""), line, col: startCol });
      continue;
    }
    if (ch >= "0" && ch <= "9") {
      const startCol = col;
      let j = i;
      let dots = 0;
      while (j < n && ((source[j] >= "0" && source[j] <= "9") || source[j] === ".")) {
        if (source[j] === ".") {
          dots += 1;
          if (dots > 1) throw new LexError(`Malformed number literal at line ${line}:${startCol}`);
        }
        j += 1;
      }
      tokens.push({ kind: "NUMBER", value: source.slice(i, j), line, col: startCol });
      col += j - i;
      i = j;
      continue;
    }
    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_") {
      const startCol = col;
      let j = i;
      while (
        j < n &&
        ((source[j] >= "a" && source[j] <= "z") ||
          (source[j] >= "A" && source[j] <= "Z") ||
          (source[j] >= "0" && source[j] <= "9") ||
          source[j] === "_")
      ) {
        j += 1;
      }
      const word = source.slice(i, j);
      const kind = KEYWORDS.has(word) ? word : "IDENT";
      tokens.push({ kind, value: word, line, col: startCol });
      col += j - i;
      i = j;
      continue;
    }
    throw new LexError(`Unexpected character '${ch}' at line ${line}:${col}`);
  }
  tokens.push({ kind: "EOF", value: "", line, col });
  return tokens;
}

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }
  peek() {
    return this.tokens[this.pos];
  }
  advance() {
    const tok = this.tokens[this.pos];
    this.pos += 1;
    return tok;
  }
  expect(kind) {
    const tok = this.peek();
    if (tok.kind !== kind) {
      throw new ParseError(`Expected '${kind}', got '${tok.value || tok.kind}' at line ${tok.line}:${tok.col}`);
    }
    return this.advance();
  }
  parseProgram() {
    const agents = [];
    const seenAgents = new Set();
    while (this.peek().kind !== "EOF") {
      const ag = this.parseAgent();
      if (seenAgents.has(ag.name)) {
        throw new ParseError(`Duplicate agent declaration '${ag.name}' at line ${ag.line}`);
      }
      seenAgents.add(ag.name);
      agents.push(ag);
    }
    return agents;
  }
  parseAgent() {
    const tok = this.expect("agent");
    const name = this.expect("IDENT").value;
    this.expect("{");
    const ag = { name, caps: [], budget: null, functions: [], line: tok.line };
    const seenFns = new Set();
    while (this.peek().kind !== "}" && this.peek().kind !== "EOF") {
      const k = this.peek().kind;
      if (k === "cap") {
        ag.caps.push(this.parseCap());
      } else if (k === "budget") {
        if (ag.budget !== null) {
          const bad = this.peek();
          throw new ParseError(`Duplicate 'budget' declaration in agent '${name}' at line ${bad.line}:${bad.col}`);
        }
        ag.budget = this.parseBudget();
      } else if (k === "fn") {
        const fn = this.parseFn();
        if (seenFns.has(fn.name)) {
          throw new ParseError(`Duplicate function '${fn.name}' in agent '${name}' at line ${fn.line}`);
        }
        seenFns.add(fn.name);
        ag.functions.push(fn);
      } else {
        const bad = this.peek();
        throw new ParseError(`Unexpected '${bad.value}' in agent body at line ${bad.line}:${bad.col}`);
      }
    }
    this.expect("}");
    return ag;
  }
  parseDottedIdent() {
    const parts = [this.expect("IDENT").value];
    while (this.peek().kind === ".") {
      this.advance();
      parts.push(this.expect("IDENT").value);
    }
    return parts.join(".");
  }
  parseCap() {
    const tok = this.expect("cap");
    const capability = this.parseDottedIdent();
    this.expect("(");
    const scope = this.expect("STRING").value;
    this.expect(")");
    return { capability, scope, line: tok.line };
  }
  parseBudget() {
    const tok = this.expect("budget");
    const b = { max_calls: null, max_cost_usd: null, line: tok.line };
    while (true) {
      const fieldName = this.expect("IDENT").value;
      this.expect("<=");
      const rawNum = this.expect("NUMBER").value;
      if (fieldName === "calls") {
        const parsed = Number(rawNum);
        if (rawNum.includes(".") || !Number.isInteger(parsed) || parsed <= 0) {
          throw new ParseError(`Budget 'calls' must be a positive integer, got '${rawNum}' at line ${tok.line}`);
        }
        b.max_calls = parsed;
      } else if (fieldName === "cost_usd") {
        const val = Number(rawNum);
        if (val < 0) {
          throw new ParseError(`Budget 'cost_usd' must be non-negative at line ${tok.line}`);
        }
        b.max_cost_usd = val;
      } else {
        throw new ParseError(`Unknown budget field '${fieldName}' at line ${tok.line}`);
      }
      if (this.peek().kind === ",") {
        this.advance();
        continue;
      }
      break;
    }
    return b;
  }
  parseFn() {
    const tok = this.expect("fn");
    const name = this.expect("IDENT").value;
    this.expect("(");
    const params = [];
    while (this.peek().kind !== ")") {
      const pname = this.expect("IDENT").value;
      this.expect(":");
      const ptype = this.expect("IDENT").value;
      params.push([pname, ptype]);
      if (this.peek().kind === ",") this.advance();
    }
    this.expect(")");
    let return_type = "Void";
    if (this.peek().kind === "->") {
      this.advance();
      return_type = this.expect("IDENT").value;
    }
    this.expect("{");
    const body = [];
    while (this.peek().kind !== "}" && this.peek().kind !== "EOF") {
      body.push(this.parseStmt());
    }
    this.expect("}");
    return { name, params, return_type, body, line: tok.line };
  }
  parseExpr() {
    const tok = this.peek();
    if (tok.kind === "STRING") {
      this.advance();
      return { type: "str", value: tok.value };
    }
    if (tok.kind === "NUMBER") {
      this.advance();
      const v = tok.value.includes(".") ? parseFloat(tok.value) : parseInt(tok.value, 10);
      return { type: "num", value: v };
    }
    if (tok.kind === "true" || tok.kind === "false") {
      this.advance();
      return { type: "bool", value: tok.kind === "true" };
    }
    if (tok.kind === "IDENT") {
      const name = this.parseDottedIdent();
      if (this.peek().kind === "(") {
        this.advance();
        const args = [];
        while (this.peek().kind !== ")") {
          args.push(this.parseExpr());
          if (this.peek().kind === ",") this.advance();
        }
        this.expect(")");
        return { type: "call", target: name, args, line: tok.line };
      }
      return { type: "var", name };
    }
    throw new ParseError(`Unexpected expression token '${tok.value}' at line ${tok.line}:${tok.col}`);
  }
  parseCond() {
    const left = this.parseExpr();
    const opTok = this.advance();
    if (![">", "<", ">=", "<=", "==", "!="].includes(opTok.kind)) {
      throw new ParseError(`Invalid comparison operator '${opTok.value}' in condition at line ${opTok.line}:${opTok.col}`);
    }
    const right = this.parseExpr();
    return { left, op: opTok.kind, right };
  }
  parseBlock() {
    this.expect("{");
    const body = [];
    while (this.peek().kind !== "}" && this.peek().kind !== "EOF") {
      body.push(this.parseStmt());
    }
    this.expect("}");
    return body;
  }
  parseStmt() {
    const tok = this.peek();
    if (tok.kind === "let") {
      this.advance();
      const name = this.expect("IDENT").value;
      this.expect("=");
      const expr = this.parseExpr();
      return { kind: "let", data: { name, expr }, line: tok.line };
    }
    if (tok.kind === "if") {
      this.advance();
      const cond = this.parseCond();
      const thenBody = this.parseBlock();
      let elseBody = [];
      if (this.peek().kind === "else") {
        this.advance();
        elseBody = this.parseBlock();
      }
      return { kind: "if", data: { cond, then: thenBody, else: elseBody }, line: tok.line };
    }
    if (tok.kind === "repeat") {
      this.advance();
      const countTok = this.expect("NUMBER");
      const count = Number(countTok.value);
      if (countTok.value.includes(".") || !Number.isInteger(count) || count <= 0) {
        throw new ParseError(`repeat count must be a positive integer, got '${countTok.value}' at line ${tok.line}`);
      }
      const body = this.parseBlock();
      return { kind: "repeat", data: { count, body }, line: tok.line };
    }
    if (tok.kind === "require_human") {
      this.advance();
      this.expect("(");
      const message = this.expect("STRING").value;
      this.expect(")");
      let cond = null;
      if (this.peek().kind === "when") {
        this.advance();
        cond = this.parseCond();
      }
      return { kind: "require_human", data: { message, cond }, line: tok.line };
    }
    if (tok.kind === "emit") {
      this.advance();
      const event = this.expect("IDENT").value;
      this.expect("(");
      const args = [];
      while (this.peek().kind !== ")") {
        args.push(this.parseExpr());
        if (this.peek().kind === ",") this.advance();
      }
      this.expect(")");
      return { kind: "emit", data: { event, args }, line: tok.line };
    }
    if (tok.kind === "spawn") {
      this.advance();
      const agent = this.expect("IDENT").value;
      this.expect("(");
      const args = [];
      while (this.peek().kind !== ")") {
        args.push(this.parseExpr());
        if (this.peek().kind === ",") this.advance();
      }
      this.expect(")");
      return { kind: "spawn", data: { agent, args }, line: tok.line };
    }
    if (tok.kind === "return") {
      this.advance();
      const expr = this.parseExpr();
      return { kind: "return", data: { expr }, line: tok.line };
    }
    const expr = this.parseExpr();
    return { kind: "expr", data: { expr }, line: tok.line };
  }
}

export function parse(source) {
  return new Parser(tokenize(source)).parseProgram();
}

function posixNormpath(p) {
  if (!p) return ".";
  const initialSlashes = p.startsWith("//") && !p.startsWith("///") ? "//" : p.startsWith("/") ? "/" : "";
  const comps = p.split("/");
  const newComps = [];
  for (const comp of comps) {
    if (comp === "" || comp === ".") continue;
    if (comp !== ".." || (!initialSlashes && newComps.length === 0) || (newComps.length > 0 && newComps[newComps.length - 1] === "..")) {
      newComps.push(comp);
    } else if (newComps.length > 0) {
      newComps.pop();
    }
  }
  const res = initialSlashes + newComps.join("/");
  return res || ".";
}

export function canonicalizeScopeArg(raw) {
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    decoded = raw;
  }
  const nfkc = decoded.normalize("NFKC").replace(/\\/g, "/");
  if (nfkc.startsWith("~")) {
    return "/__HOME_BLOCKED__/" + nfkc;
  }
  return posixNormpath(nfkc);
}

export function scopeAllows(scope, targetArg) {
  const cScope = canonicalizeScopeArg(scope);
  const cArg = canonicalizeScopeArg(targetArg);
  if (cArg === cScope) return true;
  const prefix = cScope.replace(/\/+$/, "") + "/";
  return cArg.startsWith(prefix);
}

function collectCalls(expr) {
  const calls = [];
  if (expr && expr.type === "call") {
    calls.push([expr.target, expr.args || [], Number(expr.line || 0)]);
    for (const arg of expr.args || []) {
      calls.push(...collectCalls(arg));
    }
  }
  return calls;
}

function stmtCalls(stmt) {
  const out = [];
  if (stmt.data && stmt.data.expr && typeof stmt.data.expr === "object") {
    out.push(...collectCalls(stmt.data.expr));
  }
  for (const arg of stmt.data.args || []) {
    out.push(...collectCalls(arg));
  }
  return out;
}

function exprVars(expr) {
  if (!expr) return new Set();
  if (expr.type === "var") return new Set([expr.name.split(".")[0]]);
  if (expr.type === "call") {
    const out = new Set();
    for (const a of expr.args || []) {
      for (const v of exprVars(a)) out.add(v);
    }
    return out;
  }
  return new Set();
}

function exprIsTainted(expr, taintedVars) {
  if (!expr) return false;
  if (expr.type === "var") return taintedVars.has(expr.name.split(".")[0]);
  if (expr.type === "call") {
    if (expr.target === "validate") {
      const args = expr.args || [];
      if (args.length === 2 && args[1].type === "str" && VALIDATOR_CONTRACTS.has(args[1].value)) {
        return false;
      }
      return true;
    }
    if (UNTRUSTED_SOURCES.some((p) => expr.target.startsWith(p))) return true;
    return (expr.args || []).some((a) => exprIsTainted(a, taintedVars));
  }
  return false;
}

function toolCostMicro(target) {
  for (const [prefix, cost] of Object.entries(ESTIMATED_COST_MICRO_USD)) {
    if (target.startsWith(prefix)) return cost;
  }
  throw new Error(`Unknown tool cost category for '${target}' (fail-closed)`);
}

function staticBlockCostMicro(stmts, byName, visiting) {
  let total = 0;
  for (const stmt of stmts) {
    if (stmt.kind === "if") {
      total += Math.max(
        staticBlockCostMicro(stmt.data.then, byName, visiting),
        staticBlockCostMicro(stmt.data.else, byName, visiting)
      );
      continue;
    }
    if (stmt.kind === "repeat") {
      total += Number(stmt.data.count) * staticBlockCostMicro(stmt.data.body, byName, visiting);
      continue;
    }
    for (const [target] of stmtCalls(stmt)) {
      if (SIDE_EFFECT_PREFIXES.some((p) => target.startsWith(p))) {
        total += toolCostMicro(target);
      }
    }
    if (stmt.kind === "spawn") {
      const childName = stmt.data.agent;
      if (!visiting.has(childName)) {
        const child = byName.get(childName);
        if (child) {
          const childFn = child.functions.find((f) => f.name === "process");
          if (childFn) {
            const nextVisit = new Set(visiting);
            nextVisit.add(childName);
            total += staticBlockCostMicro(childFn.body, byName, nextVisit);
          }
        }
      }
    }
  }
  return total;
}

function staticBlockCalls(stmts, byName, visiting) {
  let total = 0;
  for (const stmt of stmts) {
    if (stmt.kind === "if") {
      const [c1, cyc1] = staticBlockCalls(stmt.data.then, byName, visiting);
      const [c2, cyc2] = staticBlockCalls(stmt.data.else, byName, visiting);
      total += Math.max(c1, c2);
      if (cyc1 || cyc2) return [total, true];
      continue;
    }
    if (stmt.kind === "repeat") {
      const [bodyCalls, cyc] = staticBlockCalls(stmt.data.body, byName, visiting);
      total += Number(stmt.data.count) * bodyCalls;
      if (cyc) return [total, true];
      continue;
    }
    for (const [target] of stmtCalls(stmt)) {
      if (SIDE_EFFECT_PREFIXES.some((p) => target.startsWith(p))) total += 1;
    }
    if (stmt.kind === "spawn") {
      const childName = stmt.data.agent;
      if (visiting.has(childName)) return [total, true];
      const child = byName.get(childName);
      if (child) {
        const childFn = child.functions.find((f) => f.name === "process");
        if (childFn) {
          const nextVisit = new Set(visiting);
          nextVisit.add(childName);
          const [subCalls, cyc] = staticFnCalls(childFn, byName, nextVisit);
          total += subCalls;
          if (cyc) return [total, true];
        }
      }
    }
  }
  return [total, false];
}

function staticFnCalls(fn, byName, visiting) {
  return staticBlockCalls(fn.body, byName, visiting);
}

function allowedContractsForSink(target) {
  for (const [prefix, allowed] of Object.entries(SINK_ALLOWED_CONTRACTS)) {
    if (target.startsWith(prefix)) return allowed;
  }
  return null;
}

function exprContract(expr, validatedContracts) {
  if (!expr) return null;
  if (expr.type === "var") return validatedContracts.get(expr.name.split(".")[0]) || null;
  if (expr.type === "call" && expr.target === "validate") {
    const args = expr.args || [];
    if (args.length === 2 && args[1].type === "str") return String(args[1].value);
  }
  return null;
}

function inferExprType(expr, varTypes) {
  if (!expr) return "Any";
  if (expr.type === "str") return "Str";
  if (expr.type === "num") return Number.isInteger(expr.value) ? "Int" : "Float";
  if (expr.type === "bool") return "Bool";
  if (expr.type === "var") {
    if (expr.name.includes(".")) return "Any";
    const base = varTypes.get(expr.name) || "Any";
    if (base.toLowerCase() === "tainted" || base.toLowerCase() === "untrusted") return "Any";
    return base;
  }
  if (expr.type === "call") {
    if (expr.target === "validate") {
      const args = expr.args || [];
      if (args.length === 2 && args[1].type === "str") {
        const c = args[1].value;
        if (c === "int") return "Int";
        if (c === "amount") return "Float";
        if (c === "identifier" || c === "url") return "Str";
        if (c === "json") return "Json";
      }
    }
    if (expr.target === "fs.read") return "Str";
    return "Result";
  }
  return "Any";
}

function typeCompatible(expected, actual) {
  if (expected === "Any" || expected === "Result" || expected === "Void" || actual === "Any") return true;
  if (expected === "Float" && (actual === "Int" || actual === "Float")) return true;
  if (expected === "Json" && (actual === "Json" || actual === "Str" || actual === "Result")) return true;
  return expected === actual;
}

function verifyBlock(stmts, ag, fn, byName, declaredCaps, taintedVars, validatedContracts, varTypes, diags) {
  let callCount = 0;
  for (const stmt of stmts) {
    if (stmt.kind === "if") {
      const t1 = new Set(taintedVars);
      const callsThen = verifyBlock(stmt.data.then, ag, fn, byName, declaredCaps, t1, new Map(validatedContracts), new Map(varTypes), diags);
      const t2 = new Set(taintedVars);
      const callsElse = verifyBlock(stmt.data.else, ag, fn, byName, declaredCaps, t2, new Map(validatedContracts), new Map(varTypes), diags);
      callCount += Math.max(callsThen, callsElse);
      taintedVars.clear();
      for (const v of t1) taintedVars.add(v);
      for (const v of t2) taintedVars.add(v);
      continue;
    }
    if (stmt.kind === "repeat") {
      const bodyCalls = verifyBlock(stmt.data.body, ag, fn, byName, declaredCaps, taintedVars, validatedContracts, varTypes, diags);
      callCount += Number(stmt.data.count) * bodyCalls;
      continue;
    }
    if (stmt.kind === "require_human") {
      // Human approval never clears or exempts taint; only validate(expr, contract) does.
      continue;
    }
    if (stmt.kind === "let") {
      const { expr, name: varName } = stmt.data;
      varTypes.set(varName, inferExprType(expr, varTypes));
      if (exprIsTainted(expr, taintedVars)) {
        taintedVars.add(varName);
        validatedContracts.delete(varName);
      } else {
        taintedVars.delete(varName);
        const c = exprContract(expr, validatedContracts);
        if (c) validatedContracts.set(varName, c);
        else validatedContracts.delete(varName);
      }
    }
    if (stmt.kind === "return") {
      const actualT = inferExprType(stmt.data.expr, varTypes);
      if (!typeCompatible(fn.return_type, actualT)) {
        diags.push({
          code: "E008",
          message: `Type mismatch in '${ag.name}.${fn.name}': expected return type '${fn.return_type}', got '${actualT}'.`,
          line: stmt.line,
        });
      }
    }
    if (stmt.kind === "spawn") {
      const childName = stmt.data.agent;
      const child = byName.get(childName);
      if (!child) {
        diags.push({ code: "E006", message: `Unknown spawned agent '${childName}'.`, line: stmt.line });
      } else {
        if (childName === ag.name) {
          diags.push({ code: "E006", message: `Cyclic self-spawn in agent '${ag.name}' is disallowed.`, line: stmt.line });
        } else {
          const childFn = child.functions.find((f) => f.name === "process");
          if (childFn) {
            const [subCalls, cyc] = staticFnCalls(childFn, byName, new Set([ag.name, childName]));
            if (cyc) {
              diags.push({ code: "E006", message: `Cyclic spawn chain involving '${childName}' is disallowed.`, line: stmt.line });
            }
            callCount += subCalls;
          }
        }
        if (ag.budget && child.budget) {
          if (ag.budget.max_calls !== null && child.budget.max_calls !== null && child.budget.max_calls > ag.budget.max_calls) {
            diags.push({
              code: "E006",
              message: `Spawned agent '${childName}' budget (calls <= ${child.budget.max_calls}) exceeds parent '${ag.name}' budget (calls <= ${ag.budget.max_calls}).`,
              line: stmt.line,
            });
          }
          if (ag.budget.max_cost_usd !== null && child.budget.max_cost_usd !== null && child.budget.max_cost_usd > ag.budget.max_cost_usd) {
            diags.push({
              code: "E006",
              message: `Spawned agent '${childName}' budget (cost_usd <= ${child.budget.max_cost_usd}) exceeds parent '${ag.name}' budget (cost_usd <= ${ag.budget.max_cost_usd}).`,
              line: stmt.line,
            });
          }
        }
        const childFn = child.functions.find((f) => f.name === "process");
        const childParams = childFn ? childFn.params : [];
        (stmt.data.args || []).forEach((sarg, idx) => {
          const paramTainted = idx < childParams.length && ["tainted", "untrusted"].includes(childParams[idx][1].toLowerCase());
          if (exprIsTainted(sarg, taintedVars) && !paramTainted) {
            const bad = [...exprVars(sarg)].filter((v) => taintedVars.has(v)).sort();
            diags.push({
              code: "E005",
              message: `Tainted data (${(bad.length ? bad : ["untrusted_expr"]).join(", ")}) passed to spawn '${childName}' without validate() or Tainted parameter.`,
              line: stmt.line,
            });
          }
        });
      }
    }
    for (const [target, args, line] of stmtCalls(stmt)) {
      if (target === "sanitize") {
        diags.push({
          code: "E007",
          message: 'Generic sanitize() is disallowed; use sink-typed validate(expr, "identifier"|"int"|"amount"|"json"|"url").',
          line: line || stmt.line,
        });
      } else if (target === "validate") {
        if (args.length !== 2 || args[1].type !== "str" || !VALIDATOR_CONTRACTS.has(args[1].value)) {
          diags.push({
            code: "E007",
            message: `validate(expr, contract) requires a literal contract in ${JSON.stringify([...VALIDATOR_CONTRACTS].sort())}.`,
            line: line || stmt.line,
          });
        }
      }
      if (SENSITIVE_SINKS.some((s) => target.startsWith(s))) {
        const allowedContracts = allowedContractsForSink(target);
        for (const a of args) {
          if (exprIsTainted(a, taintedVars)) {
            const bad = [...exprVars(a)].filter((v) => taintedVars.has(v)).sort();
            diags.push({
              code: "E005",
              message: `Tainted data (${(bad.length ? bad : ["untrusted_expr"]).join(", ")}) flows into sensitive sink '${target}' without validate().`,
              line: line || stmt.line,
            });
          } else {
            const usedContract = exprContract(a, validatedContracts);
            if (usedContract && allowedContracts && !allowedContracts.has(usedContract)) {
              diags.push({
                code: "E007",
                message: `Validator contract '${usedContract}' is incompatible with sink '${target}' (allowed: ${JSON.stringify([...allowedContracts].sort())}).`,
                line: line || stmt.line,
              });
            }
          }
        }
      }
      if (SIDE_EFFECT_PREFIXES.some((p) => target.startsWith(p))) {
        callCount += 1;
        if (!declaredCaps.has(target)) {
          diags.push({
            code: "E002",
            message: `Undeclared capability '${target}' in '${ag.name}.${fn.name}'. Add \`cap ${target}("...")\`.`,
            line: line || stmt.line,
          });
        } else if (!args.length || args[0].type !== "str") {
          diags.push({
            code: "E003",
            message: `Non-literal scope argument for '${target}' cannot be statically verified (pass a literal string path/scope).`,
            line: line || stmt.line,
          });
        } else {
          const argVal = String(args[0].value);
          const scopes = declaredCaps.get(target);
          if (!scopes.some((sc) => scopeAllows(sc, argVal))) {
            diags.push({
              code: "E003",
              message: `Scope violation for '${target}': '${argVal}' (canonical: '${canonicalizeScopeArg(argVal)}') is outside ${JSON.stringify(scopes)}.`,
              line: line || stmt.line,
            });
          }
        }
      }
    }
  }
  return callCount;
}

export function verifyAgents(agents) {
  const diags = [];
  const byName = new Map(agents.map((ag) => [ag.name, ag]));

  for (const ag of agents) {
    if (ag.budget === null) {
      diags.push({
        code: "E001",
        message: `Agent '${ag.name}' must declare a 'budget' block (fail-closed cost/call bound).`,
        line: ag.line,
      });
    }
    const declaredCaps = new Map();
    for (const cap of ag.caps) {
      if (!cap.scope.trim()) {
        diags.push({
          code: "E003",
          message: `Empty capability scope for '${cap.capability}' in agent '${ag.name}' is disallowed.`,
          line: cap.line,
        });
      }
      if (!declaredCaps.has(cap.capability)) declaredCaps.set(cap.capability, []);
      declaredCaps.get(cap.capability).push(cap.scope);
    }

    for (const fn of ag.functions) {
      const taintedVars = new Set(
        fn.params.filter(([, pType]) => ["tainted", "untrusted"].includes(pType.toLowerCase())).map(([pName]) => pName)
      );
      const validatedContracts = new Map();
      const varTypes = new Map(fn.params);
      const callCount = verifyBlock(fn.body, ag, fn, byName, declaredCaps, taintedVars, validatedContracts, varTypes, diags);
      if (ag.budget && ag.budget.max_calls !== null && callCount > ag.budget.max_calls) {
        diags.push({
          code: "E004",
          message: `Static call count (${callCount}) in '${ag.name}.${fn.name}' exceeds budget calls <= ${ag.budget.max_calls}.`,
          line: fn.line,
        });
      }
      if (ag.budget && ag.budget.max_cost_usd !== null) {
        const estMicro = staticBlockCostMicro(fn.body, byName, new Set([ag.name]));
        const maxMicro = Math.round(ag.budget.max_cost_usd * 1000000);
        if (estMicro > maxMicro) {
          const estCost = estMicro / 1000000;
          diags.push({
            code: "E004",
            message: `Static estimated cost ($${estCost.toFixed(2)}) in '${ag.name}.${fn.name}' exceeds budget cost_usd <= ${ag.budget.max_cost_usd}.`,
            line: fn.line,
          });
        }
      }
    }
  }
  return diags;
}

function toolCost(target) {
  return toolCostMicro(target) / 1000000;
}

function validateContract(val, contract) {
  if (contract === "identifier") {
    const s = String(val);
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(s)) throw new Error(`Validation failed for contract 'identifier': ${s}`);
    return s;
  }
  if (contract === "int") {
    if (typeof val === "boolean") throw new Error("Validation failed for contract 'int': boolean not allowed");
    const n = Number(val);
    if (!Number.isInteger(n)) throw new Error(`Validation failed for contract 'int': ${val}`);
    return n;
  }
  if (contract === "amount") {
    if (typeof val === "boolean") throw new Error("Validation failed for contract 'amount': boolean not allowed");
    const n = Number(val);
    if (!Number.isFinite(n) || n <= 0) throw new Error(`Validation failed for contract 'amount': must be finite > 0`);
    return n;
  }
  if (contract === "json") {
    if (typeof val === "object" && val !== null) return val;
    return JSON.parse(String(val));
  }
  if (contract === "url") {
    const s = String(val);
    if (!s.startsWith("https://") || /\s/.test(s)) throw new Error(`Validation failed for contract 'url': ${s}`);
    return s;
  }
  throw new Error(`Unknown validator contract '${contract}'`);
}

function evalExpr(expr, env, trace, budgetState) {
  if (expr.type === "str" || expr.type === "num" || expr.type === "bool") return expr.value;
  if (expr.type === "var") {
    const parts = expr.name.split(".");
    let cur = env[parts[0]];
    for (let i = 1; i < parts.length; i += 1) {
      cur = cur && typeof cur === "object" ? cur[parts[i]] : undefined;
    }
    return cur;
  }
  if (expr.type === "call") {
    const target = expr.target;
    const args = (expr.args || []).map((a) => evalExpr(a, env, trace, budgetState));
    if (target === "validate") {
      const validated = validateContract(args[0] ?? "", String(args[1] ?? ""));
      trace.push({ op: "validate", contract: String(args[1] ?? ""), ok: true });
      return validated;
    }
    if (budgetState.max_calls !== null) {
      budgetState.calls += 1;
      if (budgetState.calls > budgetState.max_calls) {
        throw new Error(`Shared call budget exceeded: ${budgetState.calls} > ${budgetState.max_calls}`);
      }
    }
    const costMicro = toolCostMicro(target);
    const cost = costMicro / 1000000;
    budgetState.cost_micro_usd += costMicro;
    budgetState.cost_usd = budgetState.cost_micro_usd / 1000000;
    if (budgetState.max_cost_micro_usd !== null && budgetState.cost_micro_usd > budgetState.max_cost_micro_usd) {
      throw new Error(`Shared cost_usd budget exceeded: ${budgetState.cost_usd} > ${budgetState.max_cost_usd}`);
    }
    trace.push({ op: "call", target, args, estimated_cost_usd: cost, mode: "simulator" });
    return `sim:${target}(${args.map((a) => String(a)).join(",")})`;
  }
  return null;
}

function evalCond(cond, env, trace, budgetState) {
  if (!cond) return true;
  const l = evalExpr(cond.left, env, trace, budgetState);
  const r = evalExpr(cond.right, env, trace, budgetState);
  switch (cond.op) {
    case ">": return l > r;
    case "<": return l < r;
    case ">=": return l >= r;
    case "<=": return l <= r;
    case "==": return l === r;
    case "!=": return l !== r;
    default: return false;
  }
}

function previewExpr(expr, env) {
  if (!expr) return null;
  if (expr.type === "str" || expr.type === "num" || expr.type === "bool") return expr.value;
  if (expr.type === "var") {
    const parts = expr.name.split(".");
    let cur = env[parts[0]];
    for (let i = 1; i < parts.length; i += 1) {
      cur = cur && typeof cur === "object" ? cur[parts[i]] : undefined;
    }
    return cur;
  }
  if (expr.type === "call") {
    return { call: expr.target, args: (expr.args || []).map((a) => previewExpr(a, env)) };
  }
  return null;
}

function previewNextOperation(stmt, env) {
  if (!stmt) return null;
  if (stmt.kind === "let" || stmt.kind === "return" || stmt.kind === "expr") {
    const expr = stmt.data.expr || {};
    if (expr.type === "call") {
      return { stmt: stmt.kind, target: expr.target, args: (expr.args || []).map((a) => previewExpr(a, env)) };
    }
    return { stmt: stmt.kind, expr: previewExpr(expr, env) };
  }
  if (stmt.kind === "spawn") {
    return { stmt: "spawn", agent: stmt.data.agent, args: (stmt.data.args || []).map((a) => previewExpr(a, env)) };
  }
  return { stmt: stmt.kind };
}

function execBlock(stmts, ag, byName, env, inputs, approvalState, trace, events, budgetState) {
  let returnVal = null;
  for (let idx = 0; idx < stmts.length; idx += 1) {
    const stmt = stmts[idx];
    if (stmt.kind === "let") {
      env[stmt.data.name] = evalExpr(stmt.data.expr, env, trace, budgetState);
    } else if (stmt.kind === "if") {
      const branch = evalCond(stmt.data.cond, env, trace, budgetState) ? stmt.data.then : stmt.data.else;
      const sub = execBlock(branch, ag, byName, env, inputs, approvalState, trace, events, budgetState);
      if (sub.status === "AWAITING_HUMAN" || sub.returned) return sub;
    } else if (stmt.kind === "repeat") {
      for (let r = 0; r < Number(stmt.data.count); r += 1) {
        const sub = execBlock(stmt.data.body, ag, byName, env, inputs, approvalState, trace, events, budgetState);
        if (sub.status === "AWAITING_HUMAN" || sub.returned) return sub;
      }
    } else if (stmt.kind === "require_human") {
      if (evalCond(stmt.data.cond, env, trace, budgetState)) {
        const ctx = {};
        if (stmt.data.cond) {
          for (const side of ["left", "right"]) {
            const e = stmt.data.cond[side];
            if (e.type === "var") ctx[e.name] = evalExpr(e, env, trace, budgetState);
          }
        }
        const nextStmt = idx + 1 < stmts.length ? stmts[idx + 1] : null;
        const operation = previewNextOperation(nextStmt, env);
        const approvalId = `${ag.name}:${stmt.line}:${JSON.stringify(ctx)}:${JSON.stringify(operation)}`;
        let approved = false;
        if (approvalState.approvedIds.has(approvalId)) {
          approvalState.approvedIds.delete(approvalId);
          approved = true;
        } else if (approvalState.singleApproveRemaining > 0) {
          approvalState.singleApproveRemaining -= 1;
          approved = true;
        }
        if (!approved) {
          const req = { approval_id: approvalId, agent: ag.name, prompt: stmt.data.message, context: ctx, operation };
          trace.push({ op: "require_human", status: "PAUSED", ...req });
          return { status: "AWAITING_HUMAN", agent: ag.name, prompt: stmt.data.message, approval_request: req, trace, events };
        }
        trace.push({ op: "require_human", status: "APPROVED", approval_id: approvalId, agent: ag.name, context: ctx, operation });
      } else {
        trace.push({ op: "require_human", agent: ag.name, message: stmt.data.message, status: "SKIPPED_CONDITION_FALSE" });
      }
    } else if (stmt.kind === "spawn") {
      const child = byName.get(stmt.data.agent);
      const childArgs = (stmt.data.args || []).map((a) => evalExpr(a, env, trace, budgetState));
      trace.push({ op: "spawn", parent: ag.name, child: child.name, args: childArgs });
      const childInputs = { ...inputs };
      if (child.functions.length && child.functions[0].params.length && childArgs.length) {
        childInputs[child.functions[0].params[0][0]] = childArgs[0];
      }
      const childApprovalState = { approvedIds: approvalState.approvedIds, singleApproveRemaining: 0 };
      const subRes = execAgent(child, byName, "process", childInputs, childApprovalState, trace, events, budgetState);
      if (subRes.status === "AWAITING_HUMAN") return subRes;
    } else if (stmt.kind === "emit") {
      const vals = (stmt.data.args || []).map((a) => evalExpr(a, env, trace, budgetState));
      const ev = { event: stmt.data.event, args: vals };
      events.push(ev);
      trace.push({ op: "emit", ...ev });
    } else if (stmt.kind === "return") {
      returnVal = evalExpr(stmt.data.expr, env, trace, budgetState);
      return { status: "COMPLETED", result: returnVal, returned: true };
    } else if (stmt.kind === "expr") {
      evalExpr(stmt.data.expr, env, trace, budgetState);
    }
  }
  return { status: "COMPLETED", result: returnVal, returned: false };
}

function execAgent(ag, byName, fnName, inputs, approvalState, trace, events, budgetState) {
  const fn = ag.functions.find((f) => f.name === fnName);
  if (!fn) throw new Error(`Function '${fnName}' not found in agent '${ag.name}'`);
  const env = { ...inputs };
  return execBlock(fn.body, ag, byName, env, inputs, approvalState, trace, events, budgetState);
}

export function runSource(source, { fnName = "process", inputs = {}, humanApproved = false, approvedIds = [] } = {}) {
  const agents = parse(source);
  const diags = verifyAgents(agents);
  if (diags.length) throw new PactCompileError(diags);

  const byName = new Map(agents.map((ag) => [ag.name, ag]));
  const ag = agents[0];
  const trace = [];
  const events = [];
  const maxCostUsd = ag.budget ? ag.budget.max_cost_usd : null;
  const budgetState = {
    calls: 0,
    max_calls: ag.budget ? ag.budget.max_calls : null,
    cost_usd: 0.0,
    cost_micro_usd: 0,
    max_cost_usd: maxCostUsd,
    max_cost_micro_usd: maxCostUsd !== null ? Math.round(maxCostUsd * 1000000) : null,
  };
  const approvalState = {
    approvedIds: new Set(approvedIds),
    singleApproveRemaining: humanApproved && !approvedIds.length ? 1 : 0,
  };

  const res = execAgent(ag, byName, fnName, inputs, approvalState, trace, events, budgetState);
  if (res.status === "AWAITING_HUMAN") return res;

  return {
    status: "COMPLETED",
    mode: "simulator",
    agent: ag.name,
    result: res.result,
    shared_calls_used: budgetState.calls,
    estimated_cost_usd: budgetState.cost_usd,
    events,
    trace,
  };
}
