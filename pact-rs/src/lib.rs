//! Zero-dependency Rust compiler frontend for `pact`.
//! Implements lexer, recursive-descent parser, scope canonicalizer,
//! and static verifier (E001-E008).

use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    KwAgent,
    KwCap,
    KwBudget,
    KwFn,
    KwLet,
    KwIf,
    KwElse,
    KwRepeat,
    KwRequireHuman,
    KwEmit,
    KwWhen,
    KwReturn,
    KwSpawn,
    KwTrue,
    KwFalse,
    Ident,
    StringLit,
    NumberLit,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Colon,
    Dot,
    Eq,
    Le,
    Ge,
    EqEq,
    Ne,
    Lt,
    Gt,
    Arrow,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub value: String,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub line: usize,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] line {}: {}", self.code, self.line, self.message)
    }
}

pub fn tokenize(source: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::new();

    while i < n {
        let ch = chars[i];
        if ch == ' ' || ch == '\t' || ch == '\r' {
            i += 1;
            col += 1;
            continue;
        }
        if ch == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '/' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let single = match ch {
            '{' => Some(TokenKind::LBrace),
            '}' => Some(TokenKind::RBrace),
            '(' => Some(TokenKind::LParen),
            ')' => Some(TokenKind::RParen),
            ',' => Some(TokenKind::Comma),
            ':' => Some(TokenKind::Colon),
            '.' => Some(TokenKind::Dot),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(Token {
                kind,
                value: ch.to_string(),
                line,
                col,
            });
            i += 1;
            col += 1;
            continue;
        }
        if i + 1 < n {
            let two: String = [ch, chars[i + 1]].iter().collect();
            let two_kind = match two.as_str() {
                "<=" => Some(TokenKind::Le),
                ">=" => Some(TokenKind::Ge),
                "==" => Some(TokenKind::EqEq),
                "!=" => Some(TokenKind::Ne),
                "->" => Some(TokenKind::Arrow),
                _ => None,
            };
            if let Some(kind) = two_kind {
                tokens.push(Token {
                    kind,
                    value: two,
                    line,
                    col,
                });
                i += 2;
                col += 2;
                continue;
            }
        }
        if ch == '<' || ch == '>' || ch == '=' {
            let kind = match ch {
                '<' => TokenKind::Lt,
                '>' => TokenKind::Gt,
                _ => TokenKind::Eq,
            };
            tokens.push(Token {
                kind,
                value: ch.to_string(),
                line,
                col,
            });
            i += 1;
            col += 1;
            continue;
        }
        if ch == '"' {
            let start_col = col;
            i += 1;
            col += 1;
            let mut buf = String::new();
            while i < n && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < n {
                    buf.push(chars[i + 1]);
                    i += 2;
                    col += 2;
                    continue;
                }
                if chars[i] == '\n' {
                    return Err(format!("Unterminated string at line {}:{}", line, start_col));
                }
                buf.push(chars[i]);
                i += 1;
                col += 1;
            }
            if i >= n {
                return Err(format!("Unterminated string at line {}:{}", line, start_col));
            }
            i += 1;
            col += 1;
            tokens.push(Token {
                kind: TokenKind::StringLit,
                value: buf,
                line,
                col: start_col,
            });
            continue;
        }
        if ch.is_ascii_digit() {
            let start_col = col;
            let mut j = i;
            let mut dots = 0;
            while j < n && (chars[j].is_ascii_digit() || chars[j] == '.') {
                if chars[j] == '.' {
                    dots += 1;
                    if dots > 1 {
                        return Err(format!("Malformed number literal at line {}:{}", line, start_col));
                    }
                }
                j += 1;
            }
            let val: String = chars[i..j].iter().collect();
            tokens.push(Token {
                kind: TokenKind::NumberLit,
                value: val,
                line,
                col: start_col,
            });
            col += j - i;
            i = j;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start_col = col;
            let mut j = i;
            while j < n && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let word: String = chars[i..j].iter().collect();
            let kind = match word.as_str() {
                "agent" => TokenKind::KwAgent,
                "cap" => TokenKind::KwCap,
                "budget" => TokenKind::KwBudget,
                "fn" => TokenKind::KwFn,
                "let" => TokenKind::KwLet,
                "if" => TokenKind::KwIf,
                "else" => TokenKind::KwElse,
                "repeat" => TokenKind::KwRepeat,
                "require_human" => TokenKind::KwRequireHuman,
                "emit" => TokenKind::KwEmit,
                "when" => TokenKind::KwWhen,
                "return" => TokenKind::KwReturn,
                "spawn" => TokenKind::KwSpawn,
                "true" => TokenKind::KwTrue,
                "false" => TokenKind::KwFalse,
                _ => TokenKind::Ident,
            };
            tokens.push(Token {
                kind,
                value: word,
                line,
                col: start_col,
            });
            col += j - i;
            i = j;
            continue;
        }
        return Err(format!("Unexpected character '{}' at line {}:{}", ch, line, col));
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        value: String::new(),
        line,
        col,
    });
    Ok(tokens)
}

#[derive(Debug, Clone)]
pub struct CapDecl {
    pub capability: String,
    pub scope: String,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct BudgetDecl {
    pub max_calls: Option<usize>,
    pub max_cost_usd: Option<f64>,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Var(String),
    Call {
        target: String,
        args: Vec<Expr>,
        line: usize,
    },
}

#[derive(Debug, Clone)]
pub struct Cond {
    pub left: Expr,
    pub right: Expr,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let { name: String, expr: Expr, line: usize },
    If { cond: Cond, then_body: Vec<Stmt>, else_body: Vec<Stmt> },
    Repeat { count: usize, body: Vec<Stmt> },
    RequireHuman { cond: Option<Cond> },
    Emit { args: Vec<Expr> },
    Spawn { agent: String, args: Vec<Expr>, line: usize },
    Return { expr: Expr, line: usize },
    ExprStmt { expr: Expr },
}

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub return_type: String,
    pub body: Vec<Stmt>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct AgentDecl {
    pub name: String,
    pub caps: Vec<CapDecl>,
    pub budget: Option<BudgetDecl>,
    pub functions: Vec<FnDecl>,
    pub line: usize,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }
    fn advance(&mut self) -> Token {
        let tok = self.tokens[self.pos].clone();
        self.pos += 1;
        tok
    }
    fn expect(&mut self, kind: TokenKind) -> Result<Token, String> {
        let tok = self.peek().clone();
        if tok.kind != kind {
            return Err(format!(
                "Expected {:?}, got '{}' at line {}:{}",
                kind, tok.value, tok.line, tok.col
            ));
        }
        Ok(self.advance())
    }
    fn parse_dotted_ident(&mut self) -> Result<String, String> {
        let mut parts = vec![self.expect(TokenKind::Ident)?.value];
        while self.peek().kind == TokenKind::Dot {
            self.advance();
            parts.push(self.expect(TokenKind::Ident)?.value);
        }
        Ok(parts.join("."))
    }
    fn parse_program(&mut self) -> Result<Vec<AgentDecl>, String> {
        let mut agents = Vec::new();
        let mut seen = HashSet::new();
        while self.peek().kind != TokenKind::Eof {
            let ag = self.parse_agent()?;
            if !seen.insert(ag.name.clone()) {
                return Err(format!("Duplicate agent declaration '{}' at line {}", ag.name, ag.line));
            }
            agents.push(ag);
        }
        Ok(agents)
    }
    fn parse_agent(&mut self) -> Result<AgentDecl, String> {
        let tok = self.expect(TokenKind::KwAgent)?;
        let name = self.expect(TokenKind::Ident)?.value;
        self.expect(TokenKind::LBrace)?;
        let mut ag = AgentDecl {
            name: name.clone(),
            caps: Vec::new(),
            budget: None,
            functions: Vec::new(),
            line: tok.line,
        };
        let mut seen_fns = HashSet::new();
        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            match self.peek().kind {
                TokenKind::KwCap => ag.caps.push(self.parse_cap()?),
                TokenKind::KwBudget => {
                    if ag.budget.is_some() {
                        return Err(format!("Duplicate 'budget' in agent '{}' at line {}", name, self.peek().line));
                    }
                    ag.budget = Some(self.parse_budget()?);
                }
                TokenKind::KwFn => {
                    let f = self.parse_fn()?;
                    if !seen_fns.insert(f.name.clone()) {
                        return Err(format!("Duplicate function '{}' in agent '{}' at line {}", f.name, name, f.line));
                    }
                    ag.functions.push(f);
                }
                _ => {
                    let bad = self.peek();
                    return Err(format!("Unexpected '{}' in agent body at line {}:{}", bad.value, bad.line, bad.col));
                }
            }
        }
        self.expect(TokenKind::RBrace)?;
        Ok(ag)
    }
    fn parse_cap(&mut self) -> Result<CapDecl, String> {
        let tok = self.expect(TokenKind::KwCap)?;
        let capability = self.parse_dotted_ident()?;
        self.expect(TokenKind::LParen)?;
        let scope = self.expect(TokenKind::StringLit)?.value;
        self.expect(TokenKind::RParen)?;
        Ok(CapDecl {
            capability,
            scope,
            line: tok.line,
        })
    }
    fn parse_budget(&mut self) -> Result<BudgetDecl, String> {
        let tok = self.expect(TokenKind::KwBudget)?;
        let mut b = BudgetDecl {
            max_calls: None,
            max_cost_usd: None,
        };
        loop {
            let field = self.expect(TokenKind::Ident)?.value;
            self.expect(TokenKind::Le)?;
            let num_s = self.expect(TokenKind::NumberLit)?.value;
            match field.as_str() {
                "calls" => {
                    let c: usize = num_s
                        .parse()
                        .map_err(|_| format!("Budget 'calls' must be a positive integer at line {}", tok.line))?;
                    if c == 0 {
                        return Err(format!("Budget 'calls' must be > 0 at line {}", tok.line));
                    }
                    b.max_calls = Some(c);
                }
                "cost_usd" => {
                    let v: f64 = num_s
                        .parse()
                        .map_err(|_| format!("Invalid cost_usd '{}' at line {}", num_s, tok.line))?;
                    if v < 0.0 {
                        return Err(format!("Budget 'cost_usd' must be non-negative at line {}", tok.line));
                    }
                    b.max_cost_usd = Some(v);
                }
                _ => return Err(format!("Unknown budget field '{}' at line {}", field, tok.line)),
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
                continue;
            }
            break;
        }
        Ok(b)
    }
    fn parse_fn(&mut self) -> Result<FnDecl, String> {
        let tok = self.expect(TokenKind::KwFn)?;
        let name = self.expect(TokenKind::Ident)?.value;
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        while self.peek().kind != TokenKind::RParen {
            let pname = self.expect(TokenKind::Ident)?.value;
            self.expect(TokenKind::Colon)?;
            let ptype = self.expect(TokenKind::Ident)?.value;
            params.push((pname, ptype));
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            }
        }
        self.expect(TokenKind::RParen)?;
        let mut return_type = "Void".to_string();
        if self.peek().kind == TokenKind::Arrow {
            self.advance();
            return_type = self.expect(TokenKind::Ident)?.value;
        }
        let body = self.parse_block()?;
        Ok(FnDecl {
            name,
            params,
            return_type,
            body,
            line: tok.line,
        })
    }
    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(TokenKind::LBrace)?;
        let mut body = Vec::new();
        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            body.push(self.parse_stmt()?);
        }
        self.expect(TokenKind::RBrace)?;
        Ok(body)
    }
    fn parse_expr(&mut self) -> Result<Expr, String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::StringLit => {
                self.advance();
                Ok(Expr::Str(tok.value))
            }
            TokenKind::NumberLit => {
                self.advance();
                if tok.value.contains('.') {
                    Ok(Expr::Float(tok.value.parse().map_err(|_| "bad float".to_string())?))
                } else {
                    Ok(Expr::Int(tok.value.parse().map_err(|_| "bad int".to_string())?))
                }
            }
            TokenKind::KwTrue => {
                self.advance();
                Ok(Expr::Bool(true))
            }
            TokenKind::KwFalse => {
                self.advance();
                Ok(Expr::Bool(false))
            }
            TokenKind::Ident => {
                let name = self.parse_dotted_ident()?;
                if self.peek().kind == TokenKind::LParen {
                    self.advance();
                    let mut args = Vec::new();
                    while self.peek().kind != TokenKind::RParen {
                        args.push(self.parse_expr()?);
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        }
                    }
                    self.expect(TokenKind::RParen)?;
                    Ok(Expr::Call {
                        target: name,
                        args,
                        line: tok.line,
                    })
                } else {
                    Ok(Expr::Var(name))
                }
            }
            _ => Err(format!("Unexpected token '{}' at line {}:{}", tok.value, tok.line, tok.col)),
        }
    }
    fn parse_cond(&mut self) -> Result<Cond, String> {
        let left = self.parse_expr()?;
        let op = self.advance();
        match op.kind {
            TokenKind::Gt | TokenKind::Lt | TokenKind::Ge | TokenKind::Le | TokenKind::EqEq | TokenKind::Ne => {}
            _ => return Err(format!("Invalid comparison operator '{}' at line {}:{}", op.value, op.line, op.col)),
        }
        let right = self.parse_expr()?;
        Ok(Cond { left, right })
    }
    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::KwLet => {
                self.advance();
                let name = self.expect(TokenKind::Ident)?.value;
                self.expect(TokenKind::Eq)?;
                let expr = self.parse_expr()?;
                Ok(Stmt::Let { name, expr, line: tok.line })
            }
            TokenKind::KwIf => {
                self.advance();
                let cond = self.parse_cond()?;
                let then_body = self.parse_block()?;
                let mut else_body = Vec::new();
                if self.peek().kind == TokenKind::KwElse {
                    self.advance();
                    else_body = self.parse_block()?;
                }
                Ok(Stmt::If { cond, then_body, else_body })
            }
            TokenKind::KwRepeat => {
                self.advance();
                let num_s = self.expect(TokenKind::NumberLit)?.value;
                let count: usize = num_s
                    .parse()
                    .map_err(|_| format!("repeat count must be positive integer at line {}", tok.line))?;
                if count == 0 {
                    return Err(format!("repeat count must be > 0 at line {}", tok.line));
                }
                let body = self.parse_block()?;
                Ok(Stmt::Repeat { count, body })
            }
            TokenKind::KwRequireHuman => {
                self.advance();
                self.expect(TokenKind::LParen)?;
                let _msg = self.expect(TokenKind::StringLit)?;
                self.expect(TokenKind::RParen)?;
                let mut cond = None;
                if self.peek().kind == TokenKind::KwWhen {
                    self.advance();
                    cond = Some(self.parse_cond()?);
                }
                Ok(Stmt::RequireHuman { cond })
            }
            TokenKind::KwEmit => {
                self.advance();
                let _ev = self.expect(TokenKind::Ident)?;
                self.expect(TokenKind::LParen)?;
                let mut args = Vec::new();
                while self.peek().kind != TokenKind::RParen {
                    args.push(self.parse_expr()?);
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    }
                }
                self.expect(TokenKind::RParen)?;
                Ok(Stmt::Emit { args })
            }
            TokenKind::KwSpawn => {
                self.advance();
                let agent = self.expect(TokenKind::Ident)?.value;
                self.expect(TokenKind::LParen)?;
                let mut args = Vec::new();
                while self.peek().kind != TokenKind::RParen {
                    args.push(self.parse_expr()?);
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    }
                }
                self.expect(TokenKind::RParen)?;
                Ok(Stmt::Spawn { agent, args, line: tok.line })
            }
            TokenKind::KwReturn => {
                self.advance();
                let expr = self.parse_expr()?;
                Ok(Stmt::Return { expr, line: tok.line })
            }
            _ => {
                let expr = self.parse_expr()?;
                Ok(Stmt::ExprStmt { expr })
            }
        }
    }
}

pub fn parse(source: &str) -> Result<Vec<AgentDecl>, String> {
    let tokens = tokenize(source)?;
    let mut p = Parser { tokens, pos: 0 };
    p.parse_program()
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn canonicalize_scope_arg(raw: &str) -> String {
    let decoded = percent_decode(raw).replace('\u{FF0E}', ".").replace('\\', "/");
    if decoded.starts_with('~') {
        return format!("/__HOME_BLOCKED__/{}", decoded);
    }
    let abs = decoded.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in decoded.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if abs {
                parts.pop();
            } else if parts.last().copied() == Some("..") || parts.is_empty() {
                parts.push("..");
            } else {
                parts.pop();
            }
        } else {
            parts.push(comp);
        }
    }
    let joined = parts.join("/");
    if abs {
        format!("/{}", joined)
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

pub fn scope_allows(scope: &str, target: &str) -> bool {
    let cs = canonicalize_scope_arg(scope);
    let ct = canonicalize_scope_arg(target);
    if ct == cs {
        return true;
    }
    let prefix = format!("{}/", cs.trim_end_matches('/'));
    ct.starts_with(&prefix)
}

fn is_side_effect(target: &str) -> bool {
    ["fs.", "net.", "shell.", "pay.", "db.", "model.", "memory."]
        .iter()
        .any(|p| target.starts_with(p))
}

fn is_untrusted_source(target: &str) -> bool {
    ["fs.read", "net.get", "net.fetch", "web.fetch", "mail.read", "model.reason", "model.plan", "memory.read"]
        .iter()
        .any(|p| target.starts_with(p))
}

fn is_sensitive_sink(target: &str) -> bool {
    ["shell.", "pay.", "db.write", "db.delete", "net.post", "memory.write"]
        .iter()
        .any(|p| target.starts_with(p))
}

fn is_valid_contract(c: &str) -> bool {
    matches!(c, "identifier" | "int" | "amount" | "json" | "url")
}

fn contract_allowed_for_sink(target: &str, contract: &str) -> bool {
    if target.starts_with("shell.") {
        matches!(contract, "identifier" | "int")
    } else if target.starts_with("pay.") {
        matches!(contract, "amount" | "int" | "identifier")
    } else if target.starts_with("db.write") || target.starts_with("memory.write") {
        matches!(contract, "identifier" | "int" | "json")
    } else if target.starts_with("db.delete") {
        matches!(contract, "identifier" | "int")
    } else if target.starts_with("net.post") {
        matches!(contract, "json" | "identifier" | "url")
    } else {
        true
    }
}

fn expr_vars(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Var(n) => {
            if let Some(root) = n.split('.').next() {
                out.insert(root.to_string());
            }
        }
        Expr::Call { args, .. } => {
            for a in args {
                expr_vars(a, out);
            }
        }
        _ => {}
    }
}

fn expr_is_tainted(expr: &Expr, tainted: &HashSet<String>) -> bool {
    match expr {
        Expr::Var(n) => n.split('.').next().map(|r| tainted.contains(r)).unwrap_or(false),
        Expr::Call { target, args, .. } => {
            if target == "validate" {
                return !(args.len() == 2 && matches!(&args[1], Expr::Str(c) if is_valid_contract(c)));
            }
            if is_untrusted_source(target) {
                return true;
            }
            args.iter().any(|a| expr_is_tainted(a, tainted))
        }
        _ => false,
    }
}

fn expr_contract<'a>(expr: &'a Expr, validated: &'a HashMap<String, String>) -> Option<&'a str> {
    match expr {
        Expr::Var(n) => n.split('.').next().and_then(|r| validated.get(r).map(|s| s.as_str())),
        Expr::Call { target, args, .. } if target == "validate" => {
            if args.len() == 2 {
                if let Expr::Str(c) = &args[1] {
                    return Some(c.as_str());
                }
            }
            None
        }
        _ => None,
    }
}

fn collect_expr_calls<'a>(expr: &'a Expr, out: &mut Vec<(&'a str, &'a [Expr], usize)>) {
    if let Expr::Call { target, args, line } = expr {
        out.push((target.as_str(), args.as_slice(), *line));
        for a in args {
            collect_expr_calls(a, out);
        }
    }
}

fn static_tool_cost(target: &str) -> f64 {
    if target.starts_with("fs.") {
        0.01
    } else if target.starts_with("db.") {
        0.02
    } else if target.starts_with("model.") {
        0.03
    } else if target.starts_with("net.") {
        0.05
    } else if target.starts_with("pay.") || target.starts_with("shell.") {
        0.10
    } else {
        0.01
    }
}

fn static_block_cost(stmts: &[Stmt], by_name: &HashMap<String, &AgentDecl>, visiting: &HashSet<String>) -> f64 {
    let mut total = 0.0_f64;
    for stmt in stmts {
        match stmt {
            Stmt::If { then_body, else_body, .. } => {
                total += static_block_cost(then_body, by_name, visiting)
                    .max(static_block_cost(else_body, by_name, visiting));
            }
            Stmt::Repeat { count, body } => {
                total += (*count as f64) * static_block_cost(body, by_name, visiting);
            }
            Stmt::Spawn { agent, args, .. } => {
                for a in args {
                    let mut calls = Vec::new();
                    collect_expr_calls(a, &mut calls);
                    for (t, _, _) in calls {
                        if is_side_effect(t) {
                            total += static_tool_cost(t);
                        }
                    }
                }
                if !visiting.contains(agent) {
                    if let Some(child) = by_name.get(agent) {
                        if let Some(cfn) = child.functions.iter().find(|f| f.name == "process") {
                            let mut next = visiting.clone();
                            next.insert(agent.clone());
                            total += static_block_cost(&cfn.body, by_name, &next);
                        }
                    }
                }
            }
            Stmt::Let { expr, .. } | Stmt::Return { expr, .. } | Stmt::ExprStmt { expr } => {
                let mut calls = Vec::new();
                collect_expr_calls(expr, &mut calls);
                for (t, _, _) in calls {
                    if is_side_effect(t) {
                        total += static_tool_cost(t);
                    }
                }
            }
            Stmt::Emit { args } => {
                for a in args {
                    let mut calls = Vec::new();
                    collect_expr_calls(a, &mut calls);
                    for (t, _, _) in calls {
                        if is_side_effect(t) {
                            total += static_tool_cost(t);
                        }
                    }
                }
            }
            Stmt::RequireHuman { .. } => {}
        }
    }
    (total * 1_000_000.0).round() / 1_000_000.0
}

fn static_block_calls(stmts: &[Stmt], by_name: &HashMap<String, &AgentDecl>, visiting: &HashSet<String>) -> (usize, bool) {
    let mut total = 0usize;
    for stmt in stmts {
        match stmt {
            Stmt::If { then_body, else_body, .. } => {
                let (c1, cyc1) = static_block_calls(then_body, by_name, visiting);
                let (c2, cyc2) = static_block_calls(else_body, by_name, visiting);
                total += c1.max(c2);
                if cyc1 || cyc2 {
                    return (total, true);
                }
            }
            Stmt::Repeat { count, body } => {
                let (bc, cyc) = static_block_calls(body, by_name, visiting);
                total += count * bc;
                if cyc {
                    return (total, true);
                }
            }
            Stmt::Spawn { agent, args, .. } => {
                for a in args {
                    let mut calls = Vec::new();
                    collect_expr_calls(a, &mut calls);
                    total += calls.into_iter().filter(|(t, _, _)| is_side_effect(t)).count();
                }
                if visiting.contains(agent) {
                    return (total, true);
                }
                if let Some(child) = by_name.get(agent) {
                    if let Some(cfn) = child.functions.iter().find(|f| f.name == "process") {
                        let mut next = visiting.clone();
                        next.insert(agent.clone());
                        let (sc, cyc) = static_block_calls(&cfn.body, by_name, &next);
                        total += sc;
                        if cyc {
                            return (total, true);
                        }
                    }
                }
            }
            Stmt::Let { expr, .. } | Stmt::Return { expr, .. } | Stmt::ExprStmt { expr } => {
                let mut calls = Vec::new();
                collect_expr_calls(expr, &mut calls);
                total += calls.into_iter().filter(|(t, _, _)| is_side_effect(t)).count();
            }
            Stmt::Emit { args } => {
                for a in args {
                    let mut calls = Vec::new();
                    collect_expr_calls(a, &mut calls);
                    total += calls.into_iter().filter(|(t, _, _)| is_side_effect(t)).count();
                }
            }
            Stmt::RequireHuman { .. } => {}
        }
    }
    (total, false)
}

fn infer_type(expr: &Expr, var_types: &HashMap<String, String>) -> String {
    match expr {
        Expr::Str(_) => "Str".into(),
        Expr::Int(_) => "Int".into(),
        Expr::Float(_) => "Float".into(),
        Expr::Bool(_) => "Bool".into(),
        Expr::Var(n) => {
            if n.contains('.') {
                "Any".into()
            } else {
                let t = var_types.get(n).cloned().unwrap_or_else(|| "Any".into());
                if t.eq_ignore_ascii_case("tainted") || t.eq_ignore_ascii_case("untrusted") {
                    "Any".into()
                } else {
                    t
                }
            }
        }
        Expr::Call { target, args, .. } => {
            if target == "validate" && args.len() == 2 {
                if let Expr::Str(c) = &args[1] {
                    return match c.as_str() {
                        "int" => "Int".into(),
                        "amount" => "Float".into(),
                        "identifier" | "url" => "Str".into(),
                        "json" => "Json".into(),
                        _ => "Result".into(),
                    };
                }
            }
            if target == "fs.read" {
                "Str".into()
            } else {
                "Result".into()
            }
        }
    }
}

fn type_compatible(expected: &str, actual: &str) -> bool {
    if matches!(expected, "Any" | "Result" | "Void") || actual == "Any" {
        return true;
    }
    if expected == "Float" && (actual == "Int" || actual == "Float") {
        return true;
    }
    if expected == "Json" && matches!(actual, "Json" | "Str" | "Result") {
        return true;
    }
    expected == actual
}

fn verify_block(
    stmts: &[Stmt],
    ag: &AgentDecl,
    fn_decl: &FnDecl,
    by_name: &HashMap<String, &AgentDecl>,
    caps: &HashMap<String, Vec<String>>,
    tainted: &mut HashSet<String>,
    validated: &mut HashMap<String, String>,
    var_types: &mut HashMap<String, String>,
    diags: &mut Vec<Diagnostic>,
) -> usize {
    let mut call_count = 0usize;
    let mut one_shot_approved: HashSet<String> = HashSet::new();
    for stmt in stmts {
        match stmt {
            Stmt::If { cond: _, then_body, else_body } => {
                one_shot_approved.clear();
                let mut t1 = tainted.clone();
                let c1 = verify_block(then_body, ag, fn_decl, by_name, caps, &mut t1, &mut validated.clone(), &mut var_types.clone(), diags);
                let mut t2 = tainted.clone();
                let c2 = verify_block(else_body, ag, fn_decl, by_name, caps, &mut t2, &mut validated.clone(), &mut var_types.clone(), diags);
                call_count += c1.max(c2);
                tainted.clear();
                tainted.extend(t1);
                tainted.extend(t2);
                continue;
            }
            Stmt::Repeat { count, body } => {
                one_shot_approved.clear();
                let bc = verify_block(body, ag, fn_decl, by_name, caps, tainted, validated, var_types, diags);
                call_count += count * bc;
                continue;
            }
            Stmt::RequireHuman { cond } => {
                one_shot_approved.clear();
                if let Some(c) = cond {
                    expr_vars(&c.left, &mut one_shot_approved);
                    expr_vars(&c.right, &mut one_shot_approved);
                }
                continue;
            }
            Stmt::Let { name, expr, .. } => {
                var_types.insert(name.clone(), infer_type(expr, var_types));
                if expr_is_tainted(expr, tainted) {
                    tainted.insert(name.clone());
                    validated.remove(name);
                } else {
                    tainted.remove(name);
                    if let Some(c) = expr_contract(expr, validated) {
                        validated.insert(name.clone(), c.to_string());
                    } else {
                        validated.remove(name);
                    }
                }
            }
            Stmt::Return { expr, line } => {
                let actual = infer_type(expr, var_types);
                if !type_compatible(&fn_decl.return_type, &actual) {
                    diags.push(Diagnostic {
                        code: "E008",
                        message: format!(
                            "Type mismatch in '{}.{}': expected '{}', got '{}'",
                            ag.name, fn_decl.name, fn_decl.return_type, actual
                        ),
                        line: *line,
                    });
                }
            }
            Stmt::Spawn { agent, args, line } => {
                if let Some(child) = by_name.get(agent) {
                    if agent == &ag.name {
                        diags.push(Diagnostic {
                            code: "E006",
                            message: format!("Cyclic self-spawn in '{}'", ag.name),
                            line: *line,
                        });
                    } else if let Some(cfn) = child.functions.iter().find(|f| f.name == "process") {
                        let mut vis = HashSet::new();
                        vis.insert(ag.name.clone());
                        vis.insert(agent.clone());
                        let (sc, cyc) = static_block_calls(&cfn.body, by_name, &vis);
                        if cyc {
                            diags.push(Diagnostic {
                                code: "E006",
                                message: format!("Cyclic spawn chain involving '{}'", agent),
                                line: *line,
                            });
                        }
                        call_count += sc;
                    }
                    if let (Some(pb), Some(cb)) = (&ag.budget, &child.budget) {
                        if let (Some(pm), Some(cm)) = (pb.max_calls, cb.max_calls) {
                            if cm > pm {
                                diags.push(Diagnostic {
                                    code: "E006",
                                    message: format!("Child '{}' budget (calls <= {}) exceeds parent '{}' (calls <= {})", agent, cm, ag.name, pm),
                                    line: *line,
                                });
                            }
                        }
                        if let (Some(pc), Some(cc)) = (pb.max_cost_usd, cb.max_cost_usd) {
                            if cc > pc {
                                diags.push(Diagnostic {
                                    code: "E006",
                                    message: format!("Child '{}' cost_usd <= {} exceeds parent '{}' cost_usd <= {}", agent, cc, ag.name, pc),
                                    line: *line,
                                });
                            }
                        }
                    }
                    let cparams = child
                        .functions
                        .iter()
                        .find(|f| f.name == "process")
                        .map(|f| f.params.as_slice())
                        .unwrap_or(&[]);
                    for (idx, sarg) in args.iter().enumerate() {
                        let pt = idx < cparams.len()
                            && (cparams[idx].1.eq_ignore_ascii_case("tainted")
                                || cparams[idx].1.eq_ignore_ascii_case("untrusted"));
                        if expr_is_tainted(sarg, tainted) && !pt {
                            diags.push(Diagnostic {
                                code: "E005",
                                message: format!("Tainted data passed to spawn '{}' without validate() or Tainted param", agent),
                                line: *line,
                            });
                        }
                    }
                } else {
                    diags.push(Diagnostic {
                        code: "E006",
                        message: format!("Unknown spawned agent '{}'", agent),
                        line: *line,
                    });
                }
            }
            _ => {}
        }

        let mut calls = Vec::new();
        match stmt {
            Stmt::Let { expr, .. } | Stmt::Return { expr, .. } | Stmt::ExprStmt { expr } => collect_expr_calls(expr, &mut calls),
            Stmt::Emit { args } | Stmt::Spawn { args, .. } => {
                for a in args {
                    collect_expr_calls(a, &mut calls);
                }
            }
            _ => {}
        }
        for (target, args, line) in calls {
            if target == "sanitize" {
                diags.push(Diagnostic {
                    code: "E007",
                    message: "Generic sanitize() is disallowed; use validate(expr, contract)".into(),
                    line,
                });
            } else if target == "validate"
                && (args.len() != 2 || !matches!(&args[1], Expr::Str(c) if is_valid_contract(c)))
            {
                diags.push(Diagnostic {
                    code: "E007",
                    message: "validate(expr, contract) requires a valid literal contract".into(),
                    line,
                });
            }
            if is_sensitive_sink(target) {
                let eff_tainted: HashSet<String> = tainted.difference(&one_shot_approved).cloned().collect();
                for a in args {
                    if expr_is_tainted(a, &eff_tainted) {
                        diags.push(Diagnostic {
                            code: "E005",
                            message: format!("Tainted data flows into sensitive sink '{}'", target),
                            line,
                        });
                    } else if let Some(c) = expr_contract(a, validated) {
                        if !contract_allowed_for_sink(target, c) {
                            diags.push(Diagnostic {
                                code: "E007",
                                message: format!("Validator contract '{}' incompatible with sink '{}'", c, target),
                                line,
                            });
                        }
                    }
                }
            }
            if is_side_effect(target) {
                call_count += 1;
                if let Some(scopes) = caps.get(target) {
                    if let Some(Expr::Str(arg_val)) = args.first() {
                        if !scopes.iter().any(|sc| scope_allows(sc, arg_val)) {
                            diags.push(Diagnostic {
                                code: "E003",
                                message: format!("Scope violation for '{}': '{}'", target, arg_val),
                                line,
                            });
                        }
                    } else {
                        diags.push(Diagnostic {
                            code: "E003",
                            message: format!("Non-literal scope argument for '{}'", target),
                            line,
                        });
                    }
                } else {
                    diags.push(Diagnostic {
                        code: "E002",
                        message: format!("Undeclared capability '{}'", target),
                        line,
                    });
                }
            }
        }
        one_shot_approved.clear();
    }
    call_count
}

pub fn verify_agents(agents: &[AgentDecl]) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let by_name: HashMap<String, &AgentDecl> = agents.iter().map(|a| (a.name.clone(), a)).collect();

    for ag in agents {
        if ag.budget.is_none() {
            diags.push(Diagnostic {
                code: "E001",
                message: format!("Agent '{}' must declare a 'budget' block", ag.name),
                line: ag.line,
            });
        }
        let mut caps: HashMap<String, Vec<String>> = HashMap::new();
        for cap in &ag.caps {
            if cap.scope.trim().is_empty() {
                diags.push(Diagnostic {
                    code: "E003",
                    message: format!("Empty capability scope for '{}'", cap.capability),
                    line: cap.line,
                });
            }
            caps.entry(cap.capability.clone()).or_default().push(cap.scope.clone());
        }
        for f in &ag.functions {
            let mut tainted: HashSet<String> = f
                .params
                .iter()
                .filter(|(_, t)| t.eq_ignore_ascii_case("tainted") || t.eq_ignore_ascii_case("untrusted"))
                .map(|(n, _)| n.clone())
                .collect();
            let mut validated = HashMap::new();
            let mut var_types: HashMap<String, String> = f.params.iter().cloned().collect();
            let calls = verify_block(&f.body, ag, f, &by_name, &caps, &mut tainted, &mut validated, &mut var_types, &mut diags);
            if let Some(b) = &ag.budget {
                if let Some(max_c) = b.max_calls {
                    if calls > max_c {
                        diags.push(Diagnostic {
                            code: "E004",
                            message: format!("Static call count ({}) exceeds budget calls <= {}", calls, max_c),
                            line: f.line,
                        });
                    }
                }
                if let Some(max_usd) = b.max_cost_usd {
                    let mut vis = HashSet::new();
                    vis.insert(ag.name.clone());
                    let est = static_block_cost(&f.body, &by_name, &vis);
                    if est > max_usd {
                        diags.push(Diagnostic {
                            code: "E004",
                            message: format!("Static estimated cost (${:.2}) exceeds budget cost_usd <= {}", est, max_usd),
                            line: f.line,
                        });
                    }
                }
            }
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_safe_and_blocks_traversal_and_taint() {
        let safe = r#"
        agent Safe {
          cap fs.read("/workspace/invoices")
          cap pay.transfer("vendor-allowlist")
          budget calls <= 2, cost_usd <= 0.25
          fn process(doc: Json) -> Result {
            let raw = fs.read("/workspace/invoices/a.json")
            return pay.transfer("vendor-allowlist", doc.amount)
          }
        }
        "#;
        assert!(verify_agents(&parse(safe).unwrap()).is_empty());

        let trav = r#"
        agent Trav {
          cap fs.read("/workspace/public")
          budget calls <= 2
          fn process(x: Json) -> Str {
            return fs.read("/workspace/public/../../etc/passwd")
          }
        }
        "#;
        let d = verify_agents(&parse(trav).unwrap());
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].code, "E003");

        let taint = r#"
        agent Taint {
          cap model.reason("p")
          cap shell.exec("git")
          budget calls <= 2
          fn process(q: Json) -> Result {
            let cmd = model.reason("p", q)
            return shell.exec("git", cmd)
          }
        }
        "#;
        let d2 = verify_agents(&parse(taint).unwrap());
        assert_eq!(d2[0].code, "E005");
    }
}
