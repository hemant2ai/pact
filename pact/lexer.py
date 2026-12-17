"""Lexer for the pact programming language."""

from __future__ import annotations

from dataclasses import dataclass

KEYWORDS = {
    "agent",
    "cap",
    "budget",
    "fn",
    "let",
    "if",
    "else",
    "repeat",
    "require_human",
    "emit",
    "when",
    "return",
    "spawn",
    "true",
    "false",
}


@dataclass(frozen=True, slots=True)
class Token:
    kind: str
    value: str
    line: int
    col: int


class LexError(SyntaxError):
    pass


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    line = 1
    col = 1
    n = len(source)

    while i < n:
        ch = source[i]
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if source[i : i + 2] == "//":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch in "{}()[],:;":
            tokens.append(Token(ch, ch, line, col))
            i += 1
            col += 1
            continue
        if source[i : i + 2] in ("<=", ">=", "==", "!=", "->"):
            op = source[i : i + 2]
            tokens.append(Token(op, op, line, col))
            i += 2
            col += 2
            continue
        if ch in "<>=.+-*/":
            tokens.append(Token(ch, ch, line, col))
            i += 1
            col += 1
            continue
        if ch == '"':
            start_col = col
            i += 1
            col += 1
            buf: list[str] = []
            while i < n and source[i] != '"':
                if source[i] == "\\" and i + 1 < n:
                    buf.append(source[i + 1])
                    i += 2
                    col += 2
                    continue
                if source[i] == "\n":
                    raise LexError(f"Unterminated string at line {line}:{start_col}")
                buf.append(source[i])
                i += 1
                col += 1
            if i >= n:
                raise LexError(f"Unterminated string at line {line}:{start_col}")
            i += 1
            col += 1
            tokens.append(Token("STRING", "".join(buf), line, start_col))
            continue
        if ch.isdigit():
            start_col = col
            j = i
            dots = 0
            while j < n and (source[j].isdigit() or source[j] == "."):
                if source[j] == ".":
                    dots += 1
                    if dots > 1:
                        raise LexError(f"Malformed number literal at line {line}:{start_col}")
                j += 1
            tokens.append(Token("NUMBER", source[i:j], line, start_col))
            col += j - i
            i = j
            continue
        if ch.isalpha() or ch == "_":
            start_col = col
            j = i
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            word = source[i:j]
            kind = word if word in KEYWORDS else "IDENT"
            tokens.append(Token(kind, word, line, start_col))
            col += j - i
            i = j
            continue
        raise LexError(f"Unexpected character '{ch}' at line {line}:{col}")

    tokens.append(Token("EOF", "", line, col))
    return tokens
