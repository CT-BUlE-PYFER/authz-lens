"""Minimal PHP tokenizer with zero dependencies.

It is deliberately small: AuthzLens only needs to see identifiers, variables,
string literals and punctuation in order, not a full AST. Comments and HTML
outside ``<?php ... ?>`` are dropped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List

__all__ = ["Token", "tokenize", "unquote"]


@dataclass(slots=True)
class Token:
    kind: str  # id | var | str | num | op
    text: str
    line: int

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"{self.kind}:{self.text!r}@{self.line}"


_OPEN_TAG = re.compile(r"<\?(?:php|phtml|=)?", re.IGNORECASE)
_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1\r?\n")
_MULTI_OPS = {
    "===", "!==", "...", "<=>", "??=", "**=", "?:",
    "->", "=>", "::", "==", "!=", "<>", "<=", ">=", "&&", "||",
    "+=", "-=", "*=", "/=", ".=", "%=", "??", "?->", "++", "--", "**",
    "<<", ">>", "=&",
}


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_" or ord(ch) >= 0x80


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_" or ord(ch) >= 0x80


def tokenize(src: str) -> List[Token]:
    """Tokenize PHP source (may contain inline HTML)."""
    toks: List[Token] = []
    i, n, line = 0, len(src), 1
    append = toks.append

    while i < n:
        c = src[i]

        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v":
            i += 1
            continue

        if c == "<" and i + 1 < n and src[i + 1] == "?":
            m = _OPEN_TAG.match(src, i)
            i = m.end() if m else i + 2
            continue
        if c == "?" and i + 1 < n and src[i + 1] == ">":
            i += 2
            continue

        # comments -------------------------------------------------------
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "#" and not (i + 1 < n and src[i + 1] == "["):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            end = n if j < 0 else j + 2
            line += src.count("\n", i, end)
            i = end
            continue

        # heredoc / nowdoc ----------------------------------------------
        if c == "<" and src.startswith("<<<", i):
            m = _HEREDOC.match(src, i)
            if m:
                label = m.group(2)
                start_line = line
                body_start = m.end()
                term = re.compile(r"(?m)^[ \t]*" + re.escape(label) + r"\b")
                mm = term.search(src, body_start)
                end = mm.end() if mm else n
                seg = src[i:end]
                append(Token("str", seg, start_line))
                line += seg.count("\n")
                i = end
                continue

        # strings --------------------------------------------------------
        if c in ("'", '"', "`"):
            q = c
            j = i + 1
            while j < n:
                ch = src[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == q:
                    break
                j += 1
            end = j + 1 if j < n else n
            seg = src[i:end]
            append(Token("str", seg, line))
            line += seg.count("\n")
            i = end
            continue

        # variables ------------------------------------------------------
        if c == "$" and i + 1 < n and _is_ident_start(src[i + 1]):
            j = i + 2
            while j < n and _is_ident_char(src[j]):
                j += 1
            append(Token("var", src[i:j], line))
            i = j
            continue

        # identifiers ----------------------------------------------------
        if _is_ident_start(c):
            j = i + 1
            while j < n and _is_ident_char(src[j]):
                j += 1
            append(Token("id", src[i:j], line))
            i = j
            continue

        # numbers --------------------------------------------------------
        if c.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "._"):
                j += 1
            append(Token("num", src[i:j], line))
            i = j
            continue

        # operators ------------------------------------------------------
        three = src[i:i + 3]
        two = src[i:i + 2]
        if three in _MULTI_OPS:
            append(Token("op", three, line))
            i += 3
            continue
        if two in _MULTI_OPS:
            append(Token("op", two, line))
            i += 2
            continue
        append(Token("op", c, line))
        i += 1

    return toks


def unquote(raw: str) -> str:
    """Return the inner text of a PHP string literal token."""
    if len(raw) >= 2 and raw[0] in "'\"" and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw