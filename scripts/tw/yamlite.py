"""A small, safe YAML subset reader (standard library only) for detection-rule repositories.

Supports what Sigma, Splunk security_content, Azure Sentinel, MITRE CAR and LOLBAS files use:
block mappings and sequences, plain / single- / double-quoted scalars, block scalars (| and >
with chomping indicators), flow sequences and simple flow mappings, comments and document
markers. It never constructs objects or executes tags: every value is a str, list or dict
(plus None / bool / int / float for plain scalars). Anything it cannot read raises YamlError,
and callers quarantine that file instead of guessing.
"""
from __future__ import annotations

import re
from typing import Any


class YamlError(ValueError):
    pass


_INT = re.compile(r"^[-+]?(0|[1-9]\d*)$")
_FLOAT = re.compile(r"^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$")


def _strip_comment(s: str) -> str:
    """Remove a trailing comment outside quotes."""
    q = None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"" and (i == 0 or s[i - 1] in " \t[{,:"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _scalar(s: str) -> Any:
    s = s.strip()
    if not s:
        return None
    if s[0] == '"':
        if not s.endswith('"') or len(s) < 2:
            raise YamlError("unterminated double-quoted scalar")
        body = s[1:-1]
        out, i = [], 0
        esc = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/", "r": "\r", "0": "\0", " ": " "}
        while i < len(body):
            c = body[i]
            if c == "\\" and i + 1 < len(body):
                n = body[i + 1]
                if n in esc:
                    out.append(esc[n]); i += 2; continue
                if n == "u" and i + 5 < len(body) + 1:
                    try:
                        out.append(chr(int(body[i + 2:i + 6], 16))); i += 6; continue
                    except ValueError:
                        pass
                out.append(n); i += 2; continue
            out.append(c); i += 1
        return "".join(out)
    if s[0] == "'":
        if not s.endswith("'") or len(s) < 2:
            raise YamlError("unterminated single-quoted scalar")
        return s[1:-1].replace("''", "'")
    if s[0] == "[":
        return _flow_seq(s)
    if s[0] == "{":
        return _flow_map(s)
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if _INT.match(s):
        try:
            return int(s)
        except ValueError:
            return s
    if _FLOAT.match(s):
        return float(s)
    if s[0] in "&*!|>%@`":
        if s[0] in "!&":   # tags / anchors: keep the text, never interpret
            return s
        raise YamlError(f"unsupported scalar start {s[0]!r}")
    return s


def _split_flow(s: str) -> list[str]:
    parts, depth, q, cur = [], 0, None, []
    for i, ch in enumerate(s):
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "'\"" and not "".join(cur).strip():
            q = ch; cur.append(ch); continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    if q or depth:
        raise YamlError("unbalanced flow collection")
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


def _flow_seq(s: str) -> list:
    if not s.endswith("]"):
        raise YamlError("unterminated flow sequence")
    return [_scalar(p) for p in _split_flow(s[1:-1])]


def _flow_map(s: str) -> dict:
    if not s.endswith("}"):
        raise YamlError("unterminated flow mapping")
    out = {}
    for p in _split_flow(s[1:-1]):
        k, sep, v = p.partition(":")
        if not sep:
            raise YamlError("bad flow mapping entry")
        out[str(_scalar(k))] = _scalar(v)
    return out


_KEY = re.compile(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^'"\[\]{}#&*!|>%@`][^#]*?|[^\s'"#][^:#]*?)\s*:(?:\s+|$)(.*)$""")


class _Lines:
    def __init__(self, text: str):
        self.lines = []
        for raw in text.replace("\r\n", "\n").replace("\t", "    ").split("\n"):
            self.lines.append(raw)
        self.i = 0

    def peek(self):
        """Next meaningful line as (indent, content) without consuming; None at end."""
        j = self.i
        while j < len(self.lines):
            raw = self.lines[j]
            st = raw.strip()
            if not st or st.startswith("#") or st in ("---", "...") or st.startswith("%"):
                j += 1
                continue
            self.i = j
            return len(raw) - len(raw.lstrip(" ")), _strip_comment(raw.strip())
        self.i = j
        return None


def _block_scalar(L: _Lines, header: str, parent_indent: int) -> str:
    style = header[0]
    chomp = "-" if "-" in header else "+" if "+" in header else ""
    L.i += 1
    body, indent = [], None
    while L.i < len(L.lines):
        raw = L.lines[L.i]
        if raw.strip() == "":
            body.append("")
            L.i += 1
            continue
        ind = len(raw) - len(raw.lstrip(" "))
        if indent is None:
            if ind <= parent_indent:
                break
            indent = ind
        if ind < indent:
            break
        body.append(raw[indent:])
        L.i += 1
    while body and body[-1] == "" and chomp != "+":
        body.pop()
    if style == "|":
        text = "\n".join(body)
    else:
        text, para = [], []
        for b in body:
            if b == "":
                text.append(" ".join(para)); para = []
            else:
                para.append(b.strip())
        text.append(" ".join(para))
        text = "\n".join(t for t in text)
    return text if chomp == "-" else text + "\n"


def _multiline_plain(L: _Lines, first: str, indent: int) -> str:
    """Plain or quoted scalars continued on following, more-indented lines."""
    parts = [first]
    open_q = first[:1] if first[:1] in "'\"" and not (len(first) > 1 and first.endswith(first[0])) else None
    while True:
        nxt = L.i + 1
        if nxt >= len(L.lines):
            break
        raw = L.lines[nxt]
        if not raw.strip():
            if open_q:
                parts.append("\n"); L.i = nxt; continue
            break
        ind = len(raw) - len(raw.lstrip(" "))
        st = raw.strip()
        if ind <= indent and not open_q:
            break
        if not open_q and (_KEY.match(st) or st.startswith("- ") or st == "-" or st.startswith("#")):
            break
        parts.append(st)
        L.i = nxt
        if open_q and st.endswith(open_q) and not st.endswith("\\" + open_q):
            break
    joined = " ".join(p for p in parts if p != "\n")
    return joined


def _value(L: _Lines, rest: str, indent: int) -> Any:
    rest = rest.strip()
    if rest[:1] in "|>" and re.match(r"^[|>][-+0-9]*$", rest):
        return _block_scalar(L, rest, indent)
    if rest:
        if rest[0] in "[{" and not rest.endswith("]" if rest[0] == "[" else "}"):
            buf = rest
            while not buf.rstrip().endswith("]" if rest[0] == "[" else "}"):
                L.i += 1
                if L.i >= len(L.lines):
                    raise YamlError("unterminated flow collection")
                buf += " " + _strip_comment(L.lines[L.i].strip())
            L.i += 1
            return _scalar(buf)
        full = _multiline_plain(L, rest, indent)
        L.i += 1
        return _scalar(full)
    L.i += 1
    nxt = L.peek()
    if nxt is None:
        return None
    ind, content = nxt
    if ind > indent or (ind == indent and (content.startswith("- ") or content == "-")):
        return _node(L, ind)
    return None


def _node(L: _Lines, indent: int) -> Any:
    first = L.peek()
    if first is None:
        return None
    ind, content = first
    if content.startswith("- ") or content == "-":
        return _seq(L, ind)
    if _KEY.match(content):
        return _map(L, ind)
    full = _multiline_plain(L, content, ind - 1)
    L.i += 1
    return _scalar(full)


def _seq(L: _Lines, indent: int) -> list:
    out = []
    while True:
        nxt = L.peek()
        if nxt is None:
            break
        ind, content = nxt
        if ind != indent or not (content.startswith("- ") or content == "-"):
            if ind > indent:
                raise YamlError(f"line {L.i + 1}: bad indentation in sequence")
            break
        item = content[1:].strip()
        if not item:
            out.append(_value(L, "", indent))
            continue
        if item.startswith("- "):
            # nested sequence on the same line: rewrite the line and recurse
            L.lines[L.i] = " " * (indent + 2) + item
            out.append(_seq(L, indent + 2))
            continue
        m = _KEY.match(item) if not item[:1] in "'\"[{" or _KEY.match(item) else None
        if m and not item.startswith(("'", '"')) or (m and item[0] in "'\"" and item.find(":") > item.find(item[0], 1)):
            # mapping inside a sequence item: re-indent the first key and read the mapping
            L.lines[L.i] = " " * (indent + 2) + item
            out.append(_map(L, indent + 2))
            continue
        out.append(_value(L, item, indent))
    return out


def _map(L: _Lines, indent: int) -> dict:
    out: dict = {}
    while True:
        nxt = L.peek()
        if nxt is None:
            break
        ind, content = nxt
        if ind < indent:
            break
        if ind > indent:
            raise YamlError(f"line {L.i + 1}: bad indentation in mapping")
        if content.startswith("- "):
            break
        m = _KEY.match(content)
        if not m:
            raise YamlError(f"line {L.i + 1}: expected 'key: value'")
        key = _scalar(m.group(1))
        key = key if isinstance(key, str) else str(key)
        out[key] = _value(L, m.group(2), indent)
    return out


def loads(text: str) -> Any:
    """Parse the first YAML document in text."""
    if "\n---" in text.strip()[3:] and not text.lstrip().startswith("---"):
        text = text.split("\n---", 1)[0]
    L = _Lines(text)
    if L.peek() is None:
        return None
    v = _node(L, L.peek()[0])
    if L.peek() is not None and L.peek()[0] == 0 and L.lines[L.i].strip() not in ("---", "..."):
        raise YamlError(f"line {L.i + 1}: unexpected content")
    return v
