#!/usr/bin/env python3
"""TCB LOC counter that skips Verus ghost code (used by the "TCB v2 full-path LOC ceiling" gate in ci.yml).

A line is NOT counted only if it lies entirely inside one of these ghost spans (everything else is counted exactly
like `wc -l`, comments and blank lines included):
  * a whole file whose first item-level token is the inner attribute `#![cfg(verus_keep_ghost)]`;
  * an ITEM preceded by `#[cfg(verus_keep_ghost)]` (the item kinds listed in ITEM_KW, or a macro invocation item);
  * an attribute `#[cfg_attr(verus_keep_ghost, ..)]` / `#![cfg_attr(verus_keep_ghost, ..)]`;
  * a `proof!{..}` call, but only in a file that defines the no-op
    `#[cfg(not(verus_keep_ghost))] macro_rules! proof { ($($ghost:tt)*) => {}; }`.
`verus_keep_ghost` is set only by the Verus driver, so none of this exists in a cargo build.

Robustness: the scan is token-aware (comments, strings, raw strings, char literals vs lifetimes), the cfg must be
exactly `verus_keep_ghost` (`not(..)`, `any(..)`, `all(..)` are NOT ghost), and a `#[cfg(verus_keep_ghost)]` on
anything that is not a recognised item (a statement, match arm, field, ..) is an ERROR (exit 2), never silently
excluded. The final guarantee is mechanical: `--strip-to DIR` writes each file with its ghost spans removed, and
scripts/tcb_ghost_mir_check.sh requires the crate built from the stripped files to have the SAME MIR as the real
crate; any executable code inside an excluded span changes the MIR (or breaks the build) and fails the gate.
Self-test: scripts/tcb_exec_loc_selftest.py.

Usage: tcb_exec_loc.py [--strip-to DIR] [--count] FILE...
  default: a table (total, ghost, counted) per file and a TOTAL line; --count: print only the counted total.
"""
import os
import re
import sys

ITEM_KW = {"fn", "mod", "use", "struct", "enum", "const", "static", "impl", "trait", "type", "union", "extern",
           "unsafe", "async"}
NOOP_PROOF = re.compile(r"#\[cfg\(not\(verus_keep_ghost\)\)\]\s*macro_rules!\s*proof\s*\{\s*\(\s*\$\(\s*\$ghost\s*:"
                        r"\s*tt\s*\)\s*\*\s*\)\s*=>\s*\{\s*\}\s*;?\s*\}")
OPEN, CLOSE = "([{", ")]}"


class GhostError(Exception):
    pass


class Scanner:
    """Walks the source, giving the next CODE position (skipping comments and literals)."""

    def __init__(self, s):
        self.s = s

    def skip_literal_or_comment(self, i):
        """If a comment/literal starts at i, return the index after it; else None."""
        s, n = self.s, len(self.s)
        if s.startswith("//", i):
            j = s.find("\n", i)
            return n if j < 0 else j
        if s.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if s.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif s.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            if depth:
                raise GhostError("unterminated block comment")
            return j
        prev_ident = i > 0 and (s[i - 1].isalnum() or s[i - 1] == "_")
        m = re.compile(r"b?r(#*)\"").match(s, i)
        if m and not prev_ident:
            end = s.find('"' + m.group(1), m.end())
            if end < 0:
                raise GhostError("unterminated raw string")
            return end + 1 + len(m.group(1))
        if s[i] == '"' or (s.startswith('b"', i) and not prev_ident):
            j = i + (2 if s[i] == "b" else 1)
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                raise GhostError("unterminated string")
            return j + 1
        if s[i] == "'" or (s.startswith("b'", i) and not prev_ident):
            j = i + (2 if s[i] == "b" else 1)
            if j < n and s[j] == "\\":
                k = s.find("'", j + 2)
                if k < 0:
                    raise GhostError("unterminated char literal")
                return k + 1
            if j + 1 < n and s[j + 1] == "'":
                return j + 2  # 'x'
            return None  # a lifetime / label
        return None

    def code_positions(self, i):
        n = len(self.s)
        while i < n:
            j = self.skip_literal_or_comment(i)
            if j is not None:
                i = j
                continue
            yield i
            i += 1

    def match_close(self, i):
        """s[i] is an opening bracket; return index after its matching close."""
        stack = []
        for p in self.code_positions(i):
            c = self.s[p]
            if c in OPEN:
                stack.append(CLOSE[OPEN.index(c)])
            elif c in CLOSE:
                if not stack or stack.pop() != c:
                    raise GhostError(f"unbalanced '{c}' at offset {p}")
                if not stack:
                    return p + 1
        raise GhostError("unbalanced brackets")

    def next_code(self, i):
        for p in self.code_positions(i):
            if not self.s[p].isspace():
                return p
        return len(self.s)


def attr_text(sc, i):
    """At '#': return (end, normalized text) of the attribute, or None."""
    s = sc.s
    j = i + 1
    if s.startswith("!", j):
        j += 1
    j = sc.next_code(j)
    if j >= len(s) or s[j] != "[":
        return None
    end = sc.match_close(j)
    return end, re.sub(r"\s+", "", s[i:end])


def item_end(sc, i):
    """Index after the item starting at i (after its attributes). Raises GhostError if it is not an item."""
    s = sc.s
    # further outer attributes
    while True:
        i = sc.next_code(i)
        if s.startswith("#", i) and not s.startswith("#!", i):
            a = attr_text(sc, i)
            if a is None:
                raise GhostError("malformed attribute")
            i = a[0]
            continue
        break
    m = re.compile(r"pub(\s*\([^)]*\))?\s+").match(s, i)
    if m:
        i = m.end()
    m = re.compile(r"[A-Za-z_][A-Za-z0-9_]*").match(s, i)
    if not m:
        raise GhostError(f"cfg(verus_keep_ghost) on a non-item at offset {i}")
    word = m.group(0)
    after = sc.next_code(m.end())
    if word not in ITEM_KW:
        if after < len(s) and s[after] == "!":  # macro invocation item: name! {..} / name!(..); / name![..];
            k = sc.next_code(after + 1)
            if k < len(s) and s[k] in OPEN:
                e = sc.match_close(k)
                k2 = sc.next_code(e)
                return k2 + 1 if s[k] != "{" and k2 < len(s) and s[k2] == ";" else e
        raise GhostError(f"cfg(verus_keep_ghost) on a non-item ('{word}') at offset {i}")
    brace_item = word in {"fn", "mod", "struct", "enum", "impl", "trait", "union", "extern", "unsafe", "async"}
    depth = 0
    for p in sc.code_positions(i):
        c = s[p]
        if c == ";" and depth == 0:
            return p + 1
        if c in OPEN:
            if c == "{" and depth == 0 and brace_item:
                return sc.match_close(p)
            depth += 1
        elif c in CLOSE:
            depth -= 1
            if depth < 0:
                raise GhostError(f"item runs past its enclosing block at offset {p}")
    raise GhostError("item has no end")


def ghost_spans(src):
    sc = Scanner(src)
    s = src
    # ghost-only file: `#![cfg(verus_keep_ghost)]` before any item
    i = 0
    while True:
        i = sc.next_code(i)
        if s.startswith("#!", i):
            a = attr_text(sc, i)
            if a and a[1] == "#![cfg(verus_keep_ghost)]":
                return [(0, len(s))]
            if a:
                i = a[0]
                continue
        break
    noop_proof = bool(NOOP_PROOF.search(s))
    spans = []
    i = 0
    gen = sc.code_positions(0)
    while True:
        p = next((q for q in gen if q >= i), None)
        if p is None:
            break
        if s[p] == "#":
            a = attr_text(sc, p)
            if a:
                end, txt = a
                if txt == "#[cfg(verus_keep_ghost)]":
                    end = item_end(sc, end)
                    spans.append((p, end))
                elif txt.startswith(("#[cfg_attr(verus_keep_ghost,", "#![cfg_attr(verus_keep_ghost,")):
                    spans.append((p, end))
                i = end
                gen = sc.code_positions(end)
                continue
        if noop_proof and s.startswith("proof!", p) and (p == 0 or not (s[p - 1].isalnum() or s[p - 1] == "_")):
            k = sc.next_code(p + 6)
            if k < len(s) and s[k] in OPEN:
                end = sc.match_close(k)
                k2 = sc.next_code(end)
                if k2 < len(s) and s[k2] == ";":
                    end = k2 + 1
                spans.append((p, end))
                i = end
                gen = sc.code_positions(end)
                continue
        i = p + 1
    return spans


def widen(src, spans):
    """Extend a span to whole lines when only whitespace (or a trailing // comment) shares its first/last line."""
    out = []
    for a, b in spans:
        ls = src.rfind("\n", 0, a) + 1
        if src[ls:a].strip() == "":
            a = ls
        le = src.find("\n", b)
        le = len(src) if le < 0 else le
        rest = src[b:le].strip()
        if rest == "" or rest.startswith("//"):
            b = min(le + 1, len(src))
        out.append((a, b))
    return out


def strip(src):
    spans = widen(src, ghost_spans(src))
    res, last = [], 0
    for a, b in sorted(spans):
        if a < last:
            raise GhostError("overlapping ghost spans")
        res.append(src[last:a])
        last = b
    res.append(src[last:])
    return "".join(res)


def nlines(t):
    return t.count("\n")


def main(argv):
    strip_to, count_only, files = None, False, []
    it = iter(argv)
    for a in it:
        if a == "--strip-to":
            strip_to = next(it)
        elif a == "--count":
            count_only = True
        else:
            files.append(a)
    total = 0
    rows = []
    for f in files:
        src = open(f, encoding="utf-8", newline="").read().replace("\r\n", "\n")
        try:
            stripped = strip(src)
        except GhostError as e:
            print(f"ERROR {f}: {e}", file=sys.stderr)
            return 2
        if strip_to:
            os.makedirs(strip_to, exist_ok=True)
            with open(os.path.join(strip_to, os.path.basename(f)), "w", encoding="utf-8", newline="\n") as o:
                o.write(stripped)
        n, c = nlines(src), nlines(stripped)
        total += c
        rows.append((f, n, n - c, c))
    if count_only:
        print(total)
    else:
        for f, n, g, c in rows:
            print(f"  {os.path.basename(f):14s} lines {n:5d}  ghost {g:5d}  counted {c:5d}")
        print(f"  TOTAL counted {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
