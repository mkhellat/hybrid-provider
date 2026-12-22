#!/usr/bin/env python3
"""Fail when a named body source sits immediately beside its bibliography key.

``@bibref{KEY}`` is already the citation.  The printed name (and its
``@srcref``) is redundant when the next citation is that key and the
only text between them is whitespace, a table line break (``@*``), or
a section/table/algorithm locator that the name was only introducing
(optionally wrapped in parentheses).

Index lines, node titles, macros, menus, and examples are not body
prose and are ignored.  A section locator with more words before the
key stays: the name is then the host of that clause.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

BODY_FILES = (
    tuple(sorted(ROOT.glob("chap-*.texi")))
    + tuple(sorted(ROOT.glob("apx-*.texi")))
    + (ROOT / "composites-scope.texi",)
)

HEADING_RE = re.compile(
    r"^@(?:node|chapter|section|subsection|subsubsection|"
    r"unnumbered|unnumberedsec|unnumberedsubsec|subheading|heading|"
    r"majorheading|chapheading|cindex|c |menu)\b"
)
MACRO_BLOCK_RE = re.compile(r"@macro\b.*?@end macro", re.DOTALL)
EXAMPLE_RE = re.compile(
    r"@(?:example|verbatim|ignore|tex)\b.*?@end (?:example|verbatim|ignore|tex)",
    re.DOTALL,
)
MENU_RE = re.compile(r"@menu\b.*?@end menu", re.DOTALL)
LOCATOR_RE = re.compile(
    r"(?:[Ss]ection|[Tt]able|[Aa]lgorithm)"
    r"(?:@tie\{\}|[ \t])+"
    r"(?:@tie\{\}|[0-9A-Za-z.])+"
)
# @* is a forced line break in tables, not a word between the name and the key.
GAP_RE = re.compile(r"(?:[ \t\n]|@\*)*")

MLKEM_KEEP = "ML-KEM is @bibref{FIPS203}."
MLKEM_DROP = (
    "@srcref{https://doi.org/10.6028/NIST.FIPS.203, FIPS@tie{}203} "
    "@bibref{FIPS203}"
)


def matching_brace(text: str, open_at: int) -> int:
    """Return index of the closing brace matching text[open_at] == '{'."""
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def command_calls(text: str, name: str) -> list[tuple[int, int, str]]:
    """Find @name{...} calls, allowing nested braces. Return (start, end, inner)."""
    needle = f"@{name}{{"
    found: list[tuple[int, int, str]] = []
    pos = 0
    while True:
        start = text.find(needle, pos)
        if start < 0:
            break
        open_at = start + len(needle) - 1
        close_at = matching_brace(text, open_at)
        if close_at < 0:
            break
        found.append((start, close_at + 1, text[open_at + 1 : close_at]))
        pos = close_at + 1
    return found


def protected_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for cre in (MACRO_BLOCK_RE, EXAMPLE_RE, MENU_RE):
        spans.extend((m.start(), m.end()) for m in cre.finditer(text))
    for line_match in re.finditer(r"(?m)^.*$", text):
        line = line_match.group(0)
        if HEADING_RE.match(line.lstrip()):
            spans.append((line_match.start(), line_match.end()))
    return spans


def in_span(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


def line_of(text: str, idx: int) -> int:
    return text[:idx].count("\n") + 1


def redundant_pairs(text: str) -> list[tuple[int, str, str]]:
    """Return (line, kind, detail) for redundant name-plus-key pairs.

    kind is ``adjacent``, ``locator``, or ``paren``.
    """
    spans = protected_spans(text)
    bib_at = {start: (start, end, inner) for start, end, inner in command_calls(text, "bibref")}
    found: list[tuple[int, str, str]] = []
    for start, end, _inner in command_calls(text, "srcref"):
        if in_span(start, spans):
            continue
        rest = text[end:]
        gap = GAP_RE.match(rest)
        gap_len = gap.end() if gap else 0
        nxt = end + gap_len
        if gap_len > 0 and nxt in bib_at:
            _bs, _be, key = bib_at[nxt]
            found.append((line_of(text, start), "adjacent", key))
            continue
        before = text[:start]
        if re.search(r"\([ \t\n]*$", before):
            paren = re.match(
                r"[ \t]*(" + LOCATOR_RE.pattern + r")?[ \t]*\)[ \t\n]+",
                rest,
            )
            if paren:
                nxt = end + paren.end()
                if nxt in bib_at:
                    _bs, _be, key = bib_at[nxt]
                    found.append((line_of(text, start), "paren", key))
                    continue
        loc = re.match(r"[ \t\n]+(" + LOCATOR_RE.pattern + r")[ \t\n]+", rest)
        if loc:
            nxt = end + loc.end()
            if nxt in bib_at:
                _bs, _be, key = bib_at[nxt]
                found.append((line_of(text, start), "locator", key))
    return found


def main() -> int:
    errors: list[str] = []
    pair_total = 0
    for path in BODY_FILES:
        if not path.exists():
            errors.append(f"missing body file {path.name}")
            continue
        text = path.read_text(encoding="utf-8")
        pairs = redundant_pairs(text)
        pair_total += len(pairs)
        for line, kind, key in pairs:
            errors.append(
                f"{path.name}:{line}: @{kind} @srcref beside @bibref{{{key}}}"
            )

    terms_path = ROOT / "chap-02-terms.texi"
    terms = terms_path.read_text(encoding="utf-8") if terms_path.exists() else ""
    if MLKEM_KEEP not in terms:
        errors.append(
            "chap-02-terms.texi: missing exact sentence "
            f"{MLKEM_KEEP!r}"
        )
    if MLKEM_DROP in terms:
        errors.append(
            "chap-02-terms.texi: FIPS 203 name still sits beside "
            "@bibref{FIPS203}"
        )

    if errors:
        print("check_cite_dedupe: FAIL", file=sys.stderr)
        for err in errors:
            print(err, file=sys.stderr)
        print(f"{pair_total} redundant name-plus-key pair(s)", file=sys.stderr)
        return 1

    print(f"check_cite_dedupe: PASS (0 redundant pairs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
