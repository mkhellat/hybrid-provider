#!/usr/bin/env python3
"""Fail unless body bibliography keys use the Info-capable citation macro.

In-text citations must be ``@bibref{KEY}``.  The macro in
``composites-scope.texi`` expands to ``@ref{KEY, [KEY]}`` in Info and
``@link{KEY, [KEY]}`` in HTML and TeX, so Info gets a real ``*note``
jump while HTML/PDF keep the printed form ``[KEY]`` with no page
number.

``@cite`` cannot be the macro name: that command is already used for
bibliography titles.  Bibliography ``@item [KEY]`` labels and
``@anchor{KEY}`` destinations stay as they are.  Array tokens such as
``@code{comp[0]}`` are not citations.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

BIB_FILES = (
    ROOT / "refs-normative.texi",
    ROOT / "refs-informative.texi",
)
BODY_FILES = (
    tuple(sorted(ROOT.glob("chap-*.texi")))
    + tuple(sorted(ROOT.glob("apx-*.texi")))
    + (ROOT / "composites-scope.texi",)
)

ANCHOR_RE = re.compile(r"@anchor\{([^}]+)\}")
CITE_RE = re.compile(r"\[([^\[\]]+)\]")
SNAPSHOT_REF = "@bibref{HYBRID-e143b62}"


def load_anchors() -> set[str]:
    anchors: set[str] = set()
    for path in BIB_FILES:
        anchors.update(ANCHOR_RE.findall(path.read_text(encoding="utf-8")))
    return anchors


def live_ref(key: str) -> str:
    return f"@bibref{{{key}}}"


def info_incapable_forms(key: str) -> tuple[str, ...]:
    return (
        f"@link{{{key}, [{key}]}}",
        f"@link{{{key}, @w{{[{key}]}}}}",
        f"@ref{{{key}, @w{{[{key}]}}}}",
        f"@ref{{{key},,@w{{[{key}]}}}}",
        f"@ref{{{key}}}",
        f"@cite{{{key}}}",
    )


def strip_live_refs(text: str, anchors: set[str]) -> str:
    for key in sorted(anchors, key=len, reverse=True):
        text = text.replace(live_ref(key), "")
    return text


def remaining_literal_cites(text: str, anchors: set[str]) -> list[tuple[int, str]]:
    leftover = strip_live_refs(text, anchors)
    found: list[tuple[int, str]] = []
    for match in CITE_RE.finditer(leftover):
        key = match.group(1)
        if key in anchors:
            line = leftover[: match.start()].count("\n") + 1
            found.append((line, key))
    return found


MACRO_BLOCK_RE = re.compile(
    r"@macro bibref \{key\}.*?@end macro",
    re.DOTALL,
)


def strip_macro_block(text: str) -> str:
    """Drop the citation macro so its [\\key\\] template is not a body cite."""
    return MACRO_BLOCK_RE.sub("", text)


def unmatched_body_keys(text: str, anchors: set[str]) -> list[tuple[int, str]]:
    """Body [KEY] tokens that look like citation keys but have no anchor."""
    found: list[tuple[int, str]] = []
    stripped = strip_live_refs(text, anchors)
    keyish = re.compile(r"^[A-Za-z][A-Za-z0-9._+-]*$")
    for match in CITE_RE.finditer(stripped):
        key = match.group(1)
        if keyish.match(key) and key not in anchors:
            line = stripped[: match.start()].count("\n") + 1
            found.append((line, key))
    return found


def main() -> int:
    errors: list[str] = []
    anchors = load_anchors()
    if not anchors:
        errors.append("no bibliography @anchor destinations found")

    master = (ROOT / "composites-scope.texi").read_text(encoding="utf-8")
    if "@macro bibref" not in master:
        errors.append("composites-scope.texi: missing @macro bibref")
    if "@inlinefmt{info, @ref{\\key\\, [\\key\\]}}" not in master:
        errors.append(
            "composites-scope.texi: bibref must emit Info "
            "@ref{\\key\\, [\\key\\]}"
        )
    if "@inlinefmt{html, @link{\\key\\, [\\key\\]}}" not in master:
        errors.append(
            "composites-scope.texi: bibref must emit HTML "
            "@link{\\key\\, [\\key\\]}"
        )
    if "@inlinefmt{tex, @link{\\key\\, [\\key\\]}}" not in master:
        errors.append(
            "composites-scope.texi: bibref must emit TeX "
            "@link{\\key\\, [\\key\\]}"
        )
    if "@macro cite" in master:
        errors.append(
            "composites-scope.texi: do not redefine @cite; bibliography "
            "titles already use that command"
        )

    remaining_total = 0
    converted_total = 0
    bare_link_total = 0
    for path in BODY_FILES:
        if not path.exists():
            errors.append(f"missing body file {path.name}")
            continue
        text = strip_macro_block(path.read_text(encoding="utf-8"))
        converted_total += sum(text.count(live_ref(key)) for key in anchors)
        leftover = remaining_literal_cites(text, anchors)
        remaining_total += len(leftover)
        for line, key in leftover:
            errors.append(
                f"{path.name}:{line}: literal citation [{key}] "
                f"is not {live_ref(key)}"
            )
        for key in anchors:
            for form in info_incapable_forms(key):
                count = text.count(form)
                if count:
                    bare_link_total += count
                    errors.append(
                        f"{path.name}: leftover {form} ({count}); "
                        f"citations must be {live_ref(key)}"
                    )
            if f"@w{{[{key}]}}" in text:
                errors.append(
                    f"{path.name}: citation label [{key}] is still wrapped "
                    "in @w; long keys must be able to break at hyphens"
                )
        for line, key in unmatched_body_keys(text, anchors):
            errors.append(
                f"{path.name}:{line}: body [{key}] has no matching "
                f"bibliography @anchor{{{key}}}"
            )

    intro = (ROOT / "chap-01-introduction.texi").read_text(encoding="utf-8")
    if SNAPSHOT_REF not in intro:
        errors.append(
            "chap-01-introduction.texi: Snapshot sentence must use "
            f"{SNAPSHOT_REF}"
        )
    if "[HYBRID-e143b62]" in strip_live_refs(intro, anchors):
        errors.append(
            "chap-01-introduction.texi: Snapshot key remains a literal "
            "[HYBRID-e143b62]"
        )

    normative = (ROOT / "refs-normative.texi").read_text(encoding="utf-8")
    if "@item [HYBRID-e143b62]" not in normative:
        errors.append(
            "refs-normative.texi: missing bibliography label "
            "@item [HYBRID-e143b62]"
        )
    if "@anchor{HYBRID-e143b62}" not in normative:
        errors.append(
            "refs-normative.texi: missing destination @anchor{HYBRID-e143b62}"
        )

    lamps = (ROOT / "chap-04-lamps-adds.texi").read_text(encoding="utf-8")
    if "@code{comp[0]}" not in lamps:
        errors.append("chap-04-lamps-adds.texi: @code{comp[0]} was changed")
    if "@code{comp[1]}" not in lamps:
        errors.append("chap-04-lamps-adds.texi: @code{comp[1]} was changed")

    if remaining_total:
        errors.append(
            f"{remaining_total} body bibliography citation(s) are still "
            "literal [KEY] rather than @bibref{{KEY}}"
        )

    if bare_link_total:
        errors.append(
            f"{bare_link_total} body citation(s) still use an Info-incapable "
            "form rather than @bibref{{KEY}}"
        )

    if converted_total != 230:
        errors.append(
            f"expected 230 live body citations, found {converted_total}"
        )

    if errors:
        print("check_citations: FAIL", file=sys.stderr)
        for err in errors:
            print(err, file=sys.stderr)
        print(
            f"converted live cites: {converted_total}; "
            f"literal body keys: {remaining_total}; "
            f"Info-incapable forms: {bare_link_total}",
            file=sys.stderr,
        )
        return 1

    print(
        "check_citations: PASS "
        f"({converted_total} live body cites, 0 literal body keys)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
