#!/usr/bin/env python3
"""Fail unless named body source mentions href to bibliography URLs.

Body bibliography keys already jump internally via ``@bibref{KEY}``.
Named source mentions next to them must also href to the external
source URL recorded in the bibliography (or an unambiguous GitHub /
RFC / NIST / IETF URL when the bibliography has no entry).

``@cindex`` entries, node/section titles, bibliography ``@uref``s,
``@bibref`` keys, file:line cites, OID strings, and ``@code{comp[0]}``
stay as they are.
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

HYBRID_E143B62 = "https://github.com/baentsch/hybrid-provider/tree/e143b62"
RFC10073 = "https://www.rfc-editor.org/rfc/rfc10073"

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
BIBREF_RE = re.compile(r"@bibref\{[^}]+\}")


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


def split_first_comma(inner: str) -> tuple[str, str | None]:
    depth = 0
    for i, ch in enumerate(inner):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == "," and depth == 0:
            return inner[:i].strip(), inner[i + 1 :].strip()
    return inner.strip(), None

# Named mentions that must href when they appear in body prose.
# Longer patterns first so RFC 10073 is not eaten by a shorter token.
RFC_NUMS = (
    "10073",
    "10082",
    "10024",
    "9955",
    "9794",
    "7696",
    "4949",
    "3552",
    "8032",
    "8017",
    "5915",
    "3279",
)
RFC_URL = {n: f"https://www.rfc-editor.org/rfc/rfc{n}" for n in RFC_NUMS}

FIPS_URL = {
    "203": "https://doi.org/10.6028/NIST.FIPS.203",
    "204": "https://doi.org/10.6028/NIST.FIPS.204",
    "202": "https://doi.org/10.6028/NIST.FIPS.202",
    "140-3": "https://doi.org/10.6028/NIST.FIPS.140-3",
}

COMMIT_URL = {
    "e143b62": "https://github.com/baentsch/hybrid-provider/tree/e143b62",
    "d636bc9": "https://github.com/baentsch/hybrid-provider/tree/d636bc9",
    "21b89a6": "https://github.com/baentsch/hybrid-provider/tree/21b89a6",
    "60982e4": "https://github.com/baentsch/hybrid-provider/tree/60982e4",
    "c4ed237": "https://github.com/openssl/openssl/tree/c4ed237",
    "5962c7b": "https://github.com/baentsch/hybrid-provider/tree/5962c7b",
}

# Demand-chapter PR 122 / issues 111/112 stay unlinked unless the
# surrounding sentence names the repository.  draft-23 is not the
# bibliography -24 URL.
LEAVE_UNLINKED = (
    "PR 122",
    "issues 111 and 112",
    "issue 111",
    "issue 112",
    "draft-23",
)


def body_paths() -> list[Path]:
    return [p for p in BODY_FILES if p.exists()]


def strip_protected(text: str) -> str:
    text = MACRO_BLOCK_RE.sub("", text)
    text = EXAMPLE_RE.sub("", text)
    text = MENU_RE.sub("", text)
    kept: list[str] = []
    for line in text.splitlines(keepends=True):
        if HEADING_RE.match(line.lstrip()):
            kept.append("\n" if line.endswith("\n") else "")
        else:
            kept.append(line)
    return "".join(kept)


def linked_spans(text: str) -> list[tuple[int, int, str, str]]:
    """Return (start, end, url, printed) for source hrefs."""
    spans: list[tuple[int, int, str, str]] = []
    for start, end, inner in command_calls(text, "srcref"):
        url, printed = split_first_comma(inner)
        spans.append((start, end, url, printed or url))
    for start, end, inner in command_calls(text, "uref"):
        url, printed = split_first_comma(inner)
        spans.append((start, end, url, printed or url))
    return spans


def covered(pos: int, spans: list[tuple[int, int, str, str]]) -> tuple[str, str] | None:
    for start, end, url, printed in spans:
        if start <= pos < end:
            return url, printed
    return None


def snapshot_e143b62_linked(intro: str) -> bool:
    """Snapshot body @code{e143b62} sits inside the hybrid-provider tree URL."""
    marker = "@node Snapshot"
    start = intro.find(marker)
    if start < 0:
        return False
    rest = intro[start:]
    end = rest.find("@node ", len(marker))
    section = rest if end < 0 else rest[:end]
    spans = linked_spans(section)
    for match in re.finditer(r"@code\{e143b62\}", section):
        hit = covered(match.start(), spans)
        if hit and hit[0] == HYBRID_E143B62:
            return True
    return False


def body_rfc10073_linked() -> bool:
    pattern = re.compile(r"RFC(?:@tie\{\}| )10073")
    for path in body_paths():
        text = strip_protected(path.read_text(encoding="utf-8"))
        spans = linked_spans(text)
        for match in pattern.finditer(text):
            hit = covered(match.start(), spans)
            if hit and hit[0] == RFC10073:
                return True
    return False


def c4_rfc_linked(lamps: str) -> bool:
    marker = "@node C4 One key"
    start = lamps.find(marker)
    if start < 0:
        return False
    rest = lamps[start:]
    end = rest.find("@node ", len(marker))
    section = rest if end < 0 else rest[:end]
    if "RFC 10073" not in section or "Section 9.1" not in section:
        return False
    spans = linked_spans(section)
    rfc_at = section.find("RFC 10073")
    if rfc_at < 0:
        return False
    hit = covered(rfc_at, spans)
    return bool(hit and hit[0] == RFC10073)


def leftover_plain_mentions(text: str) -> list[str]:
    """Named body mentions that are still plain text."""
    cleaned = BIBREF_RE.sub("", text)
    spans = linked_spans(cleaned)
    found: list[str] = []

    patterns: list[tuple[re.Pattern[str], str]] = []
    for num in RFC_NUMS:
        patterns.append((re.compile(rf"RFC(?:@tie\{{\}}| ){num}"), RFC_URL[num]))
    patterns.append((re.compile(r"FIPS(?:@tie\{\}| )204"), FIPS_URL["204"]))
    patterns.append((re.compile(r"FIPS(?:@tie\{\}| )203"), FIPS_URL["203"]))
    patterns.append((re.compile(r"FIPS(?:@tie\{\}| )202"), FIPS_URL["202"]))
    patterns.append((re.compile(r"FIPS 140-3"), FIPS_URL["140-3"]))
    patterns.append(
        (
            re.compile(r"SP 800-227"),
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf",
        )
    )
    patterns.append(
        (
            re.compile(r"NIST IR 8610"),
            "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf",
        )
    )
    patterns.append((re.compile(r"\(IR 8545\)"), "https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8545.pdf"))
    for hash_, url in COMMIT_URL.items():
        patterns.append((re.compile(rf"@code\{{{hash_}\}}"), url))
        patterns.append((re.compile(rf"(?<![0-9a-f]){hash_}(?![0-9a-f])"), url))
    patterns.append(
        (
            re.compile(r"ePrint 2026/1416"),
            "https://eprint.iacr.org/2026/1416",
        )
    )
    patterns.append(
        (
            re.compile(r"ePrint 2026/237"),
            "https://eprint.iacr.org/2026/237",
        )
    )
    patterns.append(
        (
            re.compile(r"ePrint 2026/2181"),
            "https://eprint.iacr.org/2026/2181",
        )
    )
    patterns.append(
        (
            re.compile(r"arXiv 2607\.20800"),
            "https://arxiv.org/abs/2607.20800",
        )
    )
    patterns.append(
        (
            re.compile(r"arXiv 2511\.00111"),
            "https://arxiv.org/abs/2511.00111",
        )
    )

    for cre, url in patterns:
        for match in cre.finditer(cleaned):
            snippet = match.group(0)
            if any(token in snippet for token in LEAVE_UNLINKED):
                continue
            hit = covered(match.start(), spans)
            if hit and hit[0] == url:
                continue
            # Bare hashes inside @code{...} are already checked via @code.
            if re.fullmatch(r"[0-9a-f]{7}", snippet):
                before = cleaned[max(0, match.start() - 6) : match.start()]
                if before.endswith("@code{"):
                    continue
            line = cleaned[: match.start()].count("\n") + 1
            found.append(f"line {line}: unlinked {snippet!r}")
    return found


def main() -> int:
    errors: list[str] = []

    intro = (ROOT / "chap-01-introduction.texi").read_text(encoding="utf-8")
    lamps = (ROOT / "chap-04-lamps-adds.texi").read_text(encoding="utf-8")
    terms = (ROOT / "chap-02-terms.texi").read_text(encoding="utf-8")
    master = (ROOT / "composites-scope.texi").read_text(encoding="utf-8")
    normative = (ROOT / "refs-normative.texi").read_text(encoding="utf-8")

    if not snapshot_e143b62_linked(intro):
        errors.append(
            "chap-01-introduction.texi: Snapshot @code{e143b62} is not "
            f"inside a source URL to {HYBRID_E143B62}"
        )

    if not body_rfc10073_linked():
        errors.append(
            "body RFC 10073 / RFC@tie{}10073 mention is not inside a "
            f"source URL to {RFC10073}"
        )

    if "RFC 10073" not in lamps or "Section 9.1" not in lamps:
        errors.append(
            "chap-04-lamps-adds.texi: C4 RFC 10073 Section 9.1 mention missing"
        )
    elif not c4_rfc_linked(lamps):
        errors.append(
            "chap-04-lamps-adds.texi: C4 (RFC 10073 Section 9.1) does not "
            f"link the RFC identifier to {RFC10073}"
        )

    if "@cindex RFC 10073" not in terms:
        errors.append("chap-02-terms.texi: @cindex RFC 10073 was removed")
    if re.search(r"@cindex .*@srcref\{.*RFC 10073", terms):
        errors.append("chap-02-terms.texi: @cindex RFC 10073 must stay unlinked")
    if "@cindex RFC 10073" in terms:
        for line in terms.splitlines():
            if line.startswith("@cindex RFC 10073") and (
                "@srcref" in line or "@uref" in line
            ):
                errors.append(
                    "chap-02-terms.texi: @cindex RFC 10073 must stay unlinked"
                )

    if "@uref{https://www.rfc-editor.org/rfc/rfc10073}" not in normative:
        errors.append(
            "refs-normative.texi: bibliography "
            "@uref{https://www.rfc-editor.org/rfc/rfc10073} is missing"
        )

    body_all = "\n".join(p.read_text(encoding="utf-8") for p in body_paths())
    if "@bibref{RFC10073}" not in body_all:
        errors.append("body: existing @bibref{RFC10073} is missing")
    if "@bibref{HYBRID-e143b62}" not in intro:
        errors.append(
            "chap-01-introduction.texi: existing @bibref{HYBRID-e143b62} "
            "is missing"
        )

    if "@code{comp[0]}" not in lamps:
        errors.append("chap-04-lamps-adds.texi: @code{comp[0]} was changed")
    if "@code{comp[1]}" not in lamps:
        errors.append("chap-04-lamps-adds.texi: @code{comp[1]} was changed")

    if "@macro srcref" not in master and "@macro rfcref" not in master:
        errors.append(
            "composites-scope.texi: missing source-link macro "
            "(@srcref or named equivalents)"
        )

    leftover_total = 0
    for path in body_paths():
        text = strip_protected(path.read_text(encoding="utf-8"))
        leftover = leftover_plain_mentions(text)
        leftover_total += len(leftover)
        for item in leftover:
            errors.append(f"{path.name}:{item}")

    if leftover_total:
        errors.append(f"{leftover_total} named body mention(s) remain unlinked")

    if errors:
        print("check_source_links: FAIL", file=sys.stderr)
        for err in errors:
            print(err, file=sys.stderr)
        return 1

    print("check_source_links: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
