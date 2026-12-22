#!/usr/bin/env python3
"""Convert verbatim TeX math in GNU Info output to readable Unicode.

PDF and HTML keep the TeX in @math / @displaymath.  makeinfo leaves that
TeX unchanged in Info, and console Info cannot show INFO_MATH_IMAGES.
This script rewrites the math after makeinfo so `info` shows plain text.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

BLACKBOARD = {
    "A": "𝔸",
    "B": "𝔹",
    "C": "ℂ",
    "D": "𝔻",
    "E": "𝔼",
    "F": "𝔽",
    "G": "𝔾",
    "H": "ℍ",
    "I": "𝕀",
    "J": "𝕁",
    "K": "𝕂",
    "L": "𝕃",
    "M": "𝕄",
    "N": "ℕ",
    "O": "𝕆",
    "P": "ℙ",
    "Q": "ℚ",
    "R": "ℝ",
    "S": "𝕊",
    "T": "𝕋",
    "U": "𝕌",
    "V": "𝕍",
    "W": "𝕎",
    "X": "𝕏",
    "Y": "𝕐",
    "Z": "ℤ",
}

GREEK = {
    "sigma": "σ",
    "Sigma": "Σ",
    "xi": "ξ",
    "ell": "ℓ",
    "tau": "τ",
    "eta": "η",
    "lambda": "λ",
    "gamma": "γ",
    "omega": "ω",
    "epsilon": "ε",
    "Pi": "Π",
}

SYMBOLS = {
    "in": "∈",
    "times": "×",
    "colon": ":",
    "to": "→",
    "bot": "⊥",
    "cup": "∪",
    "bigcup": "⋃",
    "qquad": "  ",
    "leftarrow": "←",
    "oplus": "⊕",
    "cdot": "·",
    "land": "∧",
    "neq": "≠",
    "lvert": "|",
    "rvert": "|",
    "lceil": "⌈",
    "rceil": "⌉",
    "le": "≤",
    "iff": "⇔",
    "lesssim": "≲",
    "min": "min",
    "ldots": "…",
    "perp": "⊥",
    "mid": "|",
}

FONT_COMMANDS = {"mathrm", "mathit", "mathsf", "mathcal", "mathbf", "text"}
DROP_COMMANDS = {"bigl", "bigr", "Bigl", "Bigr", "left", "right"}
TEX_COMMAND_RE = re.compile(
    r"\\(mathbb|mathrm|mathit|mathsf|mathcal|mathbf|text|"
    r"sigma|Sigma|xi|ell|tau|eta|lambda|gamma|omega|epsilon|Pi|"
    r"bigcup|qquad|leftarrow|lesssim|lvert|rvert|lceil|rceil|"
    r"times|colon|oplus|cdot|bigl|bigr|perp|land|neq|iff|min|"
    r"ldots|bot|cup|not|Sigma|sigma|le|to|in|Pi)"
)
INFO_TEX_LEFTOVER_RE = re.compile(
    r"\\(mathbb|mathrm|mathit|mathsf|mathcal)\b"
)


class TexParser:
    def __init__(self, source: str) -> None:
        self.s = source
        self.i = 0
        self.n = len(source)

    def peek(self) -> str:
        return self.s[self.i] if self.i < self.n else ""

    def parse(self) -> str:
        return self._parse_until(None)

    def _parse_until(self, end: str | None) -> str:
        parts: list[str] = []
        while self.i < self.n:
            ch = self.peek()
            if end is not None and ch == end:
                break
            if ch == "\\":
                parts.append(self._parse_escape())
            elif ch == "{":
                self.i += 1
                inner = self._parse_until("}")
                if self.peek() == "}":
                    self.i += 1
                parts.append(inner)
            elif ch == "}":
                break
            elif ch in "_^":
                parts.append(self._parse_script(ch))
            elif ch == "\n":
                self.i += 1
                parts.append("\n")
            else:
                parts.append(ch)
                self.i += 1
        return self._join(parts)

    def _parse_escape(self) -> str:
        self.i += 1
        if self.i >= self.n:
            return "\\"
        ch = self.s[self.i]
        if ch in "{}$%&#_":
            self.i += 1
            return ch
        if ch in ",; ":
            self.i += 1
            return " "
        if ch == "|":
            self.i += 1
            return "‖"
        if ch == "\\":
            self.i += 1
            return "\n"
        if not ch.isalpha():
            self.i += 1
            return ch
        start = self.i
        while self.i < self.n and self.s[self.i].isalpha():
            self.i += 1
        name = self.s[start:self.i]
        if name in DROP_COMMANDS:
            return ""
        if name == "not":
            nxt = self._parse_next_atom()
            if nxt == "⊥":
                return " ⟂̸"
            return "¬" + nxt
        if name == "mathbb":
            arg = self._parse_required_arg()
            if len(arg) == 1 and arg in BLACKBOARD:
                return BLACKBOARD[arg]
            return arg
        if name in FONT_COMMANDS:
            return self._parse_required_arg()
        if name in GREEK:
            return GREEK[name]
        if name in SYMBOLS:
            return SYMBOLS[name]
        # Unknown command: keep a readable name without the backslash.
        return name

    def _parse_required_arg(self) -> str:
        self._skip_spaces_not_newlines()
        if self.peek() == "{":
            self.i += 1
            inner = self._parse_until("}")
            if self.peek() == "}":
                self.i += 1
            return inner
        if self.peek() == "\\":
            return self._parse_escape()
        if self.i < self.n:
            ch = self.s[self.i]
            self.i += 1
            return ch
        return ""

    def _parse_next_atom(self) -> str:
        self._skip_spaces_not_newlines()
        if self.peek() == "\\":
            return self._parse_escape()
        if self.peek() == "{":
            return self._parse_required_arg()
        if self.i < self.n:
            ch = self.s[self.i]
            self.i += 1
            return ch
        return ""

    def _parse_script(self, marker: str) -> str:
        self.i += 1
        self._skip_spaces_not_newlines()
        if self.peek() == "{":
            self.i += 1
            inner = self._parse_until("}")
            if self.peek() == "}":
                self.i += 1
        elif self.peek() == "\\":
            inner = self._parse_escape()
        elif self.i < self.n:
            inner = self.s[self.i]
            self.i += 1
        else:
            inner = ""
        inner = inner.strip()
        if _simple_script(inner):
            return marker + inner
        return marker + "{" + inner + "}"

    def _skip_spaces_not_newlines(self) -> None:
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    @staticmethod
    def _join(parts: list[str]) -> str:
        return "".join(parts)


def _simple_script(text: str) -> bool:
    if not text:
        return True
    if text in {"*", "'", "+", "-"}:
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9]+", text))


def tidy_math(text: str) -> str:
    lines = text.split("\n")
    return "\n".join(_tidy_line(line) for line in lines)


def _tidy_line(line: str) -> str:
    s = line
    s = s.replace(" ,", ",")
    s = re.sub(r",(?=\S)", ", ", s)
    protected: list[str] = []

    def stash(match: re.Match[str]) -> str:
        protected.append(match.group(0))
        return f"\u0002{len(protected) - 1}\u0002"

    # Leave scripts such as _{i=0} and ^{EUF-CMA} unspaced.
    s = re.sub(r"[_^]\{[^{}]*\}", stash, s)
    s = s.replace(":=", "\u0000")
    for op in (
        "⇔",
        "≲",
        "→",
        "←",
        "∈",
        "≠",
        "≤",
        "×",
        "∪",
        "⊕",
        "∧",
        "·",
        "=",
        ":",
    ):
        s = re.sub(rf"\s*{re.escape(op)}\s*", f" {op} ", s)
    s = s.replace("\u0000", " := ")
    s = _space_after_scripts(s)
    for i in range(len(protected) - 1, -1, -1):
        s = s.replace(f"\u0002{i}\u0002", protected[i])
    s = _space_after_scripts(s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    s = re.sub(r" *\n", "\n", s)
    return s.strip(" ")


def _space_after_scripts(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "_^" and i + 1 < n:
            out.append(ch)
            i += 1
            if text[i] == "{":
                j = text.find("}", i)
                if j < 0:
                    out.append(text[i:])
                    break
                out.append(text[i : j + 1])
                i = j + 1
            else:
                j = i
                while j < n and (
                    ("A" <= text[j] <= "Z")
                    or ("a" <= text[j] <= "z")
                    or ("0" <= text[j] <= "9")
                    or text[j] in "*'"
                ):
                    j += 1
                out.append(text[i:j])
                i = j
            if i < n and _is_math_letter(text[i]):
                out.append(" ")
            continue
        if ch == "\u0002":
            j = text.find("\u0002", i + 1)
            if j < 0:
                out.append(text[i:])
                break
            out.append(text[i : j + 1])
            i = j + 1
            if i < n and _is_math_letter(text[i]):
                out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_math_letter(ch: str) -> bool:
    return ch.isalpha() or ("\u0370" <= ch <= "\u03FF") or ("\u1D400" <= ch <= "\u1D7FF")


def convert_tex(source: str) -> str:
    parsed = TexParser(source).parse()
    return tidy_math(parsed)


def texi_math_to_info_tex(source: str) -> str:
    return source.replace("@{", "{").replace("@}", "}")


def extract_math(texi_text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    i = 0
    n = len(texi_text)
    while i < n:
        math_at = texi_text.find("@math{", i)
        disp_at = texi_text.find("@displaymath", i)
        if math_at < 0 and disp_at < 0:
            break
        if math_at >= 0 and (disp_at < 0 or math_at < disp_at):
            j = math_at + len("@math{")
            depth = 1
            while j < n and depth:
                if texi_text[j] == "{":
                    depth += 1
                elif texi_text[j] == "}":
                    depth -= 1
                j += 1
            found.append(("math", texi_text[math_at + len("@math{") : j - 1]))
            i = j
        else:
            end = texi_text.find("@end displaymath", disp_at)
            if end < 0:
                break
            body = texi_text[disp_at + len("@displaymath") : end]
            if body.startswith("\n"):
                body = body[1:]
            if body.endswith("\n"):
                body = body[:-1]
            found.append(("display", body))
            i = end + len("@end displaymath")
    return found


def load_math_map(texi_dir: Path) -> list[tuple[str, str]]:
    pairs: dict[str, str] = {}
    for path in sorted(texi_dir.glob("*.texi")):
        for _kind, raw in extract_math(path.read_text(encoding="utf-8")):
            info_tex = texi_math_to_info_tex(raw)
            converted = convert_tex(info_tex)
            if converted != info_tex:
                pairs[info_tex] = converted
    # Also convert the broken \{KeyGen\} forms if an old Info tree remains.
    extras = {
        r"\mathsf\{KeyGen\}": convert_tex(r"\mathsf{KeyGen}"),
        r"\mathsf\{Encap\}": convert_tex(r"\mathsf{Encap}"),
        r"\mathsf\{Decap\}": convert_tex(r"\mathsf{Decap}"),
    }
    for src, dst in extras.items():
        pairs.setdefault(src, dst)
    return sorted(pairs.items(), key=lambda item: len(item[0]), reverse=True)


def flexible_pattern(info_tex: str) -> re.Pattern[str]:
    parts: list[str] = []
    i = 0
    while i < len(info_tex):
        if info_tex[i].isspace():
            while i < len(info_tex) and info_tex[i].isspace():
                i += 1
            parts.append(r"\s+")
        else:
            j = i
            while j < len(info_tex) and not info_tex[j].isspace():
                j += 1
            parts.append(re.escape(info_tex[i:j]))
            i = j
    return re.compile("".join(parts))


def _standalone_match(text: str, start: int, end: int) -> bool:
    before = text[start - 1] if start else ""
    after = text[end] if end < len(text) else ""
    if before in "\\_^" or after in "\\_^":
        return False
    if before.isalpha() or after.isalpha():
        return False
    return True


def replace_math(text: str, mapping: list[tuple[str, str]]) -> str:
    for info_tex, converted in mapping:
        pattern = flexible_pattern(info_tex)
        pieces: list[str] = []
        last = 0
        for match in pattern.finditer(text):
            if not _standalone_match(text, match.start(), match.end()):
                continue
            pieces.append(text[last : match.start()])
            pieces.append(converted)
            last = match.end()
        pieces.append(text[last:])
        text = "".join(pieces)
    return text


def convert_leftover_tex(text: str) -> str:
    """Rewrite remaining TeX commands and escapes left by split table cells."""
    if "\\" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        j = text.find("\\", i)
        if j < 0:
            out.append(text[i:])
            break
        out.append(text[i:j])
        parser = TexParser(text)
        parser.i = j
        converted = parser._parse_escape()
        if parser.i <= j:
            out.append("\\")
            i = j + 1
            continue
        # Also consume a following script that belonged to this command.
        while parser.i < n and text[parser.i] in "_^":
            converted += parser._parse_script(text[parser.i])
        out.append(converted)
        i = parser.i
    return "".join(out)


def info_files(path: Path) -> list[Path]:
    if path.is_dir():
        files = sorted(path.glob("*.info")) + sorted(path.glob("*.info-[0-9]*"))
        return files
    files = [path]
    parent = path.parent
    stem = path.name
    files.extend(sorted(parent.glob(stem + "-[0-9]*")))
    # Unique, existing
    seen: set[Path] = set()
    out: list[Path] = []
    for f in files:
        if f.exists() and f not in seen:
            seen.add(f)
            out.append(f)
    return out


def convert_info_tree(info_path: Path, texi_dir: Path) -> None:
    mapping = load_math_map(texi_dir)
    for path in info_files(info_path):
        original = path.read_text(encoding="utf-8")
        updated = replace_math(original, mapping)
        if "\\" in updated:
            updated = convert_leftover_tex(updated)
        if updated != original:
            path.write_text(updated, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "info_path",
        type=Path,
        help="Info file or directory produced by makeinfo",
    )
    parser.add_argument(
        "--texi-dir",
        type=Path,
        default=None,
        help="Directory of .texi sources (default: this script's directory)",
    )
    parser.add_argument(
        "--check-formulas",
        action="store_true",
        help="Print converted unique formulas and exit",
    )
    args = parser.parse_args(argv)
    texi_dir = args.texi_dir or Path(__file__).resolve().parent
    if args.check_formulas:
        leftover = 0
        for src, dst in load_math_map(texi_dir):
            print(f"{src!r}\n  -> {dst!r}")
            if "\\" in dst or INFO_TEX_LEFTOVER_RE.search(dst):
                leftover += 1
        return 1 if leftover else 0
    convert_info_tree(args.info_path, texi_dir)
    leftovers = []
    for path in info_files(args.info_path):
        text = path.read_text(encoding="utf-8")
        if INFO_TEX_LEFTOVER_RE.search(text) or re.search(r"\\[A-Za-z{}|,;_ ]", text):
            leftovers.append(path.name)
    if leftovers:
        print(
            "info_math_unicode.py: leftover math commands in "
            + ", ".join(leftovers),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
