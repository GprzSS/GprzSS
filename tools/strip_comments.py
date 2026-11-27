"""One-off: strip comments from the source tree.

Python files go through tokenize so string literals that contain a hash are left
alone. CSS, JS, HTML and PowerShell get a plain scanner. Directive comments that
change behaviour (noqa, type:, pragma, pylint:) are kept.
"""
from __future__ import annotations

import io
import re
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEEP = ("noqa", "type:", "pragma", "pylint:", "mypy:", "fmt: skip", "isort:", "!/")

def strip_python(src: str) -> str:
    lines = src.splitlines()
    drop: set[int] = set()
    inline: list[tuple[int, int, int]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type != tokenize.COMMENT:
                continue
            text = tok.string
            if any(k in text for k in KEEP):
                continue
            row = tok.start[0]
            whole = lines[row - 1].strip() == text.strip()
            if whole:
                drop.add(row)
            else:
                inline.append((row, tok.start[1], tok.end[1]))
    except tokenize.TokenError:
        pass

    out = []
    for i, line in enumerate(lines, start=1):
        if i in drop:
            continue
        for r, a, b in inline:
            if r == i:
                line = (line[:a] + line[b:]).rstrip()
        out.append(line)
    text = "\n".join(out) + "\n"
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text

def strip_block(src: str, opener: str, closer: str) -> str:
    out = []
    depth = 0
    i = 0
    while i < len(src):
        if src.startswith(opener, i):
            depth += 1
            i += len(opener)
            continue
        if depth and src.startswith(closer, i):
            depth -= 1
            i += len(closer)
            continue
        if not depth:
            out.append(src[i])
        i += 1
    text = "".join(out)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text

def strip_line_comments(src: str) -> str:
    kept = [ln for ln in src.splitlines() if not ln.lstrip().startswith("//")]
    text = "\n".join(kept) + "\n"
    return re.sub(r"\n{3,}", "\n\n", text)

def main() -> int:
    targets = sorted(
        p for p in ROOT.rglob("*")
        if p.is_file()
        and ".git" not in p.parts
        and "__pycache__" not in p.parts
        and p.suffix in {".py", ".css", ".js", ".html", ".ps1"}
    )
    changed = 0
    for path in targets:
        src = path.read_text(encoding="utf-8")
        if path.suffix == ".py":
            new = strip_python(src)
        elif path.suffix == ".css":
            new = strip_block(src, "/*", "*/")
        elif path.suffix == ".js":
            new = strip_line_comments(strip_block(src, "/*", "*/"))
        elif path.suffix == ".html":
            new = strip_block(src, "<!--", "-->")
        else:
            new = strip_line_comments(src)
        if new != src:
            path.write_text(new, encoding="utf-8", newline="\n")
            changed += 1
            print(f"stripped {path.relative_to(ROOT)}")
    print(f"{changed} file(s) changed")
    return 0

if __name__ == "__main__":
    sys.exit(main())
