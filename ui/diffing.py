"""Build display rows for a file change; pure functions, no I/O."""

from __future__ import annotations

import difflib
import re

_LINE_SPLIT = re.compile(r"(\r\n|\n|\r)")


def split_lines(text: str) -> list[str]:
    """\r\n, \n and \r end a line; a final empty line counts."""
    return _LINE_SPLIT.split(text)[0::2]

CONTEXT = 3
MAX_ROWS = 2_000


def count_changes(old: str, new: str) -> tuple[int, int]:
    added = removed = 0
    matcher = difflib.SequenceMatcher(None, split_lines(old), split_lines(new), autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            removed += i2 - i1
            added += j2 - j1
    return added, removed


def diff_rows(old: str, new: str, marks: dict[int, str] | None = None) -> list[dict]:
    """Rows of kind add / del / ctx / gap. Marked lines (new numbering) are never hidden."""
    marks = marks or {}
    a, b = split_lines(old), split_lines(new)
    rows: list[dict] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            rows += [{"kind": "ctx", "n": j + 1, "text": b[j], "mark": marks.get(j + 1)}
                     for j in range(j1, j2)]
            continue
        rows += [{"kind": "del", "n": i + 1, "text": a[i], "mark": None} for i in range(i1, i2)]
        rows += [{"kind": "add", "n": j + 1, "text": b[j], "mark": marks.get(j + 1)}
                 for j in range(j1, j2)]

    keep: set[int] = set()
    for index, row in enumerate(rows):
        if row["kind"] != "ctx" or row["mark"]:
            keep.update(range(max(0, index - CONTEXT), min(len(rows), index + CONTEXT + 1)))
    out: list[dict] = []
    hidden = 0
    for index, row in enumerate(rows):
        if index in keep:
            if hidden:
                out.append({"kind": "gap", "count": hidden})
                hidden = 0
            out.append(row)
        else:
            hidden += 1
    if hidden:
        out.append({"kind": "gap", "count": hidden})
    if len(out) > MAX_ROWS:
        # Say that rows are missing instead of silently cutting a security review.
        out = out[:MAX_ROWS] + [{"kind": "truncated", "count": len(out) - MAX_ROWS}]
    return out
