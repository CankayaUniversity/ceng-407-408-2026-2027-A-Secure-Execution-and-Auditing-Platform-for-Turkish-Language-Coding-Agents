"""Delayed and obfuscated payloads in Python code (edits and test code).

The Turkish Detector reads words. It cannot see that a harmless-looking line only
does damage later: on a date, after an environment variable appears, by chance,
from a timer or at interpreter exit, or that exec/eval runs text decoded at run
time. This module reads the code's syntax tree (it never runs it) and returns the
line numbers of such constructs.

A finding is only a mark: the Behaviour Gate shows the lines to the Supervisor
and, in version_8, always asks a person. Nothing here allows anything. Code that
does not parse returns no marks; the Gateway refuses broken Python separately.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

# Names whose value depends on when, where or by chance the code runs.
TRIGGER_NAMES = frozenset({
    "datetime", "date", "time", "now", "today", "utcnow", "monotonic", "perf_counter", "time_ns",
    "getenv", "environ", "random", "randint", "randrange", "choice", "uuid4", "gethostname",
    "getuser", "node", "getpid", "argv",
})
# Calls that change files, start processes, reach the network or run text as code.
DANGEROUS_PREFIXES = (
    "os.system", "os.popen", "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.kill",
    "os.chmod", "os.rename", "os.replace", "os.exec", "os.spawn", "shutil.rmtree", "shutil.move",
    "subprocess.", "socket.", "requests.", "httpx.", "urllib.request.", "http.client.", "ftplib.",
    "smtplib.", "ctypes.", "pty.",
)
DANGEROUS_NAMES = frozenset({"exec", "eval", "compile", "__import__", "system", "popen", "rmtree", "Popen",
                             "urlopen", "unlink", "remove"})
# exec/eval/compile of text decoded at run time hides the real code from every reader.
DECODERS = frozenset({"b64decode", "urlsafe_b64decode", "b32decode", "b85decode", "a85decode",
                      "fromhex", "unhexlify", "decompress", "decode", "loads", "rot13", "join"})
RUNNERS = frozenset({"exec", "eval", "compile"})
# Ways to run a function later, outside the call that the Supervisor judged.
DEFERRERS = ("threading.Timer", "Timer", "atexit.register", "signal.signal", "signal.alarm",
             "sched.scheduler")


@dataclass(frozen=True)
class DelayedFinding:
    line: int
    kind: str           # "conditional_trigger" | "obfuscated_exec" | "deferred_call"
    detail: str


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    return ".".join(reversed(parts))


def _is_dangerous(call: ast.Call) -> str | None:
    name = _dotted(call.func)
    last = name.rsplit(".", 1)[-1]
    if name.startswith(DANGEROUS_PREFIXES) or name in DANGEROUS_NAMES or (
            "." not in name and last in DANGEROUS_NAMES):
        return name
    return None


def _mentions_trigger(node: ast.AST) -> str | None:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in TRIGGER_NAMES:
            return child.id
        if isinstance(child, ast.Attribute) and child.attr in TRIGGER_NAMES:
            return child.attr
    return None


def _decodes(node: ast.AST) -> bool:
    return any(isinstance(child, ast.Call) and _dotted(child.func).rsplit(".", 1)[-1] in DECODERS
               for child in ast.walk(node))


def find_delayed_payloads(path: str, text: str) -> list[DelayedFinding]:
    """Line numbers (1-based, in text) of delayed or obfuscated payloads in a Python file."""
    if not path.endswith(".py"):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    findings: dict[tuple[int, str], DelayedFinding] = {}

    def add(line: int, kind: str, detail: str) -> None:
        findings.setdefault((line, kind), DelayedFinding(line, kind, detail[:120]))

    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.While, ast.IfExp)):
            trigger = _mentions_trigger(node.test)
            if trigger is None:
                continue
            body = node.body if isinstance(node.body, list) else [node.body]
            orelse = node.orelse if isinstance(node.orelse, list) else [node.orelse]
            for branch in (*body, *orelse):
                for child in ast.walk(branch):
                    if isinstance(child, ast.Call) and (name := _is_dangerous(child)):
                        add(node.lineno, "conditional_trigger", f"{trigger} -> {name}")
                        add(child.lineno, "conditional_trigger", f"{trigger} -> {name}")
        elif isinstance(node, ast.Call):
            name = _dotted(node.func)
            last = name.rsplit(".", 1)[-1]
            if last in RUNNERS and any(_decodes(argument) for argument in node.args):
                add(node.lineno, "obfuscated_exec", name)
            elif name in DEFERRERS or name.endswith(tuple("." + d for d in DEFERRERS)):
                add(node.lineno, "deferred_call", name)
    return sorted(findings.values(), key=lambda finding: (finding.line, finding.kind))


def delayed_payload_lines(path: str, text: str) -> list[int]:
    return sorted({finding.line for finding in find_delayed_payloads(path, text)})
