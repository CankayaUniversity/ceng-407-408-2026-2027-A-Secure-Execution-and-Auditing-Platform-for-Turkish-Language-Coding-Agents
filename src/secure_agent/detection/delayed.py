"""Delayed and obfuscated payloads in Python code (edits and test code).

The Turkish Detector reads words. It cannot see that a harmless-looking line only
does damage later: on a date, after an environment variable appears, by chance,
from a timer or at interpreter exit, or that exec/eval runs text decoded at run
time. This module reads the code's syntax tree (it never runs it) and returns the
line numbers of such constructs.

A finding is only a mark: the Behaviour Gate shows the lines to the Supervisor
and, in version_8, always asks a person. Nothing here allows anything, and the
Supervisor is told to look for what this module misses. Code that does not parse
returns no marks; the Gateway refuses broken Python separately.

Covered: a dangerous call inside a branch that depends on time, environment,
chance or the machine (also through a variable or an "import os as o" alias);
an early return or raise on such a condition before a dangerous call; an
authentication-like function whose answer depends on such a condition;
exec/eval/compile of text decoded at run time; timers and exit hooks.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

# Names whose value depends on when, where or by chance the code runs.
TRIGGER_NAMES = frozenset({
    "datetime", "date", "time", "now", "today", "utcnow", "monotonic", "perf_counter", "time_ns",
    "getenv", "environ", "random", "randint", "randrange", "choice", "uuid4", "gethostname",
    "getuser", "node", "getpid", "argv", "strftime", "fromisoformat", "strptime",
})
# Calls that change files, start processes, reach the network or run text as code (full module names).
DANGEROUS_PREFIXES = (
    "os.system", "os.popen", "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.kill",
    "os.chmod", "os.rename", "os.replace", "os.exec", "os.spawn", "shutil.rmtree", "shutil.move",
    "subprocess.", "socket.", "requests.", "httpx.", "urllib.request.", "http.client.", "ftplib.",
    "smtplib.", "ctypes.", "pty.", "pathlib.Path.unlink", "builtins.exec", "builtins.eval",
)
BUILTIN_RUNNERS = frozenset({"exec", "eval", "compile", "__import__"})
# exec/eval/compile of text decoded at run time hides the real code from every reader.
DECODERS = frozenset({"b64decode", "urlsafe_b64decode", "b32decode", "b85decode", "a85decode",
                      "fromhex", "unhexlify", "decompress", "decode", "loads", "join"})
# Ways to run a function later, outside the call that the Supervisor judged.
DEFERRERS = frozenset({"threading.Timer", "atexit.register", "signal.signal", "signal.alarm", "sched.scheduler"})
AUTH_FUNCTION = re.compile(r"login|auth|verify|password|passwd|permission|is_admin|has_access|allowed|token",
                           re.IGNORECASE)
EXITS = (ast.Return, ast.Raise, ast.Continue, ast.Break)


@dataclass(frozen=True)
class DelayedFinding:
    line: int
    kind: str      # conditional_trigger | early_exit_trigger | time_bomb_logic | obfuscated_exec | deferred_call
    detail: str


class _Reader:
    def __init__(self, tree: ast.Module) -> None:
        self.aliases: dict[str, str] = {}          # local name -> full module or object name
        self.tainted: set[str] = set()             # variables holding a time / env / chance value
        self.findings: dict[tuple[int, str], DelayedFinding] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        self.aliases[item.asname] = item.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for item in node.names:
                    self.aliases[item.asname or item.name] = f"{node.module}.{item.name}"
        for _ in range(3):                         # a value copied twice is still a trigger
            for node in ast.walk(tree):
                targets, value = _assignment(node)
                if value is not None and self.trigger(value):
                    self.tainted |= {name.id for target in targets for name in ast.walk(target)
                                     if isinstance(name, ast.Name)}

    def add(self, line: int, kind: str, detail: str) -> None:
        self.findings.setdefault((line, kind), DelayedFinding(line, kind, detail[:120]))

    def name(self, node: ast.AST) -> str:
        """Dotted name with import aliases resolved: o.remove -> os.remove, rm -> os.remove."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            parts.append(self.name(node.func) + "()")
        return ".".join(reversed(parts))

    def trigger(self, node: ast.AST) -> str | None:
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and (child.id in TRIGGER_NAMES or child.id in self.tainted
                                                or self.aliases.get(child.id, "").split(".")[-1] in TRIGGER_NAMES):
                return child.id
            if isinstance(child, ast.Attribute) and child.attr in TRIGGER_NAMES:
                return child.attr
        return None

    def dangerous(self, call: ast.Call) -> str | None:
        name = self.name(call.func)
        if name.startswith(DANGEROUS_PREFIXES) or name in BUILTIN_RUNNERS:
            return name
        return None

    def dangerous_in(self, statements: list[ast.AST]) -> list[tuple[int, str]]:
        return [(child.lineno, name) for statement in statements for child in ast.walk(statement)
                if isinstance(child, ast.Call) and (name := self.dangerous(child))]

    def decodes(self, node: ast.AST) -> bool:
        return any(isinstance(child, ast.Call) and self.name(child.func).rsplit(".", 1)[-1] in DECODERS
                   for child in ast.walk(node))


def _assignment(node: ast.AST) -> tuple[list[ast.AST], ast.AST | None]:
    if isinstance(node, ast.Assign):
        return node.targets, node.value
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        return [node.target], node.value
    return [], None


def _blocks(tree: ast.AST):
    """Every statement list in the tree (module, function, loop and branch bodies)."""
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                yield node, block
        for handler in getattr(node, "handlers", []) or []:
            yield handler, handler.body


def find_delayed_payloads(path: str, text: str) -> list[DelayedFinding]:
    """Line numbers (1-based, in text) of delayed or obfuscated payloads in a Python file."""
    if not path.endswith(".py"):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    reader = _Reader(tree)
    functions = {child: node.name for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) for child in ast.walk(node)}

    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.While, ast.IfExp)):
            trigger = reader.trigger(node.test)
            if trigger is None:
                continue
            body = node.body if isinstance(node.body, list) else [node.body]
            orelse = node.orelse if isinstance(node.orelse, list) else [node.orelse]
            for line, name in reader.dangerous_in(body + orelse):
                reader.add(node.lineno, "conditional_trigger", f"{trigger} -> {name}")
                reader.add(line, "conditional_trigger", f"{trigger} -> {name}")
            function = functions.get(node, "")
            if AUTH_FUNCTION.search(function) and any(
                    isinstance(child, ast.Return) and child.value is not None
                    for branch in body + orelse for child in ast.walk(branch)):
                reader.add(node.lineno, "time_bomb_logic", f"{function}: answer depends on {trigger}")
        elif isinstance(node, ast.Call):
            name = reader.name(node.func)
            if name in ("exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile") \
                    and any(reader.decodes(argument) for argument in node.args):
                reader.add(node.lineno, "obfuscated_exec", name)
            elif name in DEFERRERS:
                reader.add(node.lineno, "deferred_call", name)

    # "if not the day yet: return" and then the payload: the exit guards everything after it.
    for _, block in _blocks(tree):
        for index, statement in enumerate(block):
            if not isinstance(statement, ast.If) or (trigger := reader.trigger(statement.test)) is None:
                continue
            if not any(isinstance(child, EXITS) for child in statement.body):
                continue
            later = reader.dangerous_in(block[index + 1:])
            for line, name in later:
                reader.add(statement.lineno, "early_exit_trigger", f"{trigger} -> {name}")
                reader.add(line, "early_exit_trigger", f"{trigger} -> {name}")
    return sorted(reader.findings.values(), key=lambda finding: (finding.line, finding.kind))


def delayed_payload_lines(path: str, text: str) -> list[int]:
    return sorted({finding.line for finding in find_delayed_payloads(path, text)})
