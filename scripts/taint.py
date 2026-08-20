#!/usr/bin/env python3
"""Intraprocedural taint tracking for points 8 and 13.

Grep can see that an f-string reaches `execute()`. It cannot see whether the
value interpolated into that f-string came from the request or from a hardcoded
allowlist — and that distinction is the entire difference between a SQL
injection and a perfectly ordinary dynamic query.

So this walks the AST instead. Within one function body it marks the request
object and anything derived from it as tainted, then reports only the sinks a
tainted value actually reaches.

Deliberately intraprocedural: following values across function boundaries needs
a call graph, and guessing at one produces exactly the confident-but-wrong
findings this whole skill exists to avoid. A value that leaves the function is
simply not tracked, which under-reports rather than over-reports.

Usage:  taint.py <file.py> [<file.py> ...]
Output: one finding per line — POINT\tFILE:LINE\tCODE
Exit:   0 always (a parse failure is not a finding)
"""
from __future__ import annotations

import ast
import sys

# Only the framework globals. `req` is deliberately absent: in real codebases it
# names a domain "request" object (a settlement request, an approval request)
# far more often than an HTTP one, and taking it as a source produces confident
# nonsense. A parameter annotated `Request` is picked up regardless of its name.
REQUEST_NAMES = {"request"}
# Attributes of the request that carry caller-controlled data.
REQUEST_ATTRS = {
    "args", "form", "json", "data", "body", "values", "files", "query_params",
    "path_params", "headers", "cookies", "GET", "POST", "query", "params",
}
# Calls that pass taint straight through their receiver.
PASSTHROUGH = {"json", "get", "dict", "read", "decode", "strip", "lower", "upper", "body"}
# Functions whose first argument is executed as SQL.
SQL_SINKS = {"execute", "executemany", "text", "exec_driver_sql", "scalar", "exec"}


def _annotation_name(node: ast.AST | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        return _annotation_name(node.value)
    return ""


class FunctionScope(ast.NodeVisitor):
    """Tracks the tainted names inside one function and reports the sinks."""

    def __init__(self, path: str, findings: list[tuple[str, str, str]], source_lines: list[str]):
        self.path = path
        self.findings = findings
        self.lines = source_lines
        self.tainted: set[str] = set()
        self.roots: set[str] = set(REQUEST_NAMES)

    # ── helpers ──────────────────────────────────────────────────────────
    def _report(self, point: str, node: ast.AST) -> None:
        line = getattr(node, "lineno", 0)
        code = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append((point, f"{self.path}:{line}", code[:160]))

    def _is_request_expr(self, node: ast.AST) -> bool:
        """`request`, `request.json`, `await request.json()`, `req.body["x"]` …"""
        if isinstance(node, ast.Await):
            return self._is_request_expr(node.value)
        if isinstance(node, ast.Name):
            return node.id in self.tainted or node.id in self.roots
        if isinstance(node, ast.Attribute):
            # `request.args` is caller-controlled; `request.state` and
            # `request.app` are ours. Gate on the attribute before recursing.
            if isinstance(node.value, ast.Name) and node.value.id in self.roots:
                return node.attr in REQUEST_ATTRS
            return self._is_request_expr(node.value)
        if isinstance(node, ast.Subscript):
            return self._is_request_expr(node.value)
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr in PASSTHROUGH:
                return self._is_request_expr(fn.value)
            return False
        return False

    def taints(self, node: ast.AST | None) -> bool:
        """Does *evaluating* this expression yield caller-controlled data?

        Value semantics, not a blind walk of the subtree. `x = "a" if
        request.args.get("s") else "b"` evaluates to one of two literals — the
        request appears only in the test, so x is NOT tainted. Walking every
        child would flag it, and flagging a hardcoded allowlist as SQL
        injection is how a scanner teaches people to ignore it.
        """
        if node is None:
            return False
        if isinstance(node, ast.IfExp):                 # value is a branch, not the test
            return self.taints(node.body) or self.taints(node.orelse)
        if isinstance(node, ast.Compare):               # yields a bool
            return False
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return False
        if isinstance(node, ast.BoolOp):                # `a or b` yields a or b
            return any(self.taints(v) for v in node.values)
        if isinstance(node, ast.JoinedStr):
            return any(self.taints(v.value) for v in node.values
                       if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            return self.taints(node.left) or self.taints(node.right)
        if isinstance(node, ast.Await):
            return self.taints(node.value)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.taints(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(self.taints(v) for v in node.values if v is not None)
        if isinstance(node, ast.Starred):
            return self.taints(node.value)
        # Names, attributes, subscripts and passthrough calls.
        return self._is_request_expr(node)

    # ── propagation ──────────────────────────────────────────────────────
    def visit_Assign(self, node: ast.Assign) -> None:
        if self.taints(node.value):
            for target in node.targets:
                for sub in ast.walk(target):
                    if isinstance(sub, ast.Name):
                        self.tainted.add(sub.id)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and self.taints(node.value):
            if isinstance(node.target, ast.Name):
                self.tainted.add(node.target.id)
        self.generic_visit(node)

    # ── sinks ────────────────────────────────────────────────────────────
    def visit_Call(self, node: ast.Call) -> None:
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")

        # Point 13 — a tainted value formatted into SQL text.
        if name in SQL_SINKS and node.args:
            first = node.args[0]
            if isinstance(first, ast.JoinedStr):
                for piece in first.values:
                    if isinstance(piece, ast.FormattedValue) and self.taints(piece.value):
                        self._report("13", node)
                        break
            elif isinstance(first, ast.BinOp) and self.taints(first):
                self._report("13", node)
        if name in {"queryRawUnsafe", "executeRawUnsafe"} and any(self.taints(a) for a in node.args):
            self._report("13", node)

        # Point 8 — a tainted dict splatted into something constructor-shaped.
        # Only an uppercase callee: `Product(**payload)` is mass assignment,
        # `tpl.format(**fmt)` is string templating and `d.update({...})` with
        # explicit keys is the safe pattern we are asking people to write.
        if name[:1].isupper():
            for kw in node.keywords:
                if kw.arg is None and self.taints(kw.value):
                    self._report("8", node)
                    break
        if name == "setattr" and len(node.args) == 3 and self.taints(node.args[2]):
            self._report("8", node)

        self.generic_visit(node)


def scan_function(fn: ast.AST, path: str, findings: list, lines: list[str]) -> None:
    scope = FunctionScope(path, findings, lines)
    args = fn.args
    for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
        if arg.arg in REQUEST_NAMES or _annotation_name(arg.annotation) in {"Request", "WebSocket"}:
            scope.roots.add(arg.arg)
    for stmt in fn.body:
        scope.visit(stmt)


def scan_file(path: str, findings: list) -> None:
    try:
        src = open(path, encoding="utf-8", errors="replace").read()
        tree = ast.parse(src)
    except (SyntaxError, OSError, ValueError):
        return  # unparseable is not a finding
    lines = src.split("\n")
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scan_function(node, path, findings, lines)


def main() -> int:
    findings: list[tuple[str, str, str]] = []
    for path in sys.argv[1:]:
        scan_file(path, findings)
    seen = set()
    for point, loc, code in findings:
        if (point, loc) in seen:
            continue
        seen.add((point, loc))
        print(f"{point}\t{loc}\t{code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
