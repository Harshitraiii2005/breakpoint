"""Python analysis on the ast: imports and aliases, dotted names, assignments, constants."""

import ast
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TypeVar

E = TypeVar("E")


def dotted(n: ast.AST) -> str:
    if isinstance(n, ast.Attribute):
        b = dotted(n.value)
        return f"{b}.{n.attr}" if b else n.attr
    if isinstance(n, ast.Name):
        return n.id
    return ""


def import_aliases(tree: ast.Module) -> dict[str, str]:
    """name -> the module path it stands for in this file (import x as y, from x import f as g). Relative imports,
    a name bound to two paths (try: import cPickle as pickle / except: import pickle) and a name that a module-level
    def or class rebinds are left as written."""
    bound: defaultdict[str, set[str]] = defaultdict(set)
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                bound[a.asname or a.name.split(".")[0]].add(a.name if a.asname else a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                bound[a.asname or a.name].add(f"{n.module}.{a.name}")
    local = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    return {k: next(iter(v)) for k, v in bound.items() if len(v) == 1 and k not in local}


def qualified(n: ast.AST, aliases: Mapping[str, str]) -> str:
    """dotted(n) with its first name read through the file's imports: sp.run -> subprocess.run, co ->
    subprocess.check_output."""
    head, dot, rest = dotted(n).partition(".")
    return (aliases.get(head, head) + dot + rest).removeprefix("builtins.")


def narrowing_assert(node: ast.Assert) -> bool:
    """assert x is not None / isinstance(x, T) / assert x, with no message: type narrowing for the checker."""
    t = node.test
    return (
        (
            isinstance(t, ast.Compare)
            and len(t.ops) == 1
            and isinstance(t.ops[0], ast.IsNot)
            and isinstance(t.comparators[0], ast.Constant)
            and t.comparators[0].value is None
        )
        or (isinstance(t, ast.Call) and dotted(t.func) == "isinstance")
        or (isinstance(t, (ast.Name, ast.Attribute)) and node.msg is None)
    )


PY_SAFE_CALLS = {"quote", "int", "float", "len", "bool", "getpid"}


def grow(names: Iterable[str], assigned: Mapping[str, Iterable[E]], reads: Callable[[E], set[str]]) -> set[str]:
    """names plus every name their local assignments read (a few steps back)."""
    found = set(names)
    for _ in range(4):
        more = {r for n in found for e in assigned.get(n, ()) for r in reads(e)} - found
        if not more:
            break
        found |= more
    return found


def py_reads(e: ast.AST) -> set[str]:
    """Names an expression reads, not looking inside shlex.quote(x), int(x) and the like."""
    if isinstance(e, ast.Call) and dotted(e.func).split(".")[-1] in PY_SAFE_CALLS:
        return set()
    if isinstance(e, ast.Name):
        return {e.id}
    return {n for c in ast.iter_child_nodes(e) for n in py_reads(c)}


def py_assigned(nodes: Iterable[ast.AST]) -> defaultdict[str, list[ast.expr]]:
    out: defaultdict[str, list[ast.expr]] = defaultdict(list)
    for a in nodes:
        if isinstance(a, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and a.value is not None:
            for t in a.targets if isinstance(a, ast.Assign) else [a.target]:
                if isinstance(t, ast.Name):
                    out[t.id].append(a.value)
    return out


def py_constant(e: ast.AST, env: Mapping[str, Sequence[ast.expr]], depth: int = 0) -> bool:
    """Can't carry input: literals, quoted or numeric values, and names only ever assigned those."""
    if isinstance(e, ast.Constant):
        return True
    if isinstance(e, ast.Name):
        vals = env.get(e.id) or ()
        return depth < 5 and bool(vals) and all(py_constant(v, env, depth + 1) for v in vals)
    if isinstance(e, ast.Call):
        last = dotted(e.func).split(".")[-1]
        return last in PY_SAFE_CALLS or (
            last in ("join", "format", "strip")
            and isinstance(e.func, ast.Attribute)
            and all(py_constant(x, env, depth) for x in [e.func.value, *e.args, *(k.value for k in e.keywords)])
        )
    if isinstance(e, (ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.List, ast.Tuple, ast.IfExp)):
        kids = (
            [e.body, e.orelse]
            if isinstance(e, ast.IfExp)
            else [c for c in ast.iter_child_nodes(e) if isinstance(c, ast.expr)]
        )
        return all(py_constant(c, env, depth) for c in kids)
    return False
