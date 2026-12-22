"""Go analysis on the source text (no Go parser in the stdlib): functions, call arguments, constants, inputs."""

import re
from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet


def go_bound_sql(seg: str) -> bool:
    """Go SQL whose only spliced pieces are clause lists / placeholder helpers, or a Sprintf that formats
    identifiers into an already-parameterized statement ("%s = ?"): the values still travel as bound args."""
    if re.search(r"\w\.\.\.\s*\)", seg):
        return True  # args... : the statement already sends its values as bound parameters
    f = re.search(r'fmt\.Sprintf\(\s*(?:"((?:[^"\\]|\\.)*)"|`([^`]*)`)', seg)  # "..." or a raw `...` format
    if f:
        fmt_ = f.group(1) or f.group(2) or ""  # parameterized, or it formats only numbers (%d): no SQL text spliced
        return bool(re.search(r"\?|\$\d", fmt_)) or not re.search(r"%[-+# 0-9.*\[\]]*[svqc]", fmt_)
    rest = re.sub(r'"(?:[^"\\]|\\.)*"|`[^`]*`', '""', seg)
    rest = re.sub(r"\b(?:strings\.Join|\w{0,60}[Pp]laceholders?\w{0,60})\((?:[^()]++|\([^()]*+\))*+\)", '""', rest)
    return not re.search(r"\+\s*[\w(]", rest)


GO_KEYWORDS = {
    "if",
    "for",
    "switch",
    "case",
    "return",
    "go",
    "defer",
    "else",
    "func",
    "var",
    "const",
    "type",
    "range",
    "select",
    "true",
    "false",
    "nil",
    "iota",
    "make",
    "new",
    "len",
    "string",
    "int",
    "int64",
    "byte",
}


GO_PURE = {"append", "make", "len", "cap", "copy"}  # builtins: only their arguments can carry input


def go_drop_numeric_args(rhs: str) -> str:
    """fmt.Sprintf("%s LIMIT %d", q, n): an argument formatted as a number can't carry SQL, so drop it."""
    m = re.search(r'\bfmt\.Sprintf\(\s*("(?:[^"\\]|\\.)*")', rhs)
    if not m:
        return rhs
    verbs = [v for v in re.findall(r"%[-+# 0-9.*\[\]]*([a-zA-Z%])", m.group(1)) if v != "%"]
    args: list[str] = []
    cur, depth, j = "", 0, m.end()
    while j < len(rhs) and not (rhs[j] in ")]}" and depth == 0):
        depth += (rhs[j] in "([{") - (rhs[j] in ")]}")
        if rhs[j] == "," and depth == 0:
            args.append(cur)
            cur = ""
        else:
            cur += rhs[j]
        j += 1
    args = [a for a in [*args, cur] if a.strip()]
    kept = [a for v, a in zip(verbs, args, strict=False) if v not in "dboxXeEfFgGt"] + args[len(verbs) :]
    return rhs[: m.start()] + "fmt.Sprintf(" + m.group(1) + ", " + ", ".join(kept) + rhs[j:]


GO_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"?|`[^`]*`?|\'(?:[^\'\\\n]|\\.)*\'?')


GO_TOKEN = re.compile(GO_LITERAL.pattern + r"|[()\[\]{}]")


def go_top_level(rhs: str) -> str:
    """The literals that become a Go expression's text: those in call arguments and composite literals are blanked
    (builder.Select("COUNT(*)").Where(c) is not SQL text), except fmt.Sprintf's, wherever it sits: they are spliced
    in."""
    out: list[str] = []
    stack: list[bool] = []
    last = 0
    for t in GO_TOKEN.finditer(rhs):
        keep, tok = not stack or stack[-1], t.group(0)
        out.append(rhs[last : t.end()] if keep else " " * (t.end() - last))
        if tok in ("(", "[", "{"):
            stack.append(tok == "(" and rhs[max(0, t.start() - 24) : t.start()].rstrip().endswith("fmt.Sprintf"))
        elif tok in (")", "]", "}") and stack:
            stack.pop()
        last = t.end()
    out.append(rhs[last:] if not stack or stack[-1] else " " * (len(rhs) - last))
    return "".join(out)


def go_dynamic(rhs: str, state: Mapping[str, Sequence[object]], consts: AbstractSet[str]) -> bool:
    """Could this Go expression carry input? Literals, consts, safe locals, placeholder helpers and a Sprintf
    whose format is already parameterized ("%s = ?") can't; a parameter, call result or field can."""
    if re.search(r"\bfmt\.Sprintf\(", rhs) and go_bound_sql(rhs):
        return False
    rest = re.sub(r'"(?:[^"\\]|\\.)*"|`[^`]*`', '""', go_drop_numeric_args(rhs))
    rest = re.sub(r"\b(?:strings\.Join|\w{0,60}[Pp]laceholders?\w{0,60})\((?:[^()]++|\([^()]*+\))*+\)", '""', rest)
    rest = re.sub(r"\bstrconv\.(?:Itoa|Format(?:Int|Uint|Float|Bool))\((?:[^()]|\([^()]*\))*\)", "0", rest)  # a number
    rest = re.sub(r"\bfmt\.Sprintf\(", "(", rest)
    return any(
        i not in consts and i not in GO_KEYWORDS and i not in GO_PURE and state.get(i, ("dyn",))[0] != "safe"
        for i in re.findall(r"(?<![\w.])([A-Za-z_]\w*)", rest)
    )


GO_ARG_TOKEN = re.compile(GO_LITERAL.pattern + r"|[()\[\]{},]")


def go_call_args(line: str, open_at: int) -> list[str] | None:
    """The arguments of the call whose "(" is at open_at, split at top-level commas; None if it doesn't close on the
    line."""
    args: list[str] = []
    depth, last = 0, open_at + 1
    for t in GO_ARG_TOKEN.finditer(line, open_at):
        tok = t.group(0)
        if tok in ("(", "[", "{"):
            depth += 1
        elif tok in (")", "]", "}"):
            depth -= 1
            if not depth:
                return [*args, line[last : t.start()]]
        elif tok == "," and depth == 1:
            args.append(line[last : t.start()])
            last = t.end()
    return None


def go_consts(strs: str) -> set[str]:
    """Names this file declares const (top level, in a const block, or inside a function), minus any name it also binds
    as a variable or parameter: a local that shadows a const may hold input."""
    names = {
        n
        for blk in re.findall(r"(?m)^[ \t]*const\s*\(((?:(?![ \t]*(?:\)|const\b))[^\n]*\n)*+)[ \t]*\)", strs)
        for n in re.findall(r"(?m)^[ \t]*(\w+)", blk)
    }
    names |= set(re.findall(r"(?m)^[ \t]*const\s+(\w+)", strs))
    bound = {n for lhs in re.findall(r"(?<![\w \t,])([\w \t,]+):=", strs) for n in re.findall(r"\w+", lhs)}
    bound |= set(re.findall(r"\bvar\s+(\w+)", strs))
    bound |= {
        n
        for ps in re.findall(r"\bfunc\s*+(?:\([^)]{0,300}\)\s*+)?\w*+\s*+\(([^)]{0,800})\)", strs)
        for n in re.findall(r"(?:^|,)\s*(\w+)", ps)
    }
    lit: dict[str, bool] = {}  # kind := "int"; if big { kind = "bigint" }: every value the file gives it is a literal
    for n, rhs in re.findall(r"(?m)^[ \t]*(?:var[ \t]+)?(\w+)(?:[ \t]+string)?[ \t]*\+?:?=(?!=)[ \t]*(.*)$", strs):
        lit[n] = lit.get(n, True) and bool(re.fullmatch(r'"(?:[^"\\]|\\.)*"|`[^`]*`', rhs.strip()))
    elsewhere = (
        {n for lhs in re.findall(r"(?<![\w \t,])([\w \t]+(?:,[\w \t]+)+):?=", strs) for n in re.findall(r"\w+", lhs)}
        | set(re.findall(r"&(\w+)", strs))
        | {
            n
            for ps in re.findall(r"\bfunc\s*+(?:\([^)]{0,300}\)\s*+)?\w*+\s*+\(([^)]{0,800})\)", strs)
            for n in re.findall(r"(?:^|,)\s*(\w+)", ps)
        }
    )
    return names - bound | {n for n, ok in lit.items() if ok} - elsewhere


def go_const_sql(line: str, at: int, consts: AbstractSet[str]) -> bool:
    """db.Query("SELECT * FROM " + tbl + " WHERE id = ?", id): the SQL argument is built only from literals and consts,
    so it carries no input. A call that doesn't close on this line is left to the rule."""
    args = go_call_args(line, line.index("(", at))
    sql = next((a for a in args or () if re.match(r'\s*(?:["`]|fmt\.Sprintf\()', a)), None)
    return sql is not None and not go_dynamic(sql, {}, consts)


GO_FUNC = re.compile(r"(?m)^func\s+(\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\])?\(")


def go_functions(code: str) -> Iterator[tuple[re.Match[str], int]]:
    """(match, end of body) of each top-level func: its closing brace in column 0, never past the next func."""
    ms = list(GO_FUNC.finditer(code))
    for m, nxt in zip(ms, [*ms[1:], None], strict=False):
        stop = nxt.start() if nxt else len(code)
        end = code.find("\n}", m.end(), stop)
        yield m, end if end > 0 else stop


GO_INPUT = re.compile(
    r"\.URL\.Query\(|\.(?:FormValue|PostFormValue|PathValue)\(|\bc(?:tx)?\.(?:Query|Param|PostForm|DefaultQuery|"
    r"QueryParam|FormValue)\(|\bmux\.Vars\(|\bchi\.URLParam\("
)


GO_CLEAN = re.compile(
    r"(?<![\w.])(?!strconv\.)(?:\w{1,40}\.){0,4}\w{0,40}(?:[qQ]uote|[eE]scape|[sS]anitiz|[nN]ormaliz|"
    r"[pP]laceholder)\w{0,40}\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
)


def go_inputs(strs: str) -> set[str]:
    """Names that hold a request, or a value read from one on the line that assigns it."""
    return set(re.findall(r"\b(\w+)\s+(?:\*http\.Request|\*gin\.Context|echo\.Context|\*?fiber\.Ctx)\b", strs)) | {
        m.group(1)
        for m in re.finditer(r"(?m)^[ \t]*(\w+)(?:,[ \t]*\w+)?[ \t]*:?=(?!=)([^\n]*)", strs)
        if GO_INPUT.search(m.group(2))
    }


def go_pieces(
    sql: str, consts: AbstractSet[str], inputs: AbstractSet[str] = frozenset()
) -> list[tuple[str, int]] | None:
    """The same for a Go SQL expression: fmt.Sprintf("... %s", x) or "..." + x. None when it can't be read."""

    def origin(a: str) -> int:
        a = GO_CLEAN.sub('""', a)
        return (
            0
            if not go_dynamic(a, {}, consts)
            else 2
            if GO_INPUT.search(a) or inputs & set(re.findall(r"(?<![\w.])\w+", GO_LITERAL.sub("", a)))
            else 1
        )

    out: list[tuple[str, int]] = []
    text = ""
    f = re.match(r'\s*fmt\.Sprintf\(\s*("(?:[^"\\]|\\.)*"|`[^`]*`)', sql)
    if f:
        args, pos = go_call_args(sql, sql.index("(")), 0
        if args is None:
            return None
        rest = iter(args[1:])
        for v in re.finditer(r"%[-+# 0-9.*\[\]]*([a-zA-Z%])", f.group(1)):
            text += f.group(1)[pos : v.start()] + "x"
            pos = v.end()
            if v.group(1) != "%" and (a := next(rest, "")) and v.group(1) not in "dboxXeEfFgGt":
                out.append((text[:-1], origin(a)))
        return out
    blank = GO_LITERAL.sub(lambda m: " " * len(m[0]), sql)
    depth, last = 0, 0
    for j, c in enumerate(blank + "+"):
        depth += (c in "([{") - (c in ")]}")
        if c == "+" and depth == 0:
            part, last = sql[last:j].strip(), j + 1
            if re.fullmatch(GO_LITERAL, part):
                text += part[1:-1]
            elif part:
                inner = go_pieces(part, consts, inputs) if part.startswith("fmt.Sprintf(") else None
                if len(out) > 200:  # generated, or hostile: the text before each piece would add up to gigabytes
                    return None
                out += [(text + t, o) for t, o in inner] if inner is not None else [(text, origin(part))]
                text += "x"
    return out
