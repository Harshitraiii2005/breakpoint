"""JavaScript/TypeScript analysis on the source text: functions, bindings, where a value comes from, taint."""

import bisect
import functools
import re
from collections import defaultdict
from collections.abc import Mapping

from breakpoint.engines.text import TOKEN_RX, brackets, closes, split_args, views

TaintIndex = tuple[list[tuple[int, str]], Mapping[str, list[int]]]  # (sorted (end, name) bindings, assignments)

REQ_INPUT = r"\b(?:req|request)\s*\.\s*(?:query|params|body|headers|cookies)\b"


JS_TAINT = re.compile(r"\b(?:const|let|var)\s+(?:(\w+)|\{([^}]{0,1000})\})\s*=\s*(?:await\s+)?" + REQ_INPUT)


def js_taint_index(strs: str) -> TaintIndex:
    """Names bound from request input (const x = req.query.x; const { a, b: c } = request.params), as sorted
    (end of binding, name), and every later assignment's position per name: built once per file."""
    binds: list[tuple[int, str]] = []
    for m in JS_TAINT.finditer(strs):
        parts = (
            [m.group(1)]
            if m.group(1)
            else [x.split("=")[0].split(":")[-1].strip(" .\n\t") for x in m.group(2).split(",")]
        )
        binds += [(m.end(), n) for n in parts if re.fullmatch(r"[A-Za-z_$][\w$]*", n or "")]
    bound = {n for _, n in binds}
    assigns: defaultdict[str, list[int]] = defaultdict(list)
    for m in re.finditer(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*=(?!=)", strs):
        if m.group(1) in bound:
            assigns[m.group(1)].append(m.start())
    return binds, assigns


def js_tainted(index: TaintIndex, start: int) -> set[str]:
    """The names bound from request input in the ~60 lines before `start` and not reassigned since: a regex
    stand-in for per-handler data flow."""
    binds, assigns = index
    names = set()
    lo, hi = (bisect.bisect_left(binds, at, key=lambda b: b[0]) for at in (start - 3000, start))
    for end, n in binds[lo:hi]:
        later = assigns.get(n, [])
        if bisect.bisect_left(later, end) == bisect.bisect_left(later, start):  # no assignment in between
            names.add(n)
    return names


JS_KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "function",
    "return",
    "with",
    "constructor",
    "super",
    "await",
    "new",
    "typeof",
}


def floating_then(code: str, pos: int) -> bool:
    """True when the .then( at pos starts a fire-and-forget statement with no rejection handler.
    code has strings and comments blanked, so brackets inside them never count."""
    depth, i = 0, pos
    while i > 0:
        c = code[i - 1]
        if c in ")]":
            depth += 1
        elif c in "([":
            if depth == 0:
                return False  # the chain is an argument (Promise.all([...]), f(p.then())): its caller owns it
            depth -= 1
        elif depth == 0 and c in ";{}":
            break
        i -= 1
    head = code[i:pos]
    if re.match(r"\s*(?:return|await|yield|throw|void|export)\b", head) or re.search(r"=>|(?<![=!<>])=(?![=>])", head):
        return False  # returned, awaited, stored, or a concise arrow body: someone else handles it
    depth, j = 0, pos
    while j < len(code):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and c == ";":
            break
        elif depth == 0 and c == "\n":
            k = j + 1
            while k < len(code) and code[k] in " \t\r\n":
                k += 1
            if k >= len(code) or code[k] != ".":
                break  # the statement ends unless the next line continues the chain
        j += 1
    if re.search(r"\.(?:catch|finally)\(", code[pos:j]):
        return False
    k, depth = pos + 6, 0  # .then(onFulfilled, onRejected): a second argument handles the rejection
    while k < j:
        c = code[k]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            return False
        k += 1
    return True


JS_FUNC = re.compile(
    r"\bfunction\s*+\*?\s*+([\w$]+)\s*+(?:<[^()>]{0,300}>\s*+)?\(|\b(?:const|let|var)\s+([\w$]+)\s*+(?::[^=\n]{1,"
    r"300})?=\s*(?:async\s*)?(?:function\b[^(\n]{0,100})?\(|"
    r"(?m:^[ \t]*)(?:(?:public|private|protected|static|async)\s+)*([\w$]+)\s*\("
)


JS_IDENT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")


@functools.lru_cache(maxsize=8)
def js_functions(code: str) -> list[tuple[str, list[str], int, int]]:
    """(name, parameter names in order, body start, body end) of the named functions in JS with strings blanked."""
    out: list[tuple[str, list[str], int, int]] = []
    for m in JS_FUNC.finditer(code):
        name = m.group(1) or m.group(2) or m.group(3)
        if name in JS_KEYWORDS:
            continue
        end = closes(code, m.end() - 1) + 1
        tail = re.match(r"\s*(?::[^={;\n]{1,200})?\s*(=>)?\s*(\{)?", code[end : end + 300])
        if (
            not tail
            or not (tail.group(1) or tail.group(2))
            or (m.group(2) and not tail.group(1) and "function" not in m.group(0))
        ):
            continue  # a call or a parenthesised value, not a definition
        start = end + tail.end()
        if tail.group(2):
            stop = min(closes(code, start - 1), start + 60000)
        else:
            stop = code.find("\n", start, start + 2000)
            stop = stop if stop >= 0 else min(len(code), start + 2000)
        params = [(JS_IDENT.search(a.replace("...", "")) or [""])[0] for _, a in split_args(code, code, m.end())]
        out.append((name, params, start, stop))
        if len(out) >= 2000:  # ponytail: a bundle, not source; raise if hand-written files ever get there
            break
    return out


def js_inputs(expr: str) -> set[str]:
    """Identifiers an expression reads, including those inside ${...}; None if it is a plain literal."""
    parts = re.findall(r"\$\{([^}]{0,250})\}", expr)
    bare = re.sub(r"(`|\"|')(?:\\.|(?!\1)[^\\])*+(\1)?", lambda m: " " if m[2] else m[0], expr)
    text = re.sub(r"([{,]\s*)[\w$]+\s*:(?!:)", r"\1", " ; ".join([bare, *parts]))  # an object key is not read
    return set(JS_IDENT.findall(text)) - {
        "String",
        "true",
        "false",
        "null",
        "undefined",
        "await",
        "new",
        "typeof",
        "process",
        "exec",
        "execSync",
        "spawnSync",
    }  # a fixed command's own output is not input


def js_locals(strs: str, start: int, end: int) -> defaultdict[str, list[str]]:
    """name -> the expressions assigned to it between start and end."""
    out: defaultdict[str, list[str]] = defaultdict(list)
    for m in re.finditer(
        r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*+(?::[^=\n;]{1,120})?\+?=(?![=>])\s*([^\n]*)", strs[start:end]
    ):
        out[m.group(1)].append(m.group(2).rstrip("; "))
    return out


def js_rhs(code: str, i: int) -> int:
    """End of the expression starting at i: the first newline or ";" outside brackets whose line doesn't continue."""
    stop, j = min(len(code), i + 1500), i
    while m := re.compile(r"[()\[\]{};\n]").search(code, j, stop):
        c, j = m.group(0), m.end()
        if c in "([{":
            j = closes(code, m.start()) + 1
        elif c in ")]};" or (
            code[i : m.start()].strip()
            and not re.match(r"\s*[.?:|&+]", code[j : j + 80])
            and not re.search(r"(?:[?:|&+=,]|=>)\s*$", code[max(i, m.start() - 20) : m.start()])
        ):
            return m.start()
    return max(j, stop)


JS_TOK = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|$)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|`|(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*"""
)


JS_WORDS = JS_KEYWORDS | {
    "true",
    "false",
    "null",
    "undefined",
    "let",
    "const",
    "var",
    "in",
    "of",
    "instanceof",
    "async",
    "void",
    "else",
    "JSON",
    "Object",
    "Array",
    "String",
    "Boolean",
    "NaN",
    "Infinity",
}


# a path whose value is never outside text: the page's own origin, a size or count, an element's own serialized HTML,
# config
JS_FIXED_PATH = re.compile(
    r"(?:^|\.)location\.(?:origin|host|hostname|port|protocol)$|\.(?:length|size|status|ok|(?:inner|outer)HTML|"
    r"(?:offset|client|scroll)(?:Width|Height))$|^process\.env\.|^import\.meta\.|^[A-Z][A-Z0-9_]{2,}$"
)


# a call whose result is a number, encoded or escaped, or a translation: its arguments don't matter (for t(), they do)
JS_CLEAN_CALL = re.compile(
    r"(?:^|\.)(?:Number|parseInt|parseFloat|Math\.\w+|toFixed|getTime|esc|esc[A-Z_]\w*|(?:\w*_)?(?:escape|"
    r"e?scape[A-Z_]\w*|encode\w*)|"
    r"\w*Escape\w*|\w*[sS]anitiz\w*|\w*[pP]urify(?:\.\w+)?)$"
)


JS_T_CALL = re.compile(r"^(?:this\.)?(?:i18n\.)?\$?t$")


JS_INPUT = re.compile(
    r"^(?:ctx\.)?req(?:uest)?\.(?:query|params|body|headers|cookies)\b|^(?:window\.)?(?:local|session)Storage\b|"
    r"(?:^|\.)location\.(?:hash|search)\b|URLSearchParams$|\bsearchParams\b|"
    r"^(?:e|ev|evt|event|msg|message)\.(?:originalEvent\.)?data\b|^(?:res|resp|response|xhr)\.(?:data|text|json|"
    r"body|response\w*)\b|^fetch$|^axios\b"
)


JS_MARKERS = re.compile(
    r"""(?<![\w$.])[\w$.]{1,80}\.map\([^()`"']{0,60}(?:\([^()]{0,60}\))?\s*=>\s*(?:"\?"|'\?'|`\(?\??\)?`|`\$\$\{[^}`]{1,40}\}`)\s*\)"""
)  # ids.map(() => "?")


def js_template(s: str, i: int) -> tuple[int, list[tuple[int, int, int]]]:
    """A template literal whose "`" ends at i: (end, [(text start, "${" at, expression end)])."""
    parts: list[tuple[int, int, int]] = []
    at = i
    while m := re.compile(r"\\.|`|\$\{", re.S).search(s, i):
        i = m.end()
        if m.group(0) == "`":
            return i, parts
        if m.group(0) == "${":
            depth = 1
            while depth and (t := re.compile(r"""[{}`]|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""").search(s, i)):
                i = t.end()
                if t.group(0) == "`":
                    i = js_template(s, i)[0]
                depth += {"{": 1, "}": -1}.get(t.group(0), 0)
            if depth:
                break
            parts.append((at, m.start(), i - 1))
            at = i
    return len(s), parts


def js_refs(s: str, depth: int = 0) -> list[str]:
    """Dotted names whose value can end up in the expression s: not string text, object keys, conditions or what a
    cleaning call takes."""
    if depth > 5 or len(s) > 6000:
        return ["?"]
    out: list[str] = []
    i = 0
    while m := JS_TOK.search(s, i):
        i, tok = m.end(), re.sub(r"[\s?]", "", m.group(0))
        if tok[0] == "`":
            i, parts = js_template(s, i)
            for _, a, b in parts:
                out += js_refs(s[a + 2 : b], depth + 1)
        elif tok[0] not in "\"'/" and tok.split(".")[0] not in JS_WORDS:
            after = s[i : i + 200].lstrip()
            if after.startswith(":") and s[: m.start()].rstrip()[-1:] in ("{", ","):
                continue  # an object key
            if re.match(r"""(?:[^?:+,(){}`\[\]"']|"[^"]*"|'[^']*')*\?(?![?.])""", after):
                continue  # cond ? a : b
            if after.startswith("("):
                if JS_CLEAN_CALL.search(tok):
                    i = closes(TOKEN_RX["js"].sub(lambda x: " " * len(x[0]), s), s.index("(", i)) + 1
                    continue
                if JS_T_CALL.search(tok):
                    continue
            out.append(tok)
    return out


@functools.lru_cache(maxsize=4)
def js_bindings(src: str) -> tuple[dict[str, list[int]], set[str], set[str]]:
    """(name -> where each expression assigned to it starts, names that are also bound another way or changed in place):
    parameters, destructuring, loops, catch, imports, arr.push(x), obj.k = x."""
    code = views(src, "js")[0]
    assigns: defaultdict[str, list[int]] = defaultdict(list)
    other: set[str] = set()
    for m in re.finditer(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*+(?::[^=\n;(){}]{0,60})?(?:\+|\|\||\?\?)?=(?![=>])", code):
        assigns[m.group(1)].append(m.end())

    def names(x: str) -> list[str]:
        return re.findall(r"(?:^|[,{\[(:]|\.\.\.)\s*([A-Za-z_$][\w$]*)", x)

    for m in re.finditer(r"(\b(?:if|while|switch)\s*)?\(([^()]{1,2000})\)\s*(?::[^={;\n]{1,100})?(?:=>|\{)", code):
        if not m.group(1):
            other.update(names(m.group(2)))
    other.update(re.findall(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*=>", code))
    pairs = brackets(code)
    for m in re.finditer(r"\b(?:const|let|var)\s*(?=[{\[])", code):  # const { a, b: c } = x
        end = pairs.get(m.end(), 0)
        if 0 < end - m.end() < 2000 and re.match(r"\s*(?::[^=\n;]{0,80})?=(?![=>])", code[end + 1 : end + 100]):
            other.update(names(code[m.end() : end]))
    other.update(re.findall(r"\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+([\w$]+)\s+(?:of|in)\b", code))
    other.update(
        re.findall(
            r"(?<![.\w$])([A-Za-z_$][\w$]*)(?:\[[^\]\n]{0,80}\]|\??\.[\w$]+){0,4}(?:(?:\[[^\]\n]{0,80}\]|\.[\w$]+)"
            r"\s*\+?=(?![=>])|\.(?:push|unshift|splice|set|append)\()",
            code,
        )
    )
    other.update(re.findall(r"\bObject\.assign\(\s*([\w$]+)", code))
    for m in re.finditer(r"""\bimport\s++((?:[^;"'i]|i(?!mport\b)){1,600}?)(?<!\s)\s++from\s*["']([^"']+)["']""", src):
        if not re.search(r"\.svg\b|[?&]raw\b|^~icons/", m.group(2)):  # an icon file is markup from the repo
            other.update(re.findall(r"[\w$]+", m.group(1)))
        else:
            assigns.setdefault(m.group(1).strip(), [])
    asked = {
        x.split("=")[0].split(":")[-1].strip(" .\n\t")
        for m in JS_TAINT.finditer(code)
        if m.group(2)
        for x in m.group(2).split(",")
    }
    return dict(assigns), other, asked - set(assigns)  # const { id } = req.query


def js_origin(expr: str, src: str, depth: int = 0, me: str = "") -> int:
    """Where the text an expression yields can come from: 0 fixed in this file, 2 outside (the URL, a response, a
    message,
    storage, the request), 1 not visible here. A local is followed through every value the file assigns to it."""
    level = 0
    for path in js_refs(JS_MARKERS.sub('""', expr)):
        root = path.split(".")[0]
        if root != me and not JS_FIXED_PATH.search(path):
            level = max(level, 2 if JS_INPUT.search(path) else js_name_origin(src, root, depth))
            if level == 2:
                break
    return level


@functools.lru_cache(maxsize=4096)
def js_name_origin(src: str, name: str, depth: int) -> int:
    assigns, other, asked = js_bindings(src)
    if name in asked:
        return 2
    at = assigns.get(name)
    if at is None or depth > 4 or len(at) > 30:
        return 1
    code = views(src, "js")[0]
    level = max((js_origin(src[i : js_rhs(code, i)], src, depth + 1, name) for i in at), default=0)
    # bound in several places: only a name bound once proves which value this is
    return (
        max(level, 1) if name in other and level < 2 else 1 if level == 2 and (len(at) > 1 or name in other) else level
    )


def js_pieces(expr: str, src: str) -> list[tuple[str, int]]:
    """[(SQL text before it, origin)] for each value spliced into a template or a "..." + x expression."""
    blank = TOKEN_RX["js"].sub(lambda m: re.sub(r"\S", " ", m[0]), expr)
    out: list[tuple[str, int]] = []
    cuts: list[int] = []
    text, last = "", 0
    pairs, j = brackets(blank), 0
    while m := re.compile(r"[+(\[{]").search(blank, j):
        j = m.end()
        if m.group(0) == "+":
            cuts.append(m.start())
        else:
            j = pairs.get(m.start(), m.start()) + 1
    for cut in [*cuts, len(expr)]:
        part, last = expr[last:cut].strip(), cut + 1
        if part[:1] == "`":
            end, parts = js_template(part, 1)
            for a, b, c in parts:
                text += part[a:b]
                out.append((text, js_origin(part[b + 2 : c], src)))
                text += "x"
            text += part[parts[-1][2] + 1 if parts else 1 : end - 1]
        elif re.fullmatch(r"""(["'])(?:\\.|(?!\1)[^\\])*+\1""", part, re.S):
            text += part[1:-1]
        elif part:
            out.append((text, js_origin(part, src)))
            text += "x"
    return out
