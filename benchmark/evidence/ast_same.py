"""usage: python3.11 benchmark/evidence/ast_same.py OLD NEW -> 'identical', 'identical except docstring whitespace (N)', or the first difference."""
import ast, sys
def norm(path, fix):
    t = ast.parse(open(path).read()); n = 0
    for node in ast.walk(t):
        if fix and isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body \
                and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) \
                and isinstance(node.body[0].value.value, str):
            v = node.body[0].value.value
            node.body[0].value.value = " ".join(v.split()); n += v != node.body[0].value.value
    return ast.dump(t)
a, b = sys.argv[1:3]
if norm(a, False) == norm(b, False): print("identical")
elif norm(a, True) == norm(b, True): print("identical except docstring whitespace")
else: print("DIFFERENT")
