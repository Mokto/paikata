#!/usr/bin/env python3
"""Translate the upstream ZAP passive rule unit tests (Apache-2.0) into a ZAP script that rebuilds
the messages each test scans (materialize.js runs it).

Usage: python3 tests/web/rules/extract.py SRC OUT.js (materialize.sh runs it)
SRC holds the add-on sources (zap-extensions tags pscanrules-v80, retire, authhelper) as
SRC/{pscanrules,retire,authhelper}/addOns/<name>/src/{main,test}/java/...

The test methods (with @BeforeEach, field initialisers, helper methods and parameter sources) are
translated from Java to JavaScript statement by statement and run against ZAP's real
HttpMessage/HttpHeader classes by materialize.js, so that `new HttpMessage()`, `setStatusCode`,
`getResponseBody().length()` and the like behave exactly as in the tests. Assertions, mocks,
thresholds and rule configuration are dropped: the corpus keeps the inputs only. Each
`scanHttpResponseReceive(msg)` / `scanHttpRequestSend(msg)` snapshots the message. A construct the
translator does not support makes that test throw, so materialize.js skips it.
"""
import json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADDONS = {
    "pscanrules": "org/zaproxy/zap/extension/pscanrules",
    "retire": "org/zaproxy/addon/retire",
    "authhelper": "org/zaproxy/addon/authhelper",
}
IGNORED_ROOTS = {
    "assertThat", "assertEquals", "assertNotEquals", "assertTrue", "assertFalse", "assertNull",
    "assertNotNull", "assertThrows", "assertDoesNotThrow", "assertSame", "assertArrayEquals", "fail",
    "given", "when", "verify", "verifyNoInteractions", "verifyNoMoreInteractions", "doReturn",
    "doAnswer", "doThrow", "doNothing", "willReturn", "mockMessages", "rule", "passiveScanData",
    "alertsRaised", "Mockito", "Constant", "Control", "Model", "Stats", "assertAlert",
    "assertAlertAttributes", "setUpZap", "actions", "extensionResourceBundle",
}
JAVA_LANG = {"String", "Integer", "Long", "Boolean", "Character", "Math", "System", "Object",
             "StringBuilder", "Byte", "Double", "Float", "Short", "Thread", "Exception",
             "IllegalArgumentException", "RuntimeException"}
ASSERTIONS = {
    "assertThat", "assertEquals", "assertNotEquals", "assertTrue", "assertFalse", "assertNull",
    "assertNotNull", "assertThrows", "assertDoesNotThrow", "assertSame", "assertArrayEquals", "fail",
    "verify", "verifyNoInteractions", "verifyNoMoreInteractions", "alertsRaised", "assertAlert",
    "assertAlertAttributes", "actions",
}
PRIMITIVES = {"int", "long", "boolean", "byte", "char", "short", "double", "float", "void"}


class Unsupported(Exception):
    pass


# ---------------------------------------------------------------- lexer

OPS = sorted(""">>>= <<= >>= ... -> :: ++ -- && || == != <= >= += -= *= /= &= |= ^= %= << { } ( ) [ ] ; , . @ = > < ! ~ ? : + - * / & | ^ %""".split(),
             key=len, reverse=True)
ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "s": " ", '"': '"', "'": "'", "\\": "\\", "0": "\0"}


def unescape(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        n = s[i + 1]
        if n == "u":
            j = i + 1
            while s[j] == "u":
                j += 1
            out.append(chr(int(s[j:j + 4], 16)))
            i = j + 4
        elif n in "01234567" and s[i + 1:i + 2].isdigit():
            j = i + 1
            while j < len(s) and j < i + 4 and s[j] in "01234567":
                j += 1
            out.append(chr(int(s[i + 1:j], 8)))
            i = j
        elif n == "\n":
            i += 2
        else:
            out.append(ESC[n])
            i += 2
    return "".join(out)


def text_block(raw):
    """Java text block content (after the opening delimiter's line terminator)."""
    lines = raw.split("\n")
    closing_own_line = lines[-1].strip() == ""
    sig = [l for l in lines[:-1] if l.strip()] + [lines[-1]]
    indent = min((len(l) - len(l.lstrip(" \t")) for l in sig), default=0)
    lines = [l[indent:].rstrip(" \t") for l in lines]
    if closing_own_line:
        lines[-1] = ""
    return unescape("\n".join(lines))


def tokens(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith("//", i):
            i = src.find("\n", i) if src.find("\n", i) >= 0 else n
        elif src.startswith("/*", i):
            i = src.index("*/", i) + 2
        elif src.startswith('"""', i):
            j = src.index("\n", i) + 1
            k = j
            while True:
                k = src.index('"""', k)
                if src[k - 1] != "\\":
                    break
                k += 3
            out.append(("str", text_block(src[j:k])))
            i = k + 3
        elif c == '"' or c == "'":
            j = i + 1
            while src[j] != c:
                j += 2 if src[j] == "\\" else 1
            out.append(("str" if c == '"' else "chr", unescape(src[i + 1:j])))
            i = j + 1
        elif c.isdigit() or (c == "." and src[i + 1:i + 2].isdigit()):
            m = re.match(r"0[xX][0-9a-fA-F_]+[lL]?|[0-9_]*\.?[0-9_]+(?:[eE][+-]?\d+)?[lLfFdD]?", src[i:])
            out.append(("num", m.group(0)))
            i += len(m.group(0))
        elif c.isalpha() or c in "_$":
            m = re.match(r"[\w$]+", src[i:])
            out.append(("id", m.group(0)))
            i += len(m.group(0))
        else:
            for op in OPS:
                if src.startswith(op, i):
                    out.append(("op", op))
                    i += len(op)
                    break
            else:
                raise Unsupported(f"char {c!r}")
    out.append(("eof", ""))
    return out


# ---------------------------------------------------------------- parser

class P:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def at(self, v, k=0):
        return self.peek(k)[1] == v and self.peek(k)[0] in ("op", "id")

    def next(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def expect(self, v):
        tok = self.next()
        if tok[1] != v:
            raise Unsupported(f"expected {v} got {tok}")
        return tok

    def skip_balanced(self, open_, close):
        depth = 0
        while True:
            tok = self.next()
            if tok[0] == "eof":
                raise Unsupported("eof")
            if tok[1] == open_ and tok[0] == "op":
                depth += 1
            elif tok[1] == close and tok[0] == "op":
                depth -= 1
                if depth == 0:
                    return

    # types ---------------------------------------------------------
    def try_type(self):
        """Parses a type if one is here; returns its simple name or None (position restored)."""
        start = self.i
        tok = self.peek()
        if tok[0] != "id":
            return None
        name = [self.next()[1]]
        while self.at(".") and self.peek(1)[0] == "id":
            self.next()
            name.append(self.next()[1])
        if self.at("<"):
            depth = 0
            while True:
                tok = self.next()
                if tok[1] == "<":
                    depth += 1
                elif tok[1] == ">":
                    depth -= 1
                    if depth == 0:
                        break
                elif tok[0] not in ("id",) and tok[1] not in (",", ".", "?", "[", "]", "&"):
                    self.i = start
                    return None
        while self.at("[") and self.at("]", 1):
            self.next(), self.next()
            name.append("[]")
        if self.at("..."):
            self.next()
            name.append("[]")
        return ".".join(name)

    def annotations(self):
        anns = []
        while self.at("@") and not self.at("interface", 1):
            self.next()
            name = self.next()[1]
            while self.at("."):
                self.next()
                name = self.next()[1]
            args = None
            if self.at("("):
                start = self.i
                self.skip_balanced("(", ")")
                args = self.t[start + 1:self.i - 1]
            anns.append((name, args))
        return anns

    MODS = {"public", "private", "protected", "static", "final", "abstract", "synchronized",
            "native", "transient", "volatile", "strictfp", "default", "sealed", "non"}

    def modifiers(self):
        mods = set()
        while self.peek()[0] == "id" and self.peek()[1] in self.MODS:
            mods.add(self.next()[1])
        return mods

    # statements ----------------------------------------------------
    def block(self):
        self.expect("{")
        body = []
        while not self.at("}"):
            body.append(self.statement())
        self.next()
        return ("block", body)

    def statement(self):
        tok = self.peek()
        if self.at("{"):
            return self.block()
        if self.at(";"):
            self.next()
            return ("block", [])
        if tok[0] == "id":
            kw = tok[1]
            if kw == "if":
                self.next(), self.expect("(")
                cond = self.expr()
                self.expect(")")
                then = self.statement()
                other = None
                if self.at("else"):
                    self.next()
                    other = self.statement()
                return ("if", cond, then, other)
            if kw == "while":
                self.next(), self.expect("(")
                cond = self.expr()
                self.expect(")")
                return ("while", cond, self.statement())
            if kw == "for":
                self.next(), self.expect("(")
                save = self.i
                self.annotations()
                self.modifiers()
                typ = self.try_type()
                if typ and self.peek()[0] == "id" and self.at(":", 1):
                    name = self.next()[1]
                    self.next()
                    it = self.expr()
                    self.expect(")")
                    return ("foreach", name, it, self.statement())
                self.i = save
                init = None if self.at(";") else self.simple_statement()
                self.expect(";")
                cond = None if self.at(";") else self.expr()
                self.expect(";")
                update = [] if self.at(")") else [self.expr()]
                while self.at(","):
                    self.next()
                    update.append(self.expr())
                self.expect(")")
                return ("for", init, cond, update, self.statement())
            if kw == "return":
                self.next()
                value = None if self.at(";") else self.expr()
                self.expect(";")
                return ("return", value)
            if kw == "throw":
                self.next()
                value = self.expr()
                self.expect(";")
                return ("throw", value)
            if kw == "try":
                self.next()
                if self.at("("):
                    raise Unsupported("try-with-resources")
                body = self.block()
                catches, final = [], None
                while self.at("catch"):
                    self.next(), self.expect("(")
                    self.modifiers()
                    self.try_type()
                    while self.at("|"):
                        self.next()
                        self.try_type()
                    name = self.next()[1]
                    self.expect(")")
                    catches.append((name, self.block()))
                if self.at("finally"):
                    self.next()
                    final = self.block()
                return ("try", body, catches, final)
            if kw in ("switch", "do", "synchronized", "assert", "class", "yield", "break", "continue"):
                raise Unsupported(kw)
        st = self.simple_statement()
        self.expect(";")
        return st

    def simple_statement(self):
        """A local declaration or an expression (no terminator)."""
        save = self.i
        self.annotations()
        mods = self.modifiers()
        typ = self.try_type()
        if typ and self.peek()[0] == "id" and (self.at("=", 1) or self.at(";", 1) or self.at(",", 1) or self.at(":", 1)):
            decls = []
            while True:
                name = self.next()[1]
                while self.at("["):
                    self.next(), self.expect("]")
                init = None
                if self.at("="):
                    self.next()
                    init = self.array_init() if self.at("{") else self.expr()
                decls.append((name, init))
                if not self.at(","):
                    break
                self.next()
            return ("decl", typ, decls)
        self.i = save
        if mods:
            raise Unsupported("modifiers on expression")
        return ("expr", self.expr())

    def array_init(self):
        self.expect("{")
        items = []
        while not self.at("}"):
            items.append(self.array_init() if self.at("{") else self.expr())
            if self.at(","):
                self.next()
        self.next()
        return ("array", items)

    # expressions ---------------------------------------------------
    BIN = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">=", "instanceof"],
           ["+", "-"], ["*", "/", "%"]]

    def expr(self):
        if self.is_lambda():
            return self.lambda_()
        left = self.ternary()
        if self.peek()[0] == "op" and self.peek()[1] in ("=", "+=", "-=", "*=", "/=", "|=", "&="):
            op = self.next()[1]
            return ("assign", op, left, self.expr())
        return left

    def is_lambda(self):
        if self.peek()[0] == "id" and self.at("->", 1):
            return True
        if self.at("("):
            j, depth = self.i, 0
            while True:
                tok = self.t[j]
                if tok[1] == "(":
                    depth += 1
                elif tok[1] == ")":
                    depth -= 1
                    if depth == 0:
                        return self.t[j + 1][1] == "->"
                elif tok[0] == "eof":
                    return False
                j += 1
        return False

    def lambda_(self):
        params = []
        if self.at("("):
            self.next()
            while not self.at(")"):
                self.modifiers()
                save = self.i
                typ = self.try_type()
                if not (typ and self.peek()[0] == "id"):
                    self.i = save
                params.append(self.next()[1])
                if self.at(","):
                    self.next()
            self.next()
        else:
            params.append(self.next()[1])
        self.expect("->")
        body = self.block() if self.at("{") else ("return", self.expr())
        return ("lambda", params, body)

    def ternary(self):
        cond = self.binary(0)
        if self.at("?"):
            self.next()
            a = self.expr()
            self.expect(":")
            b = self.expr()
            return ("cond", cond, a, b)
        return cond

    def binary(self, level):
        if level == len(self.BIN):
            return self.unary()
        left = self.binary(level + 1)
        while self.peek()[1] in self.BIN[level] and self.peek()[0] in ("op", "id"):
            op = self.next()[1]
            if op == "instanceof":
                self.try_type()
                if self.peek()[0] == "id":
                    raise Unsupported("instanceof pattern")
                left = ("instanceof", left)
                continue
            if op in ("<", ">") and self.at(op):
                raise Unsupported("shift")
            left = ("bin", op, left, self.binary(level + 1))
        return left

    def unary(self):
        tok = self.peek()
        if tok[0] == "op" and tok[1] in ("!", "-", "+", "~"):
            self.next()
            return ("un", tok[1], self.unary())
        if tok[0] == "op" and tok[1] in ("++", "--"):
            self.next()
            return ("preinc", tok[1], self.unary())
        if self.at("(") and self.is_cast():
            self.next()
            self.try_type()
            self.expect(")")
            return self.unary()
        e = self.postfix()
        if self.peek()[1] in ("++", "--") and self.peek()[0] == "op":
            return ("postinc", self.next()[1], e)
        return e

    def is_cast(self):
        save = self.i
        self.next()
        typ = self.try_type()
        ok = (typ is not None and self.at(")")
              and (typ.split(".")[-1].rstrip("[]") in PRIMITIVES or typ.split(".")[-1][:1].isupper()))
        if ok:
            nxt = self.peek(1)
            ok = nxt[0] in ("id", "str", "chr", "num") or nxt[1] in ("(", "!")
            if typ.split(".")[0] in PRIMITIVES and nxt[1] in ("-", "+"):
                ok = True
        self.i = save
        return ok

    def postfix(self):
        e = self.primary()
        while True:
            if self.at("."):
                self.next()
                if self.at("<"):
                    self.skip_balanced("<", ">")
                name = self.next()
                if name[1] == "new":
                    raise Unsupported("inner new")
                if self.at("("):
                    e = ("call", e, name[1], self.args())
                else:
                    e = ("field", e, name[1])
            elif self.at("["):
                self.next()
                idx = self.expr()
                self.expect("]")
                e = ("index", e, idx)
            elif self.at("::"):
                raise Unsupported("method reference")
            else:
                return e

    def args(self):
        self.expect("(")
        out = []
        while not self.at(")"):
            out.append(self.expr())
            if self.at(","):
                self.next()
        self.next()
        return out

    def primary(self):
        tok = self.next()
        kind, v = tok
        if kind == "str" or kind == "chr":
            return ("lit", v)
        if kind == "num":
            v = v.replace("_", "")
            if v[-1] in "lL":
                v = v[:-1]
            if v[-1] in "fFdD" and not v.lower().startswith("0x"):
                v = v[:-1]
            return ("num", str(int(v, 16)) if v.lower().startswith("0x") else v)
        if v == "(" and kind == "op":
            e = self.expr()
            self.expect(")")
            return e
        if kind != "id":
            raise Unsupported(f"token {tok}")
        if v in ("true", "false", "null"):
            return ("kw", v)
        if v == "this":
            return ("this",)
        if v == "super":
            return ("name", "super")
        if v == "new":
            typ = self.try_type()
            if typ is None:
                raise Unsupported("new")
            if self.at("["):
                dims = []
                while self.at("["):
                    self.next()
                    if self.at("]"):
                        self.next()
                        continue
                    dims.append(self.expr())
                    self.expect("]")
                if self.at("{"):
                    return ("newarray_init", typ, self.array_init())
                return ("newarray", typ, dims)
            if typ.endswith("[]"):
                return ("newarray_init", typ[:-2], self.array_init())
            a = self.args()
            if self.at("{"):
                raise Unsupported("anonymous class")
            return ("new", typ, a)
        if v in PRIMITIVES and self.at("."):
            raise Unsupported("primitive class")
        if self.at("("):
            return ("call", None, v, self.args())
        if self.at(".") and self.at("class", 1):
            self.next(), self.next()
            return ("classlit", v)
        return ("name", v)


# ---------------------------------------------------------------- class model

def parse_class(src):
    toks = tokens(src)
    p = P(toks)
    imports, static_imports = {}, {}
    while p.peek()[0] != "eof":
        if p.at("import"):
            p.next()
            static = p.at("static")
            if static:
                p.next()
            parts = []
            while not p.at(";"):
                parts.append(p.next()[1])
            p.next()
            name = "".join(parts)
            if static:
                cls, member = name.rsplit(".", 1)
                static_imports[member] = cls
            else:
                imports[name.rsplit(".", 1)[1]] = name
        elif p.at("class") and p.peek(1)[0] == "id":
            p.next()
            cls_name = p.next()[1]
            while not p.at("{"):
                p.next()
            break
        else:
            p.next()
    p.expect("{")
    fields, methods = [], {}
    while not p.at("}"):
        start = p.i
        anns = p.annotations()
        mods = p.modifiers()
        if p.at("class") or p.at("interface") or p.at("enum") or p.at("record") or p.at("@"):
            while not p.at("{"):
                p.next()
            p.skip_balanced("{", "}")
            continue
        if p.at("{"):
            p.skip_balanced("{", "}")
            continue
        if p.at("<"):
            p.skip_balanced("<", ">")
        typ = p.try_type()
        if typ is None:
            raise Unsupported(f"member at {p.peek()}")
        if p.at("("):
            name, typ = typ, None
        else:
            name = p.next()[1]
        if p.at("("):
            p.next()
            params = []
            while not p.at(")"):
                p.annotations()
                p.modifiers()
                ptype = p.try_type()
                params.append((p.next()[1], ptype))
                if p.at(","):
                    p.next()
            p.next()
            if p.at("throws"):
                while not p.at("{") and not p.at(";"):
                    p.next()
            if p.at(";"):
                p.next()
                continue
            body_start = p.i
            p.skip_balanced("{", "}")
            m = {"anns": anns, "mods": mods, "params": params, "ret": typ,
                 "body": toks[body_start:p.i] + [("eof", "")]}
            if name in methods:
                methods[name].setdefault("overloads", [dict(methods[name])]).append(m)
            else:
                methods[name] = m
        else:
            decls = [(name, None)]
            while True:
                if p.at("="):
                    p.next()
                    s = p.i
                    depth = 0
                    while not ((p.at(",") or p.at(";")) and depth == 0):
                        tok = p.next()
                        if tok[1] in ("(", "{", "[") and tok[0] == "op":
                            depth += 1
                        elif tok[1] in (")", "}", "]") and tok[0] == "op":
                            depth -= 1
                    decls[-1] = (decls[-1][0], toks[s:p.i] + [("eof", "")])
                if p.at(","):
                    p.next()
                    decls.append((p.next()[1], None))
                    continue
                p.expect(";")
                break
            for n, init in decls:
                fields.append((n, typ, init, "static" in mods))
    return {"name": cls_name, "imports": imports, "static_imports": static_imports,
            "fields": fields, "methods": methods}


# ---------------------------------------------------------------- JS emitter

def mentions(e, name):
    """Whether an expression AST refers to the name (as a variable or class)."""
    if isinstance(e, tuple):
        if len(e) == 2 and e[0] in ("name", "classlit") and e[1] == name:
            return True
        return any(mentions(x, name) for x in e)
    if isinstance(e, list):
        return any(mentions(x, name) for x in e)
    return False


def mentions_call(e, name):
    """Whether an expression AST calls the unqualified (statically imported) method."""
    if isinstance(e, tuple):
        if len(e) == 4 and e[0] == "call" and e[1] is None and e[2] == name:
            return True
        return any(mentions_call(x, name) for x in e)
    if isinstance(e, list):
        return any(mentions_call(x, name) for x in e)
    return False


def jtext(e):
    """Approximate Java source of an expression, for notes."""
    k = e[0]
    if k == "lit":
        return json.dumps(e[1])
    if k in ("num", "kw", "name", "enumval"):
        return str(e[-1])
    if k == "this":
        return "this"
    if k == "classlit":
        return e[1] + ".class"
    if k == "field":
        return f"{jtext(e[1])}.{e[2]}"
    if k == "index":
        return f"{jtext(e[1])}[{jtext(e[2])}]"
    if k == "call":
        args = ", ".join(jtext(a) for a in e[3])
        return (f"{jtext(e[1])}." if e[1] is not None else "") + f"{e[2]}({args})"
    if k == "new":
        return f"new {e[1]}({', '.join(jtext(a) for a in e[2])})"
    if k == "bin":
        return f"{jtext(e[2])} {e[1]} {jtext(e[3])}"
    if k == "assign":
        return f"{jtext(e[2])} {e[1]} {jtext(e[3])}"
    if k == "un":
        return e[1] + jtext(e[2])
    if k == "lambda":
        return f"({', '.join(e[1])}) -> ..."
    if k == "array":
        return "{" + ", ".join(jtext(a) for a in e[1]) + "}"
    return k


def js_str(s):
    return json.dumps(s, ensure_ascii=True)


class Emitter:
    def __init__(self, cls, base_methods):
        self.cls = cls
        self.methods = set(cls["methods"]) | base_methods
        self.fields = {f[0] for f in cls["fields"]}
        self.rule_class = None
        self.mockito = {n for n, c in cls["static_imports"].items() if c.startswith("org.mockito")}

    def cls_ref(self, name):
        imp = self.cls["imports"]
        if name in imp:
            return f'J({js_str(imp[name])})'
        if name in JAVA_LANG:
            return f'J("java.lang.{name}")'
        pkg = self.cls.get("package")
        if pkg and name[:1].isupper():
            return f'J({js_str(pkg + "." + name)})'
        return None

    def type_ref(self, name):
        """A possibly qualified type name (Plugin.AlertThreshold) as a JS class reference."""
        head, _, rest = name.partition(".")
        ref = self.cls_ref(head)
        if ref and rest:
            return f'J({js_str(json.loads(ref[2:-1]) + "." + rest)})'
        return ref

    def expr(self, e, scope):
        k = e[0]
        if k == "lit":
            return js_str(e[1])
        if k == "num":
            return e[1]
        if k == "kw":
            return e[1]
        if k == "this":
            return "self"
        if k == "name":
            v = e[1]
            if v in scope:
                return "$" + v
            if v in self.fields:
                return "self.$" + v
            if v in self.cls["static_imports"]:
                return f'J({js_str(self.cls["static_imports"][v])}).{v}'
            ref = self.cls_ref(v)
            if ref:
                return ref
            raise Unsupported(f"name {v}")
        if k == "classlit":
            ref = self.cls_ref(e[1])
            if not ref:
                raise Unsupported(f"class {e[1]}")
            return ref + ".class"
        if k == "field":
            recv = e[1]
            if recv[0] == "name" and recv[1] not in scope and recv[1] not in self.fields:
                ref = self.cls_ref(recv[1])
                if ref is None:
                    raise Unsupported(f"field of {recv[1]}")
                return f"__static({ref}, {js_str(e[2])})"
            return f"{self.expr(recv, scope)}.{e[2]}"
        if k == "index":
            return f"{self.expr(e[1], scope)}[{self.expr(e[2], scope)}]"
        if k == "call":
            args = ", ".join(self.expr(a, scope) for a in e[3])
            recv, name = e[1], e[2]
            if recv is None:
                if name in ("scanHttpResponseReceive", "scanHttpRequestSend"):
                    return f"__scan({self.expr(e[3][0], scope)})"
                if name in self.methods:
                    return f"self.$${name}({args})"
                if name in self.cls["static_imports"]:
                    return f'J({js_str(self.cls["static_imports"][name])}).{name}({args})'
                raise Unsupported(f"call {name}")
            if recv[0] == "name" and recv[1] == "rule" and name in ("scanHttpResponseReceive", "scanHttpRequestSend"):
                return f"__scan({self.expr(e[3][0], scope)})"
            if recv[0] == "name" and recv[1] not in scope and recv[1] not in self.fields:
                ref = self.cls_ref(recv[1])
                if ref is None:
                    raise Unsupported(f"call on {recv[1]}")
                return f"{ref}.{name}({args})"
            return f"__s({self.expr(recv, scope)}).{name}({args})"
        if k == "new":
            simple = e[1].split(".")[-1]
            if simple in self.cls["imports"] or simple in JAVA_LANG:
                ref = self.cls_ref(simple)
            else:
                ref = self.cls_ref(e[1]) if "." not in e[1] else f'J({js_str(e[1])})'
            if ref is None:
                raise Unsupported(f"new {e[1]}")
            args = ", ".join(self.expr(a, scope) for a in e[2])
            return f"new ({ref})({args})"
        if k == "newarray":
            if len(e[2]) != 1:
                raise Unsupported("multi-dim array")
            return f"__newArray({js_str(e[1])}, {self.expr(e[2][0], scope)})"
        if k == "newarray_init":
            return f"__arrayOf({js_str(e[1])}, {self.expr(e[2], scope)})"
        if k == "array":
            return "[" + ", ".join(self.expr(a, scope) for a in e[1]) + "]"
        if k == "bin":
            op = {"==": "==", "!=": "!="}.get(e[1], e[1])
            return f"({self.expr(e[2], scope)} {op} {self.expr(e[3], scope)})"
        if k == "un":
            return f"({e[1]}{self.expr(e[2], scope)})"
        if k in ("preinc",):
            return f"({e[1]}{self.expr(e[2], scope)})"
        if k == "postinc":
            return f"({self.expr(e[2], scope)}{e[1]})"
        if k == "cond":
            return f"({self.expr(e[1], scope)} ? {self.expr(e[2], scope)} : {self.expr(e[3], scope)})"
        if k == "assign":
            return f"({self.expr(e[2], scope)} {e[1]} {self.expr(e[3], scope)})"
        if k == "lambda":
            inner = set(scope) | set(e[1])
            params = ", ".join("$" + p for p in e[1])
            body = e[2] if e[2][0] == "block" else ("block", [e[2]])
            return f"(function ({params}) {self.stmt(body, inner, 0)})"
        if k == "instanceof":
            raise Unsupported("instanceof")
        raise Unsupported(k)

    def ignored(self, e):
        """The ignored root name (assertion, mock, rule, environment) of an expression, or None."""
        root = e
        while root[0] in ("call", "field", "index") and root[1] is not None:
            if root[0] == "call" and root[2] in ("scanHttpResponseReceive", "scanHttpRequestSend"):
                return None
            root = root[1]
        name = root[2] if root[0] == "call" else root[1] if root[0] == "name" else None
        if root[0] == "call" and root[2] in ("scanHttpResponseReceive", "scanHttpRequestSend"):
            return None
        return name if name in IGNORED_ROOTS else None

    def note(self, e, scope, pad):
        """A statement the corpus cannot replay but whose effect decides whether the test's input
        is usable: rule configuration, mocks and environment changes are recorded (materialize.js
        notes them on the test's messages); assertions are dropped."""
        root = self.ignored(e)
        if root in ASSERTIONS:
            return ""
        if root == "rule" and e[0] == "call" and e[1] == ("name", "rule"):
            try:
                args = ", ".join(self.expr(a, scope) for a in e[3])
            except Unsupported:
                args = "__unsupported"
            return f"{pad}  __rule({js_str(e[2])}, function () {{ return [{args}]; }});\n"
        return f"{pad}  __note({js_str(jtext(e))});\n"

    def decl_init(self, init, scope):
        if mentions(init, "alertsRaised"):
            return "undefined"
        if any(mentions_call(init, n) for n in self.mockito):
            return f"__note({js_str(jtext(init))})"
        root = self.ignored(init)
        if root is None:
            return self.expr(init, scope)
        return "undefined" if root in ASSERTIONS or root == "rule" else f"__note({js_str(jtext(init))})"

    def stmt(self, s, scope, depth):
        pad = "  " * depth
        k = s[0]
        if k == "block":
            inner = set(scope)
            lines = [self.stmt(x, inner, depth + 1) for x in s[1]]
            return "{\n" + "".join(lines) + pad + "}"
        if k == "decl":
            out = ""
            for name, init in s[2]:
                scope.add(name)
                if init is None:
                    out += f"{pad}  var ${name};\n"
                else:
                    out += f"{pad}  var ${name} = {self.decl_init(init, scope)};\n"
            return out
        if k == "expr":
            if self.ignored(s[1]):
                return self.note(s[1], scope, pad)
            if mentions(s[1], "alertsRaised") or mentions(s[1], "super"):
                return ""
            if any(mentions_call(s[1], n) for n in self.mockito):
                return f"{pad}  __note({js_str(jtext(s[1]))});\n"
            if self.rule_class and mentions(s[1], self.rule_class):
                return f"{pad}  __note({js_str(jtext(s[1]))});\n"
            if s[1][0] == "assign" and (s[1][2] == ("name", "rule")
                                        or self.expr(s[1][2], scope).startswith("__static(")):
                return f"{pad}  __note({js_str(jtext(s[1]))});\n"
            return f"{pad}  {self.expr(s[1], scope)};\n"
        if k == "if":
            out = f"{pad}  if ({self.expr(s[1], scope)}) {self.stmt(s[2], scope, depth + 1)}"
            if s[3] is not None:
                out += f" else {self.stmt(s[3], scope, depth + 1)}"
            return out + "\n"
        if k == "while":
            return f"{pad}  while ({self.expr(s[1], scope)}) {self.stmt(s[2], scope, depth + 1)}\n"
        if k == "foreach":
            inner = set(scope) | {s[1]}
            return f"{pad}  for (var ${s[1]} of __iter({self.expr(s[2], scope)})) {self.stmt(s[3], inner, depth + 1)}\n"
        if k == "for":
            inner = set(scope)
            init = self.stmt(s[1], inner, 0).strip().rstrip(";") if s[1] else ""
            cond = self.expr(s[2], inner) if s[2] else ""
            upd = ", ".join(self.expr(u, inner) for u in s[3])
            return f"{pad}  for ({init}; {cond}; {upd}) {self.stmt(s[4], inner, depth + 1)}\n"
        if k == "return":
            return f"{pad}  return {self.expr(s[1], scope) if s[1] else ''};\n"
        if k == "throw":
            return f"{pad}  throw {self.expr(s[1], scope)};\n"
        if k == "try":
            out = f"{pad}  try {self.stmt(s[1], scope, depth + 1)}"
            if s[2]:
                name, body = s[2][0]
                inner = set(scope) | {name}
                out += f" catch (${name}) {{ if (!__isJava($" + name + ")) throw $" + name + "; " + self.stmt(body, inner, depth + 1) + " }"
            if s[3]:
                out += f" finally {self.stmt(s[3], scope, depth + 1)}"
            return out + "\n"
        raise Unsupported(k)

    def method(self, name, m):
        """A JS function for the method, or one that throws if it cannot be translated."""
        params = [p[0] for p in m["params"]]
        try:
            body = P(m["body"]).block()
            if any(a[0] == "BeforeEach" for a in m["anns"]):
                # Set-up statements run one by one: one failing on a mock (noted) must not stop
                # the others from building the message.
                scope = set(params)
                text = "{\n" + "".join(
                    f"    try {{\n{self.stmt(st, scope, 2)}    }} catch (e) {{ __note(\"set-up failed: \" + e); }}\n"
                    for st in body[1]) + "  }"
            else:
                text = self.stmt(body, set(params), 1)
        except Unsupported as e:
            text = "{ throw " + js_str(f"unsupported: {e}") + "; }"
        except (IndexError, ValueError, KeyError) as e:
            text = "{ throw " + js_str(f"unsupported: parse {e!r}") + "; }"
        return f"  self.$${name} = function ({', '.join('$' + p for p in params)}) {text};\n"

    def field_init(self, name, init):
        try:
            p = P(init)
            e = p.array_init() if p.at("{") else p.expr()
            return (f"  self.${name} = (function () {{ try {{ return {self.decl_init(e, set())}; }} "
                    f"catch (e) {{ return undefined; }} }})();\n")
        except (Unsupported, IndexError, ValueError, KeyError) as e:
            return f"  self.${name} = undefined; // unsupported: {e}\n"


def arguments(m, cls):
    """The parameter sets of a test method: [] for a plain @Test, else JS expressions."""
    anns = dict(m["anns"])
    if "Test" in anns:
        return [[]]
    if "ParameterizedTest" not in anns:
        return None
    sets = []
    ptypes = [p[1] for p in m["params"]]
    for name, args in m["anns"]:
        if name == "ValueSource":
            p = P(args + [("eof", "")])
            kind = p.next()[1]
            p.expect("=")
            vals = p.array_init()[1] if p.at("{") else [p.expr()]
            for v in vals:
                sets.append([("lit", v[1]) if v[0] == "lit" else v])
        elif name in ("NullSource", "NullAndEmptySource"):
            sets.append([("kw", "null")])
            if name == "NullAndEmptySource":
                sets.append([("lit", "")])
        elif name == "EmptySource":
            sets.append([("lit", "")])
        elif name == "CsvSource":
            p = P(args + [("eof", "")])
            delim = ","
            rows = []
            if p.peek()[0] == "str" or p.at("{"):
                rows = p.array_init()[1] if p.at("{") else [p.expr()]
                rows = [r[1] for r in rows]
            else:
                while p.peek()[0] != "eof":
                    key = p.next()[1]
                    p.expect("=")
                    val = p.array_init()[1] if p.at("{") else [p.expr()]
                    if key == "value":
                        rows = [r[1] for r in val]
                    elif key == "textBlock":
                        rows = [l for l in val[0][1].split("\n") if l.strip() and not l.strip().startswith("#")]
                    elif key == "delimiter":
                        delim = val[0][1]
                    elif key == "delimiterString":
                        delim = val[0][1]
                    if p.at(","):
                        p.next()
            for row in rows:
                sets.append([csv_value(v, t) for v, t in zip(csv_split(row, delim), ptypes)])
        elif name == "MethodSource":
            p = P(args + [("eof", "")])
            provider = p.next()[1] if p.peek()[0] == "str" else None
            if provider is None and p.at("value"):
                p.next(), p.next()
                provider = p.next()[1]
            provider = provider or m["name"]
            sets.append(("provider", provider))
        elif name == "EnumSource":
            p = P(args + [("eof", "")])
            typ = None
            names = None
            while p.peek()[0] != "eof":
                if p.peek()[0] == "id" and p.at("=", 1):
                    key = p.next()[1]
                    p.next()
                    val = p.array_init()[1] if p.at("{") else [p.expr()]
                    if key == "value":
                        typ = class_name(val[0])
                    elif key == "names":
                        names = [v[1] for v in val]
                    elif key == "mode":
                        raise Unsupported("EnumSource mode")
                else:
                    typ = class_name(p.expr())
                if p.at(","):
                    p.next()
            typ = typ or ptypes[0]
            sets.append(("enum", typ, names))
        elif name == "ArgumentsSource":
            return [("unsupported", "ArgumentsSource")]
    return sets


def class_name(e):
    """The dotted type name of a class literal expression (Plugin.AlertThreshold.class)."""
    if e[0] == "classlit":
        return e[1]
    if e[0] == "field":
        head = class_name(e[1]) if e[1][0] != "name" else e[1][1]
        return head if e[2] == "class" else f"{head}.{e[2]}"
    return e[1]


def csv_split(row, delim):
    """JUnit CSV fields as (text, quoted): `'` quotes, `''` inside quotes is a quote."""
    out, segs, quoted, i = [], [], False, 0
    while i < len(row):
        c = row[i]
        if c == "'":
            if quoted and row[i + 1:i + 2] == "'":
                segs.append(("'", True))
                i += 2
                continue
            if not quoted and not any(q for _, q in segs):
                segs = [x for x in segs if x[0].strip()]
            quoted = not quoted
            segs.append(("", True))
        elif row.startswith(delim, i) and not quoted:
            out.append(segs)
            segs = []
            i += len(delim)
            continue
        else:
            segs.append((c, quoted))
        i += 1
    out.append(segs)
    fields = []
    for segs in out:
        if any(q for _, q in segs):
            fields.append(("".join(c for c, q in segs if q), True))
        else:
            fields.append(("".join(c for c, _ in segs), False))
    return fields


def csv_value(v, typ):
    text, quoted = v
    if not quoted:
        text = text.strip()
        if text == "":
            return ("kw", "null")
    t = (typ or "String").split(".")[-1]
    if t in ("int", "long", "Integer", "Long", "short", "byte", "double", "float"):
        return ("num", text.strip())
    if t in ("boolean", "Boolean"):
        return ("kw", text.strip().lower())
    if t in ("String", "Object", "CharSequence"):
        return ("lit", text)
    return ("enumval", t, text.strip())


def translate(test_file, main_dir, package):
    src = test_file.read_text()
    cls = parse_class(src)
    cls["package"] = package
    base = {"scanHttpResponseReceive", "scanHttpRequestSend", "createSource"}
    em = Emitter(cls, base)
    create = cls["methods"].get("createScanner")
    if create:
        em.rule_class = create["ret"].split(".")[-1]
    out = [f"// {test_file.name}\nTESTS[{js_str(cls['name'])}] = {{\n  make: function () {{\n  var self = {{}};\n"]
    for name, typ, init, static in cls["fields"]:
        if init is not None:
            out.append(em.field_init(name, init))
    for name, m in cls["methods"].items():
        m["name"] = name
        if "overloads" not in m:
            out.append(em.method(name, m))
            continue
        # Overloads are told apart by arity only.
        for o in m["overloads"]:
            out.append(em.method(f"{name}${len(o['params'])}", o))
        out.append(f'  self.$${name} = function () {{ return self["$${name}$" + arguments.length]'
                   f'.apply(null, arguments); }};\n')
    out.append("  return self;\n  },\n")
    before = [n for n, m in cls["methods"].items() if any(a[0] == "BeforeEach" for a in m["anns"])]
    out.append(f"  before: {json.dumps(before)},\n")
    rule, class_notes = None, []
    create = cls["methods"].get("createScanner")
    if create:
        rule = create["ret"].split(".")[-1]
        body = " ".join(t[1] for t in create["body"])
        m = re.search(rf"new\s+{rule}\s*\(\s*(\)?)", body)
        if not (m and m.group(1)):
            class_notes.append(f"createScanner: {body[:120]}")
    if "setUpZap" in cls["methods"]:
        # The override writes the rule's data files (patterns, word lists) into the ZAP home.
        class_notes.append("setUpZap override: test data files")
    out.append(f"  plugin: {json.dumps(plugin_id(main_dir, rule))},\n  notes: {json.dumps(class_notes)},\n  tests: [\n")
    for name, m in cls["methods"].items():
        try:
            sets = arguments(m, cls)
        except (Unsupported, IndexError, ValueError, KeyError) as e:
            sets = [("unsupported", f"parameters: {e}")]
        if sets is None:
            continue
        rendered = []
        for s in sets:
            if isinstance(s, tuple):
                if s[0] == "provider":
                    rendered.append(f'{{provider: {js_str(s[1])}}}')
                elif s[0] == "enum":
                    rendered.append(f"{{enumType: {em.type_ref(s[1]) or 'null'}, names: {json.dumps(s[2])}}}")
                else:
                    rendered.append(f'{{unsupported: {js_str(s[1])}}}')
                continue
            try:
                vals = []
                for v, p in zip(s, m["params"]):
                    if v[0] == "enumval":
                        ref = em.cls_ref(v[1])
                        if ref is None:
                            raise Unsupported(f"enum {v[1]}")
                        vals.append(f"{ref}.valueOf({js_str(v[2])})")
                    else:
                        vals.append(em.expr(v, set()))
                rendered.append(f"{{args: function (self) {{ return [{', '.join(vals)}]; }}}}")
            except Unsupported as e:
                rendered.append(f'{{unsupported: {js_str(str(e))}}}')
        out.append(f"    {{name: {js_str(name)}, scans: {json.dumps(scans(cls, name))}, "
                   f"sets: [{', '.join(rendered)}]}},\n")
    out.append("  ]\n};\n")
    return "".join(out)


def scans(cls, name, seen=None):
    """Whether the method (or a method of the class it calls) passes a message to the rule."""
    seen = seen if seen is not None else set()
    seen.add(name)
    m = cls["methods"][name]
    ids = {t[1] for o in m.get("overloads", [m]) for t in o["body"] if t[0] == "id"}
    if ids & {"scanHttpResponseReceive", "scanHttpRequestSend"}:
        return True
    return any(scans(cls, n, seen) for n in ids if n in cls["methods"] and n not in seen)


_PLUGIN_CACHE = {}


def plugin_id(main_dir, rule):
    if not rule:
        return None
    f = main_dir / f"{rule}.java"
    if not f.exists():
        return None
    src = f.read_text()
    m = re.search(r"PLUGIN_ID\s*=\s*(\d+)", src) or re.search(r"getPluginId\(\)\s*\{\s*return\s+(\d+)", src)
    return int(m.group(1)) if m else None


def main():
    src = Path(sys.argv[1])
    out = ["// Generated by tests/web/rules/extract.py from the ZAP add-on unit tests (Apache-2.0).\n",
           "var TESTS = {};\n"]
    count = 0
    for addon, pkg_path in ADDONS.items():
        base = src / addon / "addOns" / addon / "src"
        package = pkg_path.replace("/", ".")
        for f in sorted((base / "test/java" / pkg_path).glob("*ScanRuleUnitTest.java")) + \
                sorted((base / "test/java" / pkg_path).glob("*ScannerUnitTest.java")):
            try:
                out.append(translate(f, base / "main/java" / pkg_path, package))
                count += 1
            except (Unsupported, IndexError, ValueError, KeyError) as e:
                out.append(f"// {f.name}: unsupported: {e}\n")
                print(f"{f.name}: {e}", file=sys.stderr)
    Path(sys.argv[2]).write_text("".join(out))
    print(f"translated {count} test classes")


if __name__ == "__main__":
    main()
