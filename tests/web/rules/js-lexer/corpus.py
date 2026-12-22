#!/usr/bin/env python3
"""Deterministic JavaScript lexer corpus for record.sh: hand-written edge cases, small programs
written for this corpus, their mutations and random fragment soups. Prints a JSON list."""
import json
import random
import unicodedata

rng = random.Random(10027)

EDGE = [
    "", " ", "\t\x0b\x0c \u00a0", "\ufeff", "\r\n", "\u2028\u2029", "a\rb\nc",
    "// TODO", "//", "// x\ny", "// x\u2028y", "// x\u2029y", "// x\ry",
    "/* FIXME */", "/**/", "/*/", "/* a */ b */", "/* unterminated", "/* a // b",
    "/* a\n// TODO b", "/*/ x */", "a /* b */ / c", "/*", "*/", "/* */*/",
    "<!-- TODO -->", "<!---->", "<!-->", "<!--->", "<!-- x", "<!-- a --> b -->", "a<!--b", "<!",
    "<!-- a\n// b -->", "-->", "x-->y", "<![CDATA[ a ]]>", "<![CDATA[", "<![CDATA[ ]] >", "<![CDAT",
    "#!/usr/bin/env node\nx", "  #! not first", "/* c */#!x", "// c\n#!x", "a\n#!x", "#", "#!",
    "#!\r", "#x", "#!/a\u2028b", "x;#!y",
    "a / b / c", "a /b/ c", "x = /ab+c/gi;", "(/x/)", ")/x/", "]/x/", "}/x/", "1/2/3", "1 /2/ 3",
    "'s'/2/3", "null/2/i", "true/2/i", "this/2/i", "x++/2/i", "x--/2/i", "07/2/i", "0x1/2/i",
    "0o7/2/i", "0b1/2/i", "1n/2/i", "0x1n/2/i", "`t`/2/i", "if/2/i", "return /x/", "let/2/i",
    "/[/]/", "/[/*]/", "/[]/", "/[\\]]/", "/\\//", "/a\\", "/a\n/", "/a\\\n/", "/=a/", "/=/",
    "a /= 2", "/[a\n]/", "/a/gim\\u0067", "/a/\\u00", "/a/_$\u00e91", "/a/\u0301", "/\\u2028/",
    "/a\u2028/", "/*a/", "//a/", "/ /", "/[/", "/[\\", "/a[b/", "x\n/a/g", "/a/ /b/", "a\n/b/c",
    "{}/a/", "{/a/}", "a=>/b/", "x?/a/:/b/", "/a/.test(s)", "[/a/]", "/(?:a|b)*/", "/\\d+\\./",
    "'use strict'; 07", "\"use strict\"; let x", "'use strict'", "{'use strict'; 07} 07",
    "x; 'use strict'; 07", "function f(){'use strict'; implements} implements",
    "{ \"use strict\" } let", "'use strict'\n{ let }", "{{'use strict'}} let", "'use  strict'; 07",
    "'use strict' 'use strict' let", "/* c */ 'use strict'; let", "\"use strict\"; private public",
    "'use strict'; package protected static interface implements yield let",
    "implements private public interface package protected static let",
    "}'use strict'; let", "{}'use strict'; let", "{ 1; 'use strict'; let }",
    "0", "00", "07", "08", "09", "0_1", "01.5", "0.5", "0.", ".5", "..5", "...", "....", "1.e5",
    "1e5", "1e+5", "1e-5", "1e", "1e+", "1E_", "1_000", "1__", "1_.5", "1.5_e1", "1.5e1_",
    "0x", "0xg", "0x_", "0x1_f", "0XAB", "0xn", "0x1n", "0xABn", "0o", "0o8", "0o7", "0o7_",
    "0O17n", "0b", "0b2", "0b1_0", "0B1n", "0n", "1n", "10n", "1_n", "07n", "0.5n", "1e5n",
    "5..toString()", "5.toString()", "x.5", "x?.5:1", "x?.y", "a??b", "a??=b", "a?b:c",
    "a**b", "a**=b", "a***b", "a>>>=b", "a>>>b", "a>>=b", "a>>b", "a<<=b", "a<<b", "a<=b",
    "a>=b", "a===b", "a!==b", "a==b", "a!=b", "a=>b", "a&&b", "a||b", "a&=b", "a|=b", "a^=b",
    "a%=b", "a+=b", "a-=b", "a*=b", "~a", "!a", "a++ +b", "a+++b", "a---b", "a- -b", "#a",
    "null nullx true false truex falsey", "break do instanceof typeof case else new var",
    "catch finally return void continue for switch while debugger function this with",
    "default if throw delete in try as from of yield yield* yield *", "class enum extends super",
    "const export import async await", "let letx", "iff iF IF", "\\u0069f", "a\\u0062c",
    "\\u{61}", "\\u{0061}", "\\u{61", "\\u00", "\\u____", "\\x41", "a\\", "\\", "$", "_", "$_$",
    "\u00e9t\u00e9", "\u4e2d\u6587", "\U0001d49c", "a\U0001d49cb", "\U0001f600", "a\u0301",
    "\u0301a", "a\u0663", "\u0663", "a\u203f", "\u203fa", "a\u200c\u200db", "\u200ca", "\u00b7",
    "a\u00b7", "\u2160", "a\u2160", "\u02b0", "\u3005", "\U00020000", "\U000e0100", "a\U000e0100",
    "'a'", "\"a\"", "'a", "\"a", "'a\nb'", "'a\\\nb'", "'a\\\r\nb'", "'a\\\u2028b'", "'a\u2028b'",
    "'a\u2029b'", "'\\''", "'\\\"'", "\"\\\"\"", "'\\\\'", "'\\0'", "'\\00'", "'\\1'", "'\\9'",
    "'\\x41'", "'\\x4'", "'\\xg1'", "'\\u0041'", "'\\u004'", "'\\u{41}'", "'\\u{}'", "'\\u{4_1}'",
    "'\\u{41'", "'\\b\\f\\n\\r\\t\\v'", "'\\a\\c\\z'", "'\\\u00e9'", "'\\\r'", "'\\\r\r\n\nb'",
    "'\\\n", "'\\", "'\\1' // TODO", "\"\\8\" /* FIXME */ \"", "'a' 'b'", "\"it's\"", "'say \"hi\"'",
    "`a`", "`a", "``", "`${a}`", "`${`", "`${`a`}`", "`a${b}c${d}e`", "`${ {a:1} }`",
    "`${ {}`", "`${a}`}", "`$`", "`$ {a}`", "`\\``", "`\\${a}`", "`a\nb`", "`// TODO`",
    "`/* x */`", "`${ /* TODO */ a }`", "`${ // TODO\n a }`", "`${`${`${a}`}`}`", "x`a`",
    "`${a}` / 2 / i", "`a` /b/", "} `${}` }", "`${}}`", "{`${}`}", "`${a}${b}`", "`${'}'}`",
    "`${\"`\"}`", "`${/}/}`", "`${ }`", "`${a /* } */ }`", "`${a // }\n}`", "`<!-- x -->`",
    "@", "a@b", "\\b", "\u2030", "\u00a1", "\x00", "\x7f", "\ufffd", "a\x00b", "\u3000", "\u2003",
    "<script>", "</script>", "a<b>c", "<!DOCTYPE html>", "&lt;", "a < !-- b",
    "var a = 1; // TODO: fix\nvar b = 2; /* BUG */",
    "x = '// not a comment'; y = \"/* nor this */\";", "x = `// nor this`;",
    "x = /\\/\\/ regex/; // real comment", "a = b / c; // c\nd = e / f;",
    "if (a) /foo/.test(b) // TODO", "a\n++b", "a\n--b", "return\n/x/",
]

PROGRAMS = [
    """(function (root, factory) {
  'use strict';
  if (typeof define === 'function' && define.amd) { define([], factory); }
  else if (typeof module === 'object' && module.exports) { module.exports = factory(); }
  else { root.Widget = factory(); }
}(this, function () {
  // TODO: support older browsers
  var counter = 0x1F, ratio = .75, big = 10n;
  function Widget(el, opts) {
    this.el = el; /* FIXME: validate opts */
    this.opts = Object.assign({ delay: 1e3, label: `Widget #${counter++}` }, opts);
  }
  Widget.prototype.render = function () {
    var re = /^\\s*(\\w+)\\s*=\\s*([^;]*)$/gm, out = [], m;
    while ((m = re.exec(this.el.textContent)) !== null) { out.push(m[1] + ':' + m[2]); }
    return out.join('\\n') / 1 || out.length / 2;
  };
  return Widget;
}));""",
    """import { readFile } from 'fs/promises';
export default async function load(path, { encoding = 'utf8', retries = 3 } = {}) {
  for (let i = 0; i < retries; i++) {
    try {
      const text = await readFile(path, encoding);
      return text?.split(/\\r?\\n/).filter(l => !l.startsWith('#')) ?? [];
    } catch (err) {
      // XXX: debug logging, remove LATER
      console.debug(`attempt ${i + 1}/${retries} failed: ${err?.message}`);
    }
  }
  throw new Error("unreachable");
}""",
    """class Queue extends Array {
  static #count = 0;
  #items = [];
  constructor(...xs) { super(); this.#items.push(...xs); Queue.#count **= 1; }
  get size() { return this.#items.length >>> 0; }
  *[Symbol.iterator]() { yield* this.#items; }
  async *drain() { while (this.size) yield await this.#items.shift(); }
}
/* SELECT * FROM users WHERE admin = 1 */
const q = new Queue(1, 2, 3);
label: for (const x of q) { if (x % 2) continue label; else break label; }""",
    """var html = '<div class="a">' + name + '</div>'; <!-- legacy html comment
--> still a comment start line
document.write("<script src='x.js'><\\/script>");
x = a<!--b;
y = c-->d;
<![CDATA[ some data ]]>
z = /<!--/.test(s) ? 'yes' : "no";""",
    """!function(e,t){"object"==typeof exports?module.exports=t():e.lib=t()}(this,function(){var e={};
return e.a=function(e,t){return e/t/2},e.b=/[a-z]+\\/[0-9]*/i,e.c=function(){return void 0}
,e.d=1..toFixed(2),e.e=0b1010|0o17^0xff,e}); // admin: sourceMappingURL=lib.min.js.map""",
    """const sql = `SELECT id, username
  FROM accounts
  WHERE ${cond ? `role = '${role}'` : '1 = 1'} -- DB query`;
const tpl = html`<p>${user.name}</p>`; // USER name
switch (kind) { case 'a': { break; } default: { let z = x ? y : /re/; } }
do { n-- } while (n > 0)
with (obj) { debugger; }""",
    """#!/usr/bin/env node
'use strict';
const re1 = /a/g, re2 = /[/]/, re3 = /\\//;
let octal = 0o755, legacy = 0755; // strict: 0 then 755
function f() { "use strict"; return 07; }
var implements = 1, package = 2; /* BUGS: strict reserved */
""",
    """// ==UserScript==
// @name    sample
// ==/UserScript==
(() => {
  const τ = 2 * Math.PI, café = "☕", 名前 = 'x', $el = $('#a'), _priv = 1;
  const ℮ = 1, ゝ = 2, a\u0301b = 3, x\u200d = 4;
  /** @todo document this */
  return τ + café + 名前 + `${$el}${_priv}`;
})();""",
]

FRAGS = [
    "/", "*", "/*", "*/", "//", "`", "${", "}", "{", "'", '"', "\\", "\n", "\r", "\u2028",
    "<!--", "-->", "<![CDATA[", "]]>", "0x", "0o", "0b", "1", "0", "7", "8", ".", "e", "E", "n",
    "_", "u", "x", "a", "b", " ", "\t", "\u00a0", "\ufeff", "'use strict'", '"use strict"', ";",
    "let", "implements", "static", "if", "yield", "yield*", "this", "null", "true", "return",
    "typeof", "\u00e9", "\u4e2d", "\U0001d49c", "\u0301", "\u0663", "\u203f", "\u200d", "#!", "#",
    "[", "]", "(", ")", "?", "?.", "=", ">", "<", "!", "-", "+", "++", "--", "TODO", "$", "@",
    "\\u0041", "\\u{41}", "\\x41", "\\u", "/[", "/a/", "/=", "**", "...", "<", "%", ",", ":",
    "&", "|", "^", "~", "\u00b7", "\U0001f600", "\x00", "\\\n", "<script>", "</script>",
]


def soup(n):
    return "".join(rng.choice(FRAGS) for _ in range(n))


def mutate(text):
    s = list(text)
    for _ in range(rng.randint(1, 4)):
        op = rng.random()
        i = rng.randrange(len(s) + 1)
        if op < 0.35 and s:
            del s[i:i + rng.randint(1, 8)]
        elif op < 0.7:
            s[i:i] = list(rng.choice(FRAGS))
        else:
            j = rng.randrange(len(s) + 1)
            s[i:i] = s[min(i, j):max(i, j)][:30]
    return "".join(s)


def chunks(text):
    lines = text.split("\n")
    out = []
    for _ in range(6):
        a = rng.randrange(len(lines))
        out.append("\n".join(lines[a:a + rng.randint(1, 4)]))
    return out


# Smaller alphabets that stress one area each: strings, regex literals, numbers, templates.
FOCUS = [
    ["'", '"', "\\", "x", "u", "{", "}", "0", "1", "4", "_", "a", "\n", "\r", "\u2028", "'use strict'", " "],
    ["/", "[", "]", "\\", "*", "a", "g", "\n", "(", ")", "=", "x", "1", "\u00e9", "\\u0041", " "],
    ["0", "1", "7", "8", "9", ".", "e", "E", "+", "-", "_", "x", "o", "b", "n", "a", "f", " "],
    ["`", "${", "}", "{", "$", "\\", "a", "'", "/*", "*/", "//", "\n", "'use strict'", "07"],
]


def focus(alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


def unicode_probes():
    """Code points around every change between L, Mn, Nd, Pc and other in Python's Unicode data,
    each as an identifier start and as an identifier part."""
    def cls(cp):
        c = unicodedata.category(chr(cp))
        return "L" if c.startswith("L") else c if c in ("Mn", "Nd", "Pc") else "-"
    probes, prev = set(), None
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        k = cls(cp)
        if k != prev:
            probes.update(x for x in (cp - 1, cp) if x >= 0 and not 0xD800 <= x <= 0xDFFF)
            prev = k
    probes.update(rng.randrange(0x110000) for _ in range(2000))
    probes = sorted(x for x in probes if not 0xD800 <= x <= 0xDFFF)
    out = []
    for i in range(0, len(probes), 150):
        out.append(" ".join(chr(x) + "a a" + chr(x) for x in probes[i:i + 150]))
    return out


corpus = list(EDGE) + PROGRAMS
for p in PROGRAMS:
    corpus += chunks(p)
    corpus += [mutate(p) for _ in range(25)]
for e in EDGE:
    if e:
        corpus.append(mutate(e))
corpus += [soup(rng.randint(1, 12)) for _ in range(1500)]
corpus += [soup(rng.randint(12, 40)) for _ in range(700)]
for alphabet in FOCUS:
    corpus += [focus(alphabet, rng.randint(2, 24)) for _ in range(400)]
corpus += unicode_probes()
seen, unique = set(), []
for c in corpus:
    if c not in seen:
        seen.add(c)
        unique.append(c)
print(json.dumps(unique, indent=0))
