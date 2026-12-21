"""Write the Jericho differential corpus: hand-written edge cases plus seeded mutations.

Usage: cases.py OUT_DIR
"""
import random, sys
from pathlib import Path

CASES = {
    "basic": "<!DOCTYPE html><html><head><title>T</title></head><body><p>Hello <b>world</b></p></body></html>",
    "attributes": "<a href=x title='single' data-x=\"double\" checked id = spaced data-e=\"&amp;&#x41;&#65;&nbsp;&bogus;&ampx\" HREF=dup>z</a>",
    "unquoted": "<a href=/path?a=1&b=2 class=c1 c2>t</a><img src=x/><input value=a>b>",
    "missing-quote": "<a href=\"x>text</a><a href='y>more</a><p>after",
    "adjacent": "<a href=\"x\"title=\"y\"onclick=\"z()\">t</a><a href = \"x\" >t</a><a\nhref\n=\n\"nl\"\n>t</a>",
    "gt-in-value": "<a href=\"a>b\" title='c>d'>t</a><img alt=\"1 > 0\" src=i.png>",
    "case": "<HTML><BODY><A HREF=\"X\">t</A><Script SRC=s.js></SCRIPT><IMG SRC=I.PNG></BODY></HTML>",
    "implicit-end": "<ul><li>one<li>two<li><p>three<p>four</ul><table><tr><td>a<td>b<tr><td>c</table><p>x<div>y</div>",
    "unmatched": "</div></p><p>a</span></p></a><b><i>x</b></i><a<b>c</b>< a>d</a><a/>e",
    "self-closing": "<br/><br><hr /><img src=a /><div/>text<x:y/><svg><path d='M0'/></svg><p/>p",
    "script": "<script>if (a < b && c > d) { document.write('<a href=\"in-script\">x</a>'); } var s = '</div>';</script><a href=after>a</a>",
    "script-end": "<script>var x = '</script>'; var y = 1;</script><script type=text/template><a href=tpl>t</a></script><a href=z>z</a>",
    "style": "<style>a > b { color: red } /* <a href=no> */</style><textarea><a href=ta>t</a></textarea><title><b>x</b></title>",
    "comments": "<!-- c1 --><!---><!----><!-- <a href=c> --><!-- a -- b --><p>x</p><!-- unterminated <a href=u>u</a>",
    "conditional": "<!--[if IE]><a href=ie>ie</a><![endif]--><![if !IE]><a href=notie>n</a><![endif]><!--[if !IE]>--><a href=v>v</a><!--<![endif]-->",
    "doctype-xml": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\"><html xmlns=\"http://www.w3.org/1999/xhtml\"><body/></html>",
    "cdata-pi": "<![CDATA[<a href=cdata>x</a>]]><?xml-stylesheet href=\"s.xsl\"?><!ELEMENT note (to)><!ATTLIST x y CDATA #IMPLIED>",
    "server-tags": "<?php echo '<a href=php>'; ?><% Response.Write(\"<a href=asp>\") %><a href=\"<%= url %>\">s</a><a href='<?= $u ?>'>p</a><? short ?>",
    "mason": "<& component, arg => 1 &><%perl>my $x = '<a href=m>';</%perl><&| filter &>body</&><%init>1</%init><%args>$a</%args>",
    "base-meta": "<head><base href=\"http://example.com/dir/\"><meta http-equiv=\"refresh\" content=\"0; url=/next\"><meta name=x content=y><link rel=stylesheet href=s.css></head>",
    "forms": "<form action=/post method=POST><input name=a value=1><input type=hidden name=csrf value=t><select name=s><option value=o1>1<option>2</select><textarea name=t>x</textarea><button>go</button></form>",
    "frames": "<frameset><frame src=f1.html><frame src=f2.html></frameset><iframe src=if.html></iframe><object data=o.swf><param name=movie value=m.swf><embed src=e.swf></object>",
    "bom-unicode": "\ufeff<p title=\"caf\u00e9\">\u00e9t\u00e9 &eacute; &euro; &#128512; \U0001F600 \u4e2d\u6587</p><a href=\"/\u00e9\">u</a>",
    "whitespace-text": "<div>  a\n\n  b\t c </div><p>one</p><p>two<br>three</p><pre>  keep\n  this </pre><ul><li>i1</li><li>i2</li></ul><table><tr><td>c1</td><td>c2</td></tr></table>",
    "renderer": "<h1>Head</h1><p>Text with <a href=\"/link\">a link</a> and <img alt=\"pic\" src=p.png>.</p><blockquote>q</blockquote><hr><ol><li>a<li>b</ol><dl><dt>t<dd>d</dl>",
    "javascript-body": "function f(a, b) { return a<b ? '<div class=\"x\">' + b + '</div>' : a > b; }\nvar re = /<a\\s+href=\"([^\"]*)\"/;\n// <!-- not a comment\n",
    "json-body": "{\"html\": \"<a href=\\\"/json\\\">x</a>\", \"lt\": \"a < b\", \"list\": [\"<p>\", \"</p>\"]}",
    "css-body": "a > b { content: '<a href=css>'; } @media (max-width: 1px) { p { x: y } } /* </style> */",
    "text-body": "plain text with < and > and <<double>> and <a href=\"maybe\"> and http://example.com/x",
    "empty": "",
    "only-lt": "<",
    "truncated": "<a href=\"x\" title=",
    "nested-quotes": "<a onclick=\"alert('a\\\"b')\" title='it\"s'>t</a><div data-json='{\"a\":\"<b>\"}'>d</div>",
    "entities-text": "&lt;a href=x&gt; &amp;amp; &#60;p&#62; &#x3C;b&#x3E; &notanentity; &copy &COPY; &#0; &#xFFFFFF;",
    "deep": "<div>" * 40 + "x" + "</div>" * 40,
    "many-attributes": "<div " + " ".join(f"a{i}=v{i}" for i in range(60)) + ">x</div>",
    "svg-xlink": "<svg><a xlink:href=\"/svgx\"><text>t</text></a><image href=\"/svgi\"/><use xlink:href=#id /></svg>",
    "noscript": "<noscript><img src=ns.png><a href=ns>n</a></noscript><noembed>x</noembed><template><a href=t>t</a></template>",
    "html-in-attr": "<div title=\"<a href='attr'>x</a>\">y</div><a href=\"javascript:void('<b>')\">j</a>",
    "end-tag-attrs": "<p>x</p class=z><div>y</div   ><span>z</ span>",
    "forms-nested": "<form id=f1><input name=a value=1><div><input id=b></div><form id=inner><input name=c></form></form><input name=outside><form><input value=x>",
    "forms-unclosed": "<form action=/a><input name=csrf value=t><p><form action=/b><INPUT NAME=x VALUE=y><input type=hidden name=__RequestVerificationToken value=z></form>",
    "forms-in-script": "<script>var f = '<form><input name=s></form>';</script><form><!-- <input name=c> --><input name=real></form>",
    "lt-variants": "<1a><-x><!x><?x><%x><&x><a href=ok>ok</a><a\u00a0href=nbsp>n</a><A\thref=tab>t</a>",
}

TOKENS = [
    "<a href=\"/a\">", "</a>", "<p>", "</p>", "<div class=x>", "</div>", "<!--", "-->", "<script>",
    "</script>", "<style>", "</style>", "<", ">", "\"", "'", "=", "<![CDATA[", "]]>", "<?php", "?>",
    "<%", "%>", "<&", "&>", "<!DOCTYPE html>", "<br/>", "<img src=i>", "&amp;", "&#x3c;", "text",
    " ", "\n", "<li>", "<td>", "<tr>", "<table>", "</table>", "<form action=f>", "</form>",
    "<input name=n value='v'>", "<title>", "</title>", "<textarea>", "</textarea>", "<!--[if IE]>",
    "<![endif]-->", "<base href=/b/>", "<meta content=x>", "/", "<x:y z=1>", "</x:y>",
]


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, text in CASES.items():
        (out / f"{name}.html").write_text(text, encoding="utf-8")
    rng = random.Random(20261221)
    for i in range(300):
        text = "".join(rng.choice(TOKENS) for _ in range(rng.randint(1, 40)))
        (out / f"mutation-{i:03}.html").write_text(text, encoding="utf-8")


main()
