import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import net.htmlparser.jericho.*;

/**
 * Dumps what Jericho 3.4, configured as ZAP 2.17 configures it, reports for each input file.
 * Offsets are UTF-16 code units. Usage: java -cp jericho-html-3.4.jar:. Dump OUT_DIR FILE...
 */
public class Dump {
    static final String[] NAMES = {
        "a", "area", "base", "body", "button", "div", "embed", "form", "frame", "head", "html", "iframe",
        "img", "input", "li", "link", "meta", "object", "option", "p", "script", "select", "span", "style",
        "svg", "table", "td", "textarea", "title", "tr", "ul", "h1", "h2", "h3", "h4", "h5", "h6",
        "blockquote", "pre", "noscript", "applet", "param", "source", "video", "audio", "track", "label",
        "frameset", "isindex", "font", "b", "em", "strong", "code", "!--", "unknown", "x:y", "font-face"
    };

    public static void main(String[] args) throws Exception {
        MicrosoftConditionalCommentTagTypes.register();
        PHPTagTypes.register();
        PHPTagTypes.PHP_SHORT.deregister();
        MasonTagTypes.register();
        Config.CurrentCompatibilityMode.setFormFieldNameCaseInsensitive(false);
        Path out = Paths.get(args[0]);
        for (int i = 1; i < args.length; i++) {
            Path in = Paths.get(args[i]);
            String text = new String(Files.readAllBytes(in), StandardCharsets.UTF_8);
            StringBuilder b = new StringBuilder("{\"lazy\":");
            mode(b, text, false);
            b.append(",\"full\":");
            mode(b, text, true);
            b.append("}\n");
            Files.write(out.resolve(in.getFileName().toString() + ".json"), b.toString().getBytes(StandardCharsets.UTF_8));
        }
    }

    static Source source(String text, boolean full) {
        Source s = new Source(text);
        if (full) s.fullSequentialParse();
        return s;
    }

    /** Each query uses a fresh Source so one query's cache cannot influence another. */
    static void mode(StringBuilder b, String text, boolean full) {
        b.append("{\"elements\":");
        elements(b, source(text, full).getAllElements());
        b.append(",\"startTags\":");
        tags(b, source(text, full).getAllStartTags());
        b.append(",\"tags\":");
        tags(b, source(text, full).getAllTags());
        Set<Integer> known = new HashSet<>();
        for (Tag t : source(text, full).getAllTags()) known.add(t.getBegin());
        Map<Integer, Tag> extra = new TreeMap<>();
        for (String name : NAMES) {
            List<Element> named = source(text, full).getAllElements(name);
            List<StartTag> starts = source(text, full).getAllStartTags(name);
            Element first = source(text, full).getFirstElement(name);
            for (Element e : named) if (!known.contains(e.getBegin())) extra.put(e.getBegin(), e.getStartTag());
            for (StartTag t : starts) if (!known.contains(t.getBegin())) extra.put(t.getBegin(), t);
            if (!named.isEmpty()) {
                b.append(",");
                str(b, "elements:" + name);
                b.append(":");
                spans(b, named);
            }
            if (!starts.isEmpty()) {
                b.append(",");
                str(b, "startTags:" + name);
                b.append(":");
                spans(b, starts);
            }
            if (first != null) {
                b.append(",");
                str(b, "first:" + name);
                b.append(":");
                span(b, first);
            }
        }
        StartTagType[] types = {
            StartTagType.COMMENT, StartTagType.XML_DECLARATION, StartTagType.DOCTYPE_DECLARATION,
            StartTagType.CDATA_SECTION, StartTagType.XML_PROCESSING_INSTRUCTION, StartTagType.MARKUP_DECLARATION,
            StartTagType.SERVER_COMMON, StartTagType.UNREGISTERED, StartTagType.NORMAL
        };
        for (StartTagType type : types) {
            List<StartTag> starts = source(text, full).getAllStartTags(type);
            for (StartTag t : starts) if (!known.contains(t.getBegin())) extra.put(t.getBegin(), t);
            List<Tag> typed = source(text, full).getAllTags(type);
            for (Tag t : typed) if (!known.contains(t.getBegin())) extra.put(t.getBegin(), t);
            if (!starts.isEmpty()) {
                b.append(",");
                str(b, "startTagsOfType:" + type.getDescription());
                b.append(":");
                spans(b, starts);
            }
            if (!typed.isEmpty()) {
                b.append(",");
                str(b, "tagsOfType:" + type.getDescription());
                b.append(":");
                spans(b, typed);
            }
        }
        b.append(",\"extraTags\":");
        tags(b, new ArrayList<>(extra.values()));
        b.append(",\"text\":");
        str(b, source(text, full).getTextExtractor().toString());
        b.append(",\"rendered\":");
        str(b, source(text, full).getRenderer().setMaxLineLength(0).toString());
        b.append(",\"antiCsrf\":[");
        Source shared = source(text, full);
        boolean firstForm = true;
        for (Element form : shared.getAllElements("form")) {
            if (!firstForm) b.append(",");
            firstForm = false;
            b.append("[");
            span(b, form);
            for (Element input : form.getAllElements("input")) {
                b.append(",[");
                span(b, input);
                for (String key : new String[] {"value", "id", "name"}) {
                    b.append(",");
                    String v = input.getAttributeValue(key);
                    if (v == null) b.append("null"); else str(b, v);
                }
                b.append("]");
            }
            b.append("]");
        }
        b.append("],\"afterAntiCsrf\":[");
        spans(b, shared.getAllElements());
        b.append(",");
        spans(b, shared.getAllElements("a"));
        b.append(",");
        spans(b, shared.getAllStartTags());
        b.append("]");
        b.append(",\"elementText\":[");
        Source s = source(text, full);
        boolean first = true;
        for (Element e : s.getAllElements()) {
            if (!first) b.append(",");
            first = false;
            b.append("[");
            str(b, e.getTextExtractor().toString());
            b.append(",");
            str(b, e.getContent().getRenderer().setMaxLineLength(0).toString());
            b.append("]");
        }
        b.append("]}");
    }

    static void spans(StringBuilder b, List<? extends Segment> list) {
        b.append("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) b.append(",");
            span(b, list.get(i));
        }
        b.append("]");
    }

    static void span(StringBuilder b, Segment s) {
        b.append("[").append(s.getBegin()).append(",").append(s.getEnd()).append("]");
    }

    static void elements(StringBuilder b, List<Element> list) {
        b.append("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) b.append(",");
            element(b, list.get(i));
        }
        b.append("]");
    }

    static void element(StringBuilder b, Element e) {
        b.append("{\"name\":");
        str(b, e.getName());
        b.append(",\"span\":[").append(e.getBegin()).append(",").append(e.getEnd()).append("]");
        b.append(",\"content\":[").append(e.getContent().getBegin()).append(",").append(e.getContent().getEnd()).append("]");
        b.append(",\"start\":");
        tag(b, e.getStartTag());
        b.append(",\"end\":");
        if (e.getEndTag() == null) b.append("null"); else tag(b, e.getEndTag());
        b.append(",\"parent\":");
        try {
            Element parent = e.getParentElement();
            if (parent == null) b.append("null"); else b.append("[").append(parent.getBegin()).append(",").append(parent.getEnd()).append("]");
        } catch (IllegalStateException x) {
            b.append("\"unavailable\"");
        }
        b.append(",\"children\":[");
        List<Element> children = e.getChildElements();
        for (int i = 0; i < children.size(); i++) {
            if (i > 0) b.append(",");
            b.append(children.get(i).getBegin());
        }
        b.append("]}");
    }

    static void tags(StringBuilder b, List<? extends Tag> list) {
        b.append("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) b.append(",");
            tag(b, list.get(i));
        }
        b.append("]");
    }

    static void tag(StringBuilder b, Tag t) {
        b.append("{\"span\":[").append(t.getBegin()).append(",").append(t.getEnd()).append("]");
        b.append(",\"type\":");
        str(b, t.getTagType().getDescription());
        b.append(",\"name\":");
        str(b, t.getName());
        if (t instanceof StartTag) {
            StartTag s = (StartTag) t;
            b.append(",\"content\":");
            str(b, s.getTagContent().toString());
            b.append(",\"emptyElement\":").append(s.isEmptyElementTag());
            Attributes attributes = s.getAttributes();
            b.append(",\"attributes\":");
            if (attributes == null) {
                b.append("null");
            } else {
                b.append("[");
                for (int i = 0; i < attributes.size(); i++) {
                    Attribute a = attributes.get(i);
                    if (i > 0) b.append(",");
                    b.append("[");
                    str(b, a.getKey());
                    b.append(",");
                    str(b, a.getName());
                    b.append(",");
                    if (a.getValue() == null) b.append("null"); else str(b, a.getValue());
                    b.append(",");
                    if (a.getValueSegment() == null) b.append("null"); else str(b, a.getValueSegment().toString());
                    b.append(",").append((int) a.getQuoteChar()).append("]");
                }
                b.append("]");
            }
            b.append(",\"href\":");
            String href = s.getAttributeValue("href");
            if (href == null) b.append("null"); else str(b, href);
        }
        b.append("}");
    }

    static void str(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                default:
                    if (c < 0x20 || c >= 0x7f) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }
}
