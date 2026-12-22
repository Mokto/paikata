//! Differential corpus recorded from the real Jericho 3.4 jar by `tests/web/jericho/Dump.java`.

use super::{Element, Source, Tag, TagType};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};

const NAMES: &[&str] = &[
    "a",
    "area",
    "base",
    "body",
    "button",
    "div",
    "embed",
    "form",
    "frame",
    "head",
    "html",
    "iframe",
    "img",
    "input",
    "li",
    "link",
    "meta",
    "object",
    "option",
    "p",
    "script",
    "select",
    "span",
    "style",
    "svg",
    "table",
    "td",
    "textarea",
    "title",
    "tr",
    "ul",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
    "pre",
    "noscript",
    "applet",
    "param",
    "source",
    "video",
    "audio",
    "track",
    "label",
    "frameset",
    "isindex",
    "font",
    "b",
    "em",
    "strong",
    "code",
    "!--",
    "unknown",
    "x:y",
    "font-face",
];

const TYPES: &[TagType] = &[
    TagType::Comment,
    TagType::XmlDeclaration,
    TagType::DoctypeDeclaration,
    TagType::CdataSection,
    TagType::XmlProcessingInstruction,
    TagType::MarkupDeclaration,
    TagType::ServerCommon,
    TagType::Unregistered,
    TagType::Normal,
];

fn span(begin: usize, end: usize) -> Value {
    json!([begin, end])
}

fn tag(t: &Tag) -> Value {
    let mut m = Map::new();
    m.insert("span".into(), span(t.begin(), t.end()));
    m.insert("type".into(), t.tag_type().description().into());
    m.insert("name".into(), t.name().into());
    if t.is_start() {
        m.insert("content".into(), t.tag_content().into());
        m.insert("emptyElement".into(), t.is_empty_element_tag().into());
        let attributes = t.attributes().map(|list| {
            list.into_iter()
                .map(|a| json!([a.key, a.name, a.value, a.raw_value, a.quote as u32]))
                .collect::<Vec<_>>()
        });
        m.insert("attributes".into(), json!(attributes));
        m.insert("href".into(), json!(t.attribute_value("href")));
    }
    Value::Object(m)
}

fn element(e: &Element) -> Value {
    let (content_begin, content_end) = e.content_span();
    let parent = match e.parent() {
        Ok(None) => Value::Null,
        Ok(Some(p)) => span(p.begin(), p.end()),
        Err(_) => "unavailable".into(),
    };
    let children: Vec<usize> = e.children().iter().map(Element::begin).collect();
    json!({
        "name": e.name(),
        "span": span(e.begin(), e.end()),
        "content": span(content_begin, content_end),
        "start": tag(&e.start_tag()),
        "end": e.end_tag().as_ref().map_or(Value::Null, tag),
        "parent": parent,
        "children": children,
    })
}

fn spans<T>(list: &[T], f: impl Fn(&T) -> (usize, usize)) -> Value {
    Value::Array(list.iter().map(f).map(|(b, e)| span(b, e)).collect())
}

fn mode(text: &str, full: bool) -> Value {
    let source = || {
        let s = Source::new(text);
        if full {
            s.full_sequential_parse();
        }
        s
    };
    let tag_span = |t: &Tag| (t.begin(), t.end());
    let element_span = |e: &Element| (e.begin(), e.end());
    let mut m = Map::new();
    m.insert(
        "elements".into(),
        Value::Array(source().all_elements().iter().map(element).collect()),
    );
    m.insert(
        "startTags".into(),
        Value::Array(source().all_start_tags().iter().map(tag).collect()),
    );
    m.insert(
        "tags".into(),
        Value::Array(source().all_tags().iter().map(tag).collect()),
    );
    let known: HashSet<usize> = source().all_tags().iter().map(Tag::begin).collect();
    let mut extra: BTreeMap<usize, Tag> = BTreeMap::new();
    for name in NAMES {
        let named = source().all_elements_named(name);
        let starts = source().all_start_tags_named(name);
        let first = source().first_element(name);
        for e in &named {
            if !known.contains(&e.begin()) {
                extra.insert(e.begin(), e.start_tag());
            }
        }
        for t in &starts {
            if !known.contains(&t.begin()) {
                extra.insert(t.begin(), t.clone());
            }
        }
        if !named.is_empty() {
            m.insert(format!("elements:{name}"), spans(&named, element_span));
        }
        if !starts.is_empty() {
            m.insert(format!("startTags:{name}"), spans(&starts, tag_span));
        }
        if let Some(first) = first {
            m.insert(format!("first:{name}"), span(first.begin(), first.end()));
        }
    }
    for &tag_type in TYPES {
        let starts = source().all_start_tags_of_type(tag_type);
        let typed = source().all_tags_of_type(tag_type);
        for t in starts.iter().chain(&typed) {
            if !known.contains(&t.begin()) {
                extra.insert(t.begin(), t.clone());
            }
        }
        if !starts.is_empty() {
            m.insert(
                format!("startTagsOfType:{}", tag_type.description()),
                spans(&starts, tag_span),
            );
        }
        if !typed.is_empty() {
            m.insert(
                format!("tagsOfType:{}", tag_type.description()),
                spans(&typed, tag_span),
            );
        }
    }
    m.insert(
        "extraTags".into(),
        Value::Array(extra.values().map(tag).collect()),
    );
    m.insert("text".into(), source().text_extractor().into());
    m.insert("rendered".into(), source().render().into());
    let s = source();
    let shared = source();
    let forms: Vec<Value> = shared
        .all_elements_named("form")
        .iter()
        .map(|form| {
            let mut row = vec![span(form.begin(), form.end())];
            for input in form.all_elements_named("input") {
                let mut cell = vec![span(input.begin(), input.end())];
                for key in ["value", "id", "name"] {
                    cell.push(input.attribute_value(key).map_or(Value::Null, Value::from));
                }
                row.push(Value::Array(cell));
            }
            Value::Array(row)
        })
        .collect();
    m.insert("antiCsrf".into(), Value::Array(forms));
    m.insert(
        "afterAntiCsrf".into(),
        json!([
            spans(&shared.all_elements(), element_span),
            spans(&shared.all_elements_named("a"), element_span),
            spans(&shared.all_start_tags(), tag_span),
        ]),
    );
    m.insert(
        "elementText".into(),
        Value::Array(
            s.all_elements()
                .iter()
                .map(|e| json!([e.text_extractor(), e.render_content()]))
                .collect(),
        ),
    );
    Value::Object(m)
}

pub(super) fn dump(text: &str) -> Value {
    json!({"lazy": mode(text, false), "full": mode(text, true)})
}

/// The first JSON path at which `actual` differs from `expected`.
fn first_difference(path: &str, expected: &Value, actual: &Value) -> Option<String> {
    match (expected, actual) {
        (Value::Object(e), Value::Object(a)) => {
            let mut keys: Vec<&String> = e.keys().chain(a.keys()).collect();
            keys.sort();
            keys.dedup();
            keys.into_iter().find_map(|k| match (e.get(k), a.get(k)) {
                (Some(x), Some(y)) => first_difference(&format!("{path}.{k}"), x, y),
                (x, _) => Some(format!(
                    "{path}.{k}: {}",
                    if x.is_some() { "missing" } else { "unexpected" }
                )),
            })
        }
        (Value::Array(e), Value::Array(a)) => e
            .iter()
            .zip(a)
            .enumerate()
            .find_map(|(i, (x, y))| first_difference(&format!("{path}[{i}]"), x, y))
            .or_else(|| {
                (e.len() != a.len())
                    .then(|| format!("{path}: length {} != expected {}", a.len(), e.len()))
            }),
        _ if expected == actual => None,
        _ => {
            let short = |v: &Value| v.to_string().chars().take(300).collect::<String>();
            Some(format!(
                "{path}: got {} expected {}",
                short(actual),
                short(expected)
            ))
        }
    }
}

#[test]
fn jericho_corpus() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/jericho");
    let mut cases: Vec<_> = std::fs::read_dir(format!("{dir}/cases"))
        .expect("corpus")
        .map(|e| e.expect("entry").path())
        .collect();
    cases.sort();
    let mut failures = Vec::new();
    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(case).expect("case");
        let expected: Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{dir}/expected/{name}.json")).expect("expected"),
        )
        .expect("expected json");
        let actual = std::panic::catch_unwind(|| dump(&text));
        match actual {
            Ok(actual) => {
                if let Some(diff) = first_difference("", &expected, &actual) {
                    failures.push(format!("{name}: {diff}"));
                }
            }
            Err(_) => failures.push(format!("{name}: panicked")),
        }
    }
    for failure in &failures {
        println!("FAIL {failure}");
    }
    println!(
        "jericho corpus: {}/{} cases pass",
        cases.len() - failures.len(),
        cases.len()
    );
    assert!(
        failures.is_empty(),
        "{} jericho cases differ",
        failures.len()
    );
}
