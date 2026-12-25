use super::{Context, Decoded, Finding, Value, yaml};
use granit_parser::{ErrorKind, Event, Parser, StructureStyle};
use regex::Regex;
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::{Duration, Instant},
};

fn mapping(text: &str) -> Option<Value> {
    if text.contains(['\t', '\r', '\0', '\u{feff}']) || text.contains("<<") {
        return None;
    }
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    options.reject_unsupported_tags = true;
    let mut budget = serde_saphyr::Budget::default();
    budget.max_nodes = 20_000;
    budget.max_depth = 32;
    budget.flow_nesting_limit = 32;
    budget.max_aliases = 0;
    budget.max_anchors = 0;
    options.budget = Some(budget);
    let value: Value = serde_saphyr::from_str_with_options(text, options).ok()?;
    (value.is_object() && value.get("Resources").is_none()).then_some(value)
}

/// Whether Helm must reject the chart because `charts/` can't hold every declared dependency.
/// Another load error may come first, but Trivy skips the chart for that too.
fn missing_dependency(dir: &Path) -> Option<bool> {
    let absent = |name: &str| match fs::symlink_metadata(dir.join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(true),
        Err(_) => None,
        Ok(_) => Some(false),
    };
    // It would replace the dependencies from Chart.yaml.
    if !absent("requirements.yaml")? {
        return None;
    }
    let text = String::from_utf8(crate::evidence(&dir.join("Chart.yaml"), 256 << 10).ok()?).ok()?;
    let chart = mapping(&text)?;
    // Go matches JSON fields without regard to case, with some non-ASCII folding.
    let exact = |map: &serde_json::Map<String, Value>, field: &str| {
        map.keys()
            .all(|k| k.is_ascii() && (k == field || !k.eq_ignore_ascii_case(field)))
    };
    // A chart that Trivy also reads as a Kubernetes object could be excluded from its fallback.
    if !exact(chart.as_object()?, "dependencies") || chart.get("kind").is_some() {
        return None;
    }
    let mut names = BTreeSet::new();
    for dependency in chart.get("dependencies")?.as_array()? {
        let dependency = dependency.as_object()?;
        let name = dependency.get("name")?.as_str()?;
        if !exact(dependency, "name") || name.is_empty() || !super::literal(name) {
            return None;
        }
        names.insert(name.to_owned());
    }
    // Each entry provides at most one dependency.
    let charts = dir.join("charts");
    let vendored = if absent("charts")? {
        0
    } else if fs::symlink_metadata(&charts).ok()?.is_dir() {
        fs::read_dir(charts).ok()?.take(names.len()).count()
    } else {
        return None;
    };
    Some(vendored < names.len())
}

/// Forgets charts Trivy skips, with the charts inside them, so only their raw files count.
pub(super) fn drop_unloadable(root: &Path, charts: &mut BTreeSet<PathBuf>) {
    if charts.len() > 1024 {
        return;
    }
    let unloadable: Vec<PathBuf> = charts
        .iter()
        .filter(|dir| missing_dependency(&root.join(dir)) == Some(true))
        // Trivy walks in name order and leaves the folder at Chart.yaml, so it finds charts in
        // folders that sort earlier.
        .filter(|dir| {
            charts
                .iter()
                .filter_map(|chart| chart.strip_prefix(dir).ok()?.iter().next())
                .all(|first| first > "Chart.yaml")
        })
        .cloned()
        .collect();
    charts.retain(|chart| !unloadable.iter().any(|dir| chart.starts_with(dir)));
}

fn chart_name(text: &str) -> Option<String> {
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("^[a-z](?:[a-z0-9-]{0,51}[a-z0-9])?$").unwrap());
    if super::reviewable(text.as_bytes()) {
        return None;
    }
    let chart = mapping(text)?;
    let name = chart["name"].as_str()?;
    if !NAME.is_match(name)
        || chart["apiVersion"] != "v2"
        || chart.get("type").is_some_and(|t| t != "application")
    {
        return None;
    }
    semver::Version::parse(chart["version"].as_str()?).ok()?;
    for (key, value) in chart.as_object()? {
        let valid = match key.as_str() {
            "apiVersion" | "type" | "name" | "description" | "appVersion" | "version" | "home"
            | "icon" => value.is_string(),
            "keywords" | "sources" => {
                value.is_null() || value.as_array()?.iter().all(Value::is_string)
            }
            "annotations" => value.is_null() || value.as_object()?.values().all(Value::is_string),
            _ => false,
        };
        if !valid {
            return None;
        }
    }
    Some(name.to_owned())
}

fn values(text: &str) -> Option<Value> {
    static ENTRY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^([a-zA-Z_][a-zA-Z0-9_]*):(?: +([a-zA-Z_][a-zA-Z0-9_./:@+-]*|0|[1-9][0-9]{0,8}|"[\w./:@+-]*"|'[\w./:@+-]*'))?$"#).unwrap()
    });
    if super::reviewable(text.as_bytes()) {
        return None;
    }
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = ENTRY.captures(line)?;
        // Helm reads YAML 1.1. A boolean key can even rename a field in the JSON conversion.
        for field in fields.iter().skip(1).flatten() {
            if matches!(
                field.as_str().to_ascii_lowercase().as_str(),
                "y" | "n" | "yes" | "no" | "on" | "off" | "true" | "false" | "null"
            ) {
                return None;
            }
        }
    }
    mapping(text)
}

/// Whether Go can't decode the first YAML document into a map because of a template action.
/// Unquoted, `{{` is a flow map whose first key is another map and `{{- ` a syntax error. In
/// `"{{ include "name" . }}"`, the second quote ends the string. With `syntax`, only count errors
/// that also stop Go from decoding into a struct, which ignores unknown fields.
pub(super) fn undecodable(text: &str, syntax: bool) -> bool {
    if yaml::misread(text) {
        return false;
    }
    let options = granit_parser::options! { disallow_directives: true, flow_nesting_limit: 64, block_nesting_limit: 64 };
    for event in Parser::new_from_str_with_options(text, options).take(100_000) {
        match event {
            Ok((Event::DocumentEnd { .. }, _)) => return false,
            Ok((
                Event::MappingStart {
                    style: StructureStyle::Flow,
                    ..
                },
                span,
            )) if !syntax
                && span
                    .start
                    .byte_offset()
                    .is_some_and(|at| text[at..].starts_with("{{")) =>
            {
                return true;
            }
            Ok(_) => {}
            Err(e) => {
                return match e.kind() {
                    ErrorKind::BlockEntryInFlowCollection => true,
                    // Go starts a comment here without a space, and may read a key.
                    ErrorKind::InvalidTrailingSingleQuotedScalar
                    | ErrorKind::InvalidTrailingDoubleQuotedScalar => e
                        .marker()
                        .byte_offset()
                        .is_some_and(|at| !text[at..].starts_with(['#', ':'])),
                    _ => false,
                };
            }
        }
    }
    false
}

fn render(
    text: &str,
    values: &Value,
    name: &str,
    file: &str,
    budget: &mut usize,
) -> Option<String> {
    static ACTION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^ *\.Values((?:\.[a-zA-Z_][a-zA-Z_0-9]*)+) *$").unwrap());
    let text = text.trim_start();
    let text = text.strip_prefix("---\n").unwrap_or(text).trim_start();
    if text.contains(['\r', '\0', '\u{feff}', '\\'])
        || text.contains("<no value>")
        || text
            .lines()
            .any(|l| l.starts_with("---") || l.starts_with("..."))
        // Trivy also reads the original as Kubernetes, which wins at the same path.
        || !undecodable(text, false)
    {
        return None;
    }
    let mut out = format!("# Source: {name}/templates/{file}\n");
    *budget = budget.checked_sub(text.len() + out.len())?;
    let mut rest = text;
    while let Some((before, tail)) = rest.split_once("{{") {
        let (expr, after) = tail.split_once("}}")?;
        let fields = ACTION.captures(expr)?;
        let mut v = values;
        for field in fields[1][1..].split('.') {
            v = v.get(field)?;
        }
        let value = match v {
            Value::String(s) if !s.is_empty() && s.len() <= 4096 => s.clone(),
            Value::Number(n) if n.is_u64() => n.to_string(),
            _ => return None,
        };
        *budget = budget.checked_sub(value.len())?;
        out.push_str(before);
        out.push_str(&value);
        rest = after;
    }
    out.push_str(rest);
    if out.contains("helm.sh/hook")
        || out.contains("trivy:")
        || out.contains("tfsec:")
        || out.lines().any(|l| l.starts_with("---"))
    {
        return None;
    }
    Some(out)
}

fn decode(ctx: &Context, dir: &Path) -> Option<(Vec<String>, Decoded)> {
    let root = Path::new(&ctx.input).join(dir);
    if root.canonicalize().ok()? != root {
        return None;
    }
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut remaining = 256usize;
    for entry in fs::read_dir(&root).ok()? {
        remaining = remaining.checked_sub(1)?;
        let entry = entry.ok()?;
        let ty = entry.file_type().ok()?;
        match entry.file_name().to_str()? {
            "Chart.yaml" | "values.yaml" | "README.md" | ".helmignore" if ty.is_file() => (),
            "templates" | ".git" if ty.is_dir() => (),
            _ => return None,
        }
    }
    let mut bytes = 2 << 20;
    let mut read = |file: &Path| {
        if file.canonicalize().ok()? != file {
            return None;
        }
        let data = crate::evidence(file, std::cmp::min(bytes, 256 << 10)).ok()?;
        bytes -= data.len() as u64;
        String::from_utf8(data).ok()
    };
    let name = chart_name(&read(&root.join("Chart.yaml"))?)?;
    let values = values(&read(&root.join("values.yaml"))?)?;
    let mut data = Decoded::default();
    let mut paths = Vec::new();
    let mut events = 250_000;
    let mut documents = 256;
    let mut output = 4 << 20;
    for entry in fs::read_dir(root.join("templates")).ok()? {
        remaining = remaining.checked_sub(1)?;
        let entry = entry.ok()?;
        let file = entry.file_name().into_string().ok()?;
        if Instant::now() >= deadline
            || !entry.file_type().ok()?.is_file()
            || !super::literal(&file)
            || file.starts_with('_')
            || !(file.ends_with(".yaml") || file.ends_with(".yml"))
        {
            return None;
        }
        let text = render(&read(&entry.path())?, &values, &name, &file, &mut output)?;
        let (docs, _, _) = yaml::parse(&text, &mut events, &mut documents)?;
        if docs.len() != 1 {
            return None;
        }
        paths.push(dir.join("templates").join(file).to_str()?.to_owned());
        data.files.push(Some(docs));
        data.inert.push(false);
    }
    Some((paths, data))
}

pub(super) fn check(ctx: &Context, dir: &Path) -> Option<Vec<Finding>> {
    if std::env::var_os("PAIKATA_DECODE_BIN").is_some() {
        return None;
    }
    let (paths, mut data) = decode(ctx, dir)?;
    data.rules = super::policies()?;
    let count = paths.len();
    // Leave nonroot and private empty: Paikata's source exceptions use the original file.
    let result = super::evaluate(ctx, paths, data).ok()?;
    (result.handled.len() == count).then_some(result.findings)
}

#[test]
fn a_chart_is_checked_as_a_unit_at_its_original_paths() {
    let root = tempfile::tempdir().unwrap();
    let mut ctx = crate::fixture();
    ctx.input = root.path().canonicalize().unwrap().to_str().unwrap().into();
    let chart = root.path().join("release");
    let templates = chart.join("templates");
    fs::create_dir_all(&templates).unwrap();
    fs::write(
        chart.join("Chart.yaml"),
        "apiVersion: v2\nname: example\nversion: 1.0.0\n",
    )
    .unwrap();
    fs::write(chart.join("values.yaml"), "app:\n  name: demo\n").unwrap();
    let source = "apiVersion: v1\nkind: Pod\nmetadata: {name: {{ .Values.app.name }}}\nspec:\n  containers:\n  - name: app\n    image: app:1\n";
    let path = templates.join("pod.yaml");
    fs::write(&path, source).unwrap();
    let super::Plan::Native {
        chart: Some(dir),
        paths,
        ..
    } = super::plan(root.path()).unwrap()
    else {
        panic!("chart not discovered")
    };
    assert!(paths.is_empty());
    let (paths, data) = decode(&ctx, &dir).unwrap();
    assert_eq!(paths, ["release/templates/pod.yaml"]);
    let doc = &data.files[0].as_ref().unwrap()[0];
    assert_eq!(doc["metadata"]["name"], "demo");
    assert_eq!(doc["spec"]["containers"][0]["__defsec_metadata"], 7);
    assert_eq!(fs::read_to_string(path).unwrap(), source);
    fs::write(templates.join("other.yaml"), "{{ include \"shared\" . }}").unwrap();
    assert!(decode(&ctx, &dir).is_none());
}

#[test]
fn only_unquoted_actions_in_the_first_document_are_undecodable() {
    for text in [
        "a: {{ .x }}\n",
        "{{- if .x }}\na: 1\n{{- end }}\n",
        "a:\n  {{- toYaml .x | nindent 2 }}\n",
        "# {{ c }}\n---\na: {{.x}}\n",
        "a: [{{- .x }}]\n",
        "a: 'b'\nc:\n- {{ .x }}\n",
        "a: \"{{ include \"b\" . }}-c\"\n",
        "a: ['{{ include 'b' . }}']\n",
    ] {
        assert!(undecodable(text, false), "{text}");
    }
    for text in [
        "",
        "a: 1\n",
        "a: '{{ .x }}'\n",
        "a: b-{{ .x }}\n",
        "a: b {{- .x }}\n",
        "# {{- if .x }}\na: 1\n",
        "a: |\n  {{- if .x }}\n  {{ .x }}\n",
        "a: 1\n--- # c\nb: {{ .x }}\n",
        "a: 1\n--- # c\n{{- if .x }}\n",
        "a: 1\n...\n{{- if .x }}\n",
        "a: {b: 1}\nc: [\n",
        "a: \"b\"#c\n",
        "a: 1\n---\nb: \"{{ \"c\" }}\"\n",
        "a: |\u{2028}{{ .x }}\n",
    ] {
        assert!(!undecodable(text, false), "{text}");
    }
    assert!(!undecodable("a: {{ .x }}\n", true));
    assert!(undecodable("a: {{ .x }}\n{{- if .y }}\n", true));
}

#[test]
fn only_charts_with_provably_missing_dependencies_are_dropped() {
    let root = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let left = |charts: &[&str]| {
        let mut charts = charts.iter().map(PathBuf::from).collect();
        drop_unloadable(root.path(), &mut charts);
        charts.len()
    };
    let head = "apiVersion: v2\nname: app\nversion: 1.0.0\n";
    let two = format!("{head}dependencies:\n- name: redis\n- name: common\n");
    write("a/Chart.yaml", &two);
    write("a/examples/Chart.yaml", head);
    assert_eq!(left(&["a", "a/examples"]), 0);
    assert_eq!(left(&["a", "b"]), 1);
    // Trivy reaches this one before the parent.
    write("a/.ci/Chart.yaml", head);
    assert_eq!(left(&["a", "a/.ci"]), 2);

    fs::create_dir_all(root.path().join("a/charts/common")).unwrap();
    assert_eq!(left(&["a"]), 0);
    fs::create_dir_all(root.path().join("a/charts/other")).unwrap();
    assert_eq!(left(&["a"]), 1);
    fs::remove_dir_all(root.path().join("a/charts")).unwrap();
    write("a/requirements.yaml", "dependencies: []\n");
    assert_eq!(left(&["a"]), 1);

    for tail in [
        "",
        "dependencies: []\n",
        "dependencies:\n",
        "dependencies: [{name: ''}]\n",
        "dependencies: [{name: redis}]\nDependencies: []\n",
        "dependencies: [{name: redis}]\ndependencie\u{17F}: []\n",
        "dependencies: [{name: redis}]\nkind: Pod\n",
        "dependencies: [{name: redis}]\n---\nname: other\n",
    ] {
        write("c/Chart.yaml", &format!("{head}{tail}"));
        assert_eq!(left(&["c"]), 1, "{tail}");
    }
    write(
        "c/Chart.yaml",
        &format!("{head}dependencies: [{{name: a}}, {{name: a, alias: b}}]\n"),
    );
    assert_eq!(left(&["c"]), 0);
    fs::create_dir_all(root.path().join("c/charts/a")).unwrap();
    assert_eq!(left(&["c"]), 1);
}

#[test]
fn unquoted_values_keep_rendered_lines_and_ambiguous_charts_decline() {
    let data = values("app:\n  name: demo\n  replicas: 2\n").unwrap();
    let input = "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.app.name }}\n";
    let run = |s: &str| render(s, &data, "demo", "pod.yaml", &mut 1024);
    assert_eq!(
        run(input).unwrap(),
        "# Source: demo/templates/pod.yaml\napiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n"
    );
    for expr in [
        "\"{{ .Values.app.name }}\"",
        "{{ .Values.missing }}",
        "{{ .Values.app.name | quote }}",
        "{{ include \"demo\" . }}",
        "{{ .Values.app.name }}\n---\n{}",
    ] {
        assert!(run(&input.replace("{{ .Values.app.name }}", expr)).is_none());
    }
    for s in [
        "app: yes",
        "a: 010",
        "app: &a test",
        "app: [a]",
        "a: 1\na: 2",
    ] {
        assert!(values(s).is_none());
    }
    assert!(render(input, &data, "demo", "pod.yaml", &mut 5).is_none());
}
