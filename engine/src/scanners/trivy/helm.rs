mod exec;
mod parse;
mod schema;
mod value;

use super::{Context, Decoded, Finding, Value, yaml};
use granit_parser::{ErrorKind, Event, Parser, StructureStyle};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    rc::Rc,
};
use value::{V, map, text};

/// Why a chart gives no manifests.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Stop {
    /// Helm rejects the chart, so Trivy skips it.
    Fails,
    /// It could mean something else to Helm, so Trivy has to check it.
    Unsure,
}

type Run<T> = Result<T, Stop>;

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
pub(super) fn drop_unloadable(root: &Path, charts: &mut BTreeSet<PathBuf>) -> Vec<PathBuf> {
    if charts.len() > 1024 {
        return Vec::new();
    }
    let unloadable: Vec<PathBuf> = charts
        .iter()
        .filter(|dir| {
            !dir.ancestors()
                .skip(1)
                .any(|parent| charts.contains(parent))
        })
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
    unloadable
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

/// The files Trivy passes to Helm. Templates can't read any others.
fn visible(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".tpl", ".json", ".yml", ".yaml", ".tar", ".tgz", ".tar.gz"]
        .iter()
        .any(|e| lower.ends_with(e))
        || lower.rsplit('/').next() == Some(".helmignore")
}

fn metadata(source: &str) -> Run<BTreeMap<String, V>> {
    const FIELDS: [(&str, &str); 12] = [
        ("name", "Name"),
        ("home", "Home"),
        ("version", "Version"),
        ("description", "Description"),
        ("icon", "Icon"),
        ("apiVersion", "APIVersion"),
        ("condition", "Condition"),
        ("tags", "Tags"),
        ("appVersion", "AppVersion"),
        ("kubeVersion", "KubeVersion"),
        ("type", "Type"),
        ("deprecated", "Deprecated"),
    ];
    const LISTS: [(&str, &str); 4] = [
        ("sources", "Sources"),
        ("keywords", "Keywords"),
        ("maintainers", "Maintainers"),
        ("dependencies", "Dependencies"),
    ];
    // Helm turns every space into a plain one and drops characters it can't print.
    fn string(v: Option<&V>) -> Run<V> {
        Ok(text(match v {
            None | Some(V::Null) => String::new(),
            Some(V::Str(s)) if s.chars().all(|c| c == '\n' || !c.is_control()) => {
                s.replace(|c: char| c.is_whitespace(), " ")
            }
            Some(V::Bool(b)) => b.to_string(),
            Some(v @ V::Float(f)) if f.abs() < 1e5 && v.show()?.len() <= 6 => v.show()?,
            _ => return Err(Stop::Unsure),
        }))
    }
    let V::Map(chart) = value::read(source)? else {
        return Err(Stop::Unsure);
    };
    let chart = chart.borrow();
    // Go matches JSON fields without regard to case, with some non-ASCII folding.
    let known = || {
        FIELDS
            .iter()
            .chain(&LISTS)
            .map(|(k, _)| *k)
            .chain(["annotations"])
    };
    if chart
        .keys()
        .any(|k| !k.is_ascii() || known().any(|f| f != k && f.eq_ignore_ascii_case(k)))
    {
        return Err(Stop::Unsure);
    }
    // Trivy reads the release name itself, in YAML 1.2: `Y` is `true` to Helm and `Y` to Trivy.
    if !matches!(chart.get("name"), Some(V::Str(_))) {
        return Err(Stop::Unsure);
    }
    let mut out = BTreeMap::new();
    for (key, name) in FIELDS {
        out.insert(name.into(), string(chart.get(key))?);
    }
    out.insert(
        "Deprecated".into(),
        match chart.get("deprecated") {
            None | Some(V::Null) => V::Bool(false),
            Some(V::Bool(b)) => V::Bool(*b),
            _ => return Err(Stop::Unsure),
        },
    );
    for (key, name) in LISTS {
        let empty = Rc::default();
        let items = match chart.get(key) {
            None | Some(V::Null) => &empty,
            Some(V::List(l)) => l,
            _ => return Err(Stop::Unsure),
        };
        let items = items
            .iter()
            .map(|item| match (key, item) {
                ("maintainers", V::Map(m)) => {
                    let m = m.borrow();
                    if m.keys()
                        .any(|k| !matches!(k.as_str(), "name" | "email" | "url"))
                    {
                        return Err(Stop::Unsure);
                    }
                    Ok(map(BTreeMap::from([
                        ("Name".into(), string(m.get("name"))?),
                        ("Email".into(), string(m.get("email"))?),
                        ("URL".into(), string(m.get("url"))?),
                    ])))
                }
                ("sources" | "keywords", V::Str(_)) => string(Some(item)),
                _ => Err(Stop::Unsure),
            })
            .collect::<Run<_>>()?;
        out.insert(name.into(), V::List(Rc::new(items)));
    }
    let annotations = match chart.get("annotations") {
        // A nil map of strings, which prints and marshals differently from an empty one.
        None | Some(V::Null) => V::Opaque,
        Some(V::Map(m)) if m.borrow().values().all(|v| matches!(v, V::Str(_))) => V::Map(m.clone()),
        _ => return Err(Stop::Unsure),
    };
    out.insert("Annotations".into(), annotations);
    out.insert("IsRoot".into(), V::Bool(true));

    let field = |name: &str| out[name].show();
    let name = field("Name")?;
    let label = !name.is_empty()
        && name.len() <= 53
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let version = field("Version")?;
    if !label
        || !matches!(field("APIVersion")?.as_str(), "v1" | "v2")
        || !matches!(field("Type")?.as_str(), "" | "application")
        || semver::Version::parse(&version).is_err()
    {
        return Err(Stop::Unsure);
    }
    let kube = field("KubeVersion")?;
    if !kube.is_empty() && !exec::compatible(&kube, exec::KUBE_VERSION)? {
        return Err(Stop::Fails);
    }
    Ok(out)
}

/// Helm drops null defaults, but keeps the ones inside lists.
fn without_nulls(value: V) -> V {
    match value {
        V::Map(m) => map(m
            .borrow()
            .iter()
            .filter(|(_, v)| !v.is_nil())
            .map(|(k, v)| (k.clone(), without_nulls(v.clone())))
            .collect()),
        v => v,
    }
}

/// Renders a chart from its visible files, with its default values as Trivy does. Returns each
/// manifest with the template it comes from.
fn render(files: &BTreeMap<String, String>) -> Run<Vec<(String, String)>> {
    let chart = metadata(files.get("Chart.yaml").ok_or(Stop::Unsure)?)?;
    let name = chart["Name"].show()?;
    let values = match files
        .get("values.yaml")
        .map(|s| value::read(s))
        .transpose()?
    {
        None | Some(V::Null) => map(BTreeMap::new()),
        Some(v @ V::Map(_)) => without_nulls(v),
        Some(_) => return Err(Stop::Unsure),
    };
    // Helm checks the values before it renders, but a chart that fails either way is skipped.
    let accepted = match files.get("values.schema.json") {
        Some(source) => schema::valid(source, &values),
        None => Ok(true),
    };
    let mut names: Vec<&String> = files
        .keys()
        .filter(|p| p.starts_with("templates/"))
        .collect();
    names.sort_by_key(|p| Reverse((p.matches('/').count(), *p)));
    let mut templates = parse::Templates::new();
    for path in &names {
        let body = parse::parse(&files[*path], &mut templates)?;
        if templates.insert(format!("{name}/{path}"), body).is_some() {
            return Err(Stop::Unsure);
        }
    }
    let root = BTreeMap::from([
        ("Chart".into(), map(chart)),
        ("Files".into(), V::Files),
        ("Capabilities".into(), V::Capabilities),
        ("Values".into(), values),
        ("Subcharts".into(), map(BTreeMap::new())),
        (
            "Release".into(),
            map(BTreeMap::from([
                ("Name".into(), text(name.as_str())),
                ("Namespace".into(), text("")),
                ("IsUpgrade".into(), V::Bool(false)),
                ("IsInstall".into(), V::Bool(true)),
                ("Revision".into(), V::Int(1)),
                ("Service".into(), text("Helm")),
            ])),
        ),
    ]);
    let V::Map(root) = map(root) else {
        unreachable!()
    };
    let paths: Vec<String> = files.keys().cloned().collect();
    let mut typed = vec![root.clone()];
    if let Some(V::Map(values)) = root.borrow().get("Values") {
        typed.push(values.clone());
    }
    let mut machine = exec::Machine {
        templates: &templates,
        files: &paths,
        typed,
        steps: 2_000_000,
        bytes: 64 << 20,
        slots: 0,
    };
    let mut out = Vec::new();
    // Templates share their values, and can change them.
    for path in names {
        if path.rsplit('/').next().is_some_and(|f| f.starts_with('_')) {
            continue;
        }
        let full = format!("{name}/{path}");
        root.borrow_mut().insert(
            "Template".into(),
            map(BTreeMap::from([
                ("Name".into(), text(full.as_str())),
                ("BasePath".into(), text(format!("{name}/templates"))),
            ])),
        );
        machine.slots = 0;
        let body = machine.run(&templates[&full], &V::Map(root.clone()), 0)?;
        let body = body.replace("<no value>", "");
        let mut docs = split(&body);
        if machine.slots != 0 {
            let [doc] = docs.as_slice() else {
                return Err(Stop::Unsure);
            };
            generated_fields(doc, machine.slots)?;
        }
        // Trivy keeps one of several equal results for a file.
        let mut seen = BTreeSet::new();
        docs.retain(|doc| seen.insert(doc.trim_end().to_owned()));
        for doc in docs {
            // Helm keeps hooks out of the manifests that Trivy reads.
            if doc.contains("helm.sh/hook") && hook(&value::read(&doc)?)? {
                continue;
            }
            out.push((path.clone(), format!("# Source: {full}\n{doc}\n")));
        }
    }
    if accepted? { Ok(out) } else { Err(Stop::Fails) }
}

/// Only whole, single-line scalars outside the pinned checks may vary. Reject
/// escapes and marker collisions so a literal can't account for a generated slot.
fn generated_fields(doc: &str, slots: usize) -> Run<()> {
    if doc.contains('\\') || doc.matches(exec::SLOT).count() != slots {
        return Err(Stop::Unsure);
    }
    let V::Map(root) = value::read(doc)? else {
        return Err(Stop::Unsure);
    };
    let root = root.borrow();
    let slot = |v: &V| matches!(v, V::Str(s) if &**s == exec::SLOT);
    let mut found = 0;
    match root.get("kind") {
        Some(V::Str(k)) if &**k == "Secret" => {
            for key in ["data", "stringData"] {
                if let Some(V::Map(data)) = root.get(key) {
                    found += data.borrow().values().filter(|v| slot(v)).count();
                }
            }
        }
        Some(V::Str(k))
            if matches!(
                &**k,
                "MutatingWebhookConfiguration" | "ValidatingWebhookConfiguration"
            ) =>
        {
            if let Some(V::List(hooks)) = root.get("webhooks") {
                for hook in hooks.iter() {
                    if let V::Map(hook) = hook
                        && let Some(V::Map(client)) = hook.borrow().get("clientConfig")
                        && client.borrow().get("caBundle").is_some_and(slot)
                    {
                        found += 1;
                    }
                }
            }
        }
        _ => return Err(Stop::Unsure),
    }
    if found != slots {
        return Err(Stop::Unsure);
    }
    Ok(())
}

fn hook(doc: &V) -> Run<bool> {
    let mut value = doc.clone();
    for name in ["metadata", "annotations", "helm.sh/hook"] {
        value = match &value {
            V::Map(m) => match m.borrow().get(name) {
                None | Some(V::Null) => return Ok(false),
                Some(v) => v.clone(),
            },
            _ => return Err(Stop::Unsure),
        };
    }
    Ok(true)
}

/// Splits rendered text the way Helm does, even at `---` with more text after it.
fn split(text: &str) -> Vec<String> {
    let mut docs = vec![String::new()];
    for line in text.split_inclusive('\n') {
        match line.strip_prefix("---") {
            Some(rest) => docs.push(rest.trim_start_matches([' ', '\t']).to_owned()),
            None => docs.last_mut().unwrap().push_str(line),
        }
    }
    docs.retain(|d| !d.trim().is_empty());
    docs.iter().map(|d| d.trim_start().to_owned()).collect()
}

fn load(root: &Path) -> Option<BTreeMap<String, String>> {
    if root.canonicalize().ok()? != root {
        return None;
    }
    let mut files = BTreeMap::new();
    let mut dirs = vec![root.to_owned()];
    let (mut entries, mut bytes) = (20_000usize, 4u64 << 20);
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).ok()? {
            entries = entries.checked_sub(1)?;
            let entry = entry.ok()?;
            let kind = entry.file_type().ok()?;
            let path = entry.path();
            let name = path.strip_prefix(root).ok()?.to_str()?.to_owned();
            if kind.is_dir() {
                if entry.file_name() != ".git" {
                    dirs.push(path);
                }
                continue;
            }
            if !visible(&name) {
                continue;
            }
            // Trivy takes the first file with this suffix for the chart's own.
            if !kind.is_file()
                || name.ends_with("Chart.yaml") && name != "Chart.yaml"
                || name.starts_with("charts/")
                || name == "requirements.yaml"
            {
                return None;
            }
            let read = matches!(
                name.as_str(),
                "Chart.yaml" | "values.yaml" | "values.schema.json"
            ) || name.starts_with("templates/");
            let data = if read {
                let data = crate::regular_file(&path).ok()?;
                let mut text = String::new();
                let limit = bytes.min(512 << 10);
                io::Read::read_to_string(&mut io::Read::take(data, limit + 1), &mut text).ok()?;
                if text.len() as u64 > limit {
                    return None;
                }
                bytes -= text.len() as u64;
                text
            } else {
                String::new()
            };
            files.insert(name, data);
        }
    }
    Some(files)
}

fn decode(ctx: &Context, dir: &Path, native: &[String]) -> Run<(Vec<String>, Decoded)> {
    let files = load(&Path::new(&ctx.input).join(dir)).ok_or(Stop::Unsure)?;
    let manifests = render(&files)?;
    let (mut events, mut documents) = (250_000, 1024);
    let mut rendered: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (path, text) in manifests {
        let comment = |l: &str| l.trim().is_empty() || l.starts_with('#');
        if text.lines().all(comment) {
            continue;
        }
        if text.contains("trivy:") || text.contains("tfsec:") {
            return Err(Stop::Unsure);
        }
        let (docs, _, _) = yaml::parse(&text, &mut events, &mut documents).ok_or(Stop::Unsure)?;
        if docs.len() != 1 {
            return Err(Stop::Unsure);
        }
        let path = dir.join(path).to_str().ok_or(Stop::Unsure)?.to_owned();
        if !super::literal(&path) || !(path.ends_with(".yaml") || path.ends_with(".yml")) {
            return Err(Stop::Unsure);
        }
        // Trivy also reads the original as Kubernetes when it can, and keeps that result.
        if !native.contains(&path) {
            rendered.entry(path).or_default().extend(docs);
        }
    }
    let mut data = Decoded::default();
    let mut paths = Vec::new();
    for (path, docs) in rendered {
        paths.push(path);
        data.files.push(Some(docs));
        data.inert.push(false);
    }
    Ok((paths, data))
}

/// Checks a chart's rendered manifests, given the files that Rust checked as they are.
pub(super) fn check(ctx: &Context, dir: &Path, native: &[String]) -> Run<Vec<Finding>> {
    if std::env::var_os("PAIKATA_DECODE_BIN").is_some() {
        return Err(Stop::Unsure);
    }
    let (paths, mut data) = decode(ctx, dir, native)?;
    data.rules = super::policies().ok_or(Stop::Unsure)?;
    // It also compares their messages, which Rust doesn't have.
    for docs in data.files.iter().flatten().filter(|docs| docs.len() > 1) {
        let mut seen = BTreeSet::new();
        for doc in docs {
            let hits = super::pods::checks(std::slice::from_ref(doc), &data.rules, true, None);
            let hits: BTreeSet<_> = hits.map_err(|_| Stop::Unsure)?.into_iter().collect();
            if hits.into_iter().any(|hit| !seen.insert(hit)) {
                return Err(Stop::Unsure);
            }
        }
    }
    let count = paths.len();
    // Leave nonroot and private empty: Paikata's source exceptions use the original file.
    let result = super::evaluate(ctx, paths, data).map_err(|_| Stop::Unsure)?;
    (result.handled.len() == count)
        .then_some(result.findings)
        .ok_or(Stop::Unsure)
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
    let super::Plan::Native { charts, paths, .. } = super::plan(root.path()).unwrap() else {
        panic!("chart not discovered")
    };
    // Chart files get the raw checks as well.
    assert_eq!(
        paths,
        [
            "release/Chart.yaml",
            "release/templates/pod.yaml",
            "release/values.yaml"
        ]
    );
    let [dir] = charts.as_slice() else {
        panic!("one chart")
    };
    let (paths, data) = decode(&ctx, dir, &[]).unwrap();
    assert_eq!(paths, ["release/templates/pod.yaml"]);
    let doc = &data.files[0].as_ref().unwrap()[0];
    assert_eq!(doc["metadata"]["name"], "demo");
    assert_eq!(doc["spec"]["containers"][0]["__defsec_metadata"], 7);
    assert_eq!(fs::read_to_string(path).unwrap(), source);
    // Trivy's own reading of the file wins.
    let native = ["release/templates/pod.yaml".to_owned()];
    assert!(decode(&ctx, dir, &native).unwrap().0.is_empty());
    fs::write(templates.join("other.yaml"), "a: {{ randAlphaNum 8 }}").unwrap();
    assert!(matches!(decode(&ctx, dir, &[]), Err(Stop::Unsure)));
    // Helm skips a chart with an error in any template.
    fs::write(templates.join("zz.yaml"), "{{ include \"missing\" . }}").unwrap();
    assert!(matches!(decode(&ctx, dir, &[]), Err(Stop::Fails)));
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

#[cfg(test)]
fn rendered(values: &str, template: &str) -> Run<String> {
    let files = BTreeMap::from([
        (
            "Chart.yaml".to_owned(),
            "apiVersion: v2\nname: demo\nversion: 1.0.0\nappVersion: 2.0\n".to_owned(),
        ),
        ("values.yaml".to_owned(), values.to_owned()),
        (
            "templates/_helpers.tpl".to_owned(),
            "{{- define \"name\" -}}\n{{ .Release.Name | trunc 63 }}\n{{- end }}\n".to_owned(),
        ),
        ("templates/a.yaml".to_owned(), template.to_owned()),
    ]);
    let docs = render(&files)?;
    Ok(docs
        .iter()
        .map(|(_, d)| d.split_once('\n').unwrap().1.trim_end())
        .collect::<Vec<_>>()
        .join("|"))
}

/// Expected text from Trivy 0.77.0's Helm.
#[test]
fn templates_render_as_in_helm() {
    let values = "big: 1000000\nport: 8080\nhalf: 0.5\nenabled: on\nempty: {}\nnone: null\nlist: [a, 1]\nmap: {b: 'yes', a10: 1, a9: x, tag: \"1.10\"}\n";
    for (template, expected) in [
        (
            "a: {{ .Values.big }} {{ .Values.port }} {{ int .Values.big }}",
            "a: 1e+06 8080 1000000",
        ),
        (
            "a: {{ .Values.half | quote }}\nb: {{ .Chart.AppVersion }}",
            "a: \"0.5\"\nb: 2",
        ),
        (
            "a: {{ .Values.none }}{{ .Values.missing | quote }}b",
            "a: b",
        ),
        ("a: \"{{ .Values.missing }}\"", "a: \"\""),
        (
            r#"{{ $m := split ":" "a::b" }}a: {{ $m._2 }}:{{ len $m }}:{{ index $m "_4" | quote }}"#,
            r#"a: b:3:"""#,
        ),
        (r#"a: {{ (fromYamlArray "[1, 2, 3]") | last }}"#, "a: 3"),
        (
            r#"{{ $u := urlParse "https://Ex.A:443/a/../b?q=1#c" }}a: {{ $u.hostname }} {{ $u.host }} {{ $u.path }} {{ $u.query }} {{ $u.fragment }}"#,
            "a: Ex.A Ex.A:443 /a/../b q=1 c",
        ),
        (
            r#"a: {{ semverCompare "^1.3.0" "1.37.0" }} {{ semverCompare "^1.3" "2.0.0" }} {{ semverCompare "<=1.37" "1.37.1" }} {{ semverCompare "<=1.37.0" "1.37.1" }}"#,
            "a: true false true false",
        ),
        ("a: {{ (.Values.missing).deep | default \"d\" }}", "a: d"),
        (
            "a:{{ toYaml .Values.map | nindent 2 }}",
            "a:\n  a9: x\n  a10: 1\n  b: \"yes\"\n  tag: \"1.10\"",
        ),
        (
            "a: {{ toJson .Values.list }}\nb: {{ len .Values.empty }}",
            "a: [\"a\",1]\nb: 0",
        ),
        (
            "a: {{ include \"name\" . }}-x\n\n{{- if .Values.enabled }}\nb: 1\n{{- else }}\nc: 1\n{{- end }}",
            "a: demo-x\nb: 1",
        ),
        (
            "{{- range $k, $v := .Values.map }}\n{{ $k }}: {{ $v }}\n{{- end }}",
            "a10: 1\na9: x\nb: yes\ntag: 1.10",
        ),
        (
            "{{- $x := 1 }}{{ range list 1 2 3 }}{{ $x = . }}{{ if eq . 2 }}{{ break }}{{ end }}{{ end }}a: {{ $x }}",
            "a: 2",
        ),
        (
            "a: {{ tpl \"{{ .Release.Name }}\" . }} {{ printf \"%s-%d\" \"x\" 3 }}",
            "a: demo x-3",
        ),
        (
            "a: {{ semverCompare \">=1.19-0\" .Capabilities.KubeVersion.Version }} {{ .Capabilities.APIVersions.Has \"policy/v1beta1\" }}",
            "a: true true",
        ),
        (
            "{{ $_ := set .Values \"new\" 1 }}a: {{ .Values.new }}{{/* c */ -}}\n",
            "a: 1",
        ),
        (
            r#"{{ $m := merge (dict "a" 1 "b" 0) (dict "a" 2 "b" 3) }}a: {{ $m.a }} {{ $m.b }} {{ keys $m | sortAlpha | join "," }}"#,
            "a: 1 3 a,b",
        ),
        (
            r#"{{ $m := mustMergeOverwrite (dict "a" 1) (dict "a" 2) }}a: {{ $m.a }} {{ substr 1 -1 "chart" }}"#,
            "a: 2 hart",
        ),
        (
            "a: 1\n--- # two\nb: 1\n---\n# only a comment\n---\n\n",
            "a: 1|# two\nb: 1|# only a comment",
        ),
        (
            "a: 1\n---\nmetadata: {annotations: {\"helm.sh/hook\": test}}\n---\nb: 1",
            "a: 1|b: 1",
        ),
    ] {
        assert_eq!(
            rendered(values, template).as_deref(),
            Ok(expected),
            "{template}"
        );
    }
}

#[test]
fn generated_data_is_never_used_as_a_policy_input() {
    let secret = "apiVersion: v1\nkind: Secret\nmetadata: {name: demo}\ndata:\n";
    for body in [
        r#"password: {{ randAlphaNum 20 | b64enc | quote }}"#,
        r#"password: {{ randAlpha 12 | lower | quote }}"#,
        r#"{{ $ca := genCA "demo" 365 }}ca.crt: {{ $ca.Cert | b64enc }}"#,
        r#"{{ $ca := genCA "demo" 365 }}{{ $c := genSignedCert "api" nil (list "api.local") 30 $ca }}tls.key: {{ $c.Key | b64enc | quote }}"#,
    ] {
        assert!(rendered("", &format!("{secret}  {body}")).is_ok(), "{body}");
    }
    let webhook = r#"{{ $ca := genCA "demo" 365 }}kind: ValidatingWebhookConfiguration
metadata: {name: demo}
webhooks:
  - clientConfig:
      caBundle: {{ $ca.Cert | b64enc }}"#;
    assert!(rendered("", webhook).is_ok());
    for body in [
        "kind: ConfigMap\ndata:\n  token: {{ randAlphaNum 20 | quote }}",
        "kind: Secret\nmetadata:\n  namespace: {{ randAlphaNum 20 | quote }}",
        "kind: Secret\ndata:\n  value: {{ randAlphaNum 20 }}",
        "kind: Secret\ndata:\n  value: {{ randAlphaNum 20 | quote }}\n---\nkind: Secret",
        "kind: Secret\ndata:\n  value: paikataGeneratedValue\n  other: {{ randAlphaNum 20 | quote }}",
        "{{ if eq (randAlphaNum 1) \"x\" }}kind: Pod{{ end }}",
        r#"{{ $ca := genCA "demo" 365 }}{{ $c := genSignedCert "api" (list "bad") nil 30 $ca }}"#,
    ] {
        assert_eq!(rendered("", body), Err(Stop::Unsure), "{body}");
    }
}

#[test]
fn only_certain_errors_skip_a_chart() {
    let values = "a: 1\ns: x\nnone: null\nlist: [null]\n";
    for template in [
        "{{ required \"m\" .Values.missing }}",
        "{{ fail \"m\" }}",
        "{{ .Values.missing.deep }}",
        "{{ .Values.a.b }}",
        "{{ include \"missing\" . }}",
        "{{ trunc 3 .Values.a }}",
        "{{ if eq .Values.a \"1\" }}{{ end }}",
        "{{ range .Values.list }}{{ .x }}{{ end }}",
    ] {
        assert_eq!(rendered(values, template), Err(Stop::Fails), "{template}");
    }
    for template in [
        // Random, or not modelled.
        "{{ randAlphaNum 8 }}",
        "{{ now }}",
        r#"{{ urlParse "https://demo/a%20b" }}"#,
        r#"{{ fromYamlArray "not a list" }}"#,
        r#"{{ split "" "a" }}"#,
        r#"{{ semverCompare "^0.5.0" "0.5.2" }}"#,
        r#"{{ semverCompare "^1.2.3," "1.3.0" }}"#,
        r#"{{ semverCompare ">=1.2, ,<2" "1.3.0" }}"#,
        "{{ .Files.Get \"values.yaml\" }}",
        "{{ .Capabilities.HelmVersion }}",
        "{{ keys .Values }}",
        "{{ dig \"a\" \"b\" .Values }}",
        // Go rejects these when it parses.
        "{{ if false }}{{ unknown }}{{ end }}",
        "{{ if false }}{{ $undefined }}{{ end }}",
        "{{ if true }}",
        "{{ .Values.a",
        "{{ define \"name\" }}{{ end }}",
        // Unbounded work.
        "{{ define \"loop\" }}{{ include \"loop\" . }}{{ end }}{{ include \"loop\" . }}",
        "{{ range until 10000 }}{{ range until 10000 }}{{ end }}{{ end }}",
        "{{ $s := \"xxxxxxxxxxxxxxxx\" }}{{ range until 60 }}{{ $s = print $s $s }}{{ end }}",
        "{{ $_ := set .Values \"self\" .Values }}{{ toYaml .Values }}",
    ] {
        assert_eq!(rendered(values, template), Err(Stop::Unsure), "{template}");
    }
    let named = |name: &str| {
        let chart = format!("apiVersion: v2\nname: {name}\nversion: 1.0.0\n");
        render(&BTreeMap::from([("Chart.yaml".to_owned(), chart)]))
    };
    assert_eq!(named("demo"), Ok(Vec::new()));
    assert_eq!(named("Y"), Err(Stop::Unsure));
    for values in [
        "a: 010",
        "a: &x 1",
        "a: 1\na: 2",
        "a: 2024-01-02",
        "a: 1e3",
        "- a",
        "a: !!str 1",
    ] {
        assert_eq!(rendered(values, "a: 1"), Err(Stop::Unsure), "{values}");
    }
}

#[test]
fn schemas_must_be_understood_completely() {
    let valid = |rules: &str, values: &str| {
        let source = format!(
            "{{\"$schema\": \"http://json-schema.org/draft-07/schema#\", \"definitions\": {{\"port\": {{\"type\": \"integer\", \"maximum\": 65535}}}}, {rules}}}"
        );
        schema::valid(&source, &value::read(values).unwrap())
    };
    let port = "\"type\": \"object\", \"required\": [\"port\"], \"properties\": {\"port\": {\"$ref\": \"#/definitions/port\"}}, \"additionalProperties\": false";
    assert_eq!(valid(port, "port: 80"), Ok(true));
    for values in [
        "port: 80.5",
        "port: 70000",
        "port: '80'",
        "{}",
        "port: 80\nother: 1",
    ] {
        assert_eq!(valid(port, values), Ok(false), "{values}");
    }
    let either =
        "\"properties\": {\"a\": {\"oneOf\": [{\"type\": \"string\"}, {\"enum\": [1, \"x\"]}]}}";
    assert_eq!(valid(either, "a: z"), Ok(true));
    assert_eq!(valid(either, "a: x"), Ok(false));
    for rules in [
        "\"properties\": {\"a\": {\"format\": \"uri\"}}",
        "\"properties\": {\"a\": {\"$ref\": \"https://example.com/s.json\"}}",
        "\"properties\": {\"unused\": {\"type\": \"text\"}}",
        "\"patternProperties\": {}",
    ] {
        assert_eq!(valid(rules, "a: 1"), Err(Stop::Unsure), "{rules}");
    }
}
