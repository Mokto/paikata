use super::{Context, Decoded, Value};
use granit_parser::{Event, Parser, Span, StructureStyle};
use k8s_openapi::api::{
    admissionregistration, apps, autoscaling, batch, core, networking, policy, rbac, storage,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    sync::LazyLock,
    time::{Duration, Instant},
};

pub(super) fn decode(ctx: &Context, paths: &[String]) -> Option<Decoded> {
    let manifest = |p: &str| p.ends_with(".yaml") || p.ends_with(".yml") || p.ends_with(".json");
    if std::env::var_os("PAIKATA_DECODE_BIN").is_some() {
        return None;
    }
    let mut data = Decoded {
        rules: super::policies()?,
        ..Default::default()
    };
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut bytes = 8 << 20;
    // Classifying a file the decoder declined needs no parse budget, only its own read budget.
    let mut spare = 8 << 20;
    let mut large = 64 << 20;
    let mut huge: u64 = 1 << 30;
    let mut events = 250_000;
    let mut documents: usize = 8192;
    let mut pending = Vec::new();
    let mut terraform = BTreeMap::new();
    let mut terraform_inputs = 0;
    let verify = std::env::var_os("PAIKATA_PSA_BIN").is_none();
    for (index, path) in paths.iter().enumerate() {
        let read = |bytes: &mut u64, limit: u64| -> Option<Vec<u8>> {
            let file = Path::new(&ctx.input).join(path);
            if file.canonicalize().ok()? != file {
                return None;
            }
            let (file, size) = crate::file_size(&file).ok()?;
            if size > (*bytes).min(limit) {
                return None;
            }
            *bytes -= size;
            let mut input = Vec::with_capacity(size as usize);
            if file.take(size + 1).read_to_end(&mut input).ok()? as u64 != size {
                return None;
            }
            Some(input)
        };
        data.inert.push(false);
        if super::terraform_input(path) {
            terraform_inputs += 1;
            if let Some(text) = read(&mut bytes, 1 << 20).and_then(|b| String::from_utf8(b).ok()) {
                terraform.insert(path.clone(), text);
            }
            data.files.push(None);
            continue;
        }
        let parsing = bytes > 0 && documents > 0 && events > 0 && Instant::now() < deadline;
        let mut input = read(if parsing { &mut bytes } else { &mut spare }, 1 << 20);
        if input.is_none() && path.ends_with(".json") {
            input = read(&mut large, 16 << 20).or_else(|| {
                let file = Path::new(&ctx.input).join(path);
                let (file, size) = crate::file_size(&file).ok()?;
                huge = huge.checked_sub(size)?;
                (!large_json_keys(file.take(size)).ok()?).then(Vec::new)
            });
        }
        let text = input.and_then(|input| {
            // yaml.v3 also reads UTF-16 with a byte order mark.
            let utf16 = input.starts_with(b"\xff\xfe") || input.starts_with(b"\xfe\xff");
            let small = input.len() <= 1 << 20;
            let text = String::from_utf8(input);
            let valid = text.is_ok();
            let text = text.unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            if !manifest(path) {
                valid.then_some(text)
            } else if path.ends_with(".json") {
                // An empty file is as inert as one without the keys, and holds no memory.
                (!utf16 && !json_keys(&text))
                    .then(String::new)
                    .or_else(|| (valid && small).then_some(text))
            } else {
                (valid || !utf16 && !detectable(|word| text.contains(word) || hidden(&text)))
                    .then_some(text)
            }
        });
        let docs = (|| {
            let text = text.as_deref().filter(|t| parsing && !t.is_empty())?;
            if !manifest(path) {
                let commands = super::docker::parse(path, text)?;
                documents = documents.checked_sub(commands.len())?;
                return Some(commands);
            }
            if path.ends_with(".json") && !text.trim_start().starts_with('{')
                || path.split('/').any(|p| p == "templates") && text.contains("{{")
            {
                return None;
            }
            let (docs, safe, private) = parse(text, &mut events, &mut documents)?;
            if verify {
                data.nonroot.insert(path.clone(), safe);
            }
            if !private.is_empty() {
                data.private.insert(path.clone(), private);
            }
            Some(docs)
        })();
        if docs.is_none() {
            pending.push((index, text));
        }
        data.files.push(docs);
    }
    // Every Terraform input must be read and pass review; otherwise Trivy scans all of them.
    if terraform_inputs > 0
        && terraform.len() == terraform_inputs
        && Instant::now() < deadline
        && let Some((configs, fallback)) = super::terraform::decode(terraform, documents)
    {
        data.reviewed_manifests = terraform_inputs;
        data.terraform = Some(configs);
        #[cfg(test)]
        {
            data.terraform_fallback = fallback;
        }
        #[cfg(not(test))]
        let _ = fallback;
    }
    // Reviewed Terraform inputs count on both sides, so only declined manifests decide.
    data.declined = Some(
        pending.iter().filter(|(i, _)| manifest(&paths[*i])).count() + data.reviewed_manifests,
    );
    // Declined files stay unhandled, so Trivy reads them, unless Trivy's checks provably ignore
    // them. A YAML file that could be an Ansible playbook sends the whole tree to Trivy.
    for (index, text) in pending {
        let path = &paths[index];
        let yaml = path.ends_with(".yaml") || path.ends_with(".yml");
        let Some(text) = text else {
            data.ansible |= yaml;
            continue;
        };
        if !manifest(path) {
            data.inert[index] = super::docker::rejected(path, &text);
            continue;
        }
        let (inert, ansible) = classify(path, &text);
        data.inert[index] = inert;
        data.ansible |= ansible;
        data.reviewed_manifests += usize::from(reviewed(path, &text));
        // Trivy's detector needs a top-level `Resources` key.
        if !inert
            && (text.contains("\"Resources\"") || text.lines().any(|l| l.starts_with("Resources")))
            && Instant::now() < deadline
            && let Some(state) = super::terraform::cloudformation(path, &text)
        {
            data.cloudformation.push(super::Configuration {
                paths: vec![path.clone()],
                states: vec![state],
            });
        }
    }
    Some(data)
}

/// Whether `trivy config` with its built-in checks provably ignores a declined YAML or JSON file
/// outside Ansible projects, and whether a YAML file could start one. The other checks cover only
/// Kubernetes, CloudFormation, Azure ARM and Terraform plan JSON.
fn classify(path: &str, text: &str) -> (bool, bool) {
    if path.ends_with(".json") {
        let base = path.rsplit('/').next().unwrap_or(path);
        let terraform = [".tf.json", ".tofu.json", ".tfvars.json"]
            .iter()
            .any(|s| path.ends_with(s))
            || base == "modules.json";
        return (!terraform && !json_detected(text), false);
    }
    // Trivy splits the file at `---` lines and parses each part on its own; a key in any part is
    // text the whole stream holds in a scalar, never in a comment. Without such a line it reads
    // only the first document, so only its top-level keys count. A tag could decode a key from
    // base64, and a merge or alias could add keys.
    let options = granit_parser::options! { flow_nesting_limit: 64, block_nesting_limit: 64 };
    let mut scalars = Vec::new();
    let mut keys = Vec::new();
    let mut exact = !text.contains("\n---\n") && !text.contains("\r\n---\r\n");
    let mut complete = false;
    // (mapping, expecting a key) per open collection.
    let mut stack: Vec<(bool, bool)> = Vec::new();
    let mut document = 0;
    for event in Parser::new_from_str_with_options(text, options).take(1_000_000) {
        let Ok((event, _)) = event else { break };
        if event.tag().is_some() {
            break;
        }
        let node = matches!(
            event,
            Event::Scalar { .. }
                | Event::Alias { .. }
                | Event::SequenceStart { .. }
                | Event::MappingStart { .. }
        );
        if node && document == 1 && stack.len() == 1 && stack[0] == (true, true) {
            match &event {
                Event::Scalar { value, .. } if value != "<<" => keys.push(value.to_string()),
                _ => exact = false,
            }
        }
        let done = match event {
            Event::DocumentStart { .. } => {
                document += 1;
                false
            }
            Event::StreamEnd { .. } => {
                complete = !misread(text);
                false
            }
            Event::Scalar { value, .. } => {
                scalars.push(value);
                true
            }
            Event::Alias { .. } => true,
            Event::SequenceStart { .. } => {
                stack.push((false, false));
                false
            }
            Event::MappingStart { .. } => {
                stack.push((true, true));
                false
            }
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                stack.pop();
                true
            }
            _ => false,
        };
        if done && let Some((true, expect)) = stack.last_mut() {
            *expect = !*expect;
        }
    }
    let has = |word: &str| match (complete, exact) {
        (true, true) => keys.iter().any(|k| k == word),
        (true, false) => scalars.iter().any(|s| s.contains(word)),
        _ => text.contains(word) || hidden(text),
    };
    // The CloudFormation detector decodes the first document, the Kubernetes one every part.
    let separator = if text.contains("\r\n---\r\n") {
        "\r\n---\r\n"
    } else {
        "\n---\n"
    };
    let inert = !detectable(has)
        || (!has("Resources") || super::helm::undecodable(text, true))
            && text.split(separator).all(|part| {
                super::helm::undecodable(part, false)
                    || !hidden(part) && !detectable(|word| part.contains(word))
            });
    (inert, !not_playbook(text))
}

/// Whether Trivy's Kubernetes or CloudFormation detector could match a YAML file with these keys.
fn detectable(has: impl Fn(&str) -> bool) -> bool {
    has("apiVersion") && has("kind") && has("metadata") || has("Resources")
}

/// Go's YAML reader also breaks lines at NEL, LS and PS, so it can see keys, comments and block ends
/// that the Rust one doesn't. It rejects a byte order mark after the first character.
pub(super) fn misread(text: &str) -> bool {
    text.contains(['\u{85}', '\u{2028}', '\u{2029}'])
        || text
            .strip_prefix('\u{feff}')
            .unwrap_or(text)
            .contains('\u{feff}')
}

/// Whether a YAML key could hold letters its text doesn't show. Only a numeric escape, an escaped
/// line break in double quotes or a binary tag does that, never on a comment line. libyaml also
/// breaks lines at NEL, LS and PS.
pub(super) fn hidden(text: &str) -> bool {
    text.contains("%TAG")
        || text
            .split(['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}'])
            .any(|l| {
                !l.trim_start_matches([' ', '\t']).starts_with('#')
                    && (l.ends_with('\\')
                        || ["\\x", "\\u", "\\U", "!!b", "!!%"]
                            .iter()
                            .any(|s| l.contains(s))
                        || l.split("!<").skip(1).any(|tag| {
                            tag.split_once('>')
                                .is_none_or(|(tag, _)| tag.contains("binary") || tag.contains('%'))
                        }))
            })
}

/// Whether a JSON file could hold a key that one of Trivy's detectors or the manifest review needs.
/// Only a `\u` escape can hide a letter or `$`. Go also matches some keys with Unicode case folding,
/// which takes `ſ` for `s` and the Kelvin sign for `k`.
fn json_keys(text: &str) -> bool {
    static KEYS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)"(?:resources|apiVersion|terraform_version|\$schema)"|\\u(?:00[2-7]|017f|212a)"#,
        )
        .unwrap()
    });
    // The review reads JSON as YAML, whose keys need no quotes.
    KEYS.is_match(text) || text.contains("apiVersion") && text.contains("kind")
}

/// `json_keys` for a file too large to hold in memory.
fn large_json_keys(mut file: impl Read) -> std::io::Result<bool> {
    const OVERLAP: usize = 64;
    let mut buffer = vec![0; 1 << 20];
    let (mut kept, mut api, mut kind) = (0, false, false);
    loop {
        let read = file.read(&mut buffer[kept..])?;
        let end = kept + read;
        let text = String::from_utf8_lossy(&buffer[..end]);
        api |= text.contains("apiVersion");
        kind |= text.contains("kind");
        if json_keys(&text) || api && kind || text.contains('\0') {
            return Ok(true);
        }
        if read == 0 {
            return Ok(false);
        }
        kept = end.min(OVERLAP);
        buffer.copy_within(end - kept..end, 0);
    }
}

/// Whether Paikata's Go manifest review provably finds nothing in a declined YAML or JSON file.
/// It skips files without both markers and Helm templates. Otherwise it reads every document with
/// yaml.v3 and Trivy's `ManifestNode`, and inspects the pod specs of workload kinds. Reading fails
/// on duplicate or merge keys and on plain numbers Go can't convert, such as `0x1F`, `.inf` or
/// large integers; anything Rust can't rule out counts as unreviewed.
fn reviewed(path: &str, text: &str) -> bool {
    if !text.contains("apiVersion")
        || !text.contains("kind")
        || format!("/{path}").contains("/templates/") && text.contains("{{")
    {
        return true;
    }
    if path.ends_with(".json")
        && (text.contains('\\') || serde_json::from_str::<serde::de::IgnoredAny>(text).is_err())
    {
        return false;
    }
    // Go rejects a document end without a document.
    if !path.ends_with(".json")
        && (misread(text)
            || text.lines().any(|l| {
                tab_indented(l) || l.contains("-\t") || l.contains("- \t") || l.starts_with("...")
            }))
    {
        return false;
    }
    // Plain scalars yaml.v3 types as numbers or timestamps that Go may fail to convert: other
    // bases, underscores, special floats, exponents (overflow), long integers and dates. Other
    // text such as `10.0.0.1` or `1.2.3` stays a string.
    let risky = |v: &str| {
        let u = v.trim_start_matches(['+', '-']).to_ascii_lowercase();
        let bytes = u.as_bytes();
        u.starts_with("0b")
            || u.starts_with("0o")
            || u.starts_with("0x")
            || u.starts_with(".inf")
            || u.starts_with(".nan")
            || u.contains('_')
            || u.bytes().all(|b| b.is_ascii_digit()) && u.len() > 18
            || u.contains('e')
                && u.bytes()
                    .all(|b| b.is_ascii_digit() || b"e.+-".contains(&b))
            || bytes.len() >= 8 && bytes[..4].iter().all(u8::is_ascii_digit) && bytes[4] == b'-'
    };
    let options = granit_parser::options! {
        disallow_directives: true,
        strict_indentation: true,
        flow_nesting_limit: 64,
        block_nesting_limit: 64,
    };
    // (mapping, expecting a key, keys) per open collection.
    let mut stack: Vec<(bool, bool, BTreeSet<String>)> = Vec::new();
    let mut kind_next = false;
    let mut kinds = Vec::new();
    for event in Parser::new_from_str_with_options(text, options).take(1_000_000) {
        let Ok((event, _)) = event else { return false };
        if event.anchor_id().is_some() || event.tag().is_some() {
            return false;
        }
        let key = stack.last().is_some_and(|f| f.0 && f.1);
        let done = match event {
            Event::StreamEnd { .. } => {
                return kinds.iter().all(|k: &String| {
                    !matches!(
                        k.as_str(),
                        "Pod"
                            | "CronJob"
                            | "Deployment"
                            | "StatefulSet"
                            | "DaemonSet"
                            | "ReplicaSet"
                            | "DeploymentConfig"
                            | "ReplicationController"
                            | "Job"
                    )
                });
            }
            Event::Scalar { value, style, .. } => {
                let plain = style.is_plain();
                // Go ends a block scalar at the root where its text isn't indented.
                if stack.is_empty() && !plain {
                    return false;
                }
                if plain
                    && value.starts_with(|c: char| "0123456789+-.".contains(c))
                    && risky(&value)
                {
                    return false;
                }
                if key {
                    let frame = stack.last_mut().unwrap();
                    if value == "<<"
                        // yaml.v3 reads `on` and `yes` as strings, booleans, nulls and numbers not.
                        || plain
                            && ([
                                "true", "True", "TRUE", "false", "False", "FALSE", "", "null",
                                "Null", "NULL", "~",
                            ]
                            .contains(&value.as_ref())
                                || value.starts_with(|c: char| "0123456789+-.".contains(c)))
                        || !frame.2.insert(value.to_string())
                    {
                        return false;
                    }
                    kind_next = stack.len() == 1 && value == "kind";
                } else {
                    if kind_next {
                        kinds.push(value.to_string());
                    }
                    kind_next = false;
                }
                true
            }
            Event::Alias { .. } => return false,
            Event::SequenceStart { .. } | Event::MappingStart { .. } if key => return false,
            Event::SequenceStart { .. } => {
                kind_next = false;
                stack.push((false, false, BTreeSet::new()));
                false
            }
            Event::MappingStart { .. } => {
                kind_next = false;
                stack.push((true, true, BTreeSet::new()));
                false
            }
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                stack.pop();
                true
            }
            _ => false,
        };
        if done && let Some((true, expect, _)) = stack.last_mut() {
            *expect = !*expect;
        }
    }
    false
}

/// Whether one of Trivy's JSON detectors, which read the first value, could match. `true` when
/// unsure.
fn json_detected(text: &str) -> bool {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        // Invalid JSON, such as JSON with comments, fails every detector but the ARM one, which
        // strips comments first and needs a `$schema` with this host. Only `\u` escapes could hide
        // it; serde stops at a depth Go accepts.
        return serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
            || text.contains("\\u")
            || text.matches(['[', '{']).count() > 100
            || text.contains("schema.management.azure.com");
    };
    let Some(doc) = doc.as_object() else {
        return false;
    };
    // encoding/json matches struct fields case-insensitively, folding `ſ` and the Kelvin sign.
    // `None` when several keys match.
    let field = |name: &str| {
        let mut found = doc.iter().filter(|(k, _)| {
            k.replace('ſ', "s")
                .replace('\u{212a}', "k")
                .eq_ignore_ascii_case(name)
        });
        match (found.next(), found.next()) {
            (None, _) => Some(None),
            (Some((_, v)), None) => Some(Some(v)),
            _ => None,
        }
    };
    let kubernetes = ["apiVersion", "kind", "metadata"]
        .iter()
        .all(|k| doc.contains_key(*k));
    let plan = doc.contains_key("terraform_version") && doc.contains_key("format_version");
    let resources = field("Resources");
    // Resources that aren't objects of objects fail the detector's decode.
    let cloudformation = match resources {
        Some(Some(Value::Object(map))) => map.values().all(|v| v.is_object() || v.is_null()),
        Some(_) => false,
        None => true,
    };
    let not_arm = match field("$schema") {
        Some(None) => true,
        Some(Some(Value::String(schema))) => {
            !schema.starts_with("https://schema.management.azure.com/schemas")
        }
        _ => false,
    };
    let no_resources = match resources {
        Some(None | Some(Value::Null)) => true,
        Some(Some(Value::Array(list))) => list.is_empty(),
        _ => false,
    };
    kubernetes || plan || cloudformation || !(not_arm || no_resources)
}

/// Whether the first YAML document provably isn't a play list, as Paikata's Go `playbook` reads it:
/// a sequence with an alias item, or a mapping item with a non-scalar, `hosts` or `<<` key. Task
/// lists count too: Trivy crashes on an empty one while looking for `hosts`.
pub(super) fn not_playbook(text: &str) -> bool {
    // Only a sequence, an alias or a node with properties can start a root that isn't a mapping
    // or a scalar, parseable or not.
    let mut first = None;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        let content = match line.strip_prefix("---") {
            Some(rest) if rest.is_empty() || rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ if line.starts_with('%') || line == "..." => continue,
            _ => line,
        };
        if !content.is_empty() && !content.starts_with('#') {
            first = content.chars().next();
            break;
        }
    }
    match first {
        None => return true,
        Some(c) if !"-[&!*".contains(c) => return true,
        _ => {}
    }
    let options = granit_parser::options! {
        disallow_directives: true,
        flow_nesting_limit: 64,
        block_nesting_limit: 64,
    };
    let mut events = Parser::new_from_str_with_options(text, options)
        .take(250_000)
        .map_while(|r| r.ok().map(|(event, _)| event));
    fn skip<'a>(first: &Event<'a>, events: &mut impl Iterator<Item = Event<'a>>) -> Option<()> {
        let mut depth = usize::from(matches!(
            first,
            Event::SequenceStart { .. } | Event::MappingStart { .. }
        ));
        while depth > 0 {
            match events.next()? {
                Event::SequenceStart { .. } | Event::MappingStart { .. } => depth += 1,
                Event::SequenceEnd { .. } | Event::MappingEnd { .. } => depth -= 1,
                _ => {}
            }
        }
        Some(())
    }
    (|| {
        if !matches!(events.next()?, Event::StreamStart { .. }) {
            return None;
        }
        match events.next()? {
            Event::StreamEnd { .. } => return Some(true),
            Event::DocumentStart { .. } => {}
            _ => return None,
        }
        match events.next()? {
            Event::MappingStart { .. } | Event::Scalar { .. } => Some(true),
            Event::SequenceStart { .. } => loop {
                let item = events.next()?;
                match item {
                    Event::SequenceEnd { .. } => return Some(true),
                    Event::Scalar { .. } => {}
                    Event::SequenceStart { .. } => skip(&item, &mut events)?,
                    Event::MappingStart { .. } => loop {
                        match events.next()? {
                            Event::MappingEnd { .. } => break,
                            Event::Scalar { value, .. }
                                if !matches!(
                                    &*value,
                                    "hosts" | "tasks" | "pre_tasks" | "post_tasks" | "<<"
                                ) =>
                            {
                                let value = events.next()?;
                                skip(&value, &mut events)?;
                            }
                            _ => return Some(false),
                        }
                    },
                    _ => return Some(false),
                }
            },
            _ => Some(false),
        }
    })()
    .unwrap_or(false)
}

fn scalar(value: Cow<'_, str>, plain: bool) -> Option<Value> {
    if plain {
        let s = value.as_ref();
        match s {
            "true" | "True" | "TRUE" => return Some(Value::Bool(true)),
            "false" | "False" | "FALSE" => return Some(Value::Bool(false)),
            "" | "null" | "Null" | "NULL" | "~" => return Some(Value::Null),
            _ => {}
        }
        if ["y", "n", "yes", "no", "on", "off"]
            .iter()
            .any(|k| s.eq_ignore_ascii_case(k))
        {
            return None;
        }
        if matches!(s.as_bytes().first(), Some(b'+' | b'-' | b'.' | b'0'..=b'9')) {
            if let Ok(n) = s.parse::<i64>() {
                // Trivy also reads an octal `0440` with `strconv.Atoi`, so its policies see 440.
                return Some(n.into());
            }
            // Both of Trivy's YAML resolvers (decoding and strict validation) read these as
            // floats. Rego compares numbers by value, so an integral float is an integer.
            static FLOAT: LazyLock<regex::Regex> = LazyLock::new(|| {
                regex::Regex::new(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$")
                    .unwrap()
            });
            if FLOAT.is_match(s) {
                let f = s.parse::<f64>().ok().filter(|f| f.is_finite())?;
                return if f.fract() == 0.0 && f.abs() < 9.2e18 {
                    Some((f as i64).into())
                } else {
                    serde_json::Number::from_f64(f).map(Value::Number)
                };
            }
            static AMBIGUOUS: LazyLock<regex::Regex> = LazyLock::new(|| {
                regex::Regex::new(concat!(
                    r"(?i)^[+-]?(?:0[xob][0-9a-f_]+$|\.(?:inf|nan)$|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}",
                    r"|[0-9_]*\.?[0-9_]+(?:e[+-]?[0-9]+)?$|[0-9_]+\.(?:e[+-]?[0-9]+)?$)"
                ))
                .unwrap()
            });
            if AMBIGUOUS.is_match(s) {
                return None;
            }
        }
    }
    Some(Value::String(value.into_owned()))
}

/// yaml.v3 resolves a plain RFC 3339 timestamp or date to a time, which Trivy passes to Rego in
/// RFC 3339 without fractional seconds. Other layouts it accepts stay declined.
fn timestamp(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    static STAMP: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})",
            r"(?:\.[0-9]{1,9})?(?:Z|([+-])([0-9]{2}):([0-9]{2})))?$"
        ))
        .unwrap()
    });
    let c = STAMP.captures(s)?;
    let n = |i| c.get(i).map_or(Some(0), |m| m.as_str().parse::<u32>().ok());
    let (year, month, day) = (n(1)?, n(2)?, n(3)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let (hour, minute, second, zh, zm) = (n(4)?, n(5)?, n(6)?, n(8)?, n(9)?);
    if year == 0
        || !(1..=12).contains(&month)
        || !(1..=days[month as usize - 1]).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || zh > 23
        || zm > 59
    {
        return None;
    }
    let zone = match c.get(7) {
        Some(sign) if zh + zm > 0 => format!("{}{zh:02}:{zm:02}", sign.as_str()),
        _ => "Z".into(),
    };
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{zone}"
    ))
}

type Token<'a> = (Event<'a>, Span);

fn node<'a>(
    tokens: &mut impl Iterator<Item = Token<'a>>,
    (event, span): Token<'a>,
    lines: &mut Vec<usize>,
    key: Option<usize>,
    depth: usize,
    json: bool,
) -> Option<Value> {
    if depth > 64 {
        return None;
    }
    match event {
        Event::Scalar { value, style, .. } => match style.is_plain().then(|| timestamp(&value)) {
            Some(Some(time)) => Some(Value::String(time)),
            _ => scalar(value, style.is_plain()),
        },
        Event::SequenceStart { .. } => {
            let mut array = Vec::new();
            loop {
                let next = tokens.next()?;
                if matches!(next.0, Event::SequenceEnd { .. }) {
                    return Some(Value::Array(array));
                }
                let item = node(tokens, next, lines, None, depth + 1, json)?;
                if item.is_null() {
                    return None;
                }
                array.push(item);
            }
        }
        Event::MappingStart { .. } => {
            // Trivy locates JSON at the opening brace, YAML at the parent key or sequence item.
            lines.push(key.unwrap_or(span.start.line()));
            let mut map = serde_json::Map::new();
            loop {
                let (event, span) = tokens.next()?;
                if matches!(event, Event::MappingEnd { .. }) {
                    return Some(Value::Object(map));
                }
                let Event::Scalar { value, style, .. } = event else {
                    return None;
                };
                let Value::String(name) = scalar(value, style.is_plain())? else {
                    return None;
                };
                if matches!(name.as_str(), "<<" | "__defsec_metadata") || map.contains_key(&name) {
                    return None;
                }
                let next = tokens.next()?;
                let key = (!json).then_some(span.start.line());
                let child = node(tokens, next, lines, key, depth + 1, json)?;
                if child.is_null()
                    && !matches!(
                        name.as_str(),
                        "sources" | "secretRef" | "creationTimestamp" | "deletionTimestamp"
                    )
                    && !(depth == 0 && name == "data")
                {
                    return None;
                }
                map.insert(name, child);
            }
        }
        _ => None,
    }
}

// serde_json's preserve_order keeps this walk in parser order after strict schema validation.
fn locate(value: &mut Value, lines: &mut impl Iterator<Item = usize>) -> Option<()> {
    match value {
        Value::Array(values) => {
            for value in values {
                locate(value, lines)?;
            }
        }
        Value::Object(map) => {
            let line = lines.next()?;
            for value in map.values_mut() {
                locate(value, lines)?;
            }
            map.insert("__defsec_metadata".into(), Value::from(line));
        }
        _ => {}
    }
    Some(())
}

fn strict<T: serde::de::DeserializeOwned>(doc: &Value) -> Option<()> {
    let mut unknown = false;
    let _: T = serde_ignored::deserialize(doc, |_| unknown = true).ok()?;
    (!unknown).then_some(())
}

fn validate(doc: &mut Value) -> Option<()> {
    if !doc.get_mut("spec").is_none_or(crate::psa::quantities) {
        return None;
    }
    // Trivy accepts any object for these plugin options, which changed across releases.
    let plugins: &[&str] = match doc["kind"].as_str()? {
        "Pod" => &["fc", "rbd", "scaleIO", "storageos"],
        "PersistentVolume" => &["storageos"],
        _ => &[],
    };
    let mut options = Vec::new();
    if doc["kind"] == "Pod" {
        match doc.get_mut("spec").and_then(|spec| spec.get_mut("volumes")) {
            Some(Value::Array(volumes)) => options.extend(volumes.iter_mut()),
            Some(_) => return None,
            None => {}
        }
    } else if !plugins.is_empty()
        && let Some(spec) = doc.get_mut("spec")
    {
        options.push(spec);
    }
    for map in options.into_iter().filter_map(Value::as_object_mut) {
        for key in plugins {
            if map.remove(*key).is_some_and(|v| !v.is_object()) {
                return None;
            }
        }
    }
    // Only validate the shared schema. Keep the original API for policy and suppression decisions.
    let stable = match (doc["apiVersion"].as_str()?, doc["kind"].as_str()?) {
        ("apps/v1beta1", "Deployment" | "StatefulSet")
        | ("apps/v1beta2", "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet")
        | ("extensions/v1beta1", "Deployment" | "DaemonSet" | "ReplicaSet") => "apps/v1",
        ("batch/v1beta1", "CronJob") => "batch/v1",
        ("autoscaling/v2beta2", "HorizontalPodAutoscaler") => "autoscaling/v2",
        ("networking.k8s.io/v1beta1", "IngressClass") => "networking.k8s.io/v1",
        (
            "admissionregistration.k8s.io/v1beta1",
            "ValidatingWebhookConfiguration" | "MutatingWebhookConfiguration",
        ) => "admissionregistration.k8s.io/v1",
        ("policy/v1beta1", "PodDisruptionBudget") => "policy/v1",
        ("storage.k8s.io/v1beta1", "StorageClass") => "storage.k8s.io/v1",
        ("v1", "Ingress") => "networking.k8s.io/v1",
        ("extensions/v1beta1" | "networking.k8s.io/v1beta1", "Ingress")
            if doc["spec"].get("defaultBackend").is_none()
                && doc["spec"].get("rules").is_none() =>
        {
            "networking.k8s.io/v1"
        }
        _ => return schema(doc),
    };
    let original = std::mem::replace(&mut doc["apiVersion"], stable.into());
    schema(doc)?;
    doc["apiVersion"] = original;
    Some(())
}

fn schema(doc: &Value) -> Option<()> {
    match doc["kind"].as_str()? {
        "Pod" => strict::<core::v1::Pod>(doc),
        "Deployment" => strict::<apps::v1::Deployment>(doc),
        "DaemonSet" => strict::<apps::v1::DaemonSet>(doc),
        "StatefulSet" => strict::<apps::v1::StatefulSet>(doc),
        "ReplicaSet" => strict::<apps::v1::ReplicaSet>(doc),
        "ReplicationController" => strict::<core::v1::ReplicationController>(doc),
        "Job" => strict::<batch::v1::Job>(doc),
        "CronJob" => strict::<batch::v1::CronJob>(doc),
        "Service" => strict::<core::v1::Service>(doc),
        "Endpoints" => strict::<core::v1::Endpoints>(doc),
        "PersistentVolume" => strict::<core::v1::PersistentVolume>(doc),
        "PersistentVolumeClaim" => strict::<core::v1::PersistentVolumeClaim>(doc),
        "StorageClass" => strict::<storage::v1::StorageClass>(doc),
        "CSIDriver" => strict::<storage::v1::CSIDriver>(doc),
        "HorizontalPodAutoscaler" if doc["apiVersion"] == "autoscaling/v1" => {
            strict::<autoscaling::v1::HorizontalPodAutoscaler>(doc)
        }
        "HorizontalPodAutoscaler" => strict::<autoscaling::v2::HorizontalPodAutoscaler>(doc),
        "IngressClass" => strict::<networking::v1::IngressClass>(doc),
        "ValidatingWebhookConfiguration" => {
            strict::<admissionregistration::v1::ValidatingWebhookConfiguration>(doc)
        }
        "MutatingWebhookConfiguration" => {
            strict::<admissionregistration::v1::MutatingWebhookConfiguration>(doc)
        }
        "List" if doc["apiVersion"] == "v1" => strict::<List>(doc),
        "PodDisruptionBudget" => strict::<policy::v1::PodDisruptionBudget>(doc),
        "ConfigMap" => strict::<core::v1::ConfigMap>(doc),
        "Secret" => strict::<core::v1::Secret>(doc),
        "ServiceAccount" => strict::<core::v1::ServiceAccount>(doc),
        "Namespace" => strict::<core::v1::Namespace>(doc),
        "LimitRange" => strict::<core::v1::LimitRange>(doc),
        "ResourceQuota" => strict::<core::v1::ResourceQuota>(doc),
        "NetworkPolicy" => strict::<networking::v1::NetworkPolicy>(doc),
        "Ingress" => strict::<networking::v1::Ingress>(doc),
        "Role" => strict::<rbac::v1::Role>(doc),
        "RoleBinding" => strict::<rbac::v1::RoleBinding>(doc),
        "ClusterRole" => strict::<rbac::v1::ClusterRole>(doc),
        "ClusterRoleBinding" => strict::<rbac::v1::ClusterRoleBinding>(doc),
        "ServiceMonitor" => extension(
            doc,
            "spec",
            &[
                ("selector", Map),
                ("namespaceSelector", Map),
                ("endpoints", Maps),
            ],
        ),
        "PrometheusRule" => extension(doc, "spec", &[("groups", Maps)]),
        "APIService" => extension(
            doc,
            "spec",
            &[
                ("service", Map),
                ("group", Str),
                ("version", Str),
                ("insecureSkipTLSVerify", Bool),
                ("groupPriorityMinimum", Int),
                ("versionPriority", Int),
            ],
        ),
        "PodSecurityPolicy" => extension(
            doc,
            "spec",
            &[
                ("fsGroup", Map),
                ("runAsUser", Map),
                ("seLinux", Map),
                ("supplementalGroups", Map),
                ("privileged", Bool),
                ("hostPID", Bool),
                ("hostIPC", Bool),
                ("hostNetwork", Bool),
                ("volumes", Strs),
                ("allowedCapabilities", Strs),
                ("hostPorts", Maps),
            ],
        ),
        "InitializerConfiguration" => extension(doc, "initializers", &[]),
        _ => None,
    }
}

// Core v1 List, as client-go decodes it: items are raw objects that no check reads.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct List {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    #[serde(default)]
    metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ListMeta,
    #[serde(default)]
    items: Vec<Value>,
}

#[derive(Clone, Copy)]
enum Field {
    Map,
    Maps,
    Str,
    Strs,
    Bool,
    Int,
}
use Field::*;

// Mirrors the small strict structs that pods.go decodes these extension kinds into.
fn extension(doc: &Value, body: &str, fields: &[(&str, Field)]) -> Option<()> {
    let map = doc.as_object()?;
    if !map
        .keys()
        .all(|k| matches!(k.as_str(), "apiVersion" | "kind" | "metadata") || k == body)
    {
        return None;
    }
    strict::<k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta>(&doc["metadata"])?;
    let value = &doc[body];
    if body == "initializers" {
        return (value.is_null() || value.as_array()?.iter().all(Value::is_object)).then_some(());
    }
    let spec = match value {
        Value::Null => return Some(()),
        value => value.as_object()?,
    };
    let valid = |kind: Field, v: &Value| match kind {
        Map => v.is_object(),
        Maps => v.as_array().is_some_and(|a| a.iter().all(Value::is_object)),
        Str => v.is_string(),
        Strs => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
        Bool => v.is_boolean(),
        Int => v.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
    };
    spec.iter()
        .all(|(k, v)| {
            fields
                .iter()
                .any(|(name, kind)| k == name && valid(*kind, v))
        })
        .then_some(())
}

fn tab_indented(line: &str) -> bool {
    line[..line.len() - line.trim_start().len()].contains('\t')
}

pub(super) fn parse(
    text: &str,
    events: &mut usize,
    documents: &mut usize,
) -> Option<(Vec<Value>, bool, BTreeSet<u64>)> {
    let json = text.trim_start().starts_with('{');
    if text.contains("__defsec_metadata")
        || text.contains(['\u{85}', '\u{2028}', '\u{2029}', '\u{feff}'])
        || text.split('\r').skip(1).any(|s| !s.starts_with('\n'))
    {
        return None;
    }
    if json {
        // Trivy selects its JSON parser by content, even for .yaml. YAML flow syntax is broader.
        if !text.contains("apiVersion") || !text.contains("kind") {
            return None;
        }
        serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
    }
    let options = granit_parser::options! {
        disallow_directives: true,
        flow_nesting_limit: 64,
        block_nesting_limit: 64,
        block_scalar_eof_without_line_feed: true,
    };
    let (mut flow, mut last) = (0usize, 0);
    let mut tokens = Parser::new_from_str_with_options(text, options).map_while(|r| {
        *events = events.checked_sub(1)?;
        let (event, span) = r.ok()?;
        // yaml.v3 rejects tabs that indent a token or follow its `-`, and in flow collections `?`,
        // a leading `:`, and keys and scalars over several lines.
        let range = span.byte_range()?;
        let gap = text.get(last.min(range.start)..range.start)?;
        if !json
            && gap.split('\n').enumerate().any(|(i, line)| {
                (i > 0 || last == 0) && tab_indented(line)
                    || i > 0 && flow > 0 && line.trim_start().starts_with(':')
                    || line
                        .split_once('\t')
                        .is_some_and(|(before, _)| before.trim_end().ends_with('-'))
            })
        {
            return None;
        }
        last = last.max(range.end);
        match &event {
            Event::SequenceStart { style, .. } | Event::MappingStart { style, .. } => {
                flow += usize::from(flow > 0 || matches!(style, StructureStyle::Flow));
            }
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => flow = flow.saturating_sub(1),
            Event::Scalar { value, style, .. }
                if flow > 0
                    && (span.start.line() != span.end.line()
                        || style.is_plain() && (value.contains('?') || value.starts_with(':'))) =>
            {
                return None;
            }
            _ => {}
        }
        if event.anchor_id().is_some() || event.tag().is_some() {
            return None;
        }
        // Trivy unmarshals JSON numbers as uint64, unlike YAML integers and floats.
        if json
            && let Some((value, style)) = event.scalar()
            && style.is_plain()
            && value.starts_with(|c: char| c == '-' || c.is_ascii_digit())
            && value.contains(['-', '.', 'e', 'E'])
        {
            return None;
        }
        Some((event, span))
    });
    if !matches!(tokens.next()?.0, Event::StreamStart { .. }) {
        return None;
    }
    let mut docs = Vec::new();
    let mut safe = true;
    let mut private = BTreeSet::new();
    let mut lines = Vec::new();
    loop {
        let (event, span) = tokens.next()?;
        if matches!(event, Event::StreamEnd { .. }) {
            break;
        }
        let Event::DocumentStart { explicit, .. } = event else {
            return None;
        };
        if explicit {
            let rest = text.get(span.start.byte_offset()?..)?;
            if !rest.starts_with("---\n") && !rest.starts_with("---\r\n") {
                return None;
            }
        }
        *documents = documents.checked_sub(1)?;
        let first = tokens.next()?;
        let mut doc = node(&mut tokens, first, &mut lines, None, 0, json)?;
        if !matches!(tokens.next()?.0, Event::DocumentEnd { .. })
            || !(doc["metadata"]["name"].is_string() || doc["kind"] == "List")
            || !doc["apiVersion"].is_string()
        {
            return None;
        }
        // Validate a copy: Trivy evaluates the numbers as written.
        validate(&mut doc.clone())?;
        if doc.get("data").is_some_and(Value::is_null) && doc["kind"] != "ConfigMap" {
            return None;
        }
        if doc["kind"] == "Secret" {
            doc.as_object_mut()?
                .retain(|k, _| matches!(k.as_str(), "apiVersion" | "kind" | "metadata"));
            doc["metadata"]
                .as_object_mut()?
                .retain(|k, _| matches!(k.as_str(), "name" | "namespace"));
            lines.clear();
        } else {
            locate(&mut doc, &mut lines.drain(..))?;
            if json {
                let start = doc["__defsec_metadata"].as_u64()?;
                doc["__defsec_metadata"] = serde_json::json!({"startline":start, "endline":text.trim_end().lines().count()});
            }
        }
        safe &= super::pods::source_context(&doc, &mut private)?;
        docs.push(doc);
    }
    (!docs.is_empty()).then_some((docs, safe, private))
}

#[test]
fn timestamps_and_declined_kinds() {
    let decode = |text: &str| parse(text, &mut 1000, &mut 1).map(|(docs, ..)| docs);
    let pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n  creationTimestamp: 2024-01-02T03:04:05Z\n  annotations: {built: STAMP}\nspec:\n  containers: [{name: app, image: 'app:1'}]\n";
    for (stamp, rego) in [
        ("2024-01-02T03:04:05.123+02:00", "2024-01-02T03:04:05+02:00"),
        ("2024-01-02T03:04:05-00:00", "2024-01-02T03:04:05Z"),
        ("2024-02-29", "2024-02-29T00:00:00Z"),
        ("'2024-02-30'", "2024-02-30"),
    ] {
        let docs = decode(&pod.replace("STAMP", stamp)).unwrap();
        assert_eq!(docs[0]["metadata"]["annotations"]["built"], rego);
    }
    // Other layouts yaml.v3 reads as times, and invalid dates, stay declined.
    for stamp in [
        "2023-02-29",
        "2024-1-2",
        "2024-01-02t03:04:05Z",
        "2024-01-02 03:04:05",
        "2024-01-02T24:00:00Z",
    ] {
        assert!(decode(&pod.replace("STAMP", stamp)).is_none(), "{stamp}");
    }
    // Trivy keys maps by the raw text.
    assert!(decode(&pod.replace("{built: STAMP}", "{2024-01-02: x}")).is_none());

    let kinds = [
        (
            "networking.k8s.io/v1",
            "IngressClass",
            "spec: {controller: example.com/c}",
        ),
        (
            "networking.k8s.io/v1beta1",
            "IngressClass",
            "spec: {controller: example.com/c}",
        ),
        (
            "autoscaling/v1",
            "HorizontalPodAutoscaler",
            "spec: {scaleTargetRef: {kind: Deployment, name: web}, maxReplicas: 3, targetCPUUtilizationPercentage: 80}",
        ),
        (
            "autoscaling/v2beta2",
            "HorizontalPodAutoscaler",
            "spec: {scaleTargetRef: {kind: Deployment, name: web}, maxReplicas: 3}",
        ),
        (
            "admissionregistration.k8s.io/v1",
            "ValidatingWebhookConfiguration",
            "webhooks: [{name: a.example.com, sideEffects: None, admissionReviewVersions: [v1], clientConfig: {url: 'https://a.example.com'}}]",
        ),
        (
            "admissionregistration.k8s.io/v1beta1",
            "MutatingWebhookConfiguration",
            "webhooks: [{name: a.example.com, reinvocationPolicy: Never, clientConfig: {url: 'https://a.example.com'}}]",
        ),
    ];
    for (api, kind, body) in kinds {
        let text = format!("apiVersion: {api}\nkind: {kind}\nmetadata: {{name: demo}}\n{body}\n");
        assert!(decode(&text).is_some(), "{api} {kind}");
        assert!(decode(&text.replace("name: demo}", "name: demo, bogus: 1}")).is_none());
        let unknown = text.replace("{name: a.example.com", "{bogus: 1, name: a.example.com");
        let unknown = unknown.replace("{controller", "{bogus: 1, controller");
        assert!(decode(&unknown.replace("{scaleTargetRef", "{bogus: 1, scaleTargetRef")).is_none());
    }
    // autoscaling/v2beta1 has its own metric fields; autoscaling/v1 has no metrics list.
    for api in ["autoscaling/v2beta1", "autoscaling/v1"] {
        let text = format!(
            "apiVersion: {api}\nkind: HorizontalPodAutoscaler\nmetadata: {{name: demo}}\nspec: {{scaleTargetRef: {{kind: Deployment, name: web}}, maxReplicas: 3, metrics: [{{type: Resource, resource: {{name: cpu, targetAverageUtilization: 80}}}}]}}\n"
        );
        assert!(decode(&text).is_none(), "{api}");
    }

    let list = "apiVersion: v1\nkind: List\nmetadata: {resourceVersion: ''}\nitems:\n- {apiVersion: v1, kind: Pod, metadata: {name: p}, spec: {hostNetwork: true}}\n";
    let docs = decode(list).unwrap();
    let rules = serde_json::json!({});
    assert!(
        super::pods::checks(&docs, &rules, true, None)
            .unwrap()
            .is_empty()
    );
    // A namespace or spec could reach Trivy's namespace check, and only core v1 has a List.
    for changed in [
        list.replace("{resourceVersion: ''}", "{namespace: kube-system}"),
        list.replace("items:", "spec: {}\nitems:"),
        list.replace(
            "apiVersion: v1\nkind: List",
            "apiVersion: apps/v1\nkind: List",
        ),
    ] {
        assert!(decode(&changed).is_none(), "{changed}");
    }
}

#[test]
fn json_syntax_and_schema() {
    let source = r#"{"apiVersion":"apps/v1beta2","kind":"Deployment","metadata":{"name":"demo"},"spec":
{"template":{"spec":{"containers":[{"name":"app","image":"app:1"}]}}}}"#;
    let decode = |text: &str| parse(text, &mut 1000, &mut 1);
    let (docs, safe, _) = decode(source).unwrap();
    assert!(!safe);
    assert_eq!(docs[0]["apiVersion"], "apps/v1beta2");
    assert_eq!(docs[0]["spec"]["__defsec_metadata"], 2);
    assert!(decode(&source.replace("apps/v1beta2", "custom/v1beta2")).is_none());
    for name in [
        r#"'name'"#,
        r#""name":"first","na\u006de""#,
        r#""__defsec_metadata""#,
    ] {
        assert!(decode(&source.replace(r#""name""#, name)).is_none());
    }
    assert!(decode(&source.replace(r#""template":"#, r#""rollbackTo":{},"template":"#)).is_none());
    assert!(decode(&format!("{source}{{}}")).is_none());
    let flags = source.replace(
        r#""containers""#,
        r#""hostNetwork":true,"hostPID":false,"containers""#,
    );
    assert_eq!(
        decode(&flags).unwrap().0[0]["spec"]["template"]["spec"]["hostNetwork"],
        true
    );
    assert!(decode(&flags.replace("true", "1.5")).is_none());
}

#[test]
fn yaml_positions_and_fallback() {
    let source = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo, labels: {version: 1.2.3}}\nspec:\n  containers:\n  - name: first\n    image: 'example:1'\n    securityContext:\n      runAsUser: 42\n";
    let decode = |text: &str| parse(text, &mut 1000, &mut 2);
    let (docs, safe, _) =
        decode(&format!("---\n{source}---\n{source}").replace('\n', "\r\n")).unwrap();
    assert!(safe);
    let container = &docs[1]["spec"]["containers"][0];
    assert_eq!(container["__defsec_metadata"], 17);
    assert_eq!(container["securityContext"]["__defsec_metadata"], 19);
    assert!(parse(source, &mut 8, &mut 1).is_none());
    assert!(parse(source, &mut 1000, &mut 0).is_none());
    let volumes = "  volumes:\n  - name: v\n    emptyDir: {\n      medium: Memory\n    }\n";
    assert!(decode(&format!("{source}{volumes}")).is_some());
    for (from, to) in [
        ("medium: Memory", "medium: Mem\n  ory"),
        ("medium", "medium?"),
        ("medium:", "medium\n      :"),
        ("- name", "- \tname"),
        ("Memory", ":Memory"),
        ("      medium", "\tmedium"),
        ("    emptyDir", "\t\n    emptyDir"),
    ] {
        assert!(
            decode(&format!("{source}{}", volumes.replace(from, to))).is_none(),
            "{to}"
        );
    }
    assert!(!reviewed("a.yaml", "apiVersion: v1\nkind: X\n\t\n"));
    let (docs, ..) = decode(&source.replace("42", "0440")).unwrap();
    assert_eq!(
        docs[0]["spec"]["containers"][0]["securityContext"]["runAsUser"],
        440
    );
    for value in [
        "!!int 42",
        "&uid 42",
        "*uid",
        "42\n      runAsUser: 0",
        "42\n      extra: true",
    ] {
        assert!(decode(&source.replace("42", value)).is_none());
    }
    assert!(decode(&source.replace("securityContext:", "__defsec_metadata:")).is_none());
    assert!(
        decode(&source.replace("42", &format!("{}{}", "[".repeat(80), "]".repeat(80)))).is_none()
    );
    assert!(decode(&format!("{source}---\nkind: [")).is_none());
}

#[test]
fn numbers_extensions_and_plugin_options() {
    let pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\nspec:\n  securityContext: {runAsUser: 2.0e4}\n  containers:\n  - name: app\n    resources: {limits: {cpu: 0.5}}\n  volumes:\n  - {name: disk, fc: {lun: 0}}\n";
    let decode = |text: &str| parse(text, &mut 1000, &mut 2);
    let (docs, ..) = decode(pod).unwrap();
    assert_eq!(docs[0]["spec"]["securityContext"]["runAsUser"], 20000);
    assert_eq!(
        docs[0]["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        0.5
    );
    assert!(docs[0]["spec"]["volumes"][0]["fc"].is_object());
    for (from, to) in [
        ("cpu: 0.5", "cpu: lots"),
        ("2.0e4", "0.5"),
        ("name: demo}", "name: demo, labels: {v: 1.10}}"),
        ("fc: {lun: 0}", "fc: legacy"),
        (
            "kind: Pod\nmetadata: {name: demo}\nspec:",
            "kind: Pod\nmetadata: {name: demo}\nspec:\n  unknown: 1",
        ),
    ] {
        assert!(decode(&pod.replace(from, to)).is_none(), "{to}");
    }
    let template = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo}\nspec:\n  selector: {}\n  template:\n    spec:\n      containers: [{name: app}]\n      volumes: [{name: disk, scaleIO: {legacyOption: test}}]\n";
    assert!(decode(template).is_none());
    let monitor = "apiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata: {name: demo}\nspec: {endpoints: [{port: web}]}\n";
    assert!(decode(monitor).is_some());
    assert!(decode(&monitor.replace("endpoints", "jobLabel")).is_none());
    assert!(decode(&monitor.replace("[{port: web}]", "web")).is_none());
    assert!(decode(r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a"},"spec":{"containers":[{"name":"a","resources":{"limits":{"cpu":0.5}}}]}}"#).is_none());
}

#[test]
fn validation_does_not_add_fields() {
    let class = "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: demo}\nprovisioner: example.invalid/disk\n";
    let (docs, ..) = parse(class, &mut 1000, &mut 1).unwrap();
    assert!(docs[0].get("spec").is_none());
}

#[test]
#[ignore = "needs a corpus in PAIKATA_CLASSIFY_ROOT and per-file Go decoder output in PAIKATA_CLASSIFY_ORACLE"]
fn classification_matches_go() {
    let root = std::path::PathBuf::from(std::env::var("PAIKATA_CLASSIFY_ROOT").unwrap());
    let oracle: serde_json::Map<String, Value> = serde_json::from_slice(
        &std::fs::read(std::env::var("PAIKATA_CLASSIFY_ORACLE").unwrap()).unwrap(),
    )
    .unwrap();
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for (path, go) in &oracle {
        let text = std::fs::read(root.join(path))
            .ok()
            .filter(|b| b.len() <= 1 << 20)
            .and_then(|b| String::from_utf8(b).ok());
        let manifest = path.ends_with(".yaml") || path.ends_with(".yml") || path.ends_with(".json");
        let yaml = path.ends_with(".yaml") || path.ends_with(".yml");
        let decoded = text.as_deref().is_some_and(|text| {
            if !manifest {
                return super::docker::parse(path, text).is_some();
            }
            !(path.ends_with(".json") && !text.trim_start().starts_with('{')
                || path.split('/').any(|p| p == "templates") && text.contains("{{"))
                && parse(text, &mut 250_000, &mut 8192).is_some()
        });
        if decoded {
            *counts.entry("rust-decoded").or_default() += 1;
            continue;
        }
        let (inert, ansible, reviewed) = match &text {
            None => (false, yaml, false),
            Some(text) if !manifest => (super::docker::rejected(path, text), false, false),
            Some(text) => {
                let (inert, ansible) = classify(path, text);
                (inert, ansible, reviewed(path, text))
            }
        };
        let go_reviewed = go["reviewed"].as_u64().unwrap() > 0;
        let mut kinds = vec![];
        if go["decoded"] == true {
            kinds.push("go-decoded");
        }
        match (inert, go["inert"] == true) {
            (true, false) => kinds.push("UNSAFE-inert"),
            (false, true) => kinds.push("missed-inert"),
            (true, true) => kinds.push("inert"),
            _ => {}
        }
        match (ansible, go["ansible"] == true) {
            (false, true) => kinds.push("UNSAFE-ansible"),
            (true, false) => kinds.push("extra-ansible"),
            (true, true) => kinds.push("ansible"),
            _ => {}
        }
        match (reviewed, go_reviewed) {
            (true, false) => kinds.push("UNSAFE-reviewed"),
            (false, true) => kinds.push("missed-reviewed"),
            _ => {}
        }
        for kind in &kinds {
            *counts.entry(kind).or_default() += 1;
        }
        if kinds.iter().any(|k| k.starts_with("UNSAFE"))
            || std::env::var_os("SHOW_ALL").is_some()
                && kinds.iter().any(|k| {
                    k.starts_with("missed") || k.starts_with("extra") || *k == "go-decoded"
                })
        {
            println!("{kinds:?} {path}");
        }
    }
    println!("{counts:?}");
    assert!(!counts.keys().any(|k| k.starts_with("UNSAFE")));
}

#[test]
fn declined_files_are_classified_conservatively() {
    let yaml = |text: &str| classify("a.yaml", text);
    let json = |text: &str| classify("a.json", text).0;
    // Inert: Trivy's detectors need keys these files don't hold, even in comments or plain scalars.
    assert_eq!(
        yaml("on: push\njobs:\n  a:\n    run: echo a \\\n      b\n"),
        (true, false)
    );
    assert_eq!(
        yaml("# Resources: apiVersion kind metadata\nkey: v\n"),
        (true, false)
    );
    assert_eq!(
        yaml("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"),
        (true, false)
    );
    assert_eq!(yaml("- name: install\n  apt: {name: git}\n"), (true, false));
    assert_eq!(
        yaml(
            "on: push\njobs:\n  a:\n    run: |\n      apiVersion: v1\n      kind: X\n      metadata: {}\n"
        ),
        (true, false)
    );
    assert_eq!(
        yaml("a: 1\n--- # c\napiVersion: v1\nkind: X\nmetadata: {}\n"),
        (true, false)
    );
    assert_eq!(yaml("{{ template \"x\" }}\nhosts: [\n"), (true, false));
    // Go decodes no part of a template with an unquoted action, except for CloudFormation.
    let action = "apiVersion: v1\nkind: X\nmetadata: {{ .a }}\n";
    assert_eq!(yaml(action), (true, false));
    assert_eq!(yaml(&format!("{action}---\n{action}")), (true, false));
    assert_eq!(yaml(&format!("{action}---\n# end\n")), (true, false));
    assert_eq!(yaml(&format!("{action}Resources: {{}}\n")), (false, false));
    assert_eq!(
        yaml(&format!("{{{{- if .b }}}}\n{action}Resources: {{}}\n")),
        (true, false)
    );
    assert_eq!(
        yaml(&format!(
            "{action}---\napiVersion: v1\nkind: X\nmetadata: '{{{{ .a }}}}'\n"
        )),
        (false, false)
    );
    for text in [
        "\u{85}apiVersion: v1\nkind: X\nmetadata: {}\n",
        "a: 1\u{2028}Resources: {}\n",
    ] {
        assert_eq!(yaml(text), (false, false), "{text}");
    }
    for text in [
        "...\napiVersion: v1\nkind: X\n",
        "--- |\napiVersion: v1\nkind: X\n",
        ">-\napiVersion: v1\nkind: X\n",
        "apiVersion: v1\nkind: X\u{85}a: 1\n",
        "# a\n\u{feff}# b\napiVersion: v1\nkind: X\n",
    ] {
        assert!(!reviewed("a.yaml", text), "{text}");
    }
    // ERB doesn't parse, and `%` can't spell a key outside a tag.
    assert_eq!(
        yaml("a: <%= x ? %Q(\"#{y}\") : nil %>\n<% if z %>\n"),
        (true, false)
    );
    assert_eq!(
        yaml("a: <%= x %>\n  b: [\napiVersion kind metadata\n"),
        (false, false)
    );
    assert_eq!(
        yaml("# Keep it private!\na: <% x %>\n  b: [\n"),
        (true, false)
    );
    // Local tags, escapes that spell no letter and `!` elsewhere can't either.
    for text in [
        "quality: !ruby/range 80..99\n",
        "file: !ENV 'a-${B}'\nbody: !binary |-\n  YQ==\n",
        "a: <%= !ENV['B'].match?(/\\A\\d/) %>\n  b: [\n",
        "a: \"\\n\\t\\\"\"\n  b: [\n",
    ] {
        assert_eq!(yaml(text), (true, false), "{text}");
    }
    for text in [
        "\"\\u0061piVersion\": [\n",
        "\"api\\\n  Version\": [\n",
        "? !<tag:yaml.org,2002:binary> YQ==\n: [\n",
        "? !!%62inary YQ==\n: [\n",
        "%TAG !e! tag:yaml.org,2002:\n---\n? !e!binary YQ==\n: [\n",
    ] {
        assert_eq!(yaml(text), (false, false), "{text}");
    }
    for text in [
        r#"{"models": [1,]}"#,
        r#"{"title": "resources of apiVersion", "a": "the $schema"}"#,
        r#"{"title": "a \u2014 \u00e9 \u000a"}"#,
        r#"{"kind": "X", "metadata": {}, "format_version": 1, "schema": "\\d"}"#,
    ] {
        assert!(!json_keys(text), "{text}");
    }
    for text in [
        r#"{"apiVersion": 1}"#,
        r#"{"re\u017fources": 1}"#,
        "{\"RE\u{17f}OURCES\": 1}",
        r#"{"$SCHEMA": 1}"#,
        r#"{"terraform_version": 1}"#,
        r#"{"\u0061": 1}"#,
        r#"{"\u0024SCHEMA": 1}"#,
        "{apiVersion: v1, kind: Pod}",
        r#"{"\u212Aind": 1}"#,
    ] {
        assert!(json_keys(text), "{text}");
    }
    let tagged = "? !!binary YXBpVmVyc2lvbg==\n: v1\n? !!binary a2luZA==\n: X\n? !!binary bWV0YWRhdGE=\n: {}\n  b: [\n";
    assert_eq!(yaml(tagged), (false, false));
    assert_eq!(yaml(&format!("# c\u{2028}{tagged}")), (false, false));
    // Kubernetes, CloudFormation, escaped and tagged keys, and possible playbooks are not.
    assert_eq!(
        yaml("apiVersion: v1\nkind: X\nmetadata: {}\n"),
        (false, false)
    );
    assert_eq!(yaml("Resources: {}\n"), (false, false));
    assert_eq!(
        yaml("a: |\n  x\n---\napiVersion: v1\nkind: X\nmetadata: {}\n"),
        (false, false)
    );
    assert_eq!(
        yaml("x: &k {apiVersion: v1, kind: X, metadata: {}}\n<<: *k\n"),
        (false, false)
    );
    assert_eq!(
        yaml("--- \nb: 1\napiVersion: v1\nkind: X\nmetadata: {}\n"),
        (false, false)
    );
    assert_eq!(
        yaml("\"\\x61piVersion\": v1\nkind: X\nmetadata: {}\n"),
        (false, false)
    );
    assert_eq!(yaml("? !!binary UmVzb3VyY2Vz\n: {}\n"), (false, false));
    assert_eq!(yaml("- hosts: all\n"), (true, true));
    assert_eq!(yaml("- &a {x: 1}\n- *a\n"), (true, true));
    assert_eq!(yaml("- {<<: {x: 1}}\n"), (true, true));
    assert!(json("{\"compilerOptions\": {}}"));
    assert!(json("// comment\n{\"compilerOptions\": {},}"));
    assert!(json("[1, 2]"));
    assert!(json(
        r#"{"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#", "parameters": {"a": {"value": 1}}}"#
    ));
    assert!(json(r#"{"Resources": {"A": ["Fn::ForEach"]}}"#));
    assert!(!json(
        r#"{"$schema": "https://schema.management.azure.com/schemas/x#", "resources": [{}]}"#
    ));
    assert!(!json(
        r#"{"\u0061piVersion": "v1", "kind": "X", "metadata": {}}"#
    ));
    assert!(!json(r#"{"reſources": {"A": {}}}"#));
    assert!(!json(
        r#"{"terraform_version": "1", "format_version": "1"}"#
    ));
    assert!(json("// comment\n{\"$schema\": \"./a.json\"}"));
    assert!(json(
        "\u{feff}{\"$schema\": \"https://json.schemastore.org/a.json\"}"
    ));
    assert!(!json(
        "// comment\n{\"$schema\": \"https://schema.management.azure.com/schemas/x#\"}"
    ));
    assert!(!json("// comment\n{\"$sch\\u0065ma\": 1}"));
    assert_eq!(yaml("a: !<org.demo.Listener> {}\n"), (true, false));
    assert_eq!(
        yaml("? !<tag:yaml.org,2002:binary> UmVzb3VyY2Vz\n: {}\n"),
        (false, false)
    );
    for (text, keys) in [
        ("{\"a\": 1}".to_owned(), false),
        (format!("{{\"a\": \"{}\"}}", "x".repeat(3 << 20)), false),
        (
            format!("[{}\"Resources\"]", " ".repeat((1 << 20) - 5)),
            true,
        ),
        (format!("apiVersion{}kind", " ".repeat(2 << 20)), true),
    ] {
        assert_eq!(large_json_keys(text.as_bytes()).unwrap(), keys);
    }
    assert!(!classify("a.tf.json", "{}").0);
    // The review skips files without both markers and reads others; pod kinds can produce issues.
    assert!(reviewed("a.yaml", "kind: X\n"));
    assert!(reviewed(
        "a.yaml",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
    ));
    assert!(!reviewed(
        "a.yaml",
        "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\n"
    ));
    assert!(!reviewed("a.yaml", "apiVersion: v1\nkind: X\na: 1\na: 2\n"));
    assert!(!reviewed("a.yaml", "apiVersion: v1\nkind: X\n<<: 1\n"));
    assert!(reviewed(
        "a.yml",
        "on: push\njobs: {a: {run: echo apiVersion kind}}\nn: 1.20\nm: 3\n"
    ));
    assert!(!reviewed("a.yaml", "apiVersion: v1\nkind: X\nport: 0x1F\n"));
    assert!(!reviewed("a.yaml", "apiVersion: v1\nkind: X\nn: .inf\n"));
    assert!(!reviewed(
        "a.yaml",
        "apiVersion: v1\nkind: X\nn: 12345678901234567890\n"
    ));
    assert!(!reviewed(
        "a.yaml",
        "apiVersion: v1\nkind: X\nt: 2018-07-18T04:40:44Z\n"
    ));
    assert!(!reviewed(
        "a.yaml",
        "apiVersion: v1\nkind: X\ntrue: 1\nTrue: 2\n"
    ));
    assert!(!reviewed(
        "a.yaml",
        "apiVersion: v1\nkind: X\n---\napiVersion: batch/v1\nkind: Job\n"
    ));
}
