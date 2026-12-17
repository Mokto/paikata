use serde_json::{Map, Value};

#[derive(Debug, Default, PartialEq)]
pub(super) struct Lock {
    pub pypi: Vec<(String, String)>,
    pub hex: Vec<(String, String)>,
    pub conda: Vec<(String, String)>,
    pub complete: bool,
}

/// Block YAML as lockfile generators write it: mappings, sequences and one-line scalars.
/// Anchors, aliases, tags, block scalars, multi-line values and flow collections with content
/// spanning lines are refused rather than guessed.
pub(crate) fn yaml(src: &str) -> Option<Value> {
    let mut lines = Vec::new();
    for (n, raw) in src.lines().enumerate() {
        let body = raw.trim_start_matches(' ');
        if body.starts_with('\t') || (n == 0 && body.starts_with('\u{feff}')) {
            return None;
        }
        if body.is_empty() || body.starts_with('#') || (lines.is_empty() && body == "---") {
            continue;
        }
        lines.push((raw.len() - body.len(), body.trim_end()));
    }
    let mut i = 0;
    let value = match lines.first() {
        Some(&(indent, _)) => node(&mut lines, &mut i, indent, 0)?,
        None => Value::Null,
    };
    (i == lines.len()).then_some(value)
}

fn node(lines: &mut [(usize, &str)], i: &mut usize, indent: usize, depth: usize) -> Option<Value> {
    if depth > 64 {
        return None;
    }
    let (_, body) = lines[*i];
    if body == "-" || body.starts_with("- ") {
        let mut items = Vec::new();
        while let Some(&(at, body)) = lines.get(*i) {
            if at != indent || !(body == "-" || body.starts_with("- ")) {
                break;
            }
            let rest = body[1..].trim_start_matches(' ');
            if rest.is_empty() {
                *i += 1;
                items.push(child(lines, i, indent, false, depth)?);
            } else {
                lines[*i] = (indent + body.len() - rest.len(), rest);
                items.push(node(lines, i, lines[*i].0, depth + 1)?);
            }
        }
        return Some(Value::Array(items));
    }
    if key(body).is_none() {
        let value = scalar(body)?;
        *i += 1;
        return Some(value);
    }
    let mut map = Map::new();
    while let Some(&(at, body)) = lines.get(*i) {
        if at != indent || body.starts_with("- ") || body == "-" {
            break;
        }
        let (name, rest) = key(body)?;
        *i += 1;
        let value = if rest.is_empty() {
            child(lines, i, indent, true, depth)?
        } else {
            scalar(rest)?
        };
        if map.insert(name, value).is_some() {
            return None;
        }
    }
    Some(Value::Object(map))
}

fn child(
    lines: &mut [(usize, &str)],
    i: &mut usize,
    indent: usize,
    key: bool,
    depth: usize,
) -> Option<Value> {
    match lines.get(*i) {
        Some(&(at, body))
            if at > indent || (key && at == indent && (body == "-" || body.starts_with("- "))) =>
        {
            node(lines, i, at, depth + 1)
        }
        _ => Some(Value::Null),
    }
}

fn key(body: &str) -> Option<(String, &str)> {
    let (name, rest) = if body.starts_with(['"', '\'']) {
        let (name, len) = quoted(body)?;
        (name, body[len..].strip_prefix(':')?)
    } else {
        let end = body
            .find(": ")
            .or_else(|| body.ends_with(':').then(|| body.len() - 1))?;
        let name = &body[..end];
        if name.starts_with(['[', '{', '&', '*', '!', '?', '|', '>', '%', '@', '`'])
            || name.contains(" #")
        {
            return None;
        }
        (name.to_owned(), &body[end + 1..])
    };
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return None;
    }
    Some((name, rest.trim_start_matches(' ')))
}

fn scalar(text: &str) -> Option<Value> {
    if text.starts_with(['"', '\'']) {
        let (value, len) = quoted(text)?;
        let rest = text[len..].trim_start_matches(' ');
        return (rest.is_empty() || rest.starts_with('#')).then_some(Value::String(value));
    }
    let text = text.split_once(" #").map_or(text, |(t, _)| t).trim_end();
    if text.starts_with(['&', '*', '!', '|', '>', '%', '@', '`']) {
        return None;
    }
    if text.starts_with(['[', '{']) {
        // Flow collections are kept verbatim; the readers below never need their contents.
        let close = if text.starts_with('[') { ']' } else { '}' };
        return text
            .ends_with(close)
            .then(|| Value::String(text.to_owned()));
    }
    Some(match text {
        "" | "~" | "null" => Value::Null,
        _ => Value::String(text.to_owned()),
    })
}

fn quoted(text: &str) -> Option<(String, usize)> {
    let quote = text.chars().next()?;
    let mut out = String::new();
    let mut chars = text.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '\'' if quote == '\'' => {
                if text[at + 1..].starts_with('\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return Some((out, at + 1));
                }
            }
            '"' if quote == '"' => return Some((out, at + 1)),
            '\\' if quote == '"' => out.push(match chars.next()?.1 {
                c @ ('"' | '\\' | '/') => c,
                'n' => '\n',
                't' => '\t',
                _ => return None,
            }),
            c => out.push(c),
        }
    }
    None
}

fn text(item: &Value, key: &str) -> Option<String> {
    item.get(key)?.as_str().map(str::to_owned)
}

fn normalize(name: &str) -> String {
    name.to_ascii_lowercase().replace(['-', '.'], "_")
}

/// A registry file URL whose file name is a release of `name` at `version`.
fn release_url(url: &str, name: &str, version: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let file = rest.split(['#', '?']).next().unwrap_or_default();
    let file = file.rsplit('/').next().unwrap_or_default();
    let release = if let Some(wheel) = file.strip_suffix(".whl") {
        let mut parts = wheel.split('-');
        parts.next().zip(parts.next())
    } else {
        [".tar.gz", ".zip", ".tar.bz2"]
            .iter()
            .find_map(|suffix| file.strip_suffix(suffix))
            .and_then(|stem| stem.rsplit_once('-'))
    };
    release
        .is_some_and(|(n, v)| normalize(n) == normalize(name) && normalize(v) == normalize(version))
}

fn local(location: &str) -> bool {
    location.starts_with("./") || location.starts_with("../") || location == "."
}

/// conda-lock v1 `package` entries.
pub(super) fn conda_lock(data: &Value) -> Option<Lock> {
    if data.get("version")?.as_str()? != "1" {
        return None;
    }
    let mut lock = Lock {
        complete: true,
        ..Lock::default()
    };
    for item in data.get("package")?.as_array()? {
        let (Some(name), Some(version), Some(url)) =
            (text(item, "name"), text(item, "version"), text(item, "url"))
        else {
            lock.complete = false;
            continue;
        };
        match item.get("manager").and_then(Value::as_str) {
            Some("pip") if release_url(&url, &name, &version) => lock.pypi.push((name, version)),
            Some("conda") if name.starts_with("__") => {}
            Some("conda") if url.starts_with("https://") => lock.conda.push((name, version)),
            _ => lock.complete = false,
        }
    }
    Some(lock)
}

/// pixi.lock v4 to v7 `packages`. Local source packages are the project itself.
pub(super) fn pixi(data: &Value) -> Option<Lock> {
    if !matches!(data.get("version")?.as_str()?, "4" | "5" | "6" | "7") {
        return None;
    }
    let mut lock = Lock {
        complete: true,
        ..Lock::default()
    };
    for item in data.get("packages")?.as_array()? {
        let kind = text(item, "kind").or_else(|| {
            ["conda", "pypi", "conda_source"]
                .into_iter()
                .find(|k| item.get(k).is_some())
                .map(str::to_owned)
        });
        let location = ["conda", "pypi", "conda_source", "url", "path"]
            .into_iter()
            .find_map(|k| text(item, k))
            .unwrap_or_default();
        match kind.as_deref() {
            Some("pypi") => match (text(item, "name"), text(item, "version")) {
                _ if local(&location) || location.starts_with('/') => {}
                (Some(name), Some(version)) if release_url(&location, &name, &version) => {
                    lock.pypi.push((name, version))
                }
                _ => lock.complete = false,
            },
            Some("conda") => {
                let file = location.rsplit('/').next().unwrap_or_default();
                let derived = file
                    .strip_suffix(".conda")
                    .or_else(|| file.strip_suffix(".tar.bz2"))
                    .and_then(|stem| {
                        let mut parts = stem.rsplitn(3, '-');
                        let (_build, version, name) = (parts.next()?, parts.next()?, parts.next()?);
                        Some((name.to_owned(), version.to_owned()))
                    });
                let pair = match (text(item, "name"), text(item, "version")) {
                    (Some(name), Some(version)) => Some((name, version)),
                    _ => derived,
                };
                match pair {
                    Some(pair) if location.starts_with("https://") => lock.conda.push(pair),
                    _ => lock.complete = false,
                }
            }
            Some("conda_source")
                if location
                    .split_once(" @ ")
                    .is_some_and(|(_, at)| local(at) || at.starts_with('/')) => {}
            _ => lock.complete = false,
        }
    }
    Some(lock)
}

/// Gleam `manifest.toml`: Hex releases; local paths are project code.
pub(super) fn gleam(data: &Value) -> Option<Lock> {
    let mut lock = Lock {
        complete: true,
        ..Lock::default()
    };
    for item in data.get("packages")?.as_array()? {
        match (
            text(item, "source").as_deref(),
            text(item, "name"),
            text(item, "version"),
        ) {
            (Some("hex"), Some(name), Some(version)) => lock.hex.push((name, version)),
            (Some("local"), ..) => {}
            _ => lock.complete = false,
        }
    }
    Some(lock)
}

#[test]
fn generated_yaml_subset_and_lock_readers() {
    let pin = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    let doc = "# header\nversion: 1\nmetadata:\n  platforms:\n  - linux-64\n  hash: {}\npackage:\n- name: _libgcc_mutex\n  version: '0.1'\n  manager: conda\n  url: https://conda.anaconda.org/conda-forge/linux-64/_libgcc_mutex-0.1-main.tar.bz2\n  dependencies:\n    python: '>=3.7'\n- name: requests\n  version: 2.21.0  # pinned\n  manager: pip\n  url: https://files.pythonhosted.org/packages/aa/requests-2.21.0-py2.py3-none-any.whl\n- name: Flash-Attn\n  version: 2.3.6\n  manager: pip\n  url: https://files.pythonhosted.org/packages/3c/flash_attn-2.3.6.tar.gz\n";
    let data = yaml(doc).unwrap();
    assert_eq!(data["metadata"]["platforms"][0], "linux-64");
    assert_eq!(data["package"][0]["dependencies"]["python"], ">=3.7");
    assert_eq!(
        conda_lock(&data),
        Some(Lock {
            pypi: vec![pin("requests", "2.21.0"), pin("Flash-Attn", "2.3.6")],
            conda: vec![pin("_libgcc_mutex", "0.1")],
            complete: true,
            ..Lock::default()
        })
    );
    let vcs = "version: 1\npackage:\n- name: x\n  version: 1.0\n  manager: pip\n  url: git+https://example.invalid/x\n";
    assert!(!conda_lock(&yaml(vcs).unwrap()).unwrap().complete);
    let virtual_package = "version: 1\npackage:\n- name: __osx\n  version: '11.0'\n  manager: conda\n  url: file:///tmp/x/__osx-11.0-0.tar.bz2\n";
    assert!(
        conda_lock(&yaml(virtual_package).unwrap())
            .unwrap()
            .complete
    );
    let archive = "version: 1\npackage:\n- name: x\n  version: 1.0\n  manager: pip\n  url: https://github.com/a/x/archive/main.zip\n";
    assert!(!conda_lock(&yaml(archive).unwrap()).unwrap().complete);
    for bad in [
        "a: &x 1\nb: *x\n",
        "a: |\n  text\n",
        "a: 1\n  b: 2\n",
        "a: 1\na: 2\n",
        "a:\n\t- 1\n",
        "a: \"\\x41\"\n",
        "a: 'open\n",
        "- a\nb: 1\n",
        "a: [1,\n  2]\n",
    ] {
        assert_eq!(yaml(bad), None, "{bad:?}");
    }
    let v6 = "version: 6\nenvironments:\n  default:\n    packages:\n      linux-64:\n      - conda: https://x/linux-64/python-3.12.7-hc5c86c4_0_cpython.conda\npackages:\n- conda: https://conda.anaconda.org/conda-forge/noarch/requests-2.32.3-pyhd8ed1ab_0.conda\n  sha256: aa\n  depends:\n  - python >=3.8\n  purls:\n  - pkg:pypi/requests\n- pypi: https://files.pythonhosted.org/packages/f9/requests-2.21.0-py3-none-any.whl\n  name: requests\n  version: 2.21.0\n  requires_dist:\n  - socks ; extra == 'socks'\n- pypi: ./local/app\n  name: app\n  version: 0.1.0\n- conda_source: app[00549e8f] @ ./app\n  depends: []\n";
    assert_eq!(
        pixi(&yaml(v6).unwrap()),
        Some(Lock {
            pypi: vec![pin("requests", "2.21.0")],
            conda: vec![pin("requests", "2.32.3")],
            complete: true,
            ..Lock::default()
        })
    );
    let v5 = "version: 5\npackages:\n- kind: conda\n  name: openssl\n  version: 3.0.0\n  url: https://conda.anaconda.org/conda-forge/linux-64/openssl-3.0.0-h1.conda\n- kind: pypi\n  name: mike\n  version: 2.2.0\n  url: git+https://github.com/x/mike#abc\n";
    let v5 = pixi(&yaml(v5).unwrap()).unwrap();
    assert_eq!(
        (v5.conda, v5.complete),
        (vec![pin("openssl", "3.0.0")], false)
    );
    assert_eq!(pixi(&yaml("version: 3\npackages: []\n").unwrap()), None);
    let manifest: Value = toml::from_str(
        r#"packages = [
  { name = "cowboy", version = "2.8.0", build_tools = ["rebar3"], requirements = [], source = "hex", outer_checksum = "AA" },
  { name = "vendored", version = "1.0.0", build_tools = ["gleam"], requirements = [], source = "local", path = "vendor/x" },
]
[requirements]
cowboy = { version = ">= 2.0.0 and < 3.0.0" }
"#,
    )
    .unwrap();
    assert_eq!(
        gleam(&manifest),
        Some(Lock {
            hex: vec![pin("cowboy", "2.8.0")],
            complete: true,
            ..Lock::default()
        })
    );
    let git: Value =
        toml::from_str(r#"packages = [{ name = "x", version = "1.0.0", source = "git", repo = "https://x", commit = "abc" }]"#)
            .unwrap();
    assert!(!gleam(&git).unwrap().complete);
}
