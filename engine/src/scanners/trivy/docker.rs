use super::{Hit, Value, list, required};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn requires_trivy(root: &std::path::Path, path: &str) -> Result<bool> {
    let root = root.canonicalize()?;
    let file = root.join(path);
    ensure!(file.canonicalize()? == file);
    let data = crate::evidence(&file, 1 << 20)?;
    let source = std::str::from_utf8(&data)?;
    Ok(source.contains("<<")
        || source.lines().any(|line| {
            let mut words = line.split_ascii_whitespace();
            words.next().is_some_and(|s| s.eq_ignore_ascii_case("from"))
                && words.next().is_some_and(|base| base.contains('$'))
        }))
}

pub(super) fn checks(commands: &[Value]) -> Result<Vec<Hit>> {
    let mut hits = Vec::new();
    let mut aliases = BTreeMap::new();
    let mut bases = Vec::new();
    let mut stage = "";
    let mut counts = BTreeMap::new();
    let mut wget = BTreeSet::new();
    let mut curl = false;
    let mut last_user = None;
    let mut health = false;
    ensure!(commands[0]["cmd"] == "from");
    let last_stage = commands.iter().rposition(|c| c["cmd"] == "from").unwrap();
    for (index, cmd) in commands.iter().enumerate() {
        let line = cmd["line"].as_u64();
        ensure!(line.is_some());
        let mut flag = |id| hits.push(("DS", id, line));
        let args = list(cmd, "args")?
            .iter()
            .map(|a| a.as_str().ok_or_else(|| anyhow::anyhow!("argument")))
            .collect::<Result<Vec<_>>>()?;
        let flags = list(cmd, "flags")?;
        let op = required(cmd, "cmd")?;
        ensure!(flags.is_empty() || (op == "copy" && flags.len() == 1));
        match (op, args.as_slice()) {
            ("from", [base, rest @ ..]) => {
                ensure!(!base.contains('$'));
                if curl {
                    hits.extend(wget.iter().map(|&line| ("DS", 14, line)));
                }
                wget.clear();
                curl = false;
                counts.clear();
                bases.push((*base, line));
                stage = match rest {
                    [] => "",
                    [keyword, alias]
                        if keyword.eq_ignore_ascii_case("as")
                            && alias.to_ascii_lowercase() == *alias =>
                    {
                        if let Some((previous, start)) = aliases.insert(*alias, (*base, line)) {
                            ensure!(!previous.eq_ignore_ascii_case(base));
                            hits.push(("DS", 12, start));
                        }
                        alias
                    }
                    _ => bail!("stage"),
                };
            }
            ("user", [name]) => {
                let (uid, group) = name.split_once(':').unwrap_or((name, "-"));
                last_user = Some((matches!(uid, "root" | "0") && !group.is_empty(), line));
            }
            ("cmd" | "entrypoint" | "healthcheck", _) => {
                health |= op == "healthcheck";
                let n = counts.entry(op).or_insert(0);
                *n += 1;
                if *n == 2 {
                    flag(match op {
                        "cmd" => 16,
                        "entrypoint" => 7,
                        _ => 23,
                    });
                }
            }
            ("maintainer", _) => flag(22),
            ("expose", ports) => {
                let mut high = 0;
                for port in ports {
                    let number = port.split('/').next().unwrap();
                    ensure!(number.bytes().all(|c| c.is_ascii_digit()));
                    if number.parse::<u32>()? > 65535 {
                        high += 1;
                    }
                }
                ensure!(high <= 1);
                if high == 1 {
                    flag(8);
                }
                if ports
                    .iter()
                    .any(|p| matches!(*p, "22" | "22/tcp" | "22/udp"))
                {
                    flag(4);
                }
            }
            ("workdir", [dir]) => {
                ensure!(
                    dir.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"/._-+".contains(&c))
                );
                if !dir.starts_with('/') {
                    flag(9);
                }
                if ["/proc/", "/dev/", "/boot/", "/initrd/", "/lost+found/"]
                    .iter()
                    .any(|d| dir.starts_with(d))
                {
                    flag(30);
                }
            }
            ("copy" | "add", [first, .., dest]) => {
                ensure!(
                    !["file:", "multi:", "dir:"]
                        .iter()
                        .any(|p| first.starts_with(p))
                );
                ensure!(!args.iter().any(|a| a.starts_with("--")));
                if op == "add" {
                    if !args.iter().any(|s| {
                        [".tar", "http://", "https://", "git@"]
                            .iter()
                            .any(|p| s.contains(p))
                    }) {
                        flag(5);
                    }
                } else {
                    ensure!(!dest.contains('$') && (!dest.contains('_') || dest.contains('/')));
                    for f in flags {
                        let from = f
                            .as_str()
                            .and_then(|s| s.strip_prefix("--from="))
                            .ok_or_else(|| anyhow::anyhow!("copy flag"))?;
                        if from.eq_ignore_ascii_case(stage) {
                            flag(6);
                        }
                    }
                    if args.len() > 2 && !dest.ends_with('/') {
                        flag(11);
                    }
                }
            }
            ("arg" | "env", [key]) => {
                ensure!(index >= last_stage);
                ensure!(!key.ends_with("_PATH"));
                let key = key.to_ascii_lowercase();
                if !key.split('_').any(|s| s == "public")
                    && key
                        .split('_')
                        .any(|s| matches!(s, "secret" | "password" | "token"))
                {
                    flag(31);
                } else {
                    ensure!(matches!(
                        key.as_str(),
                        "path" | "port" | "version" | "node_env" | "app_version"
                    ));
                }
            }
            ("run", [shell]) => {
                run(shell, &mut flag)?;
                for part in shell.split(" && ") {
                    if part.starts_with("wget") {
                        wget.insert(line);
                    }
                    curl |= part.starts_with("curl");
                }
            }
            ("label" | "volume" | "stopsignal" | "shell", _) => (),
            _ => bail!("unsupported instruction"),
        }
    }
    for (base, line) in bases {
        let (image, tag) = base
            .rsplit_once(':')
            .filter(|(_, tag)| !tag.contains('/'))
            .unwrap_or((base, "latest"));
        if tag == "latest" && !matches!(image, "" | "scratch") && !aliases.contains_key(image) {
            hits.push(("DS", 1, line));
        }
    }
    if curl {
        hits.extend(wget.into_iter().map(|line| ("DS", 14, line)));
    }
    if let (true, line) = last_user.unwrap_or((true, None)) {
        hits.push(("DS", 2, line));
    }
    if !health {
        hits.push(("DS", 26, None));
    }
    Ok(hits)
}

fn run(shell: &str, mut flag: impl FnMut(u16)) -> Result<()> {
    let parts: Vec<_> = shell.split(" && ").collect();
    ensure!(
        !shell.contains("  ")
            && parts.iter().all(|s| !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" /._-:".contains(&c)))
    );
    let mut ids = BTreeSet::new();
    for (index, part) in parts.iter().enumerate() {
        let words: Vec<_> = part.split(' ').collect();
        let next = parts.get(index + 1).copied().unwrap_or_default();
        let mut check = |id, fail| {
            if fail {
                ids.insert(id);
            }
        };
        let (tool, args) = words.split_first().unwrap();
        let package_tool = |s: &str| {
            ["apt", "apt-get", "apk", "yum", "dnf", "zypper"]
                .iter()
                .any(|p| s.ends_with(p))
        };
        ensure!(!args.iter().any(|a| package_tool(a)));
        ensure!(
            !["aws ", "gcloud ", "az ", "doctl "]
                .iter()
                .any(|s| part.contains(s))
        );
        if *tool != "apt-get" || args != ["update"] {
            ensure!(!args.iter().any(|s| matches!(*s, "update" | "up")));
        }
        match *tool {
            "apt-get" if args == ["update"] => {
                ensure!(index == 0 && (parts.len() == 1 || next.starts_with("apt-get install ")));
                check(17, parts.len() == 1);
            }
            "apt-get" if args.first() == Some(&"install") => {
                ensure!(
                    index + 1 == parts.len()
                        && (index == 0 || parts[index - 1] == "apt-get update")
                );
                let (flags, names) =
                    args[1..].split_at(args[1..].iter().take_while(|s| s.starts_with('-')).count());
                ensure!(
                    !names.is_empty()
                        && names.iter().all(|s| !s.starts_with('-'))
                        && flags.iter().all(|s| matches!(
                            *s,
                            "-y" | "--yes" | "--assume-yes" | "--no-install-recommends"
                        ))
                );
                check(
                    21,
                    !flags
                        .iter()
                        .any(|s| matches!(*s, "-y" | "--yes" | "--assume-yes")),
                );
                check(29, !flags.contains(&"--no-install-recommends"));
            }
            "apk" => {
                ensure!(args.starts_with(&["add"]) || args.starts_with(&["--no-cache", "add"]));
                ensure!(
                    args.iter()
                        .all(|s| !s.starts_with('-') || *s == "--no-cache")
                );
                check(25, !args.contains(&"--no-cache"));
            }
            "yum" | "dnf" | "microdnf" | "zypper" => {
                ensure!(index == 0 && args.first() == Some(&"install"));
                let (id, clean) = match *tool {
                    "yum" => (15, "yum clean all"),
                    "dnf" => (19, "dnf clean all"),
                    "microdnf" => (27, "microdnf clean all"),
                    _ => (20, "zypper clean"),
                };
                ensure!(parts.len() == 1 || (parts.len() == 2 && next == clean));
                check(id, next != clean);
                // Trivy 0.77 also matches the dnf suffix in microdnf.
                check(19, id == 27 && next != clean);
                break;
            }
            _ => {
                ensure!(!package_tool(tool));
                ensure!(
                    !part.contains("install ")
                        || !(tool.starts_with("wget") || tool.starts_with("curl"))
                );
                check(10, tool.starts_with("sudo"));
                check(13, *tool == "cd" && !args.is_empty());
            }
        }
    }
    for id in ids {
        flag(id);
    }
    Ok(())
}

// BuildKit's Dockerfile parser and strict instruction checks, as reduced by pods.go
// `dockerCommands`. None means the Go decoder and Trivy decide.
pub(super) fn parse(path: &str, text: &str) -> Option<Vec<Value>> {
    let base = path.rsplit('/').next()?;
    let ext = base.rfind('.').map_or("", |i| &base[i..]);
    let stem = &base[..base.len() - ext.len()];
    if !["Dockerfile", "Containerfile"]
        .iter()
        .any(|name| stem == *name || ext.get(1..).is_some_and(|e| e.eq_ignore_ascii_case(name)))
        || text.contains("<<")
        || text.to_ascii_lowercase().contains("ignore")
        || text.starts_with('\u{feff}')
        || text.chars().any(|c| c.is_whitespace() && !c.is_ascii())
    {
        return None;
    }
    let mut commands = Vec::new();
    let mut lines = text.split_inclusive('\n');
    let mut number = 0;
    let mut directives = true;
    let mut seen = BTreeSet::new();
    while let Some(raw) = lines.next() {
        number += 1;
        let token = raw.trim_end_matches(['\r', '\n']).trim_start();
        if directives {
            match directive(token) {
                // A custom escape changes continuation and quoting; BuildKit rejects repeats.
                Some("escape") => return None,
                Some(key) if !seen.insert(key) => return None,
                Some(_) => continue,
                None => directives = false,
            }
        }
        if token.starts_with('#') {
            continue;
        }
        let start = number;
        let (first, mut end) = continuation(token);
        if end && first.is_empty() {
            continue;
        }
        let mut line = first.to_owned();
        while !end {
            let Some(raw) = lines.next() else { break };
            number += 1;
            let next = raw.trim_end_matches(['\r', '\n']);
            if next.trim_start().starts_with('#') || next.trim_start().is_empty() {
                continue;
            }
            let (part, done) = continuation(next);
            line.push_str(part);
            end = done;
        }
        commands.push(instruction(&line, start)?);
    }
    (!commands.is_empty()).then_some(commands)
}

fn directive(token: &str) -> Option<&'static str> {
    let rest = token.strip_prefix('#')?.trim_start();
    let (key, value) = rest.split_once('=')?;
    let key = key.trim_end();
    if !key.starts_with(|c: char| c.is_ascii_alphabetic())
        || !key.chars().all(|c| c.is_ascii_alphanumeric())
        || value.trim().is_empty()
    {
        return None;
    }
    ["syntax", "check", "escape"]
        .into_iter()
        .find(|k| key.eq_ignore_ascii_case(k))
}

fn continuation(line: &str) -> (&str, bool) {
    let trimmed = line.trim_end_matches([' ', '\t']);
    match trimmed.strip_suffix('\\') {
        Some("") => ("", false),
        Some(body) if !body.ends_with('\\') => (body, false),
        _ => (line, true),
    }
}

fn whitespace(c: char) -> bool {
    matches!(c, '\t' | '\x0b' | '\x0c' | '\r' | ' ')
}

fn instruction(line: &str, start: usize) -> Option<Value> {
    let line = line.trim();
    let (name, rest) = match line.find(whitespace) {
        Some(i) => (&line[..i], line[i..].trim_start_matches(whitespace)),
        None => (line, ""),
    };
    let mut flags = Vec::new();
    let mut args = rest;
    loop {
        let word_end = args.find(char::is_whitespace).unwrap_or(args.len());
        let word = &args[..word_end];
        if !word.starts_with("--") {
            break;
        }
        args = args[word_end..].trim_start();
        if word == "--" {
            break;
        }
        if word.contains(['\'', '"', '\\']) {
            return None;
        }
        flags.push(word);
    }
    let args = args.trim();
    let cmd = name.to_ascii_lowercase();
    let mut json = false;
    let mut values: Vec<String> = match cmd.as_str() {
        "from" | "expose" => fields(args),
        "user" | "workdir" | "maintainer" | "stopsignal" => (!args.is_empty())
            .then(|| args.to_owned())
            .into_iter()
            .collect(),
        "run" | "cmd" | "entrypoint" | "shell" => match array(args)? {
            Some(list) => {
                json = true;
                list
            }
            None => (!args.is_empty())
                .then(|| args.to_owned())
                .into_iter()
                .collect(),
        },
        "copy" | "add" | "volume" => match array(args)? {
            Some(list) => list,
            None => fields(args),
        },
        "arg" => words(args),
        "env" | "label" => pairs(args)?,
        "healthcheck" => {
            let typ = args.split(char::is_whitespace).next().unwrap_or_default();
            if typ.is_empty() {
                Vec::new()
            } else {
                let rest = args[typ.len()..].trim_start();
                let mut values = vec![typ.to_owned()];
                match array(rest)? {
                    Some(list) => {
                        json = true;
                        values.extend(list);
                    }
                    None if !rest.is_empty() => values.push(rest.to_owned()),
                    None => {}
                }
                values
            }
        }
        _ => return None,
    };
    // instructions.ParseInstruction; the evaluator accepts only `COPY --from`.
    let valid = match (cmd.as_str(), flags.as_slice()) {
        (_, []) => true,
        ("copy", [flag]) => flag.starts_with("--from="),
        _ => false,
    } && match cmd.as_str() {
        "from" => match values.as_slice() {
            [_] => true,
            [_, keyword, name] => {
                let name = name.to_ascii_lowercase();
                keyword.eq_ignore_ascii_case("as")
                    && name.starts_with(|c: char| c.is_ascii_lowercase())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
            }
            _ => false,
        },
        "user" | "workdir" | "maintainer" | "stopsignal" => values.len() == 1,
        "copy" | "add" => values.len() >= 2,
        "expose" => !values.is_empty(),
        "volume" => !values.is_empty() && values.iter().all(|v| !v.trim().is_empty()),
        "env" | "label" => !values.is_empty() && values.chunks(3).all(|kv| !kv[0].is_empty()),
        "arg" => !values.is_empty() && values.iter().all(|v| !v.starts_with('=')),
        "shell" => json && !values.is_empty(),
        "healthcheck" => match values.first().map(|t| t.to_ascii_uppercase()).as_deref() {
            Some("NONE") => values.len() == 1,
            Some("CMD") => !json || values.len() > 1,
            _ => false,
        },
        _ => true,
    };
    if !valid {
        return None;
    }
    match cmd.as_str() {
        "arg" => {
            for value in &mut values {
                if value.matches('=').count() > 1 {
                    return None;
                }
                value.truncate(value.find('=').unwrap_or(value.len()));
            }
        }
        "env" if values.len() != 3 => return None,
        "env" => values.truncate(1),
        "from" | "user" | "workdir" | "expose" | "copy" | "add" | "run" => {}
        _ => values.clear(),
    }
    Some(serde_json::json!({"cmd": cmd, "args": values, "flags": flags, "line": start}))
}

fn fields(args: &str) -> Vec<String> {
    args.split(whitespace)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

// Some(None): not a JSON array, so BuildKit keeps the text. None: an array of non-strings.
fn array(args: &str) -> Option<Option<Vec<String>>> {
    let args = args.trim_start();
    if !args.starts_with('[') {
        return Some(None);
    }
    let Ok(list) = serde_json::from_str::<Vec<Value>>(args) else {
        return Some(None);
    };
    list.into_iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .map(Some)
}

// BuildKit parseWords: quotes and escapes stay in the word.
fn words(rest: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut blank = false;
    let mut quote = None;
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            None if c.is_whitespace() => {
                if blank || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                blank = false;
                continue;
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                    blank = true;
                }
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        word.push(c);
                        word.push(next);
                    }
                    continue;
                }
                word.push(c);
            }
            Some(q) => {
                if c == q {
                    quote = None;
                }
                if c == '\\' && q != '\'' {
                    match chars.next() {
                        Some(next) => {
                            word.push(c);
                            word.push(next);
                        }
                        None => quote = None,
                    }
                    continue;
                }
                word.push(c);
            }
        }
    }
    if blank || !word.is_empty() {
        words.push(word);
    }
    words
}

// BuildKit parseNameVal: `KEY name value` or `KEY a=b c=d`, as key, value, separator triples.
fn pairs(rest: &str) -> Option<Vec<String>> {
    let list = words(rest);
    let Some(first) = list.first() else {
        return Some(Vec::new());
    };
    if !first.contains('=') {
        let i = rest.find(whitespace)?;
        let value = rest[i..].trim_start_matches(whitespace);
        return Some(vec![rest[..i].to_owned(), value.to_owned(), String::new()]);
    }
    let mut out = Vec::new();
    for word in list {
        let (key, value) = word.split_once('=')?;
        out.extend([key.to_owned(), value.to_owned(), "=".to_owned()]);
    }
    Some(out)
}

#[test]
#[ignore = "needs a corpus and Go decoder output in PAIKATA_DOCKERFILE_ORACLE"]
fn parser_matches_go_decoder() {
    let root = std::path::PathBuf::from(std::env::var("PAIKATA_DOCKERFILE_CORPUS").unwrap());
    let oracle: serde_json::Map<String, Value> = serde_json::from_slice(
        &std::fs::read(std::env::var("PAIKATA_DOCKERFILE_ORACLE").unwrap()).unwrap(),
    )
    .unwrap();
    let normalize = |v: &Value| {
        let mut v = v.clone();
        for c in v.as_array_mut().into_iter().flatten() {
            for key in ["args", "flags"] {
                if c[key].is_null() {
                    c[key] = serde_json::json!([]);
                }
            }
        }
        v
    };
    let mut counts = BTreeMap::<&str, usize>::new();
    for (path, go) in &oracle {
        let text = std::fs::read_to_string(root.join(path)).unwrap_or_default();
        let rust = parse(path, &text).map(Value::from);
        let kind = match (&rust, go.is_null()) {
            (None, true) => "both-none",
            (None, false) => "rust-none",
            (Some(_), true) => "go-none",
            (Some(r), false) if normalize(r) == normalize(go) => "same",
            _ => "differ",
        };
        *counts.entry(kind).or_default() += 1;
        if matches!(kind, "go-none" | "differ")
            || std::env::var_os("SHOW_ALL").is_some() && kind == "rust-none"
        {
            println!("{kind} {path}");
        }
    }
    println!("{counts:?}");
    assert!(!counts.contains_key("go-none") && !counts.contains_key("differ"));
}

#[test]
fn dockerfile_lines_flags_and_fallback() {
    let source = "# syntax=docker/dockerfile:1\n# check=skip=all\nARG BASE=debian:12 OTHER\nFROM ${BASE} AS build\nRUN apt-get update \\\n# inline comment\n\n    && apt-get install -y curl\nENV PATH /usr/local/bin:$PATH\nCOPY --from=build [\"/a\", \"/b\"]\nHEALTHCHECK CMD curl -f http://localhost/\nUSER app:app\n";
    let commands = parse("app/Dockerfile.dev", source).unwrap();
    let get = |i: usize, key: &str| commands[i][key].clone();
    assert_eq!(get(0, "args"), serde_json::json!(["BASE", "OTHER"]));
    assert_eq!(
        get(1, "args"),
        serde_json::json!(["${BASE}", "AS", "build"])
    );
    assert_eq!(
        get(2, "args"),
        serde_json::json!(["apt-get update     && apt-get install -y curl"])
    );
    assert_eq!((get(2, "line"), get(3, "line")), (5.into(), 9.into()));
    assert_eq!(get(3, "args"), serde_json::json!(["PATH"]));
    assert_eq!(get(4, "flags"), serde_json::json!(["--from=build"]));
    assert_eq!(get(4, "args"), serde_json::json!(["/a", "/b"]));
    assert_eq!(get(5, "args"), serde_json::json!([]));
    for (name, text) in [
        ("Dockerfile.prod.dev", source),
        ("dockerfile", source),
        ("Dockerfile", "# escape=`\nFROM scratch\n"),
        ("Dockerfile", "# syntax=a\n# syntax=b\nFROM scratch\n"),
        ("Dockerfile", "FROM scratch\nRUN <<EOF\nid\nEOF\n"),
        ("Dockerfile", "FROM scratch # trivy:ignore:DS002\n"),
        (
            "Dockerfile",
            "FROM scratch\nRUN --mount=type=cache,target=/x id\n",
        ),
        ("Dockerfile", "FROM scratch AS Build!\n"),
        ("Dockerfile", "FROM a b\n"),
        ("Dockerfile", "FROM scratch\nSHELL /bin/sh -c\n"),
        ("Dockerfile", "FROM scratch\nRUN [\"a\", 1]\n"),
        ("Dockerfile", "FROM scratch\nENV A=1 B=2\n"),
        ("Dockerfile", "FROM scratch\nARG A=b=c\n"),
        ("Dockerfile", "FROM scratch\nCOPY one\n"),
        ("Dockerfile", "FROM scratch\nONBUILD RUN id\n"),
        ("Dockerfile", "FROM scratch\nFOO bar\n"),
        ("Dockerfile", "# only a comment\n"),
    ] {
        assert!(parse(name, text).is_none(), "{name}: {text}");
    }
    let shell = parse(
        "Containerfile",
        "FROM scratch\nRUN [\"sh\", \"-c\", \"id\"]\nCMD id\nRUN not [json\n",
    )
    .unwrap();
    assert_eq!(shell[1]["args"], serde_json::json!(["sh", "-c", "id"]));
    assert_eq!(shell[2]["args"], serde_json::json!([]));
    assert_eq!(shell[3]["args"], serde_json::json!(["not [json"]));
}
