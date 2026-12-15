use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Pins = (Vec<(String, String)>, bool);

fn coordinate(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 256
        && part
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// Resolved artifacts from a rules_jvm_external lock: v1 `dependency_tree`, v2 `artifacts` map or v4 rows.
pub(super) fn maven_install(data: &Value) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    if let Some(rows) = data["artifacts"].as_array() {
        for row in rows {
            let parts: Vec<_> = row.get(0)?.as_str()?.split(':').collect();
            if !(3..=4).contains(&parts.len()) {
                return None;
            }
            let version = parts[2].split('@').next()?;
            out.push((format!("{}:{}", parts[0], parts[1]), version.to_owned()));
        }
    } else if let Some(artifacts) = data.get("artifacts") {
        for (key, artifact) in artifacts.as_object()? {
            let mut parts = key.split(':');
            let (group, name) = (parts.next()?, parts.next()?);
            out.push((
                format!("{group}:{name}"),
                artifact["version"].as_str()?.to_owned(),
            ));
        }
    } else {
        for dep in data["dependency_tree"]["dependencies"].as_array()? {
            let parts: Vec<_> = dep["coord"].as_str()?.split(':').collect();
            if !(3..=5).contains(&parts.len()) {
                return None;
            }
            out.push((
                format!("{}:{}", parts[0], parts[1]),
                parts.last()?.to_string(),
            ));
        }
    }
    Some(out)
}

#[derive(Debug, PartialEq)]
enum Form {
    Seq(char, Vec<Form>),
    Str(String),
    Atom(String),
}

/// Bounded EDN/Clojure reader: no evaluation, `#_` drops the next form and metadata is ignored.
fn forms(src: &str) -> Option<Vec<Form>> {
    let mut stack: Vec<(char, Vec<Form>)> = vec![('\0', Vec::new())];
    let mut chars = src.char_indices().peekable();
    let mut count = 0;
    while let Some((start, c)) = chars.next() {
        count += 1;
        if count > 2_000_000 || stack.len() > 64 {
            return None;
        }
        let form = match c {
            ';' => {
                while chars.next_if(|&(_, c)| c != '\n').is_some() {}
                continue;
            }
            c if c.is_whitespace() || c == ',' => continue,
            '(' | '[' | '{' => {
                stack.push((c, Vec::new()));
                continue;
            }
            ')' | ']' | '}' => {
                let (open, items) = stack.pop()?;
                if stack.is_empty()
                    || (open, c) != ('(', ')') && (open, c) != ('[', ']') && (open, c) != ('{', '}')
                {
                    return None;
                }
                Form::Seq(open, items)
            }
            '"' => {
                let mut s = String::new();
                loop {
                    match chars.next()?.1 {
                        '"' => break,
                        '\\' => s.push(chars.next()?.1),
                        c => s.push(c),
                    }
                }
                Form::Str(s)
            }
            _ => {
                let mut end = start + c.len_utf8();
                if c == '#' && chars.next_if(|&(_, c)| c == '_').is_some() {
                    end += 1;
                } else {
                    while let Some((i, c)) =
                        chars.next_if(|&(_, c)| !c.is_whitespace() && !"()[]{}\",;".contains(c))
                    {
                        end = i + c.len_utf8();
                    }
                }
                Form::Atom(src[start..end].to_owned())
            }
        };
        if matches!(&form, Form::Atom(a) if a.starts_with('^') && a != "^") {
            continue;
        }
        let items = &mut stack.last_mut()?.1;
        if !marker(&form) && items.last().is_some_and(marker) {
            items.pop();
        } else {
            items.push(form);
        }
    }
    let (_, items) = stack.pop()?;
    (stack.is_empty() && !items.iter().any(marker)).then_some(items)
}

fn marker(form: &Form) -> bool {
    matches!(form, Form::Atom(a) if a == "#_" || a == "^")
}

fn library(symbol: &str) -> Option<String> {
    let symbol = symbol.split_once('$').map_or(symbol, |(s, _)| s);
    let (group, name) = symbol.split_once('/').unwrap_or((symbol, symbol));
    (coordinate(group) && coordinate(name)).then(|| format!("{group}:{name}"))
}

/// `:mvn/version` coordinates from deps.edn, including aliases.
pub(super) fn deps_edn(src: &str) -> Pins {
    let mut out = (Vec::new(), true);
    match forms(src).as_deref() {
        Some([Form::Seq('{', top)]) => edn_map(top, &mut out),
        _ => out.1 = false,
    }
    out
}

fn edn_map(items: &[Form], out: &mut Pins) {
    if items.len() % 2 == 1 {
        out.1 = false;
    }
    for pair in items.chunks_exact(2) {
        let [key, value] = pair else { unreachable!() };
        if matches!(key, Form::Seq(..)) {
            out.1 = false;
        }
        let deps = matches!(key, Form::Atom(k) if matches!(k.as_str(),
            ":deps" | ":extra-deps" | ":replace-deps" | ":override-deps" | ":default-deps"));
        match value {
            Form::Seq('{', libs) if deps => {
                for lib in libs.chunks(2) {
                    let pin = match lib {
                        [Form::Atom(symbol), Form::Seq('{', coord)] => {
                            coord.chunks_exact(2).find_map(|kv| match kv {
                                [Form::Atom(k), Form::Str(v)] if k == ":mvn/version" => {
                                    Some((library(symbol)?, v.clone()))
                                }
                                _ => None,
                            })
                        }
                        _ => None,
                    };
                    match pin {
                        Some(pin) => out.0.push(pin),
                        None => out.1 = false,
                    }
                }
            }
            _ if deps => out.1 = false,
            Form::Seq('{', inner) => edn_map(inner, out),
            _ => {}
        }
    }
}

/// Literal `[lib "version"]` vectors under `:dependencies` in a Leiningen defproject.
pub(super) fn project_clj(src: &str) -> Pins {
    let mut out = (Vec::new(), true);
    match forms(src).as_deref() {
        Some([Form::Seq('(', items)])
            if items.first() == Some(&Form::Atom("defproject".into())) && items.len() >= 3 =>
        {
            let mut managed = BTreeMap::new();
            lein_managed(&items[3..], &mut managed);
            lein_map(&items[3..], &managed, &mut out)
        }
        _ => out.1 = false,
    }
    out
}

fn lein_managed(items: &[Form], managed: &mut BTreeMap<String, String>) {
    for pair in items.chunks(2) {
        match pair {
            [Form::Atom(k), Form::Seq('[', deps)] if k == ":managed-dependencies" => {
                for dep in deps {
                    if let Form::Seq('[', spec) = dep
                        && let [Form::Atom(symbol), Form::Str(version), ..] = spec.as_slice()
                        && let Some(lib) = library(symbol)
                    {
                        managed.insert(lib, version.clone());
                    }
                }
            }
            [_, Form::Seq('{', inner)] => lein_managed(inner, managed),
            _ => {}
        }
    }
}

fn lein_map(items: &[Form], managed: &BTreeMap<String, String>, out: &mut Pins) {
    if items.len() % 2 == 1 || items.iter().step_by(2).any(|k| matches!(k, Form::Seq(..))) {
        out.1 = false;
    }
    for pair in items.chunks(2) {
        match pair {
            [Form::Atom(k), Form::Seq('[', deps)] if k == ":dependencies" => {
                for dep in deps {
                    match dep {
                        Form::Seq('[', spec) => match spec.as_slice() {
                            [Form::Atom(symbol), Form::Str(version), ..]
                                if library(symbol).is_some() =>
                            {
                                out.0.push((library(symbol).unwrap(), version.clone()))
                            }
                            [Form::Atom(symbol), rest @ ..]
                                if rest.first().is_none_or(
                                    |f| matches!(f, Form::Atom(k) if k.starts_with(':')),
                                ) =>
                            {
                                match library(symbol)
                                    .and_then(|lib| Some((managed.get(&lib)?.clone(), lib)))
                                {
                                    Some((version, lib)) => out.0.push((lib, version)),
                                    None => out.1 = false,
                                }
                            }
                            _ => out.1 = false,
                        },
                        _ => out.1 = false,
                    }
                }
            }
            [Form::Atom(k), _] if k == ":dependencies" => out.1 = false,
            [_, Form::Seq('{', inner)] => lein_map(inner, managed, out),
            _ => {}
        }
    }
}

#[derive(Debug, PartialEq)]
enum Token<'a> {
    Str(String),
    Word(&'a str),
    Op(&'a str),
    Punct(char),
    Newline,
    Other,
}

fn tokens(src: &str) -> Option<Vec<Token<'_>>> {
    let mut out = Vec::new();
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        ensure_len(&out)?;
        let c = b[i];
        let start = i;
        i += 1;
        match c {
            b'\n' => out.push(Token::Newline),
            b'/' if b.get(i) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i) == Some(&b'*') => {
                i = start + 2 + src[start + 2..].find("*/")? + 2;
            }
            c if c.is_ascii_whitespace() => {}
            b'"' => {
                if src[start..].starts_with("\"\"\"") {
                    return None;
                }
                let interpolated =
                    start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_');
                let end = start + 1 + src[start + 1..].find(['"', '\\', '\n'])?;
                if b[end] != b'"' {
                    return None;
                }
                i = end + 1;
                out.push(if interpolated {
                    Token::Other
                } else {
                    Token::Str(src[start + 1..end].to_owned())
                });
            }
            b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b'.' => {
                out.push(Token::Punct(c as char))
            }
            c if c.is_ascii_alphanumeric() || c == b'_' => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                out.push(Token::Word(&src[start..i]));
            }
            c if b"%+=:/&|<>-*!~^?#@$".contains(&c) => {
                while i < b.len() && b"%+=:/&|<>-*!~^?#@$".contains(&b[i]) {
                    i += 1;
                }
                out.push(Token::Op(&src[start..i]));
            }
            _ => out.push(Token::Other),
        }
    }
    Some(out)
}

fn ensure_len<T>(v: &[T]) -> Option<()> {
    (v.len() < 1_000_000).then_some(())
}

/// Literal `"group" % "artifact" % "version"` entries in libraryDependencies.
pub(super) fn sbt(src: &str) -> Pins {
    let Some(t) = tokens(src) else {
        return (Vec::new(), false);
    };
    let mut complete = true;
    let mut scala = BTreeSet::new();
    for (i, token) in t.iter().enumerate() {
        match token {
            Token::Word("crossScalaVersions" | "dependencyOverrides") => complete = false,
            Token::Word("scalaVersion") => match (t.get(i + 1), t.get(i + 2)) {
                (Some(Token::Op(":=")), Some(Token::Str(v))) => {
                    scala.insert(v.as_str());
                }
                _ => complete = false,
            },
            _ => {}
        }
    }
    let binary = match scala.iter().collect::<Vec<_>>().as_slice() {
        [v] if v.starts_with("3.") => Some("3".to_owned()),
        [v] if v.starts_with("2.") => v.rsplit_once('.').map(|(b, _)| b.to_owned()),
        _ => None,
    };
    let mut out = Vec::new();
    let mut used = vec![false; t.len()];
    let mut i = 0;
    while i < t.len() {
        if t[i] != Token::Word("libraryDependencies") {
            i += 1;
            continue;
        }
        if !matches!(t.get(i + 1), Some(Token::Op("+=" | "++="))) {
            complete = false;
            i += 1;
            continue;
        }
        let mut j = i + 2;
        let mut depth = 0i32;
        while j < t.len() {
            match &t[j] {
                Token::Punct('(' | '[' | '{') => depth += 1,
                Token::Punct(')' | ']' | '}') => {
                    depth -= 1;
                    if depth < 0 {
                        break;
                    }
                }
                Token::Punct(',') | Token::Newline if depth == 0 => break,
                Token::Newline | Token::Punct(',') | Token::Word("Seq" | "List") => {}
                Token::Str(group) => {
                    let triple = match t.get(j + 1..j + 5) {
                        Some(
                            [
                                Token::Op(op),
                                Token::Str(name),
                                Token::Op("%"),
                                Token::Str(version),
                            ],
                        ) => {
                            let name = match (*op, &binary) {
                                ("%", _) => Some(name.clone()),
                                ("%%", Some(b)) => Some(format!("{name}_{b}")),
                                _ => None,
                            };
                            name.filter(|n| coordinate(group) && coordinate(n))
                                .map(|n| (format!("{group}:{n}"), version.clone()))
                        }
                        _ => None,
                    };
                    let Some(pin) = triple else {
                        complete = false;
                        j += 1;
                        continue;
                    };
                    out.push(pin);
                    used[j..j + 5].fill(true);
                    j += 5;
                    if matches!(t.get(j), Some(Token::Op("%")))
                        && matches!(t.get(j + 1), Some(Token::Word(_) | Token::Str(_)))
                    {
                        used[j..j + 2].fill(true);
                        j += 2;
                    }
                    continue;
                }
                _ => complete = false,
            }
            j += 1;
        }
        i = j;
    }
    if t.iter()
        .zip(&used)
        .any(|(token, used)| !used && matches!(token, Token::Op(op) if op.contains('%')))
    {
        complete = false;
    }
    (out, complete)
}

#[test]
fn clojure_and_sbt_declarations_keep_only_literal_versions() {
    let pin = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    let edn = r#"{:paths ["src"] ; comment "x"
 :deps {org.clojure/clojure {:mvn/version "1.11.1"}
        ring/ring-core {:mvn/version "1.9.0"}
        #_cheshire/cheshire #_{:mvn/version "5.0.0"}
        hiccup {:mvn/version "2.0.0-RC1"}}
 :aliases {:test {:extra-deps {lambdaisland/kaocha {:mvn/version "1.80.1274"}}}}}"#;
    assert_eq!(
        deps_edn(edn),
        (
            vec![
                pin("org.clojure:clojure", "1.11.1"),
                pin("ring:ring-core", "1.9.0"),
                pin("hiccup:hiccup", "2.0.0-RC1"),
                pin("lambdaisland:kaocha", "1.80.1274"),
            ],
            true
        )
    );
    assert!(!deps_edn(r#"{:deps {io.github.x/y {:git/sha "abc"}}}"#).1);
    assert!(!deps_edn(r#"{:deps {a/b {:local/root "../b"}}}"#).1);
    assert!(!deps_edn(r#"{:deps {a/b {:mvn/version "1"}}"#).1);
    assert!(!deps_edn(r#"{:deps #_ }"#).1);
    assert_eq!(
        deps_edn(r#"{:deps {#_ #_ a/b {:mvn/version "1"} c/d {:mvn/version "2"}}}"#),
        (vec![pin("c:d", "2")], true)
    );
    let lein = r#"(defproject app "0.1.0"
  :description "x" :plugins [[lein-ring "0.12.6"]]
  :dependencies [[org.clojure/clojure "1.10.0"] [ring "1.9.0" :exclusions [x/y]]]
  :profiles {:dev {:dependencies [[ring/ring-mock "0.4.0"]]}})"#;
    assert_eq!(
        project_clj(lein),
        (
            vec![
                pin("org.clojure:clojure", "1.10.0"),
                pin("ring:ring", "1.9.0"),
                pin("ring:ring-mock", "0.4.0"),
            ],
            true
        )
    );
    assert!(!project_clj(r#"(defproject app "0.1.0" :dependencies [[ring ~version]])"#).1);
    let managed = r#"(defproject app "1" :managed-dependencies [[a/b "1.0"] [unused/lib "9"]]
  :profiles {:dev {:dependencies [[a/b :exclusions [x/y]]]}})"#;
    assert_eq!(project_clj(managed), (vec![pin("a:b", "1.0")], true));
    assert!(!project_clj(r#"(defproject app "1" :dependencies [[a/b]])"#).1);
    assert!(!project_clj(r#"(def v "1") (defproject app "0.1.0")"#).1);
    let meta = r#"(defproject app "1" :profiles {:dev {:jvm-opts ^:replace ["-server"] ^{:x 1} :dependencies [[a/b "1.0"]]}})"#;
    assert_eq!(project_clj(meta), (vec![pin("a:b", "1.0")], true));
    assert!(!project_clj(r#"(defproject app "1" :profiles {:dev {:jvm-opts ["-server"] ["x"] :dependencies [[a/b "1.0"]]}})"#).1);
    let v4 = serde_json::json!({"version": "4", "artifacts": [["a:b:1.0", "aa", 1], ["n:t:2.0.61.Final:linux-x86_64", "bb", 2]]});
    assert_eq!(
        maven_install(&v4),
        Some(vec![pin("a:b", "1.0"), pin("n:t", "2.0.61.Final")])
    );
    let sbt_src = r#"ThisBuild / scalaVersion := "2.13.12"
// "commented" % "out" % "1"
libraryDependencies += "org.typelevel" %% "cats-core" % "2.9.0"
libraryDependencies ++= Seq(
  "com.typesafe.akka" %% "akka-actor" % "2.6.20",
  "org.scalatest" %% "scalatest" % "3.2.15" % Test,
  "org.postgresql" % "postgresql" % "42.2.0" % "runtime"
)
lazy val core = (project in file("core")).settings(name := "core")"#;
    assert_eq!(
        sbt(sbt_src),
        (
            vec![
                pin("org.typelevel:cats-core_2.13", "2.9.0"),
                pin("com.typesafe.akka:akka-actor_2.13", "2.6.20"),
                pin("org.scalatest:scalatest_2.13", "3.2.15"),
                pin("org.postgresql:postgresql", "42.2.0"),
            ],
            true
        )
    );
    for unsupported in [
        r#"libraryDependencies += "a" %% "b" % "1.0""#,
        r#"val v = "1.0"
libraryDependencies += "a" % "b" % v"#,
        r#"libraryDependencies ++= Dependencies.all"#,
        r#"libraryDependencies += "a" % "b" % s"$v""#,
        r#"dependencyOverrides += "a" % "b" % "1.0""#,
        r#"val dep = "a" % "b" % "1.0""#,
        r#"scalaVersion := "3.3.1"
libraryDependencies += "a" %%% "b" % "1.0""#,
    ] {
        assert!(!sbt(unsupported).1, "{unsupported}");
    }
    assert_eq!(
        sbt(r#"scalaVersion := "3.3.1"
libraryDependencies += "a" %% "b" % "1.0""#)
        .0,
        vec![pin("a:b_3", "1.0")]
    );
}
