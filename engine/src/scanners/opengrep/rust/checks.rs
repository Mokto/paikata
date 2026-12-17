use crate::{Finding, Severity, scanners::providers::Match};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    time::Instant,
};
use tree_sitter::Node;

mod calls;
mod macros;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Value {
    #[default]
    Unknown,
    Input,
    Request,
    Client,
    Shell,
    ShellCommand,
    Validation,
    Session,
    Temp,
    OpenOptions,
    Creates,
    TarEntry,
    Postgres,
    Archive,
    Entry,
    EntryName,
    WeakRandom,
    CString,
    Null,
    Uninit,
    Vector(usize),
    Tls,
    Curl,
    Literal,
    Integer(Option<usize>),
    Label,
}
use Value::*;

#[derive(Default)]
struct Scope<'a> {
    paths: HashMap<&'a str, String>,
    exports: HashMap<&'a str, HashMap<&'a str, String>>,
    values: HashMap<&'a str, Value>,
    helpers: HashMap<&'a str, Node<'a>>,
    macros: HashMap<&'a str, Option<Node<'a>>>,
}

struct Check<'a> {
    src: &'a str,
    scopes: Vec<Scope<'a>>,
    legacy: Option<Vec<Match>>,
    extra: Vec<Finding>,
    deadline: Instant,
    steps: usize,
    tls_calls: usize,
    following: bool,
    checked_rules: HashSet<usize>,
    helper_returns: HashMap<(usize, [bool; 2]), Value>,
    sites: BTreeMap<(usize, &'static str), Option<Finding>>,
}

pub(super) fn analyse(
    root: Node,
    src: &str,
    deadline: Instant,
) -> Option<(Option<Vec<Match>>, Vec<Finding>)> {
    let mut check = Check {
        src,
        scopes: Vec::new(),
        legacy: Some(Vec::new()),
        extra: Vec::new(),
        deadline,
        steps: 0,
        tls_calls: 0,
        following: false,
        checked_rules: HashSet::new(),
        helper_returns: HashMap::new(),
        sites: BTreeMap::new(),
    };
    check.visit(root, 0)?;
    if Instant::now() >= deadline {
        return None;
    }
    if check.tls_calls != src.matches("danger_accept_invalid_").count() {
        check.legacy = None;
    }
    if let Some(matches) = &mut check.legacy {
        matches.sort_unstable();
    }
    // Append only new helper sites so revisiting a function cannot renumber existing findings.
    check.extra.extend(check.sites.into_values().flatten());
    Some((check.legacy, check.extra))
}

fn child<'t>(n: Node<'t>, name: &str) -> Option<Node<'t>> {
    n.child_by_field_name(name)
}
fn first(n: Node) -> Option<Node> {
    n.named_children(&mut n.walk()).find(|c| !c.is_extra())
}

pub(super) fn sensitive(name: &str) -> bool {
    matches!(
        name,
        "password"
            | "passwd"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "session_token"
            | "api_key"
            | "client_secret"
            | "secret_key"
            | "private_key"
            | "reset_token"
            | "session_id"
            | "session_key"
            | "session_secret"
    )
}

pub(super) fn credential_name(name: &str) -> bool {
    let name = match name.split_once('_') {
        Some(("new" | "generate" | "create" | "issue" | "make", object)) => object,
        _ => name,
    };
    sensitive(name) || matches!(name, "session_cookie" | "session_signing_key")
}

pub(super) fn captures(literal: &str) -> impl Iterator<Item = &str> {
    literal
        .split('{')
        .skip(1)
        .filter_map(|s| s.split_once([':', '}']).map(|(name, _)| name))
}

impl<'a> Check<'a> {
    fn text(&self, n: Node) -> &'a str {
        &self.src[n.byte_range()]
    }

    fn report(&mut self, n: Node, id: &'static str, cwe: u16, detail: &str) {
        let site = (n.start_byte(), id);
        if self.following && self.sites.contains_key(&site) {
            return;
        }
        let finding = Finding {
            rule_id: format!("rust-{id}"),
            title: format!("rust {}", id.replace('-', " ")),
            tool: "paikata".into(),
            severity: match id {
                "md5"
                | "sha1"
                | "credential-log"
                | "jwt-expiration"
                | "session-http-only"
                | "session-secure"
                | "predictable-temp-file" => Severity::Medium,
                _ => Severity::High,
            },
            detail: detail.into(),
            ids: vec![format!("CWE-{cwe}")],
            line: Some(n.start_position().row as u64 + 1),
            ..Default::default()
        };
        if self.following {
            self.sites.insert(site, Some(finding));
        } else {
            self.sites.insert(site, None);
            self.extra.push(finding);
        }
    }

    fn weak_random(&mut self, n: Node) {
        self.report(
            n,
            "weak-secret-randomness",
            338,
            "Generate session and credential material with a cryptographically secure random source.",
        );
    }

    fn set(&mut self, name: &'a str, value: Value) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.values.insert(name, value);
        }
    }

    fn value(&self, name: &str) -> Value {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| s.values.get(name))
            .copied()
            .unwrap_or_default()
    }

    fn path(&self, path: &'a str) -> Cow<'a, str> {
        if let Some(absolute) = path.strip_prefix("::") {
            return Cow::Borrowed(absolute);
        }
        let head = path.split("::").next().unwrap();
        for scope in self.scopes.iter().rev() {
            if path == head && scope.values.contains_key(head) {
                return Cow::Borrowed("");
            }
            if let Some(exports) = scope.exports.get(head)
                && let Some(tail) = path[head.len()..].strip_prefix("::")
            {
                let key = tail.split("::").next().unwrap();
                if let Some(base) = exports.get(key).filter(|s| !s.is_empty()) {
                    return Cow::Owned(format!("{base}{}", &tail[key.len()..]));
                }
            }
            if let Some(base) = scope.paths.get(head) {
                if base.is_empty() {
                    return Cow::Borrowed("");
                }
                return Cow::Owned(format!("{base}{}", &path[head.len()..]));
            }
        }
        Cow::Borrowed(path)
    }

    fn import(&mut self, n: Node, prefix: &str, depth: usize) -> Option<()> {
        if depth > 64 || prefix.len() > 1024 || Instant::now() >= self.deadline {
            return None;
        }
        match n.kind() {
            "scoped_use_list" | "use_list" => {
                let mut base = prefix.to_owned();
                if let Some(path) = child(n, "path") {
                    base.push_str(self.text(path));
                    base.push_str("::");
                }
                let list = child(n, "list").unwrap_or(n);
                for item in list
                    .named_children(&mut list.walk())
                    .filter(|c| !c.is_extra())
                {
                    self.import(item, &base, depth + 1)?;
                }
            }
            "use_wildcard" => (),
            _ => {
                let name = self.text(
                    child(n, "path")
                        .filter(|_| n.kind() == "use_as_clause")
                        .or_else(|| {
                            child(n, "name").filter(|_| n.kind() == "extern_crate_declaration")
                        })
                        .unwrap_or(n),
                );
                let base = prefix.trim_end_matches("::");
                let full = if name == "self" {
                    base.to_owned()
                } else {
                    format!("{prefix}{name}")
                };
                let local = child(n, "alias")
                    .map(|a| self.text(a))
                    .unwrap_or(name.rsplit("::").next()?);
                if full.len() > 1024 {
                    return None;
                }
                let local = if name == "self" && child(n, "alias").is_none() {
                    let Some(end) = n
                        .parent()
                        .and_then(|p| p.parent())
                        .and_then(|p| child(p, "path"))
                    else {
                        return Some(());
                    };
                    self.text(end).rsplit("::").next()?
                } else {
                    local
                };
                let scope = self.scopes.last_mut()?;
                scope.helpers.remove(local);
                scope
                    .paths
                    .entry(local)
                    .and_modify(String::clear)
                    .or_insert(full);
            }
        }
        Some(())
    }

    fn bind(&mut self, pattern: Node, value: Value, depth: usize) -> Option<()> {
        if depth > 128 {
            return None;
        }
        match pattern.kind() {
            "identifier" | "shorthand_field_identifier" => {
                let name = self.text(pattern);
                self.set(name, value);
                if value == WeakRandom && credential_name(name) {
                    self.weak_random(pattern);
                }
            }
            "match_pattern"
            | "tuple_struct_pattern"
            | "tuple_pattern"
            | "ref_pattern"
            | "mut_pattern"
            | "struct_pattern"
            | "field_pattern" => {
                let ty = child(pattern, "type");
                for p in pattern
                    .named_children(&mut pattern.walk())
                    .filter(|p| Some(*p) != ty)
                {
                    self.bind(p, value, depth + 1)?;
                }
            }
            _ => (),
        }
        Some(())
    }

    fn parameter(&self, mut ty: Node) -> Value {
        while matches!(ty.kind(), "reference_type" | "generic_type") {
            let Some(inner) = child(ty, "type") else {
                return Unknown;
            };
            if ty.kind() == "generic_type"
                && let Some(arg) = child(ty, "type_arguments").and_then(first)
            {
                if arg.kind() == "primitive_type" && self.text(arg) != "str" {
                    return Unknown;
                }
                if self.path(self.text(inner)) == "actix_web::web::Data"
                    && self.path(self.text(arg)) == "tokio_postgres::Client"
                {
                    return Postgres;
                }
            }
            ty = inner;
        }
        match self.path(self.text(ty)).as_ref() {
            "axum::extract::Query"
            | "axum::extract::Path"
            | "axum::extract::Form"
            | "axum::Form"
            | "axum::Json"
            | "axum::extract::Json"
            | "actix_web::web::Query"
            | "actix_web::web::Path"
            | "actix_web::web::Json"
            | "actix_web::web::Form"
            | "actix_web::web::Bytes"
            | "rocket::serde::json::Json"
            | "rocket::form::Form" => Input,
            "hyper::Request"
            | "http::Request"
            | "axum::http::Request"
            | "actix_web::HttpRequest" => Request,
            "reqwest::Client" | "reqwest::blocking::Client" => Client,
            "jsonwebtoken::Validation" => Validation,
            "zip::read::ZipFile" => Entry,
            "tar::Entry" => TarEntry,
            "tokio_postgres::Client" | "postgres::Client" => Postgres,
            "zip::ZipArchive" => Archive,
            "curl::easy::Easy" => Curl,
            _ => Unknown,
        }
    }

    fn helper(
        &mut self,
        name: &str,
        inputs: [bool; 2],
        count: usize,
        depth: usize,
    ) -> Option<Value> {
        let Some(&function) = self.scopes.first()?.helpers.get(name) else {
            return Some(Unknown);
        };
        if self
            .scopes
            .iter()
            .skip(1)
            .any(|s| s.paths.contains_key(name) || s.values.contains_key(name))
        {
            return Some(Unknown);
        }
        let params = child(function, "parameters")?;
        let key = (function.start_byte(), inputs);
        if params.named_child_count() != count
            || params
                .named_children(&mut params.walk())
                .any(|p| p.kind() != "parameter")
        {
            return Some(Unknown);
        }
        if let Some(&value) = self.helper_returns.get(&key) {
            return Some(value);
        }
        // Free functions see module bindings, never the caller's locals or imports.
        let caller = self.scopes.split_off(1);
        self.following = true;
        self.scopes.push(Scope::default());
        for (param, input) in params.named_children(&mut params.walk()).zip(inputs) {
            let ty = child(param, "type")?;
            let value = if input && (ty.kind() != "primitive_type" || self.text(ty) == "str") {
                Input
            } else {
                self.parameter(ty)
            };
            self.bind(child(param, "pattern")?, value, 0)?;
        }
        let tail = self.visit(child(function, "body")?, depth)?;
        self.scopes.pop();
        self.scopes.extend(caller);
        self.following = false;
        let numeric = child(function, "return_type").is_some_and(|ty| {
            ty.kind() == "primitive_type" && !matches!(self.text(ty), "str" | "char")
        });
        let value = if tail == Input && !numeric {
            Input
        } else {
            Unknown
        };
        self.helper_returns.insert(key, value);
        Some(value)
    }

    fn visit(&mut self, n: Node<'a>, depth: usize) -> Option<Value> {
        self.steps += 1;
        if depth >= 160
            || self.steps > 500_000
            || self.sites.len() > 4096
            || self.extra.len() > 4096
            || self.legacy.as_ref().is_some_and(|v| v.len() > 4096)
            || (self.steps.is_multiple_of(256) && Instant::now() >= self.deadline)
        {
            return None;
        }
        let next = depth + 1;
        let mut result = Unknown;
        match n.kind() {
            "source_file" | "block" | "declaration_list" => {
                self.scopes.push(Scope::default());
                for item in n.named_children(&mut n.walk()) {
                    match item.kind() {
                        "use_declaration" => self.import(child(item, "argument")?, "", 0)?,
                        "extern_crate_declaration" => self.import(item, "", 0)?,
                        "mod_item" => {
                            let name = self.text(child(item, "name")?);
                            let scope = self.scopes.last_mut()?;
                            scope.helpers.remove(name);
                            scope.paths.insert(name, String::new());
                            if let Some(body) = child(item, "body") {
                                self.scopes.push(Scope::default());
                                for decl in body.named_children(&mut body.walk()).filter(|n| {
                                    n.kind() == "use_declaration"
                                        && first(*n)
                                            .is_some_and(|v| v.kind() == "visibility_modifier")
                                }) {
                                    self.import(child(decl, "argument")?, "", 0)?;
                                }
                                let exports = self.scopes.pop()?.paths;
                                self.scopes
                                    .last_mut()?
                                    .exports
                                    .entry(name)
                                    .and_modify(HashMap::clear)
                                    .or_insert(exports);
                            }
                        }
                        "function_item" | "struct_item" | "enum_item" | "type_item"
                        | "macro_definition" => {
                            let name = self.text(child(item, "name")?);
                            let scope = self.scopes.last_mut()?;
                            let previous = scope.paths.insert(name, String::new());
                            if previous.is_some() {
                                scope.helpers.remove(name);
                            } else if n.kind() == "source_file" && item.kind() == "function_item" {
                                scope.helpers.insert(name, item);
                            }
                        }
                        _ => (),
                    }
                }
                for item in n.named_children(&mut n.walk()).filter(|c| !c.is_extra()) {
                    result = self.visit(item, next)?;
                }
                self.scopes.pop();
            }
            "mod_item" => {
                if let Some(body) = child(n, "body") {
                    let outer = std::mem::take(&mut self.scopes);
                    self.visit(body, next)?;
                    self.scopes = outer;
                }
            }
            "function_item" | "closure_expression" => {
                self.scopes.push(Scope::default());
                let params = child(n, "parameters")?;
                let route = self.route(n);
                for p in params
                    .named_children(&mut params.walk())
                    .filter(|p| !p.is_extra())
                {
                    let pattern = child(p, "pattern").unwrap_or(p);
                    let value = if let Some(route) = route
                        && let Some(ty) = child(p, "type")
                        && matches!(self.text(ty), "&str" | "String")
                        && pattern.kind() == "identifier"
                        && route.contains(&format!("<{}>", self.text(pattern)))
                    {
                        Input
                    } else {
                        child(p, "type").map_or(Unknown, |t| self.parameter(t))
                    };
                    self.bind(pattern, value, 0)?;
                }
                let tail = self.visit(child(n, "body")?, next)?;
                if tail == WeakRandom
                    && let Some(name) = child(n, "name")
                    && credential_name(self.text(name))
                {
                    self.weak_random(name);
                }
                self.scopes.pop();
            }
            "match_expression" => {
                let value = self.visit(child(n, "value")?, next)?;
                let body = child(n, "body")?;
                for arm in body
                    .named_children(&mut body.walk())
                    .filter(|c| c.kind() == "match_arm")
                {
                    self.scopes.push(Scope::default());
                    self.bind(child(arm, "pattern")?, value, 0)?;
                    self.visit(child(arm, "value")?, next)?;
                    self.scopes.pop();
                }
            }
            "if_expression" | "for_expression" | "while_expression" => {
                self.scopes.push(Scope::default());
                if let Some(p) = child(n, "pattern") {
                    self.bind(p, Unknown, 0)?;
                }
                for item in n.named_children(&mut n.walk()) {
                    self.visit(item, next)?;
                }
                self.scopes.pop();
                if let Some(name) = self.allowed(n) {
                    self.set(name, Unknown);
                }
                let label = |block: Node| {
                    block.named_child_count() == 1
                        && first(block).is_some_and(|v| {
                            matches!(v.kind(), "string_literal" | "raw_string_literal")
                        })
                };
                if child(n, "consequence").is_some_and(label)
                    && child(n, "alternative").and_then(first).is_some_and(label)
                {
                    result = Label;
                }
            }
            "let_declaration" | "let_condition" => {
                let value = match child(n, "value") {
                    Some(v) => self.visit(v, next)?,
                    None => Unknown,
                };
                self.bind(child(n, "pattern")?, value, 0)?;
            }
            "assignment_expression" => {
                let left = child(n, "left")?;
                let right = child(n, "right")?;
                let value = self.visit(right, next)?;
                if left.kind() == "identifier" {
                    let name = self.text(left);
                    self.scopes.last_mut()?.values.insert(name, value);
                } else if left.kind() == "field_expression"
                    && self.text(child(left, "field")?) == "validate_exp"
                    && self.text(right) == "false"
                    && self.visit(child(left, "value")?, next)? == Validation
                {
                    self.report(
                        n,
                        "jwt-expiration",
                        613,
                        "Validate the JWT expiration time and reject expired credentials.",
                    );
                }
            }
            "return_expression" | "expression_statement" if self.following => {
                if let Some(value) = first(n) {
                    let returned = self.visit(value, next)?;
                    if n.kind() == "return_expression" || value.kind() == "return_expression" {
                        result = returned;
                    }
                }
            }
            "call_expression" => result = self.call(n, next)?,
            "identifier" => {
                let name = self.text(n);
                result = self.value(name);
                // A reference to the dereferenced slice cannot change the vector's length.
                let slice_borrow = matches!(result, Vector(_))
                    && n.parent().is_some_and(|p| {
                        p.kind() == "unary_expression"
                            && p.parent()
                                .is_some_and(|p| p.kind() == "reference_expression")
                    });
                if !slice_borrow && matches!(result, Vector(_) | Uninit) {
                    for scope in self.scopes.iter_mut().rev() {
                        if let Some(v) = scope.values.get_mut(name) {
                            *v = Unknown;
                            break;
                        }
                    }
                }
            }
            "integer_literal" => result = Integer(self.text(n).parse().ok()),
            "string_literal" | "raw_string_literal" => result = Literal,
            "reference_expression"
            | "field_expression"
            | "index_expression"
            | "try_expression"
            | "await_expression"
            | "parenthesized_expression"
            | "unary_expression"
            | "unsafe_block" => {
                if let Some(v) = child(n, "value").or_else(|| first(n)) {
                    result = self.visit(v, next)?;
                }
                if n.kind() == "index_expression"
                    && let Some(idx) = n.named_child(1)
                {
                    self.visit(idx, next)?;
                }
            }
            "type_cast_expression" => {
                if self.visit(child(n, "value")?, next)? == WeakRandom
                    && child(n, "type")?.kind() == "primitive_type"
                {
                    result = WeakRandom;
                }
            }
            "binary_expression" => {
                let left = self.visit(child(n, "left")?, next)?;
                let right = self.visit(child(n, "right")?, next)?;
                let op = child(n, "operator")?.kind();
                result = match (left, right) {
                    (Input, _) | (_, Input) if op == "+" => Input,
                    (Literal, WeakRandom) | (WeakRandom, Literal) if op == "+" => WeakRandom,
                    (WeakRandom, Integer(_)) | (Integer(_), WeakRandom)
                        if matches!(op, "+" | "-" | "*" | "^" | "|" | "&" | "%" | "<<" | ">>") =>
                    {
                        WeakRandom
                    }
                    _ => Unknown,
                };
            }
            "macro_invocation" => result = self.mac(n, next)?,
            "macro_definition" => {
                let name = self.text(child(n, "name")?);
                let candidate = self.text(n).contains("uninitialized");
                self.scopes
                    .last_mut()?
                    .macros
                    .insert(name, candidate.then_some(n));
            }
            "use_declaration"
            | "extern_crate_declaration"
            | "attribute_item"
            | "inner_attribute_item"
            | "line_comment"
            | "block_comment"
            | "type_arguments"
            | "type_parameters" => (),
            _ => {
                for item in n.named_children(&mut n.walk()) {
                    self.visit(item, next)?;
                }
            }
        }
        Some(result)
    }

    fn route(&self, n: Node) -> Option<&'a str> {
        let attr = n
            .prev_named_sibling()
            .filter(|n| n.kind() == "attribute_item")
            .and_then(first)?;
        if !matches!(
            self.path(self.text(first(attr)?)).as_ref(),
            "rocket::get" | "rocket::post" | "rocket::put" | "rocket::delete" | "rocket::patch"
        ) {
            return None;
        }
        let path = first(child(attr, "arguments")?)?;
        (path.kind() == "string_literal").then(|| self.text(path))
    }

    fn allowed(&self, n: Node) -> Option<&'a str> {
        if n.kind() != "if_expression" || child(n, "alternative").is_some() {
            return None;
        }
        let mut condition = child(n, "condition")?;
        if child(condition, "operator").is_some_and(|op| op.kind() == "||") {
            condition = child(condition, "right")?;
        }
        let body = first(child(n, "consequence")?)?;
        let ret = if body.kind() == "expression_statement" {
            first(body)?
        } else {
            body
        };
        if ret.kind() != "return_expression"
            || condition.kind() != "unary_expression"
            || condition.child(0)?.kind() != "!"
        {
            return None;
        }
        let mac = first(condition)?;
        if mac.kind() == "call_expression" {
            let all = child(mac, "function")?;
            if self.text(child(all, "field")?) != "all" {
                return None;
            }
            let iter = child(child(all, "value")?, "function")?;
            if !matches!(self.text(child(iter, "field")?), "bytes" | "chars") {
                return None;
            }
            let closure = first(child(mac, "arguments")?)?;
            let arg = first(child(closure, "parameters")?)?;
            let test = child(child(closure, "body")?, "function")?;
            let name = child(iter, "value")?;
            return (name.kind() == "identifier"
                && arg.kind() == "identifier"
                && self.text(child(test, "field")?) == "is_ascii_digit"
                && self.text(child(test, "value")?) == self.text(arg))
            .then(|| self.text(name));
        }
        if self.path(self.text(child(mac, "macro")?)) != "matches" {
            return None;
        }
        let tokens = mac.named_child(1)?;
        let name = first(tokens)?;
        if name.kind() != "identifier" {
            return None;
        }
        let mut cursor = tokens.walk();
        let mut parts = tokens
            .children(&mut cursor)
            .filter(|p| !p.is_extra())
            .skip(2);
        match parts.next()?.kind() {
            "," => (),
            "." if self.text(parts.next()?) == "as_str"
                && self.text(parts.next()?) == "()"
                && parts.next()?.kind() == "," => {}
            _ => return None,
        }
        loop {
            if !matches!(
                parts.next()?.kind(),
                "string_literal" | "raw_string_literal"
            ) {
                return None;
            }
            match parts.next()?.kind() {
                "|" => (),
                ")" => return Some(self.text(name)),
                _ => return None,
            }
        }
    }
}
