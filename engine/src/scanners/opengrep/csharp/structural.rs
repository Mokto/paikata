//! The pattern policies: calls, creations, assignments and attributes Opengrep matches without
//! taint tracking. Each check reports exactly what Opengrep reports or gives up on the file.
use super::{Const, File, ancestors, field, kids, strip, within};
use regex::Regex;
use std::sync::LazyLock;
use tree_sitter::Node;

type R = Option<()>;

pub(super) fn check(f: &mut File) -> R {
    cookies(f)?;
    legacy_tls(f)?;
    mass_assignment(f)?;
    xslt(f)?;
    developer_exception_page(f)?;
    key_derivation(f)?;
    attributes(f)?;
    xml_entities(f)?;
    hardcoded_secret(f)?;
    jwt(f)?;
    weak_hash(f)?;
    tls_verification(f)?;
    weak_cipher(f)?;
    deserialization(f)?;
    random(f)?;
    cors(f)?;
    filters(f)?;
    Some(())
}

/// The `=` assignments `x.name = value` and, inside an object initializer, `name = value`.
struct Assign<'a> {
    node: Node<'a>,
    /// The receiver of `x.name`; `None` for an initializer member.
    recv: Option<Node<'a>>,
    name: &'a str,
    op: &'a str,
    right: Node<'a>,
}

fn assignments<'a>(f: &File<'a>) -> Vec<Assign<'a>> {
    f.of_kind("assignment_expression")
        .filter_map(|n| {
            let left = strip(field(n, "left")?);
            let op = f.text(field(n, "operator")?);
            let right = field(n, "right")?;
            let (recv, name) = match left.kind() {
                "member_access_expression" => {
                    let (recv, name) = f.member(left)?;
                    (Some(recv), name)
                }
                "identifier" => (None, f.text(left)),
                _ => return None,
            };
            Some(Assign {
                node: n,
                recv,
                name,
                op,
                right,
            })
        })
        .collect()
}

/// Where an initializer member `name = value` sits: `Some(true)` directly in `new T { ... }` or
/// `new T(...) { ... }`, `Some(false)` outside any initializer, `None` somewhere Opengrep may
/// still see it inside one.
fn in_new(n: Node) -> Option<bool> {
    let parent = n.parent()?;
    if parent.kind() == "initializer_expression"
        && parent
            .parent()
            .is_some_and(|p| p.kind() == "object_creation_expression")
    {
        // `new T { ... }` matches `new T() { ... }` but not a creation with arguments.
        let creation = parent.parent()?;
        return Some(field(creation, "arguments").is_none_or(|a| kids(a).next().is_none()));
    }
    if ancestors(n).any(|a| {
        a.kind() == "initializer_expression"
            && a.parent()
                .is_some_and(|p| p.kind() == "object_creation_expression")
    }) {
        return None;
    }
    Some(false)
}

/// The object creation an initializer member belongs to.
fn creation(n: Node) -> Option<Node> {
    n.parent()?.parent()
}

/// A member access of a qualified or conditional form that Opengrep may read differently.
fn odd_access(f: &File, names: &[&str]) -> bool {
    f.nodes.iter().any(|n| {
        matches!(
            n.kind(),
            "member_binding_expression" | "qualified_name" | "alias_qualified_name"
        ) && field(*n, "name").is_some_and(|m| names.contains(&f.text(m)))
    })
}

fn cookies(f: &mut File) -> R {
    let names = ["HttpOnly", "SecurePolicy", "RequireHttpsMetadata", "Secure"];
    if !f.has(&names) {
        return Some(());
    }
    if odd_access(f, &names) {
        return None;
    }
    for a in assignments(f) {
        if a.op != "=" || !names.contains(&a.name) {
            continue;
        }
        let none = |f: &File, ty| f.is_member(a.right, ty, "None");
        let false_ = f.is_bool(a.right, false)?;
        // `$OPTIONS.Cookie.HttpOnly = false;` and the like are statements.
        let statement = |rule| -> Option<(Node, &'static str)> {
            let s = a.node.parent()?;
            Some((s, rule))
        };
        let recv_cookie = a
            .recv
            .and_then(|r| f.member(r))
            .is_some_and(|(_, m)| m == "Cookie");
        let statement_rule = match a.name {
            "HttpOnly" if recv_cookie && false_ => statement("dotnet-cookie-httponly"),
            "SecurePolicy" if a.recv.is_some() && none(f, "CookieSecurePolicy") => {
                statement("dotnet-cookie-secure")
            }
            "RequireHttpsMetadata" if a.recv.is_some() && false_ => {
                statement("dotnet-https-metadata")
            }
            _ => None,
        };
        if let Some((s, rule)) = statement_rule {
            if s.kind() != "expression_statement" {
                return None;
            }
            f.push(s, rule);
        }
        // csharp-cookie-insecure
        let insecure = match a.name {
            "Secure" => false_ || a.recv.is_some() && none(f, "CookieSecurePolicy"),
            "HttpOnly" => false_ && !recv_cookie || none(f, "HttpOnlyPolicy"),
            "SecurePolicy" => a.recv.is_none() && none(f, "CookieSecurePolicy"),
            _ => false,
        };
        if !insecure {
            continue;
        }
        match a.recv {
            Some(_) => f.push(a.node, "csharp-cookie-insecure"),
            None => {
                if in_new(a.node)? {
                    f.push(a.node, "csharp-cookie-insecure")
                }
            }
        }
    }
    Some(())
}

fn legacy_tls(f: &mut File) -> R {
    if !f.has(&["SecurityProtocolType", "SslProtocols"]) {
        return Some(());
    }
    let legacy = |head: &str, name: &str| match head {
        "SecurityProtocolType" => matches!(name, "Ssl3" | "Tls" | "Tls11"),
        "SslProtocols" => matches!(name, "Ssl2" | "Ssl3" | "Tls" | "Tls11"),
        _ => false,
    };
    for n in f.nodes.clone() {
        match n.kind() {
            "member_access_expression" => {
                let Some((head, name)) = f.member(n) else {
                    continue;
                };
                if head.kind() == "identifier"
                    && legacy(f.text(head), name)
                    && head == strip(field(n, "expression")?)
                {
                    f.push(n, "csharp-legacy-tls");
                }
            }
            "qualified_name" | "member_binding_expression" | "alias_qualified_name"
                if ["SecurityProtocolType", "SslProtocols"]
                    .iter()
                    .any(|h| f.text(n).contains(h)) =>
            {
                return None;
            }
            _ => {}
        }
    }
    Some(())
}

fn mass_assignment(f: &mut File) -> R {
    let names = ["TryUpdateModelAsync", "TryUpdateModel", "UpdateModel"];
    if !f.has(&names) {
        return Some(());
    }
    for n in f.nodes.clone() {
        let Some(c) = f.call(n) else { continue };
        if !names.contains(&c.name) {
            continue;
        }
        if c.recv.is_some() || !c.plain {
            if c.recv
                .is_some_and(|r| r.kind() == "this" || r.kind() == "base")
            {
                return None;
            }
            if !c.plain && c.recv.is_none() {
                return None;
            }
            continue;
        }
        if c.generic && c.name != "TryUpdateModelAsync" {
            continue;
        }
        if matches!(c.args.len(), 1 | 2) {
            f.push(n, "csharp-mass-assignment");
        }
    }
    Some(())
}

fn xslt(f: &mut File) -> R {
    if !f.has(&["XsltSettings", "EnableScript", "EnableDocumentFunction"]) {
        return Some(());
    }
    for n in f.nodes.clone() {
        if let Some(new) = f.new_object(n)
            && new.ty == "XsltSettings"
            && new.args.len() == 2
        {
            if !new.plain {
                return None;
            }
            if f.is_bool(new.args[1], true)? || f.is_bool(new.args[0], true)? {
                f.push(n, "csharp-xslt-script");
            }
        }
        if n.kind() == "member_access_expression" && f.is_member(n, "XsltSettings", "TrustedXslt") {
            f.push(n, "csharp-xslt-script");
        }
    }
    for a in assignments(f) {
        if a.op != "=" || !matches!(a.name, "EnableScript" | "EnableDocumentFunction") {
            continue;
        }
        if !f.is_bool(a.right, true)? {
            continue;
        }
        match a.recv {
            Some(_) => f.push(a.node, "csharp-xslt-script"),
            None if a.name == "EnableScript" => match in_new(a.node)? {
                true => {
                    let new = f.new_object(creation(a.node)?)?;
                    if new.ty == "XsltSettings" {
                        f.push(a.node, "csharp-xslt-script");
                    } else if ancestors(a.node)
                        .any(|p| f.new_object(p).is_some_and(|o| o.ty == "XsltSettings"))
                    {
                        return None;
                    }
                }
                false => {
                    if ancestors(a.node)
                        .any(|p| f.new_object(p).is_some_and(|o| o.ty == "XsltSettings"))
                    {
                        return None;
                    }
                }
            },
            None => {}
        }
    }
    Some(())
}

fn developer_exception_page(f: &mut File) -> R {
    let names = [
        "UseDeveloperExceptionPage",
        "UseMigrationsEndPoint",
        "EnableDetailedErrors",
        "DetailedErrors",
    ];
    if !f.has(&names) {
        return Some(());
    }
    if odd_access(f, &names) {
        return None;
    }
    let mut found = Vec::new();
    for n in f.nodes.clone() {
        if let Some(c) = f.call(n)
            && matches!(
                c.name,
                "UseDeveloperExceptionPage" | "UseMigrationsEndPoint"
            )
            && c.recv.is_some()
        {
            if c.generic {
                continue;
            }
            found.push(n);
        }
    }
    for a in assignments(f) {
        if a.op == "="
            && a.recv.is_some()
            && matches!(a.name, "EnableDetailedErrors" | "DetailedErrors")
            && f.is_bool(a.right, true)?
        {
            found.push(a.node);
        }
    }
    for n in found {
        let mut guarded = false;
        for i in ancestors(n).filter(|a| a.kind() == "if_statement") {
            let condition = field(i, "condition")?;
            let text = f.text(condition);
            if ![
                "IsDevelopment",
                "IsEnvironment",
                "EnvironmentName",
                "IsAttached",
            ]
            .iter()
            .any(|k| text.contains(k))
            {
                continue;
            }
            let mut stack = vec![condition];
            let mut hit = false;
            while let Some(c) = stack.pop() {
                stack.extend(kids(c));
                if let Some(call) = f.call(c)
                    && call.recv.is_some()
                    && !call.generic
                    && (call.name == "IsDevelopment" && call.args.is_empty()
                        || call.name == "IsEnvironment")
                {
                    hit = true;
                }
                if c.kind() == "member_access_expression"
                    && (f.member(c).is_some_and(|(_, m)| m == "EnvironmentName")
                        || f.is_member(c, "Debugger", "IsAttached"))
                {
                    hit = true;
                }
                if matches!(
                    c.kind(),
                    "member_binding_expression" | "conditional_access_expression"
                ) {
                    return None;
                }
            }
            if !hit {
                return None;
            }
            guarded = true;
        }
        if !guarded {
            f.push(n, "aspnet-developer-exception-page");
        }
    }
    Some(())
}

fn small(f: &File, n: Node, limit: i128) -> Option<bool> {
    f.const_matches(n, |c| matches!(c, Const::Int(i) if *i < limit))
}

fn key_derivation(f: &mut File) -> R {
    if !f.has(&["Rfc2898DeriveBytes", "KeyDerivation"]) {
        return Some(());
    }
    for n in f.nodes.clone() {
        let (args, plain, position) = if let Some(new) = f.new_object(n)
            && new.ty == "Rfc2898DeriveBytes"
        {
            if !new.parens && new.init.is_some() {
                return None;
            }
            if new.plain && new.args.len() == 2 {
                f.push(n, "csharp-weak-key-derivation");
                continue;
            }
            (new.args, new.plain, 2)
        } else if let Some(c) = f.call(n)
            && c.name == "Pbkdf2"
            && let Some(recv) = c.recv
            && recv.kind() == "identifier"
            && matches!(f.text(recv), "Rfc2898DeriveBytes" | "KeyDerivation")
        {
            if c.generic {
                continue;
            }
            (
                c.args,
                c.plain,
                if f.text(recv) == "KeyDerivation" {
                    3
                } else {
                    2
                },
            )
        } else {
            continue;
        };
        if args.len() <= position {
            if !plain {
                return None;
            }
            continue;
        }
        if !plain {
            return None;
        }
        if small(f, args[position], 100_000)? {
            f.push(n, "csharp-weak-key-derivation");
        }
    }
    Some(())
}

/// `[Attr] class ...`, `[Attr] T M(...) { ... }` and `[Attr] T M(...) => e;`, reported from the
/// first attribute's name to the end of the declaration.
fn attributes(f: &mut File) -> R {
    if !f.has(&["ValidateInput", "IgnoreAntiforgeryToken"]) {
        return Some(());
    }
    for n in f.nodes.clone() {
        if n.kind() != "attribute" {
            continue;
        }
        let name = f.text(field(n, "name")?);
        let rule = match name {
            "ValidateInput" => "aspnet-request-validation-disabled",
            "IgnoreAntiforgeryToken" => "aspnet-csrf-disabled",
            _ => {
                if name.ends_with("ValidateInput") || name.ends_with("IgnoreAntiforgeryToken") {
                    return None;
                }
                continue;
            }
        };
        let args = kids(n).find(|k| k.kind() == "attribute_argument_list");
        if rule == "aspnet-request-validation-disabled" {
            let Some(args) = args else { continue };
            let mut list = kids(args);
            let (Some(arg), None) = (list.next(), list.next()) else {
                continue;
            };
            if field(arg, "name").is_some() || arg.child_count() != 1 {
                return None;
            }
            if !f.is_bool(kids(arg).next()?, false)? {
                continue;
            }
        }
        let list = n.parent()?;
        if list.kind() != "attribute_list"
            || kids(list).any(|k| k.kind() == "attribute_target_specifier")
        {
            return None;
        }
        let decl = list.parent()?;
        match decl.kind() {
            "class_declaration" | "struct_declaration" | "record_declaration" => {}
            "method_declaration" | "local_function_statement" => {
                field(decl, "body")?;
            }
            "constructor_declaration" => continue,
            _ => return None,
        }
        let first = kids(decl).find(|k| k.kind() == "attribute_list")?;
        if kids(first).any(|k| k.kind() == "attribute_target_specifier") {
            return None;
        }
        let start = kids(first).find(|k| k.kind() == "attribute")?;
        f.push_range(
            start.start_byte(),
            decl.end_byte(),
            start.start_position(),
            rule,
        );
    }
    Some(())
}

fn xml_entities(f: &mut File) -> R {
    if !f.has(&["DtdProcessing", "ProhibitDtd", "XmlResolver"]) {
        return Some(());
    }
    for a in assignments(f) {
        if a.op != "=" {
            continue;
        }
        let hit = match a.name {
            "DtdProcessing" => f.is_member(a.right, "DtdProcessing", "Parse"),
            "ProhibitDtd" => f.is_bool(a.right, false)?,
            "XmlResolver" => {
                let right = strip(a.right);
                f.new_object(right).is_some_and(|n| {
                    n.parens
                        && (n.ty == "XmlUrlResolver"
                            || a.recv.is_some() && n.ty == "XmlSecureResolver")
                }) || f.new_object(right).is_some_and(|n| !n.parens)
            }
            _ => false,
        };
        if !hit {
            continue;
        }
        if a.name == "XmlResolver" && f.new_object(strip(a.right)).is_some_and(|n| !n.parens) {
            return None;
        }
        match a.recv {
            Some(_) => f.push(a.node, "csharp-xml-external-entities"),
            None => {
                if in_new(a.node)? {
                    f.push(a.node, "csharp-xml-external-entities");
                }
            }
        }
    }
    Some(())
}

static PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(^|;)\s*(password|pwd)\s*=\s*[^;\s{'"]"#).unwrap());

fn hardcoded_secret(f: &mut File) -> R {
    let literal = |f: &File, n: Node| -> Option<bool> { f.is_literal(n) };
    // `Encoding.$E.GetBytes("...")`
    let bytes = |f: &File, n: Node| -> Option<bool> {
        let Some(c) = f.call(strip(n)) else {
            return Some(false);
        };
        if c.name != "GetBytes" || c.generic {
            return Some(false);
        }
        let Some(recv) = c.recv else {
            return Some(false);
        };
        let Some((head, _)) = f.member(recv) else {
            return Some(false);
        };
        if !(head.kind() == "identifier" && f.text(head) == "Encoding") {
            return Some(false);
        }
        if c.args.len() != 1 {
            return Some(false);
        }
        if !c.plain {
            return None;
        }
        literal(f, c.args[0])
    };
    let base64 = |f: &File, n: Node| -> Option<bool> {
        let Some(c) = f.call(strip(n)) else {
            return Some(false);
        };
        if c.name != "FromBase64String"
            || c.generic
            || !c.recv.is_some_and(|r| f.is_ident(r, "Convert"))
            || c.args.len() != 1
        {
            return Some(false);
        }
        if !c.plain {
            return None;
        }
        literal(f, c.args[0])
    };
    let any_new = f
        .nodes
        .iter()
        .any(|n| n.kind() == "object_creation_expression");
    if !any_new && !f.has(&["Key", "IV", "CreateEncryptor", "CreateDecryptor"]) {
        return Some(());
    }
    for n in f.nodes.clone() {
        if let Some(new) = f.new_object(n) {
            if !new.parens {
                continue;
            }
            let hit = match new.args.len() {
                1 => {
                    if !new.plain {
                        return None;
                    }
                    let arg = new.args[0];
                    bytes(f, arg)?
                        || new.ty == "SymmetricSecurityKey" && base64(f, arg)?
                        || new.ty == "Rfc2898DeriveBytes" && literal(f, arg)?
                        || f.const_matches(
                            arg,
                            |c| matches!(c, Const::Str(s) if PASSWORD.is_match(s)),
                        )?
                }
                0 => false,
                _ => {
                    if new.ty == "Rfc2898DeriveBytes" || new.ty == "NetworkCredential" {
                        if !new.plain {
                            return None;
                        }
                        new.ty == "Rfc2898DeriveBytes" && literal(f, new.args[0])?
                            || new.ty == "NetworkCredential" && literal(f, new.args[1])?
                    } else {
                        false
                    }
                }
            };
            if hit {
                f.push(n, "csharp-hardcoded-secret");
            }
        } else if let Some(c) = f.call(n)
            && matches!(c.name, "CreateEncryptor" | "CreateDecryptor")
            && c.recv.is_some()
            && !c.args.is_empty()
        {
            if c.generic {
                continue;
            }
            if !c.plain {
                return None;
            }
            if bytes(f, c.args[0])? {
                f.push(n, "csharp-hardcoded-secret");
            }
        }
    }
    for a in assignments(f) {
        if a.op != "=" || a.recv.is_none() || !matches!(a.name, "Key" | "IV") {
            continue;
        }
        if bytes(f, a.right)? || a.name == "Key" && base64(f, a.right)? {
            f.push(a.node, "csharp-hardcoded-secret");
        }
    }
    Some(())
}

/// `(...) => new T(...)` for one of `types`.
fn returns_new(f: &File, n: Node, types: &[&str]) -> Option<bool> {
    let n = strip(n);
    if n.kind() != "lambda_expression" {
        return Some(false);
    }
    let body = field(n, "body")?;
    if body.kind() == "block" {
        return if f.text(body).contains("new") {
            None
        } else {
            Some(false)
        };
    }
    Some(
        f.new_object(strip(body))
            .is_some_and(|o| o.parens && types.contains(&o.ty)),
    )
}

fn jwt(f: &mut File) -> R {
    if !f.has(&[
        "RequireSignedTokens",
        "SignatureValidator",
        "SigningCredentials",
    ]) {
        return Some(());
    }
    let validators = ["JwtSecurityToken", "JsonWebToken"];
    for a in assignments(f) {
        if a.op != "=" {
            continue;
        }
        let hit = match a.name {
            "RequireSignedTokens" => f.is_bool(a.right, false)?,
            "SignatureValidator" => returns_new(f, a.right, &validators)?,
            _ => false,
        };
        if !hit {
            continue;
        }
        match a.recv {
            Some(_) => f.push(a.node, "csharp-jwt-validation-disabled"),
            None => {
                if in_new(a.node)? {
                    f.push(a.node, "csharp-jwt-validation-disabled");
                }
            }
        }
    }
    for n in f.nodes.clone() {
        if let Some(new) = f.new_object(n)
            && new.ty == "SigningCredentials"
            && new.args.len() == 2
        {
            if !new.plain {
                return None;
            }
            if f.const_matches(
                new.args[1],
                |c| matches!(c, Const::Str(s) if s.eq_ignore_ascii_case("none")),
            )? {
                f.push(n, "csharp-jwt-validation-disabled");
            }
        }
    }
    Some(())
}

fn weak_hash(f: &mut File) -> R {
    let creations = [
        "MD5CryptoServiceProvider",
        "SHA1CryptoServiceProvider",
        "SHA1Managed",
        "MD5Cng",
        "SHA1Cng",
        "RIPEMD160Managed",
    ];
    let heads = [
        "MD5",
        "SHA1",
        "HashAlgorithm",
        "CryptoConfig",
        "IncrementalHash",
        "FormsAuthentication",
    ];
    if !f.has(&creations) && !f.has(&heads) {
        return Some(());
    }
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(MD5|SHA1?|System\.Security\.Cryptography\.(MD5|SHA1))$").unwrap()
    });
    static SHORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(MD5|SHA1?)$").unwrap());
    static FORMS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(MD5|SHA1)$").unwrap());
    for n in f.nodes.clone() {
        if let Some(new) = f.new_object(n) {
            if creations.contains(&new.ty) {
                if !new.parens {
                    return None;
                }
                f.push(n, "csharp-weak-hash");
            }
            continue;
        }
        let Some(c) = f.call(n) else { continue };
        let Some(recv) = c.recv.filter(|r| r.kind() == "identifier") else {
            continue;
        };
        let head = f.text(recv);
        if !heads.contains(&head) {
            continue;
        }
        if c.generic {
            continue;
        }
        let hit = match (head, c.name) {
            ("MD5" | "SHA1", "Create" | "HashData" | "HashDataAsync") => true,
            ("HashAlgorithm", "Create") | ("CryptoConfig", "CreateFromName")
                if c.args.len() == 1 =>
            {
                if !c.plain {
                    return None;
                }
                let re: &Regex = if head == "HashAlgorithm" {
                    &NAME
                } else {
                    &SHORT
                };
                f.const_matches(c.args[0], |c| matches!(c, Const::Str(s) if re.is_match(s)))?
            }
            ("IncrementalHash", "CreateHash") if c.args.len() == 1 => {
                if !c.plain {
                    return None;
                }
                f.is_member(c.args[0], "HashAlgorithmName", "MD5")
                    || f.is_member(c.args[0], "HashAlgorithmName", "SHA1")
            }
            ("FormsAuthentication", "HashPasswordForStoringInConfigFile") if c.args.len() == 2 => {
                if !c.plain {
                    return None;
                }
                f.const_matches(
                    c.args[1],
                    |c| matches!(c, Const::Str(s) if FORMS.is_match(s)),
                )?
            }
            _ => false,
        };
        if hit {
            f.push(n, "csharp-weak-hash");
        }
    }
    Some(())
}

/// `(...) => true`, `(...) => { return true; }`, `delegate { return true; }` and `x => true`.
fn accepts_all(f: &File, n: Node, delegate: bool) -> Option<bool> {
    let n = strip(n);
    let body = match n.kind() {
        "lambda_expression" => field(n, "body")?,
        "anonymous_method_expression" if delegate => kids(n).find(|k| k.kind() == "block")?,
        _ => return Some(false),
    };
    if body.kind() == "block" {
        let mut statements = kids(body);
        let (Some(s), None) = (statements.next(), statements.next()) else {
            return Some(false);
        };
        if s.kind() != "return_statement" {
            return Some(false);
        }
        return match kids(s).next() {
            Some(e) => literal_true(f, e),
            None => Some(false),
        };
    }
    literal_true(f, body)
}

fn literal_true(f: &File, n: Node) -> Option<bool> {
    let n = strip(n);
    match n.kind() {
        "boolean_literal" => Some(f.text(n) == "true"),
        "identifier" => {
            if f.is_bool(n, true)? {
                None
            } else {
                Some(false)
            }
        }
        _ => Some(false),
    }
}

fn tls_verification(f: &mut File) -> R {
    let names = [
        "ServerCertificateValidationCallback",
        "ServerCertificateCustomValidationCallback",
        "RemoteCertificateValidationCallback",
        "ServerCertificateValidationHandler",
    ];
    if !f.has(&names) {
        return Some(());
    }
    for a in assignments(f) {
        if !names.contains(&a.name) || !matches!(a.op, "=" | "+=") {
            continue;
        }
        let right = strip(a.right);
        let hit = accepts_all(f, right, true)?
            || f.is_member(
                right,
                "HttpClientHandler",
                "DangerousAcceptAnyServerCertificateValidator",
            );
        if !hit {
            continue;
        }
        match a.recv {
            Some(_) => f.push(a.node, "csharp-tls-verification-disabled"),
            None if a.op == "=" && in_new(a.node)? => {
                f.push(a.node, "csharp-tls-verification-disabled");
            }
            None => {}
        }
    }
    Some(())
}

fn weak_cipher(f: &mut File) -> R {
    let heads = ["DES", "TripleDES", "RC2", "SymmetricAlgorithm", "RSA"];
    let creations = [
        "DESCryptoServiceProvider",
        "TripleDESCryptoServiceProvider",
        "RC2CryptoServiceProvider",
        "TripleDESCng",
    ];
    let sized = [
        "RSACryptoServiceProvider",
        "RSACng",
        "DSACryptoServiceProvider",
    ];
    if !f.has(&heads)
        && !f.has(&creations)
        && !f.has(&sized)
        && !f.has(&["Mode", "EncryptEcb", "DecryptEcb", "KeySize"])
    {
        return Some(());
    }
    static CIPHER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^(DES|3?DES|TripleDES|RC2)$").unwrap());
    for n in f.nodes.clone() {
        if let Some(new) = f.new_object(n) {
            if creations.contains(&new.ty) {
                if !new.parens {
                    return None;
                }
                f.push(n, "csharp-weak-cipher");
            } else if sized.contains(&new.ty) && !new.args.is_empty() {
                if !new.plain {
                    return None;
                }
                if (new.ty != "RSACng" || new.args.len() == 1) && small(f, new.args[0], 2048)? {
                    f.push(n, "csharp-weak-cipher");
                }
            }
            continue;
        }
        let Some(c) = f.call(n) else { continue };
        if matches!(c.name, "EncryptEcb" | "DecryptEcb") && c.recv.is_some() {
            if c.generic {
                continue;
            }
            f.push(n, "csharp-weak-cipher");
            continue;
        }
        let Some(recv) = c.recv.filter(|r| r.kind() == "identifier") else {
            continue;
        };
        let head = f.text(recv);
        if !heads.contains(&head) || c.name != "Create" {
            continue;
        }
        if c.generic {
            continue;
        }
        let hit = match head {
            "DES" | "TripleDES" | "RC2" => true,
            "SymmetricAlgorithm" if c.args.len() == 1 => {
                if !c.plain {
                    return None;
                }
                f.const_matches(
                    c.args[0],
                    |c| matches!(c, Const::Str(s) if CIPHER.is_match(s)),
                )?
            }
            "RSA" if c.args.len() == 1 => {
                if !c.plain {
                    return None;
                }
                small(f, c.args[0], 2048)?
            }
            _ => false,
        };
        if hit {
            f.push(n, "csharp-weak-cipher");
        }
    }
    for a in assignments(f) {
        if a.op != "=" {
            continue;
        }
        match a.name {
            "Mode" if f.is_member(a.right, "CipherMode", "ECB") => match a.recv {
                Some(_) => f.push(a.node, "csharp-weak-cipher"),
                None => {
                    if in_new(a.node)? {
                        f.push(a.node, "csharp-weak-cipher");
                    }
                }
            },
            "KeySize" if a.recv.is_some() && small(f, a.right, 2048)? => {
                f.push(a.node, "csharp-weak-cipher")
            }
            _ => {}
        }
    }
    Some(())
}

/// Calls `x.M(...)` on a variable `x` that a declaration `x = new T(...)` before it, or a field
/// `T x = new T(...)` of an enclosing class, binds, for the types `ty` accepts.
fn bound_receiver<'a>(
    f: &File<'a>,
    call: Node<'a>,
    recv: Node<'a>,
    ty: &dyn Fn(&str) -> bool,
    field_type: &dyn Fn(&str) -> bool,
    implicit: bool,
) -> Option<bool> {
    let name = f.text(recv);
    let mut hit = false;
    for n in f.nodes.iter().copied() {
        let value = match n.kind() {
            "variable_declarator" if field(n, "name").is_some_and(|i| f.text(i) == name) => {
                super::initializer(n)
            }
            "assignment_expression" if field(n, "left").is_some_and(|l| f.is_ident(l, name)) => {
                (f.text(field(n, "operator")?) == "=")
                    .then(|| field(n, "right"))
                    .flatten()
            }
            _ => continue,
        };
        let Some(value) = value.map(strip) else {
            continue;
        };
        let created = match value.kind() {
            "object_creation_expression" => {
                let new = f.new_object(value)?;
                if !new.parens {
                    return None;
                }
                ty(new.ty)
            }
            "implicit_object_creation_expression" => implicit,
            _ => false,
        };
        if !created {
            continue;
        }
        let statement = if n.kind() == "variable_declarator" {
            n.parent()?.parent()?
        } else {
            n.parent()?
        };
        match statement.kind() {
            "local_declaration_statement" | "expression_statement" => {
                if value.kind() == "implicit_object_creation_expression" {
                    continue;
                }
                if statement.kind() == "local_declaration_statement"
                    && kids(kids(statement).find(|k| k.kind() == "variable_declaration")?)
                        .filter(|k| k.kind() == "variable_declarator")
                        .count()
                        > 1
                {
                    return None;
                }
                // `...` after the statement reaches every later statement of its block.
                let block = statement.parent()?;
                if within(call, block) && call.start_byte() >= statement.end_byte() {
                    hit = true;
                } else if within(call, statement) {
                    return None;
                }
            }
            "field_declaration" => {
                let declaration = n.parent()?;
                let fty = f.text(field(declaration, "type")?);
                if !field_type(fty) {
                    continue;
                }
                if kids(declaration)
                    .filter(|k| k.kind() == "variable_declarator")
                    .count()
                    > 1
                {
                    return None;
                }
                let class = statement.parent()?.parent()?;
                if within(call, class) {
                    hit = true;
                }
            }
            _ => {
                if within(call, statement) || call.start_byte() > statement.end_byte() {
                    return None;
                }
            }
        }
    }
    Some(hit)
}

static FORMATTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\w+\.)*(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)$").unwrap()
});

fn deserialization(f: &mut File) -> R {
    let names = [
        "BinaryFormatter",
        "SoapFormatter",
        "NetDataContractSerializer",
        "LosFormatter",
        "ObjectStateFormatter",
        "JavaScriptSerializer",
        "XmlSerializer",
        "TypeNameHandling",
    ];
    if !f.has(&names) {
        return Some(());
    }
    let read = |m: &str| {
        matches!(
            m,
            "Deserialize" | "UnsafeDeserialize" | "UnsafeDeserializeMethodResponse" | "ReadObject"
        )
    };
    for n in f.nodes.clone() {
        if let Some(c) = f.call(n) {
            let Some(recv) = c.recv else { continue };
            if !read(c.name) {
                continue;
            }
            if c.generic {
                continue;
            }
            if let Some(new) = f.new_object(recv) {
                if FORMATTER.is_match(new.ty) {
                    if !new.parens {
                        return None;
                    }
                    f.push(n, "csharp-unsafe-deserialization");
                }
                continue;
            }
            if recv.kind() != "identifier" {
                if f.member(recv)
                    .is_some_and(|(o, m)| o.kind() == "this" && f.ids.contains(m))
                {
                    return None;
                }
                continue;
            }
            let bound = bound_receiver(f, n, recv, &|t| FORMATTER.is_match(t), &|_| true, false)?;
            let typed = declared_type(f, recv)?.is_some_and(|t| match t {
                "BinaryFormatter" | "SoapFormatter" | "LosFormatter" | "ObjectStateFormatter" => {
                    c.name == "Deserialize"
                }
                "NetDataContractSerializer" => matches!(c.name, "Deserialize" | "ReadObject"),
                _ => false,
            });
            if bound || typed {
                f.push(n, "csharp-unsafe-deserialization");
            }
        } else if let Some(new) = f.new_object(n) {
            if !new.parens {
                continue;
            }
            let hit = match new.ty {
                "JavaScriptSerializer" if new.args.len() == 1 => {
                    if !new.plain {
                        return None;
                    }
                    f.new_object(strip(new.args[0])).is_some_and(|o| {
                        o.ty == "SimpleTypeResolver"
                            && o.parens
                            && o.args.is_empty()
                            && o.init.is_none()
                    })
                }
                "XmlSerializer" if !new.args.is_empty() => {
                    if !new.plain {
                        return None;
                    }
                    f.call(strip(new.args[0])).is_some_and(|c| {
                        c.name == "GetType"
                            && !c.generic
                            && c.recv.is_some_and(|r| f.is_ident(r, "Type"))
                    })
                }
                _ => false,
            };
            if hit {
                f.push(n, "csharp-unsafe-deserialization");
            }
        }
    }
    for a in assignments(f) {
        if a.op != "=" || a.name != "TypeNameHandling" {
            continue;
        }
        let right = strip(a.right);
        let Some((head, value)) = f.member(right) else {
            continue;
        };
        if !(head.kind() == "identifier" && f.text(head) == "TypeNameHandling")
            || !matches!(value, "All" | "Auto" | "Objects" | "Arrays")
        {
            continue;
        }
        match a.recv {
            Some(_) => f.push(a.node, "csharp-unsafe-deserialization"),
            None => {
                if !in_new(a.node)? {
                    continue;
                }
                let init = a.node.parent()?;
                let binder = kids(init).any(|m| {
                    m.kind() == "assignment_expression"
                        && field(m, "left")
                            .is_some_and(|l| matches!(f.text(l), "SerializationBinder" | "Binder"))
                        && field(m, "operator").is_some_and(|o| f.text(o) == "=")
                });
                // A binder in an enclosing initializer also excludes it.
                if ancestors(init)
                    .skip(1)
                    .any(|p| p.kind() == "initializer_expression")
                {
                    return None;
                }
                if !binder {
                    f.push(a.node, "csharp-unsafe-deserialization");
                }
            }
        }
    }
    Some(())
}

/// The type a variable was declared with, when one declaration in the file names it.
fn declared_type<'a>(f: &File<'a>, var: Node<'a>) -> Option<Option<&'a str>> {
    let name = f.text(var);
    let mut found = None;
    for n in f.nodes.iter().copied() {
        let ty = match n.kind() {
            "variable_declarator" if field(n, "name").is_some_and(|i| f.text(i) == name) => {
                field(n.parent()?, "type")
            }
            "parameter" if field(n, "name").is_some_and(|i| f.text(i) == name) => field(n, "type"),
            "declaration_expression"
            | "foreach_statement"
            | "catch_declaration"
            | "declaration_pattern"
                if f.text(n).contains(name) =>
            {
                return None;
            }
            _ => continue,
        };
        let ty = ty.map(|t| f.text(t)).unwrap_or("");
        if found.is_some_and(|t| t != ty) {
            return None;
        }
        found = Some(ty);
    }
    let found = found.filter(|t| *t != "var");
    if let Some(t) = found
        && t.contains('.')
        && FORMATTER.is_match(t)
    {
        return None;
    }
    Some(found)
}

static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^.*(token|secret|passw|passcode|nonce|otp|salt|apikey|api_key|sessionid|session_id|csrf|pin|key|iv|(reset|verify|verification|confirm|confirmation|auth|invite|invitation|access|login|onetime)_?code)\w*$").unwrap()
});
static SECRET_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^.*(token|secret|passw|passcode|nonce|otp|salt|apikey|sessionid|csrf|key|(reset|verify|verification|confirm|confirmation|auth|invite|invitation|access|login|onetime)_?code)\w*$").unwrap()
});
static SECRET_BUFFER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^.*(token|secret|nonce|salt|key|iv)\w*$").unwrap());

fn random(f: &mut File) -> R {
    if !f.has(&["Random"]) {
        return Some(());
    }
    let next = |m: &str| {
        matches!(
            m,
            "Next"
                | "NextBytes"
                | "NextDouble"
                | "NextInt64"
                | "NextSingle"
                | "GetItems"
                | "Shuffle"
        )
    };
    for n in f.nodes.clone() {
        let Some(c) = f.call(n) else { continue };
        let Some(recv) = c.recv else { continue };
        if !next(c.name) {
            continue;
        }
        let random = if let Some(new) = f.new_object(recv) {
            if new.ty == "Random" && !new.parens {
                return None;
            }
            new.ty == "Random"
        } else if recv.kind() == "member_access_expression" {
            if f.is_member(recv, "Random", "Shared") {
                true
            } else {
                if f.member(recv).is_some_and(|(o, _)| o.kind() == "this") {
                    return None;
                }
                false
            }
        } else if recv.kind() == "identifier" {
            bound_receiver(f, n, recv, &|t| t == "Random", &|t| t == "Random", true)?
        } else {
            false
        };
        if !random {
            continue;
        }
        if c.generic {
            continue;
        }
        if secret_context(f, n)? {
            f.push(n, "csharp-insecure-random");
        }
    }
    Some(())
}

fn secret_context(f: &File, call: Node) -> Option<bool> {
    if let Some(c) = f.call(call)
        && c.name == "NextBytes"
        && c.args.len() == 1
    {
        if !c.plain {
            return None;
        }
        if SECRET_BUFFER.is_match(f.text(c.args[0])) {
            return Some(true);
        }
    }
    for a in ancestors(call) {
        match a.kind() {
            "assignment_expression" => {
                if f.text(field(a, "operator")?) == "="
                    && SECRET_NAME.is_match(f.text(field(a, "left")?))
                {
                    return Some(true);
                }
            }
            "variable_declarator" => {
                let declaration = a.parent()?;
                if kids(declaration)
                    .filter(|k| k.kind() == "variable_declarator")
                    .count()
                    > 1
                {
                    return None;
                }
                if declaration.parent()?.kind() == "field_declaration"
                    || declaration.parent()?.kind() == "local_declaration_statement"
                {
                    if SECRET_NAME.is_match(f.text(field(a, "name")?)) {
                        return Some(true);
                    }
                } else {
                    return None;
                }
            }
            "method_declaration" | "local_function_statement" => {
                if SECRET_METHOD.is_match(f.text(field(a, "name")?)) {
                    return Some(true);
                }
            }
            "constructor_declaration"
            | "property_declaration"
            | "accessor_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration"
            | "indexer_declaration"
            | "destructor_declaration"
            | "event_declaration" => {
                let name = field(a, "name").map(|n| f.text(n)).unwrap_or("");
                if SECRET_METHOD.is_match(name) {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(false)
}

fn cors(f: &mut File) -> R {
    if f.src.contains("Access-Control-Allow-Credentials") {
        return None;
    }
    if !f.has(&["SetIsOriginAllowed"]) {
        return Some(());
    }
    let credentials = |f: &File, n: Node| {
        f.call(n).is_some_and(|c| {
            c.name == "AllowCredentials" && c.recv.is_some() && c.args.is_empty() && !c.generic
        })
    };
    for n in f.nodes.clone() {
        let Some(c) = f.call(n) else { continue };
        if c.name != "SetIsOriginAllowed" || c.recv.is_none() || c.args.len() != 1 {
            continue;
        }
        if c.generic {
            continue;
        }
        if !c.plain {
            return None;
        }
        if !accepts_all(f, c.args[0], false)? {
            continue;
        }
        let inside = ancestors(n).any(|a| credentials(f, a));
        let mut stack = vec![c.recv?];
        let mut before = false;
        while let Some(x) = stack.pop() {
            stack.extend(kids(x));
            before |= credentials(f, x);
        }
        if inside || before {
            f.push(n, "csharp-cors-any-origin-credentials");
        }
    }
    Some(())
}

fn filters(f: &mut File) -> R {
    if !f.has(&["IgnoreAntiforgeryTokenAttribute", "DisableAntiforgery"]) {
        return Some(());
    }
    for n in f.nodes.clone() {
        let Some(c) = f.call(n) else { continue };
        let Some(recv) = c.recv else { continue };
        match c.name {
            "Add" if f.member(recv).is_some_and(|(_, m)| m == "Filters") => {
                if c.generic {
                    let function = field(n, "function")?;
                    if f.text(function)
                        .ends_with("Add<IgnoreAntiforgeryTokenAttribute>")
                    {
                        f.push(n, "aspnet-csrf-disabled");
                    }
                    continue;
                }
                if c.args.len() != 1 {
                    continue;
                }
                if !c.plain {
                    return None;
                }
                if let Some(new) = f.new_object(strip(c.args[0]))
                    && new.ty == "IgnoreAntiforgeryTokenAttribute"
                {
                    if !new.parens {
                        return None;
                    }
                    f.push(n, "aspnet-csrf-disabled");
                }
            }
            "DisableAntiforgery" if c.args.is_empty() => {
                if c.generic {
                    continue;
                }
                let map_get = f
                    .call(recv)
                    .is_some_and(|m| m.name == "MapGet" && m.recv.is_some() && !m.generic);
                if !map_get {
                    f.push(n, "aspnet-csrf-disabled");
                }
            }
            _ => {}
        }
    }
    Some(())
}
