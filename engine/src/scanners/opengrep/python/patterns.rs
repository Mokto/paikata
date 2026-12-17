use super::{File, Match, Node, finding, literal};
use std::borrow::Cow;

pub(super) fn module(name: &str) -> bool {
    matches!(
        name,
        "requests"
            | "httpx"
            | "ssl"
            | "OpenSSL"
            | "OpenSSL.SSL"
            | "urllib3"
            | "subprocess"
            | "asyncio"
            | "os"
            | "django"
            | "django.http"
            | "django.shortcuts"
            | "django.template"
            | "django.urls"
            | "django.utils.http"
            | "html"
            | "django.utils"
            | "django.utils.html"
            | "django.utils.safestring"
            | "django.db"
            | "django.db.models"
            | "django.db.models.expressions"
            | "sqlalchemy"
            | "pandas"
            | "io"
            | "codecs"
            | "shutil"
            | "flask"
            | "starlette"
            | "fastapi"
            | "starlette.responses"
            | "fastapi.responses"
            | "pathlib"
            | "urllib"
            | "urllib.request"
            | "jinja2"
            | "mako"
            | "mako.template"
            | "markupsafe"
            | "bleach"
            | "pickle"
            | "_pickle"
            | "cPickle"
            | "dill"
            | "jsonpickle"
            | "shelve"
            | "marshal"
            | "joblib"
            | "yaml"
            | "torch"
            | "numpy"
            | "lxml"
            | "lxml.etree"
            | "xml"
            | "xml.sax"
            | "xml.sax.handler"
            | "hashlib"
            | "random"
            | "jwt"
            | "jose"
            | "jose.jwt"
            | "flask_cors"
            | "paramiko"
            | "paramiko.client"
            | "tempfile"
            | "builtins"
    ) || matches!(
        name.split('.').next(),
        Some("Crypto" | "Cryptodome" | "cryptography")
    )
}

pub(super) fn http_method(name: &str) -> bool {
    matches!(
        name,
        "get" | "head" | "options" | "post" | "put" | "patch" | "delete" | "request" | "stream"
    )
}

fn protocol(name: &str) -> bool {
    matches!(
        name.strip_prefix("ssl.").unwrap_or(name),
        "PROTOCOL_SSLv2" | "PROTOCOL_SSLv3" | "PROTOCOL_TLSv1" | "PROTOCOL_TLSv1_1"
    )
}

fn legacy(name: &str) -> bool {
    matches!(
        name.strip_prefix("OpenSSL.SSL.")
            .or_else(|| name.strip_prefix("SSL."))
            .unwrap_or(name),
        "SSLv2_METHOD" | "SSLv23_METHOD" | "SSLv3_METHOD" | "TLSv1_METHOD" | "TLSv1_1_METHOD"
    )
}

pub(super) fn simple_string(text: &str) -> Option<&str> {
    let quote = text.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    let s = text.strip_prefix(quote)?.strip_suffix(quote)?;
    (!s.contains([quote, '\\', '\n', '\r'])).then_some(s)
}

impl<'a> File<'a> {
    pub(super) fn qualified(&self, function: Node) -> Option<Cow<'a, str>> {
        let name = self.text(function);
        let head = name.split('.').next()?;
        if name.contains([' ', '\t', '\n', '\\', '(']) {
            let mut receiver = function;
            while let Some(object) = receiver.child_by_field_name("object") {
                receiver = object;
            }
            if receiver.kind() == "identifier" && receiver != function {
                let mut path = self.qualified(receiver)?.into_owned();
                while receiver != function {
                    receiver = receiver.parent()?;
                    path.push('.');
                    path.push_str(self.text(receiver.child_by_field_name("attribute")?));
                }
                return Some(Cow::Owned(path));
            }
            if receiver.kind() == "parenthesized_expression"
                && !matches!(
                    receiver.named_child(0)?.kind(),
                    "call"
                        | "binary_operator"
                        | "boolean_operator"
                        | "conditional_expression"
                        | "concatenated_string"
                        | "subscript"
                )
            {
                return None;
            }
        }
        if let Some(&(module, imported, offset)) = self.imports.get(head) {
            if function.start_byte() < offset {
                return None;
            }
            if imported.is_empty() {
                return Some(Cow::Owned(format!("{module}{}", &name[head.len()..])));
            }
            return Some(Cow::Owned(format!(
                "{module}.{imported}{}",
                &name[head.len()..]
            )));
        }
        Some(Cow::Borrowed(name))
    }

    pub(super) fn keyword(&self, args: Node<'a>, key: &str) -> Option<Node<'a>> {
        args.named_children(&mut args.walk()).find_map(|arg| {
            if arg.kind() == "keyword_argument"
                && self.text(arg.child_by_field_name("name")?) == key
            {
                arg.child_by_field_name("value")
            } else {
                None
            }
        })
    }

    pub(super) fn flag(&self, args: Node<'a>, key: &str, expected: bool) -> Option<bool> {
        match self.keyword(args, key).map(|v| v.kind()) {
            None => Some(false),
            Some("true") => Some(expected),
            Some("false") => Some(!expected),
            _ => None,
        }
    }

    pub(super) fn default_parameter(&mut self, node: Node<'a>) -> Option<()> {
        let value = self.text(node.child_by_field_name("value")?);
        if protocol(value) || legacy(value) {
            let function = node.parent()?.parent()?;
            if node.kind() != "default_parameter"
                || function.kind() != "function_definition"
                || function.parent()?.kind() == "decorated_definition"
            {
                return None;
            }
            self.matches
                .push(finding(function, "python-legacy-tls-default"));
        } else if value.contains("PROTOCOL_") || value.contains("_METHOD") {
            return None;
        }
        Some(())
    }

    pub(super) fn assignment(&mut self, node: Node<'a>) -> Option<()> {
        let target = node.child_by_field_name("left")?;
        let key = self.text(target);
        let Some(right) = node.child_by_field_name("right") else {
            return Some(());
        };
        if matches!(right.kind(), "dictionary" | "call") {
            return Some(());
        }
        let value = self.text(right);
        let production = self.path.ends_with("settings/production.py");
        let settings = self.path.ends_with("settings.py") || production;
        let in_settings = self.path.parent().is_some_and(|p| p.ends_with("settings"))
            && !matches!(
                self.path.file_name()?.to_str()?,
                "dev.py" | "development.py" | "local.py" | "test.py" | "tests.py" | "testing.py"
            );
        let field = target
            .child_by_field_name("attribute")
            .map(|n| self.text(n));
        let config = if target.kind() == "subscript"
            && target
                .child_by_field_name("value")?
                .child_by_field_name("attribute")
                .is_some_and(|n| self.text(n) == "config")
        {
            Some(simple_string(
                self.text(target.child_by_field_name("subscript")?),
            )?)
        } else {
            None
        };
        let rule = match (key, field, config) {
            ("SECURE_SSL_REDIRECT", _, _) if production => "django-production-redirect",
            ("SECURE_HSTS_SECONDS", _, _) if production => "django-production-hsts",
            ("SESSION_COOKIE_SECURE", _, _) if settings => "django-session-cookie-secure",
            ("SESSION_COOKIE_HTTPONLY", _, _) if settings => "django-session-cookie-httponly",
            ("CSRF_COOKIE_SECURE", _, _) if settings => "django-csrf-cookie-secure",
            ("DEBUG", _, _) if production => "django-production-debug",
            ("SECRET_KEY", _, _) if settings || in_settings => "django-hardcoded-secret-key",
            (_, _, Some("SESSION_COOKIE_SECURE")) => "flask-session-cookie-secure",
            (_, _, Some("SESSION_COOKIE_HTTPONLY")) => "flask-session-cookie-httponly",
            (_, Some("secret_key"), _) | (_, _, Some("SECRET_KEY")) => "flask-hardcoded-secret-key",
            (_, Some("debug"), _) | (_, _, Some("DEBUG")) => "flask-debug-enabled",
            (
                "CORS_ALLOW_CREDENTIALS" | "CORS_ALLOW_ALL_ORIGINS" | "CORS_ORIGIN_ALLOW_ALL",
                _,
                _,
            ) => {
                if node.parent()?.parent()?.kind() != "module" || !matches!(value, "True" | "False")
                {
                    return None;
                }
                if value == "True" {
                    if key == "CORS_ALLOW_CREDENTIALS" {
                        self.cors = true;
                    } else {
                        self.allow_all.push(node);
                    }
                }
                return Some(());
            }
            _ => return Some(()),
        };
        if node.child_by_field_name("type").is_some()
            || node.parent()?.kind() != "expression_statement"
        {
            return None;
        }
        let matched = match rule {
            "django-hardcoded-secret-key" | "flask-hardcoded-secret-key" => {
                !simple_string(value)?.is_empty()
            }
            "django-production-hsts" => match value {
                "0" => true,
                "1" | "True" | "False" => false,
                _ => return None,
            },
            _ if matches!(value, "True" | "False") => {
                (value == "True")
                    == matches!(rule, "django-production-debug" | "flask-debug-enabled")
            }
            _ => return None,
        };
        if matched {
            self.matches.push(finding(node, rule));
        }
        Some(())
    }

    pub(super) fn patterns(
        &self,
        call: Node<'a>,
        name: &str,
        method: &str,
        args: Node<'a>,
        out: &mut Vec<Match>,
        flows: &mut super::flow::Flows<'a>,
    ) -> Option<()> {
        let mut emit = |id| out.push(finding(call, id));
        let kw = |key| self.keyword(args, key);
        let flag = |key, value| self.flag(args, key, value);
        let first = || args.named_child(0);
        let text = |n| self.text(n);
        let count = args.named_child_count();
        let (receiver, leaf) = name.rsplit_once('.').unwrap_or(("", name));
        match (receiver, leaf) {
            ("requests", m) if http_method(m) && m != "stream" => {
                if flag("verify", false)? {
                    emit("python-disabled-tls-check");
                }
                if match kw("timeout") {
                    Some(t) => self.is_none(t)?,
                    None => !args
                        .named_children(&mut args.walk())
                        .any(|n| n.kind() == "dictionary_splat"),
                } {
                    emit("python-requests-timeout");
                }
            }
            ("httpx", m) if http_method(m) || matches!(m, "Client" | "AsyncClient") => {
                if flag("verify", false)? {
                    emit("python-httpx-tls");
                }
                if let Some(t) = kw("timeout")
                    && self.is_none(t)?
                {
                    emit("python-httpx-timeout");
                }
            }
            ("ssl", "wrap_socket") => {
                if let Some(version) = kw("ssl_version") {
                    if protocol(text(version)) {
                        emit("python-legacy-tls-protocol");
                    }
                } else if count < 6
                    && !args
                        .named_children(&mut args.walk())
                        .any(|n| n.kind() == "dictionary_splat")
                {
                    emit("python-implicit-tls-version");
                } else if count >= 6 {
                    return None;
                }
            }
            ("ssl", "SSLContext") if count == 1 && protocol(text(first()?)) => {
                emit("python-legacy-tls-protocol")
            }
            ("OpenSSL.SSL", "Context")
                if count == 1 && legacy(text(kw("method").or_else(first)?)) =>
            {
                emit("python-openssl-legacy-method")
            }
            ("ssl", "_create_unverified_context") => emit("python-unverified-context"),
            ("urllib3", "PoolManager") => {
                if let Some(value) = kw("cert_reqs")
                    && (text(value) == "ssl.CERT_NONE"
                        || simple_string(text(value))? == "CERT_NONE")
                {
                    emit("python-urllib3-tls");
                }
            }
            ("django.utils.safestring", "mark_safe" | "SafeString")
            | ("markupsafe" | "flask" | "jinja2", "Markup")
                if count == 1 =>
            {
                let arg = first()?;
                if !literal(arg) {
                    if arg.kind() == "binary_operator"
                        && arg.child_by_field_name("operator")?.kind() != "%"
                        && !arg
                            .named_children(&mut arg.walk())
                            .any(|n| n.kind() == "call")
                    {
                        return None;
                    }
                    if arg.kind() == "identifier" && !flows.dynamic_markup(self, arg)? {
                        return Some(());
                    }
                    if matches!(
                        arg.kind(),
                        "conditional_expression"
                            | "parenthesized_expression"
                            | "concatenated_string"
                            | "keyword_argument"
                    ) {
                        return None;
                    }
                    if arg.kind() != "call"
                        || !matches!(
                            self.qualified(arg.child_by_field_name("function")?)?
                                .as_ref(),
                            "django.utils.html.format_html" | "markupsafe.escape" | "bleach.clean"
                        )
                    {
                        emit("python-unsafe-markup");
                    }
                }
            }
            ("jinja2", "Environment" | "Template") if flag("autoescape", false)? => {
                emit("jinja2-autoescape-disabled")
            }
            ("pickle" | "cPickle" | "dill" | "marshal", "loads" | "load")
            | ("pickle", "Unpickler")
            | ("_pickle", "loads")
            | ("jsonpickle", "decode")
            | ("shelve", "open")
            | ("pandas", "read_pickle")
            | ("joblib", "load") => emit("python-pickle-deserialization"),
            ("yaml", "unsafe_load" | "unsafe_load_all") => emit("python-unsafe-yaml-load"),
            ("yaml", "load" | "load_all") => {
                if (count == 1 && first()?.kind() != "keyword_argument")
                    || kw("Loader").is_some_and(|v| {
                        matches!(
                            text(v).strip_prefix("yaml.").unwrap_or(text(v)),
                            "Loader" | "UnsafeLoader" | "CLoader" | "UnsafeCLoader"
                        )
                    })
                {
                    emit("python-unsafe-yaml-load");
                }
            }
            ("torch", "load") if !flag("weights_only", true)? => emit("python-torch-unsafe-load"),
            ("numpy", "load") if flag("allow_pickle", true)? => emit("python-torch-unsafe-load"),
            ("lxml.etree", "XMLParser")
                if flag("resolve_entities", true)?
                    || flag("no_network", false)?
                    || flag("load_dtd", true)? =>
            {
                emit("python-xml-external-entities")
            }
            (_, "setFeature") if count == 2 => {
                if matches!(
                    self.qualified(first()?)?.as_ref(),
                    "xml.sax.handler.feature_external_ges" | "xml.sax.handler.feature_external_pes"
                ) && text(args.named_child(1)?) == "True"
                {
                    emit("python-xml-external-entities");
                } else {
                    return None;
                }
            }
            ("hashlib", m) => {
                if matches!(m, "md5" | "sha1" | "new")
                    && !flag("usedforsecurity", false)?
                    && (m != "new"
                        || matches!(
                            simple_string(text(kw("name").or_else(first)?))?
                                .to_ascii_lowercase()
                                .as_str(),
                            "md4" | "md5" | "sha" | "sha1" | "sha-1" | "ripemd160"
                        ))
                {
                    emit("python-weak-hash");
                }
                if matches!(
                    m,
                    "md5"
                        | "sha1"
                        | "sha224"
                        | "sha256"
                        | "sha384"
                        | "sha512"
                        | "sha3_256"
                        | "sha3_512"
                        | "blake2b"
                        | "blake2s"
                ) {
                    if let Some(arg) = first()
                        && self.password(arg)?
                    {
                        emit("python-password-fast-hash");
                    }
                    if let Some(attribute) = call.parent().filter(|n| n.kind() == "attribute")
                        && text(attribute.child_by_field_name("attribute")?) == "update"
                    {
                        return None;
                    }
                }
            }
            ("Crypto.Hash.MD5" | "Crypto.Hash.SHA1", "new") => emit("python-weak-hash"),
            ("cryptography.hazmat.primitives.hashes", "MD5" | "SHA1") if count == 0 => {
                emit("python-weak-hash")
            }
            (
                "Crypto.Cipher.DES"
                | "Crypto.Cipher.DES3"
                | "Crypto.Cipher.ARC2"
                | "Crypto.Cipher.ARC4"
                | "Crypto.Cipher.Blowfish"
                | "Crypto.Cipher.CAST"
                | "Cryptodome.Cipher.DES"
                | "Cryptodome.Cipher.ARC4",
                "new",
            )
            | (
                "cryptography.hazmat.primitives.ciphers.algorithms",
                "TripleDES" | "ARC4" | "Blowfish" | "IDEA",
            )
            | ("cryptography.hazmat.primitives.ciphers.modes", "ECB") => emit("python-weak-cipher"),
            ("Crypto.Cipher.AES" | "Cryptodome.Cipher.AES", "new") if count >= 2 => {
                if self.qualified(args.named_child(1)?)? == format!("{receiver}.MODE_ECB") {
                    emit("python-weak-cipher");
                } else {
                    return None;
                }
            }
            (
                "random",
                "random" | "randint" | "randrange" | "choice" | "choices" | "sample"
                | "getrandbits" | "uniform" | "shuffle",
            ) => {
                let mut parent = call.parent()?;
                let key = loop {
                    match parent.kind() {
                        "assignment" => break text(parent.child_by_field_name("left")?),
                        "function_definition" => break text(parent.child_by_field_name("name")?),
                        "module" => return Some(()),
                        _ => parent = parent.parent()?,
                    }
                }
                .to_ascii_lowercase();
                if [
                    "token",
                    "secret",
                    "passw",
                    "nonce",
                    "salt",
                    "otp",
                    "api_key",
                    "apikey",
                    "session_id",
                    "sessionid",
                    "csrf",
                    "reset",
                    "verif",
                    "invite",
                    "activation",
                ]
                .iter()
                .any(|s| key.contains(s))
                {
                    if parent != call.parent()? || parent.kind() != "assignment" {
                        return None;
                    }
                    out.push(finding(parent, "python-insecure-random"));
                }
            }
            ("jwt", "encode" | "decode") => {
                if leaf == "decode" {
                    if kw("options").is_some() || kw("algorithms").is_some() {
                        return None;
                    }
                    if flag("verify", false)? {
                        emit("python-jwt-unverified");
                    }
                }
                if let Some(key) = kw("key").or_else(|| args.named_child(1))
                    && !simple_string(text(key))?.is_empty()
                {
                    emit("python-jwt-hardcoded-secret");
                }
            }
            ("jose.jwt", "get_unverified_claims") => emit("python-jwt-unverified"),
            (_, "update") if receiver.ends_with(".config") => {
                if let Some(value) = kw("SECRET_KEY")
                    && !simple_string(text(value))?.is_empty()
                {
                    emit("flask-hardcoded-secret-key");
                }
            }
            (_, "run") if !receiver.is_empty() && flag("debug", true)? => {
                emit("flask-debug-enabled")
            }
            ("flask_cors", "CORS") if count > 1 && flag("supports_credentials", true)? => {
                emit("python-cors-any-origin-credentials")
            }
            (_, "add_middleware") if flag("allow_credentials", true)? => {
                if let Some(list) = kw("allow_origins") {
                    if list.kind() != "list" {
                        return None;
                    }
                    if list.named_child_count() == 1
                        && simple_string(text(list.named_child(0)?))? == "*"
                    {
                        emit("python-cors-any-origin-credentials");
                    }
                }
            }
            (_, "set_missing_host_key_policy") if count == 1 => {
                let policy = kw("policy").or_else(first)?;
                let function = policy.child_by_field_name("function").unwrap_or(policy);
                if matches!(
                    self.qualified(function)?.as_ref(),
                    "paramiko.AutoAddPolicy"
                        | "paramiko.WarningPolicy"
                        | "paramiko.client.AutoAddPolicy"
                        | "paramiko.client.WarningPolicy"
                ) {
                    emit("python-ssh-auto-add-host-key");
                } else {
                    return None;
                }
            }
            ("tempfile", "mktemp") => emit("python-insecure-temp-file"),
            _ => {}
        }
        if ((module(receiver) && !matches!(receiver, "django.db" | "django.db.models"))
            || matches!(
                method,
                "add_middleware" | "setFeature" | "set_missing_host_key_policy"
            ))
            && (args.kind() != "argument_list"
                || args
                    .named_children(&mut args.walk())
                    .any(|n| n.kind() == "comment"))
        {
            return None;
        }
        Some(())
    }

    fn is_none(&self, node: Node) -> Option<bool> {
        match node.kind() {
            "none" => Some(true),
            "integer" | "float" | "tuple" | "call" => Some(false),
            _ => None,
        }
    }

    fn password(&self, mut arg: Node) -> Option<bool> {
        let expr = self.text(arg);
        if literal(arg)
            || (expr.is_ascii()
                && !expr
                    .as_bytes()
                    .windows(3)
                    .any(|s| s.eq_ignore_ascii_case(b"pwd") || s.eq_ignore_ascii_case(b"pas")))
        {
            return Some(false);
        }
        if arg.kind() == "call" {
            if arg.child_by_field_name("arguments")?.named_child_count() != 0 {
                return None;
            }
            arg = arg
                .child_by_field_name("function")?
                .child_by_field_name("object")?;
        }
        if !matches!(arg.kind(), "identifier" | "attribute") {
            return None;
        }
        let name = self.text(arg).to_ascii_lowercase();
        if name.contains(['(', ')', ' ']) {
            return None;
        }
        if name.contains('.')
            && name
                .split('.')
                .any(|s| matches!(s, "pass" | "password" | "passwd" | "passphrase" | "pwd"))
        {
            return None;
        }
        Some(matches!(
            name.as_str(),
            "pass" | "password" | "passwd" | "passphrase" | "pwd"
        ))
    }
}
