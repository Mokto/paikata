use super::*;

fn shell_flag(text: &str) -> bool {
    matches!(text, "\"-c\"" | "\"/C\"" | "\"/c\"" | "\"-Command\"")
}

impl<'a> Check<'a> {
    pub(super) fn call(&mut self, n: Node<'a>, depth: usize) -> Option<Value> {
        let mut function = child(n, "function")?;
        let generic = function.kind() == "generic_function";
        let types = child(function, "type_arguments");
        if generic {
            function = child(function, "function")?;
        }
        let method = function.kind() == "field_expression";
        let mut receiver = Unknown;
        let name = if method {
            receiver = self.visit(child(function, "value")?, depth)?;
            Cow::Borrowed(self.text(child(function, "field")?))
        } else {
            if !matches!(function.kind(), "identifier" | "scoped_identifier") {
                self.visit(function, depth)?;
            }
            if let Some(path) = child(function, "path").filter(|p| p.kind() == "generic_type") {
                Cow::Owned(format!(
                    "{}::{}",
                    self.path(self.text(child(path, "type")?)),
                    self.text(child(function, "name")?)
                ))
            } else {
                self.path(self.text(function))
            }
        };
        let args = child(n, "arguments")?;
        let mut values = [Unknown; 2];
        let mut texts = [""; 2];
        let mut count = 0;
        for arg in args
            .named_children(&mut args.walk())
            .filter(|c| !c.is_extra())
        {
            let value = self.visit(arg, depth)?;
            if count < 2 {
                values[count] = value;
                texts[count] = self.text(arg);
            }
            count += 1;
        }
        let [arg, second] = values;
        let [text, _] = texts;
        let name = name.as_ref();
        if !self.following
            && name.is_empty()
            && function.kind() == "identifier"
            && count <= values.len()
            && values.contains(&Input)
        {
            return self.helper(
                self.text(function),
                values.map(|v| v == Input),
                count,
                depth,
            );
        }
        if method {
            if !self.following
                && !generic
                && let Some(i) = [
                    "danger_accept_invalid_certs",
                    "danger_accept_invalid_hostnames",
                ]
                .iter()
                .position(|&id| id == name)
            {
                self.tls_calls += 1;
                match (count, text) {
                    (1, "true") => {
                        if let Some(matches) = &mut self.legacy {
                            let pos = n.start_position();
                            matches.push(Match {
                                start: n.start_byte(),
                                end: n.end_byte(),
                                line: pos.row + 1,
                                column: pos.column + 1,
                                rule: super::super::RULES[i],
                            });
                        }
                    }
                    (1, "false") => (),
                    _ => self.legacy = None,
                }
            }
            let base = child(function, "value")?;
            if base.kind() == "identifier"
                && matches!(receiver, Shell | ShellCommand)
                && name == "arg"
            {
                self.set(
                    self.text(base),
                    if receiver == Shell && shell_flag(text) {
                        ShellCommand
                    } else {
                        Unknown
                    },
                );
            }
            return Some(match (receiver, name) {
                (
                    Request,
                    "uri" | "query_string" | "match_info" | "headers" | "path" | "body"
                    | "into_body",
                ) => Input,
                (
                    Input,
                    "path" | "query" | "get" | "to_str" | "into_inner" | "as_bytes" | "trim"
                    | "as_ref" | "as_str" | "to_owned" | "to_string" | "into" | "to_vec"
                    | "to_path_buf" | "to_lowercase" | "to_uppercase" | "to_ascii_lowercase"
                    | "to_ascii_uppercase" | "unwrap_or_default" | "unwrap_or" | "ok" | "ok_or"
                    | "parse",
                ) => {
                    if name == "parse"
                        && types
                            .and_then(first)
                            .is_some_and(|t| t.kind() == "primitive_type")
                    {
                        Unknown
                    } else {
                        Input
                    }
                }
                (_, "unwrap" | "expect" | "clone") => receiver,
                (Client, "get" | "post" | "put" | "patch" | "delete" | "head" | "request")
                    if (if name == "request" { second } else { arg }) == Input =>
                {
                    self.ssrf(n);
                    Unknown
                }
                (Client, "build" | "timeout" | "user_agent" | "redirect" | "default_headers") => {
                    Client
                }
                (Shell, "arg") if shell_flag(text) => ShellCommand,
                (ShellCommand, "arg") if arg == Input => {
                    self.report(
                        n,
                        "shell-injection",
                        78,
                        "Do not pass request data to a shell interpreter. Use a fixed executable and separate arguments.",
                    );
                    Unknown
                }
                (_, "join") if arg == Input => Input,
                (_, "join") if arg == EntryName => EntryName,
                (Temp, "join") if arg == Literal => Temp,
                (Validation, "insecure_disable_signature_validation") => {
                    self.report(
                        n,
                        "jwt-signature",
                        347,
                        "Verify the JWT signature with a trusted key before using claims.",
                    );
                    Unknown
                }
                (Session, "cookie_secure") if text == "false" => {
                    self.report(
                        n,
                        "session-secure",
                        614,
                        "Require HTTPS for the session cookie.",
                    );
                    Session
                }
                (Session, "cookie_http_only") if text == "false" => {
                    self.report(
                        n,
                        "session-http-only",
                        1004,
                        "Keep the session cookie inaccessible to scripts with HttpOnly.",
                    );
                    Session
                }
                (
                    Session,
                    "cookie_secure" | "cookie_http_only" | "cookie_name" | "cookie_path"
                    | "cookie_same_site",
                ) => Session,
                (WeakRandom, "fill_bytes") => {
                    if let Some(target) = first(args)
                        .and_then(|a| child(a, "value"))
                        .filter(|v| v.kind() == "identifier")
                    {
                        self.set(self.text(target), WeakRandom);
                    }
                    Unknown
                }
                (Archive, "by_index" | "by_name") => Entry,
                (TarEntry, "path") => EntryName,
                (EntryName, "into_owned" | "to_owned" | "to_path_buf") => EntryName,
                (TarEntry, "unpack") if arg == EntryName => {
                    self.archive(n);
                    Unknown
                }
                (OpenOptions | Creates, "create_new") => Unknown,
                (OpenOptions | Creates, "create") if text == "true" => Creates,
                (OpenOptions | Creates, "write" | "read" | "append" | "truncate") => receiver,
                (Creates, "open")
                    if arg == Temp || (arg == Literal && text.starts_with("\"/tmp/")) =>
                {
                    self.temp(n);
                    Unknown
                }
                (Postgres, "query" | "query_one" | "query_opt" | "execute" | "batch_execute")
                    if arg == Input =>
                {
                    self.sql(n);
                    Unknown
                }
                (Entry, "name") => EntryName,
                (Tls, "set_verify")
                    if self.path(text).as_ref() == "openssl::ssl::SslVerifyMode::NONE" =>
                {
                    self.report(
                        n,
                        "openssl-peer-verification",
                        295,
                        "Require peer certificate verification when connecting over TLS.",
                    );
                    Unknown
                }
                (Curl, "ssl_verify_peer") if text == "false" => {
                    self.report(
                        n,
                        "curl-peer-verification",
                        295,
                        "Keep cURL peer certificate verification enabled.",
                    );
                    Unknown
                }
                (Curl, "ssl_verify_host") if text == "false" => {
                    self.report(
                        n,
                        "curl-host-verification",
                        297,
                        "Verify the server hostname in the certificate.",
                    );
                    Unknown
                }
                (CString, "as_ptr")
                    if n.parent().is_some_and(|p| p.kind() == "let_declaration")
                        && child(function, "value")?.kind() == "call_expression" =>
                {
                    self.report(
                        n,
                        "dangling-c-string",
                        416,
                        "Bind the CString owner before taking its pointer and keep it alive throughout use.",
                    );
                    Unknown
                }
                (Uninit, "assume_init" | "assume_init_read") if !self.uninit_storage(n) => {
                    self.report(
                        n,
                        "assume-uninitialized",
                        457,
                        "Write a valid value before assuming initialization.",
                    );
                    Unknown
                }
                (Vector(_), "reserve" | "reserve_exact") if base.kind() == "identifier" => {
                    self.set(self.text(base), receiver);
                    Unknown
                }
                (Vector(initial), "set_len") => {
                    self.vector_length(n, initial, self.text(base), arg, first(args)?);
                    Unknown
                }
                (
                    WeakRandom,
                    "gen" | "r#gen" | "random" | "next_u32" | "next_u64" | "gen_range"
                    | "random_range" | "to_string" | "to_le_bytes" | "to_be_bytes" | "to_ne_bytes"
                    | "to_vec",
                ) => WeakRandom,
                (WeakRandom, "repeat" | "rotate_left" | "rotate_right")
                    if first(args).is_some_and(|a| a.kind() == "integer_literal") =>
                {
                    WeakRandom
                }
                _ => Unknown,
            });
        }
        let value = match name {
            "std::process::Command::new" | "tokio::process::Command::new" => {
                if arg == Input {
                    self.report(
                        n,
                        "command-program",
                        78,
                        "Select the executable from a fixed allowlist, not a request value.",
                    );
                }
                if matches!(
                    text,
                    "\"sh\""
                        | "\"/bin/sh\""
                        | "\"bash\""
                        | "\"/bin/bash\""
                        | "\"cmd\""
                        | "\"cmd.exe\""
                        | "\"powershell\""
                ) {
                    Shell
                } else {
                    Unknown
                }
            }
            "sqlx::query" | "sqlx::query_as" | "sqlx::query_scalar" | "sqlx::raw_sql"
            | "diesel::sql_query" | "diesel::dsl::sql"
                if arg == Input =>
            {
                self.sql(n);
                Unknown
            }
            "std::fs::OpenOptions::new" | "tokio::fs::OpenOptions::new" => OpenOptions,
            "std::fs::read"
            | "std::fs::read_to_string"
            | "std::fs::write"
            | "std::fs::remove_file"
            | "std::fs::File::open"
            | "std::fs::File::create"
            | "std::fs::File::create_new"
            | "tokio::fs::read"
            | "tokio::fs::read_to_string"
            | "tokio::fs::write"
            | "tokio::fs::remove_file"
            | "tokio::fs::File::open"
            | "tokio::fs::File::create" => {
                if arg == Input {
                    self.report(
                        n,
                        "path-traversal",
                        22,
                        "Map request values to allowed files and enforce containment under a trusted directory.",
                    );
                }
                let write = matches!(name.rsplit("::").next(), Some("write" | "create"));
                if write && (arg == Temp || (arg == Literal && text.starts_with("\"/tmp/"))) {
                    self.temp(n);
                }
                if (write || name.ends_with("::create_new")) && arg == EntryName {
                    self.archive(n);
                }
                Unknown
            }
            "String::from" | "std::string::String::from" if arg == Literal => Literal,
            "std::env::temp_dir" => Temp,
            "zip::ZipArchive::new" => Archive,
            "std::path::Path::new" | "std::path::PathBuf::from" | "Some" | "Ok" | "try!" => arg,
            "reqwest::get" | "reqwest::blocking::get" if arg == Input => {
                self.ssrf(n);
                Unknown
            }
            "reqwest::Client::new"
            | "reqwest::blocking::Client::new"
            | "reqwest::Client::builder"
            | "reqwest::blocking::Client::builder" => Client,
            "axum::response::Redirect::to"
            | "axum::response::Redirect::temporary"
            | "axum::response::Redirect::permanent"
            | "rocket::response::Redirect::to"
                if arg == Input =>
            {
                self.report(
                    n,
                    "open-redirect",
                    601,
                    "Map destinations to trusted local routes before redirecting.",
                );
                Unknown
            }
            "axum::response::Html" | "rocket::response::content::RawHtml" if arg == Input => {
                self.report(
                    n,
                    "reflected-xss",
                    79,
                    "Escape request values for the output context before rendering HTML.",
                );
                Unknown
            }
            "rkyv::access_unchecked" | "rkyv::from_bytes_unchecked" | "rkyv::archived_root"
                if arg == Input =>
            {
                self.report(
                    n,
                    "unchecked-archive",
                    502,
                    "Validate the archived representation before accessing untrusted bytes.",
                );
                Unknown
            }
            "std::str::from_utf8_unchecked"
            | "core::str::from_utf8_unchecked"
            | "String::from_utf8_unchecked"
            | "std::string::String::from_utf8_unchecked"
                if arg == Input =>
            {
                self.report(
                    n,
                    "unchecked-request-utf8",
                    20,
                    "Validate request bytes with from_utf8 before treating them as text.",
                );
                Unknown
            }
            "jsonwebtoken::Validation::new" | "jsonwebtoken::Validation::default" => Validation,
            "jsonwebtoken::EncodingKey::from_secret" | "jsonwebtoken::DecodingKey::from_secret"
                if arg == Literal =>
            {
                self.report(
                    n,
                    "literal-jwt-key",
                    321,
                    "Read the JWT signing or verification key from a secret store, not a source literal.",
                );
                Unknown
            }
            "actix_web::cookie::Key::from"
            | "cookie::Key::from"
            | "cookie::Key::derive_from"
            | "actix_web::cookie::Key::derive_from"
                if arg == Literal =>
            {
                self.report(
                    n,
                    "literal-cookie-key",
                    321,
                    "Load cookie key material from a secret store.",
                );
                Unknown
            }
            "actix_session::SessionMiddleware::builder" => Session,
            "md5::compute"
            | "md5::Md5::digest"
            | "md5::Md5::new"
            | "openssl::hash::MessageDigest::md5" => {
                self.report(
                    n,
                    "md5",
                    328,
                    "Do not rely on MD5 for collision resistance. Use SHA-256 or stronger for integrity.",
                );
                Unknown
            }
            "sha1::Sha1::digest" | "sha1::Sha1::new" | "openssl::hash::MessageDigest::sha1" => {
                self.report(
                    n,
                    "sha1",
                    328,
                    "Do not rely on SHA-1 for collision resistance. Use SHA-256 or stronger for integrity.",
                );
                Unknown
            }
            "openssl::symm::Cipher::des_cbc"
            | "openssl::symm::Cipher::des_ecb"
            | "openssl::symm::Cipher::des_ede3_cbc"
            | "openssl::symm::Cipher::rc4" => {
                self.report(
                    n,
                    "obsolete-cipher",
                    327,
                    "Replace DES, Triple DES and RC4 with authenticated encryption such as AES-GCM.",
                );
                Unknown
            }
            "openssl::symm::Cipher::aes_128_ecb"
            | "openssl::symm::Cipher::aes_192_ecb"
            | "openssl::symm::Cipher::aes_256_ecb" => {
                self.report(
                    n,
                    "aes-ecb",
                    327,
                    "ECB reveals repeated plaintext blocks. Use authenticated encryption with unique nonces.",
                );
                Unknown
            }
            "u32::from" | "u64::from" | "u128::from" if arg == WeakRandom => WeakRandom,
            "rand::rngs::StdRng::seed_from_u64"
                if arg == WeakRandom
                    || first(args).is_some_and(|a| a.kind() == "integer_literal") =>
            {
                WeakRandom
            }
            "std::process::id"
            | "fastrand::u64"
            | "fastrand::u32"
            | "fastrand::u128"
            | "fastrand::usize"
            | "rand::rngs::SmallRng::seed_from_u64"
            | "rand::rngs::SmallRng::from_os_rng" => WeakRandom,
            "openssl::ssl::SslConnector::builder" => Tls,
            "curl::easy::Easy::new" => Curl,
            "std::ffi::CString::new" | "alloc::ffi::CString::new" => CString,
            "std::ptr::null" | "std::ptr::null_mut" | "core::ptr::null" | "core::ptr::null_mut" => {
                Null
            }
            "std::slice::from_raw_parts"
            | "std::slice::from_raw_parts_mut"
            | "core::slice::from_raw_parts"
            | "core::slice::from_raw_parts_mut" => {
                if arg == Null {
                    self.report(
                        n,
                        "null-slice",
                        476,
                        "Use an empty slice or a non-null aligned pointer even when the slice length is zero.",
                    );
                } else if count == 2 && self.unchecked_length(n, args).is_some() {
                    self.report(
                        n,
                        "unchecked-slice-length",
                        805,
                        "The length can exceed the backing slice. Use checked slicing or validate the element count against the original length.",
                    );
                }
                Unknown
            }
            "std::mem::uninitialized" | "core::mem::uninitialized" => {
                self.uninitialized(n);
                Unknown
            }
            "std::mem::zeroed" | "core::mem::zeroed"
                if types
                    .and_then(first)
                    .is_some_and(|ty| matches!(ty.kind(), "reference_type" | "function_type")) =>
            {
                self.report(
                    n,
                    "zeroed-reference",
                    476,
                    "Construct a valid non-null reference or function pointer instead of zero initialization.",
                );
                Unknown
            }
            "std::mem::MaybeUninit::uninit" | "core::mem::MaybeUninit::uninit" => Uninit,
            "Vec::set_len" | "std::vec::Vec::set_len"
                if count == 2
                    && let Vector(initial) = arg =>
            {
                let buffer = first(args)?;
                let length = args
                    .named_children(&mut args.walk())
                    .filter(|c| !c.is_extra())
                    .nth(1)?;
                self.vector_length(
                    n,
                    initial,
                    self.text(child(buffer, "value").unwrap_or(buffer)),
                    second,
                    length,
                );
                Unknown
            }
            "Vec::with_capacity"
            | "std::vec::Vec::with_capacity"
            | "Vec::new"
            | "std::vec::Vec::new"
                if !self.text(function).contains("MaybeUninit")
                    && !n
                        .parent()
                        .filter(|p| p.kind() == "let_declaration")
                        .and_then(|p| child(p, "type"))
                        .is_some_and(|t| self.text(t).contains("MaybeUninit")) =>
            {
                Vector(0)
            }
            _ => Unknown,
        };
        Some(value)
    }

    fn vector_length(&mut self, n: Node, initial: usize, base: &str, value: Value, len: Node) {
        let grows = match value {
            Integer(Some(size)) => size > initial,
            _ => {
                len.kind() == "identifier"
                    && (initial == 0
                        || self
                            .reserved_tail(n, base, self.text(len), initial)
                            .is_some())
            }
        };
        if grows {
            self.report(
                n,
                "uninitialized-vector",
                457,
                "Initialize vector elements before exposing them through the length.",
            );
        }
    }

    fn reserved_tail(&self, mut n: Node, vec: &str, target: &str, initial: usize) -> Option<()> {
        while let Some(p) = n.parent() {
            match p.kind() {
                "expression_statement" | "unsafe_block" => n = p,
                "block" if n.prev_named_sibling().is_none() => n = p,
                "block" => break,
                _ => return None,
            }
        }
        let previous = first(n.prev_named_sibling()?)?;
        let f = child(previous, "function")?;
        let delta = first(child(previous, "arguments")?)?;
        (self.text(child(f, "value")?) == vec
            && matches!(self.text(child(f, "field")?), "reserve" | "reserve_exact")
            && child(delta, "operator")?.kind() == "-"
            && self.text(child(delta, "left")?) == target
            && self.text(child(delta, "right")?).parse::<usize>().ok()? == initial)
            .then_some(())
    }

    fn uninit_storage(&self, mut n: Node) -> bool {
        while let Some(parent) = n.parent() {
            match parent.kind() {
                "unsafe_block" | "parenthesized_expression" => n = parent,
                "block" if n.next_named_sibling().is_none() => n = parent,
                "let_declaration" => {
                    let Some(mut ty) = child(parent, "type") else {
                        return false;
                    };
                    if ty.kind() == "array_type"
                        && let Some(item) = child(ty, "element")
                    {
                        ty = item;
                    }
                    return ty.kind() == "generic_type"
                        && child(ty, "type").is_some_and(|t| {
                            matches!(
                                self.path(self.text(t)).as_ref(),
                                "std::mem::MaybeUninit" | "core::mem::MaybeUninit"
                            )
                        });
                }
                _ => break,
            }
        }
        false
    }

    fn unchecked_length(&self, mut n: Node, args: Node) -> Option<()> {
        let mut cursor = args.walk();
        let mut arguments = args.named_children(&mut cursor).filter(|a| !a.is_extra());
        let mut pointer = arguments.next()?;
        let mut length = arguments.next()?;
        // A preceding statement other than a binding we follow might have guarded the length.
        let mut budget = 64usize;
        while n.kind() != "function_item" {
            let parent = n.parent()?;
            match parent.kind() {
                "function_item"
                | "unsafe_block"
                | "expression_statement"
                | "return_expression"
                | "parenthesized_expression"
                | "let_declaration" => (),
                "block" => {
                    while let Some(prev) = n.prev_named_sibling() {
                        budget = budget.checked_sub(1)?;
                        n = prev;
                        if prev.is_extra() || prev.kind() == "use_declaration" {
                            continue;
                        }
                        if prev.kind() != "let_declaration" {
                            return None;
                        }
                        let name = self.text(child(prev, "pattern")?);
                        let value = child(prev, "value")?;
                        if name == self.text(pointer) {
                            pointer = value;
                        } else if name == self.text(length) {
                            length = value;
                        } else {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
            n = parent;
        }
        let method = child(pointer, "function")?;
        if !matches!(self.text(child(method, "field")?), "as_ptr" | "as_mut_ptr")
            || n.named_children(&mut n.walk()).any(|m| {
                m.kind() == "function_modifiers"
                    && m.children(&mut m.walk()).any(|t| t.kind() == "unsafe")
            })
        {
            return None;
        }
        let base = self.text(child(method, "value")?);
        let params = child(n, "parameters")?;
        let param = |name: &str| {
            params.named_children(&mut params.walk()).find_map(|p| {
                if self.text(child(p, "pattern")?) == name {
                    child(p, "type")
                } else {
                    None
                }
            })
        };
        let ty = param(base)?;
        let slice = child(ty, "type")?;
        let item = child(slice, "element")?;
        if ty.kind() != "reference_type"
            || slice.kind() != "array_type"
            || child(slice, "length").is_some()
            || item.kind() != "primitive_type"
        {
            return None;
        }
        let caller = |v: Node| param(self.text(v)).is_some_and(|t| self.text(t) == "usize");
        let positive = |v: Node| self.text(v).parse::<usize>().is_ok_and(|v| v > 0);
        let full = |v: Node| self.text(v).strip_suffix(".len()") == Some(base);
        let unchecked = match length.kind() {
            "identifier" => caller(length),
            "integer_literal" => positive(length),
            "binary_expression" if child(length, "operator")?.kind() == "+" => {
                let left = child(length, "left")?;
                let right = child(length, "right")?;
                full(left) && positive(right) || full(right) && positive(left)
            }
            "call_expression" => {
                let f = child(length, "function")?;
                let arg = first(child(length, "arguments")?)?;
                if f.kind() == "field_expression" && self.text(child(f, "field")?) == "max" {
                    let recv = child(f, "value")?;
                    full(recv) && caller(arg) || full(arg) && caller(recv)
                } else {
                    matches!(
                        self.path(self.text(f)).as_ref(),
                        "core::mem::size_of_val" | "std::mem::size_of_val"
                    ) && self.text(arg) == base
                        && !matches!(self.text(item), "i8" | "u8" | "bool")
                }
            }
            _ => false,
        };
        unchecked.then_some(())
    }

    fn temp(&mut self, n: Node) {
        self.report(
            n,
            "predictable-temp-file",
            377,
            "Create temporary files atomically with unpredictable names and restrictive permissions.",
        );
    }
    fn archive(&mut self, n: Node) {
        self.report(
            n,
            "archive-path",
            22,
            "Use an enclosed archive path and prevent symlink escapes before writing entries.",
        );
    }
    fn sql(&mut self, n: Node) {
        self.report(
            n,
            "sql-injection",
            89,
            "Use a fixed SQL statement and bind request values as parameters.",
        );
    }
    fn ssrf(&mut self, n: Node) {
        self.report(
            n,
            "ssrf",
            918,
            "Allow only trusted destinations and schemes for outgoing requests and revalidate redirects.",
        );
    }
}
