use super::*;

const PEER: &str = "ruby-openssl-peer";
const COOKIE: &str = "ruby-cookie-insecure";
const CSRF: &str = "rails-csrf-disabled";
const CORS: &str = "ruby-cors-any-origin-credentials";

static RANDOM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|secret|passw|passcode|nonce|otp|salt|api_?key|session_?id|csrf|(reset|verify|verification|confirm|confirmation|auth|invite|invitation|access|login|one_?time)_?code)\w*$").unwrap()
});
static CIPHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(des|des3|des-|rc2|rc4|bf|blowfish|cast|idea|seed)|-ecb$").unwrap()
});
static PATH_HELPER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\w+_(path|url)(\(.*\))?$").unwrap());
static CONSTANT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Za-z0-9_]*(::[A-Z][A-Za-z0-9_]*)*$").unwrap());
pub(super) fn constant(n: &Node<'_>) -> bool {
    CONSTANT.is_match(text(n))
}

fn html_unsafe(n: &Node<'_>) -> bool {
    if n.as_string_node().is_some()
        || n.as_interpolated_string_node().is_some()
        || constant(n)
        || PATH_HELPER.is_match(text(n))
    {
        return false;
    }
    if let Some(c) = n.as_call_node() {
        if c.receiver().is_some()
            && c.arguments().is_none()
            && matches!(
                c.name().as_slice(),
                b"to_i" | b"to_json" | b"size" | b"length" | b"count"
            )
        {
            return false;
        }
        return !matches!(
            (receiver(&c), string(c.name().as_slice())),
            ("" | "ERB::Util", "html_escape" | "h")
                | ("CGI", "escapeHTML")
                | ("Rack::Utils", "escape_html")
                | (
                    "",
                    "sanitize"
                        | "strip_tags"
                        | "content_tag"
                        | "tag"
                        | "link_to"
                        | "button_to"
                        | "image_tag"
                        | "safe_join"
                        | "render"
                        | "t"
                )
                | ("tag", _)
        );
    }
    true
}

fn unsafe_html(n: &Node<'_>) -> bool {
    if let Some(s) = n.as_interpolated_string_node() {
        return interpolations(s.parts()).any(|x| html_unsafe(&x));
    }
    if let Some(p) = n.as_parentheses_node() {
        return p
            .body()
            .and_then(|b| b.as_statements_node())
            .and_then(|s| s.body().last())
            .is_some_and(|b| unsafe_html(&b));
    }
    if let Some(c) = n.as_call_node()
        && c.name().as_slice() == b"+"
        && let (Some(a), Some(b)) = (c.receiver(), arg(&c))
    {
        return literal(&a).is_some() && html_unsafe(&b)
            || literal(&b).is_some() && html_unsafe(&a);
    }
    false
}

fn data<'a>(n: &Node<'a>) -> Option<&'a str> {
    if let Some(x) = literal(n) {
        return (!x.contains('\\')).then_some(x);
    }
    if matches!(
        n,
        Node::ConstantPathNode { .. } | Node::ParenthesesNode { .. }
    ) || method(n) == "+"
    {
        return None;
    }
    Some("")
}

fn flag<'a>(n: &Node<'a>) -> Option<&'a str> {
    if matches!(
        n,
        Node::LocalVariableReadNode { .. }
            | Node::ConstantReadNode { .. }
            | Node::InstanceVariableReadNode { .. }
            | Node::ParenthesesNode { .. }
            | Node::IfNode { .. }
    ) {
        return None;
    }
    Some(text(n))
}

fn cookie(n: &Node<'_>) -> Option<bool> {
    for (k, v) in pairs(n) {
        if matches!(symbol(&k), "secure" | "httponly") && flag(&v)? == "false" {
            return Some(true);
        }
    }
    Some(false)
}

impl<'a> Check<'a> {
    fn random_context(&self) -> bool {
        self.stack.iter().rev().any(|(n, _)| {
            if let Some(d) = n.as_def_node() {
                return d.receiver().is_none() && RANDOM.is_match(string(d.name().as_slice()));
            }
            let name = if let Some(a) = n.as_local_variable_write_node() {
                string(a.name().as_slice())
            } else if let Some(a) = n.as_constant_write_node() {
                string(a.name().as_slice())
            } else if let Some(a) = n.as_class_variable_write_node() {
                string(a.name().as_slice())
            } else if let Some(a) = n.as_global_variable_write_node() {
                string(a.name().as_slice())
            } else if let Some(a) = n.as_instance_variable_write_node() {
                string(a.name().as_slice())
            } else if let Some(a) = n.as_call_node()
                && a.is_attribute_write()
            {
                string(a.name().as_slice()).trim_end_matches('=')
            } else {
                return false;
            };
            RANDOM.is_match(name) || name.to_ascii_lowercase().contains("pin")
        })
    }

    fn inside(&self, f: impl Fn(&CallNode<'a>) -> bool) -> bool {
        self.stack
            .iter()
            .rev()
            .any(|(n, _)| n.as_call_node().is_some_and(|c| f(&c)))
    }

    pub(super) fn patterns(&mut self, c: &Call<'a>) -> Option<()> {
        let (obj, name) = (c.obj, c.name);
        let args = &c.args;
        let n = args.len();
        let test = self.path.ends_with("config/environments/test.rb");
        let prod = self.path.ends_with("config/environments/production.rb");
        let emit = |this: &mut Self, id| this.emit(&c.loc, id);
        if let Some(kws) = args.last()
            && kws.as_keyword_hash_node().is_some()
        {
            for (k, v) in pairs(kws) {
                let key = symbol(&k);
                let peer = match key {
                    "verify_mode" => text(&v) == "OpenSSL::SSL::VERIFY_NONE",
                    "verify_ssl" => matches!(flag(&v)?, "OpenSSL::SSL::VERIFY_NONE" | "false"),
                    "ssl_verify_peer" => flag(&v)? == "false",
                    "verify"
                        if obj == "HTTParty"
                            || obj.is_empty()
                                && matches!(
                                    name,
                                    "get"
                                        | "post"
                                        | "put"
                                        | "patch"
                                        | "delete"
                                        | "head"
                                        | "options"
                                        | "default_options"
                                        | "perform_request"
                                ) =>
                    {
                        flag(&v)? == "false"
                    }
                    "ssl" => {
                        let mut hit = false;
                        for (a, b) in pairs(&v) {
                            if symbol(&a) == "verify" && flag(&b)? == "false" {
                                hit = true;
                            }
                        }
                        hit
                    }
                    _ => false,
                };
                if peer {
                    emit(self, PEER)
                }
            }
        }
        if c.write {
            let value = args.last()?;
            match name {
                "verify_mode=" if text(value) == "OpenSSL::SSL::VERIFY_NONE" => emit(self, PEER),
                "verify=" if c.parent_method() == "ssl" && flag(value)? == "false" => {
                    emit(self, PEER)
                }
                "force_ssl=" if prod && obj == "config" && flag(value)? == "false" => {
                    emit(self, "rails-production-ssl")
                }
                "consider_all_requests_local=" if prod && flag(value)? == "true" => {
                    emit(self, "rails-production-debug-errors")
                }
                "allow_forgery_protection="
                    if !test
                        && c.parent_method() == "action_controller"
                        && flag(value)? == "false" =>
                {
                    emit(self, CSRF)
                }
                "default_substitute_entities=" | "default_load_external_dtd="
                    if obj == "LibXML::XML" && flag(value)? == "true" =>
                {
                    emit(self, "ruby-xml-external-entities")
                }
                "session_options=" if cookie(value)? => emit(self, COOKIE),
                "[]=" if n == 2 => {
                    if ((c.parent_method() == "ssl" && symbol(&args[0]) == "verify")
                        || (obj == "Excon.defaults" && symbol(&args[0]) == "ssl_verify_peer"))
                        && flag(value)? == "false"
                    {
                        emit(self, PEER)
                    }
                    if (obj == "cookies"
                        || c.receiver
                            .as_ref()
                            .and_then(|n| n.as_call_node())
                            .is_some_and(|m| receiver(&m) == "cookies"))
                        && cookie(value)?
                    {
                        emit(self, COOKIE)
                    }
                    if literal(&args[0])
                        .is_some_and(|s| s.eq_ignore_ascii_case("Access-Control-Allow-Origin"))
                        && text(value).starts_with("request.")
                    {
                        return None;
                    }
                }
                _ => {}
            }
        }
        let key = match (obj, name) {
            ("JWT", "encode" | "decode") | ("OpenSSL::HMAC", _) => args.get(1),
            (
                "ActiveSupport::MessageEncryptor"
                | "ActiveSupport::MessageVerifier"
                | "ActiveSupport::KeyGenerator",
                "new",
            )
            | (_, "secret_key_base=" | "secret_token=") => args.first(),
            _ => None,
        };
        if matches!(
            (obj, name),
            ("JWT", "encode" | "decode")
                | ("OpenSSL::Digest", "digest" | "hexdigest" | "new")
                | ("OpenSSL::Cipher" | "OpenSSL::Cipher::Cipher", "new")
        ) {
            for a in args {
                if self.scope().constants.contains(text(a))
                    || pairs(a).any(|(_, v)| self.scope().constants.contains(text(&v)))
                {
                    return None;
                }
            }
        }
        if let Some(key) = key
            && self.scope().constants.contains(text(key))
        {
            return None;
        }
        if let Some(key) = key
            && !test
            && !self.path.ends_with("config/environments/development.rb")
            && data(key)?.chars().count() >= 8
        {
            emit(self, "ruby-hardcoded-secret")
        }
        match (obj, name) {
            (
                "Digest::MD5" | "Digest::SHA1" | "OpenSSL::Digest::MD5" | "OpenSSL::Digest::SHA1",
                _,
            )
            | ("OpenSSL::Digest", "new" | "digest" | "hexdigest") => {
                let weak = if obj == "OpenSSL::Digest" {
                    if let Some(first) = args.first() {
                        let alg = data(first)?.to_ascii_lowercase();
                        matches!(alg.as_str(), "md5" | "sha1" | "md4")
                            || name == "new" && alg == "ripemd160"
                    } else {
                        false
                    }
                } else {
                    true
                };
                if weak
                    && !self.inside(|p| {
                        receiver(p) == "OpenSSL::HMAC"
                            && matches!(
                                string(p.name().as_slice()),
                                "digest" | "hexdigest" | "base64digest" | "new"
                            )
                    })
                {
                    emit(self, "ruby-weak-hash")
                }
            }
            (_, "new") if obj.starts_with("OpenSSL::Cipher") => {
                let weak = match obj {
                    "OpenSSL::Cipher" | "OpenSSL::Cipher::Cipher" if n > 0 => {
                        CIPHER.is_match(data(&args[0])?)
                    }
                    "OpenSSL::Cipher::DES"
                    | "OpenSSL::Cipher::RC4"
                    | "OpenSSL::Cipher::RC2"
                    | "OpenSSL::Cipher::BF" => true,
                    "OpenSSL::Cipher::AES" if n == 2 => {
                        symbol(&args[1]) == "ECB" || data(&args[1])? == "ECB"
                    }
                    "OpenSSL::Cipher::AES128"
                    | "OpenSSL::Cipher::AES192"
                    | "OpenSSL::Cipher::AES256" => n == 1 && c.first() == ":ECB",
                    _ => false,
                };
                if weak {
                    emit(self, "ruby-weak-cipher")
                }
            }
            ("JWT", "encode" | "decode") => {
                let mut weak = false;
                if let Some(a) = args.get(2) {
                    weak = if name == "decode" {
                        flag(a)? == "false"
                    } else {
                        data(a)?.eq_ignore_ascii_case("none")
                    }
                }
                if let Some(v) = c.keyword("algorithm") {
                    weak |= data(&v)?.eq_ignore_ascii_case("none")
                }
                if name == "decode"
                    && let Some(v) = c.keyword("algorithms")
                    && let Some(a) = v.as_array_node()
                {
                    for el in a.elements().iter() {
                        weak |= data(&el)? == "none";
                    }
                }
                if weak {
                    emit(self, "ruby-jwt-unverified")
                }
            }
            ("", "skip_forgery_protection" | "skip_before_action" | "skip_before_filter")
                if !test
                    && (name == "skip_forgery_protection"
                        || c.first() == ":verify_authenticity_token") =>
            {
                emit(self, CSRF)
            }
            ("", "set" | "enable")
                if c.first() == ":show_exceptions"
                    && ((name == "enable" && n == 1)
                        || (name == "set" && n == 2 && flag(&args[1])? != "false")) =>
            {
                if !self.inside(|p| {
                    p.name().as_slice() == b"configure"
                        && arg(p).is_some_and(|a| matches!(symbol(&a), "development" | "test"))
                }) {
                    emit(self, "sinatra-show-exceptions")
                }
            }
            (_, "set_cookie" | "session_store") if !obj.is_empty() && n >= 2 => {
                let last = args.last()?;
                if (last.as_keyword_hash_node().is_some() || name == "set_cookie" && n == 2)
                    && cookie(last)?
                {
                    emit(self, COOKIE)
                }
            }
            (_, "permit!") if !obj.is_empty() && n == 0 && c.parent_method() != "slice" => {
                emit(self, "rails-mass-assignment")
            }
            (
                _,
                "new"
                | "create"
                | "create!"
                | "build"
                | "update"
                | "update!"
                | "update_attributes"
                | "update_attributes!"
                | "assign_attributes"
                | "attributes="
                | "first_or_create"
                | "first_or_create!"
                | "first_or_initialize"
                | "find_or_create_by"
                | "find_or_create_by!"
                | "find_or_initialize_by"
                | "insert"
                | "insert_all"
                | "upsert"
                | "upsert_all",
            ) if !obj.is_empty() && !c.write => {
                if args.iter().any(|a| {
                    a.as_call_node().is_some_and(|m| {
                        m.arguments().is_none()
                            && (matches!(receiver(&m), "params" | "params()")
                                && matches!(
                                    m.name().as_slice(),
                                    b"to_unsafe_h" | b"to_unsafe_hash"
                                )
                                || m.name().as_slice() == b"to_unsafe_h"
                                    && m.receiver().and_then(|r| r.as_call_node()).is_some_and(
                                        |f| {
                                            matches!(receiver(&f), "params" | "params()")
                                                && f.name().as_slice() == b"require"
                                        },
                                    ))
                    })
                }) {
                    emit(self, "rails-mass-assignment")
                }
            }
            (_, "rand" | "bytes" | "sample" | "shuffle") => {
                let random = match name {
                    "sample" | "shuffle" => !obj.is_empty(),
                    "rand" if matches!(obj, "" | "Kernel") => true,
                    _ => {
                        obj == "Random"
                            || c.receiver
                                .as_ref()
                                .and_then(|x| x.as_call_node())
                                .is_some_and(|x| {
                                    receiver(&x) == "Random" && x.name().as_slice() == b"new"
                                })
                    }
                };
                if random
                    && self.random_context()
                    && !c
                        .keyword("random")
                        .is_some_and(|v| text(&v) == "SecureRandom")
                {
                    emit(self, "ruby-insecure-random")
                }
            }
            ("", "raw") | (_, "html_safe") => {
                let focus = if name == "raw" && n == 1 {
                    args.first()
                } else if name == "html_safe" && n == 0 {
                    c.receiver.as_ref()
                } else {
                    None
                };
                if let Some(x) = focus {
                    let hit = if let Some(s) = x.as_interpolated_string_node() {
                        interpolations(s.parts()).any(|p| html_unsafe(&p) && !self.fixed(&p))
                    } else {
                        unsafe_html(x)
                    };
                    if hit
                        && !self.fixed(x)
                        && !x
                            .as_parentheses_node()
                            .and_then(|p| p.body())
                            .and_then(|b| b.as_statements_node())
                            .and_then(|s| s.body().last())
                            .is_some_and(|p| self.fixed(&p))
                    {
                        emit(self, "ruby-unsafe-html-safe")
                    }
                }
            }
            (_, "noent" | "dtdload")
                if self.inside(|p| {
                    matches!(
                        (receiver(p), string(p.name().as_slice())),
                        ("Nokogiri", "XML") | ("Nokogiri::XML::Document", "parse")
                    ) && p.block().is_some()
                }) =>
            {
                emit(self, "ruby-xml-external-entities")
            }
            ("", "resource") if c.keyword("credentials").is_some_and(|v| text(&v) == "true") => {
                for (n, _) in self.stack.iter().rev() {
                    if let Some(a) = n.as_call_node()
                        && a.name().as_slice() == b"allow"
                        && let Some(body) = a
                            .block()
                            .and_then(|b| b.as_block_node())
                            .and_then(|b| b.body())
                            .and_then(|n| n.as_statements_node())
                    {
                        for item in body.body().iter() {
                            if let Some(o) = item.as_call_node()
                                && o.name().as_slice() == b"origins"
                            {
                                if o.block().is_some() {
                                    return None;
                                }
                                if arg(&o).is_some_and(|s| {
                                    matches!(
                                        text(&s),
                                        r#""*""#
                                            | "'*'"
                                            | "/.*/"
                                            | "/.+/"
                                            | "/^.*/"
                                            | "/^.+/"
                                            | "/^.*$/"
                                            | "/^.+$/"
                                            | "%r{.*}"
                                            | "%r{.+}"
                                    )
                                }) {
                                    emit(self, CORS);
                                    return Some(());
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        Some(())
    }
}
