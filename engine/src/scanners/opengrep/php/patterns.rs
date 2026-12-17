use super::{Argument, ArrayElement, Check, DTD, Expr, Literal, NOENT, PASSWORD, Span, string};
use mago_span::HasSpan;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn password(name: &str) -> bool {
    static PASSWORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^\$(pass(word|wd)?|pwd|\w+_password)$").unwrap());
    PASSWORD.is_match(name)
}
pub(super) fn sensitive(name: &str) -> bool {
    static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)token|secret|passw|nonce|salt|otp|api_?key|session_?id|csrf|reset|verif|invite|activation").unwrap()
    });
    SENSITIVE.is_match(name)
}

fn weak(cipher: &str) -> bool {
    static WEAK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(des|des-.*|rc2.*|rc4.*|bf.*|blowfish.*|cast5.*|idea.*|seed.*|.*-ecb)$")
            .unwrap()
    });
    WEAK.is_match(cipher)
}

fn nonconstant(e: &Expr<'_>) -> bool {
    matches!(
        e.unparenthesized(),
        Expr::Array(_)
            | Expr::LegacyArray(_)
            | Expr::Call(_)
            | Expr::Access(super::Access::Property(_))
    )
}

fn number(e: &Expr<'_>, value: u64) -> bool {
    matches!(e.unparenthesized(), Expr::Literal(Literal::Integer(i)) if i.value == Some(value))
}

fn boolean(e: &Expr<'_>) -> Option<bool> {
    match e.unparenthesized() {
        Expr::Literal(Literal::False(_)) => Some(false),
        Expr::Literal(Literal::True(_)) => Some(true),
        _ => None,
    }
}

fn disabled(e: &Expr<'_>, wanted: &[&str], only: bool) -> Option<bool> {
    let Some(items) = e.unparenthesized().get_array_like_elements() else {
        return Some(false);
    };
    if only && items.len() != 1 {
        return Some(false);
    }
    for item in items {
        if let ArrayElement::KeyValue(k) = item
            && string(k.key).is_some_and(|s| wanted.contains(&s))
        {
            if !k.value.is_literal() && !nonconstant(k.value) {
                return None;
            }
            if k.value.is_false() {
                return Some(true);
            }
        }
    }
    Some(false)
}

impl<'a> Check<'a> {
    fn unassigned_parameter(&self, e: &Expr<'a>) -> bool {
        let name = self.text(e);
        self.scope.params.contains(name) && !self.scope.vars.contains_key(name)
    }

    pub(super) fn array(&mut self, e: &Expr<'a>) -> Option<()> {
        for item in e.get_array_like_elements()? {
            let ArrayElement::KeyValue(k) = item else {
                continue;
            };
            if nonconstant(k.value) {
                continue;
            }
            let value = match string(k.key) {
                Some("verify_peer" | "verify_peer_name" | "verify") => false,
                Some("allow_self_signed") => true,
                None if !k.key.is_literal() && !nonconstant(k.key) => {
                    if !self.unassigned_parameter(k.key) {
                        self.dynamic_key = true;
                    }
                    continue;
                }
                _ => continue,
            };
            if !k.value.is_literal() {
                return None;
            }
            if boolean(k.value) == Some(value) {
                let span = match e {
                    Expr::LegacyArray(a) => a.left_parenthesis.join(a.right_parenthesis),
                    _ => e.span(),
                };
                self.emit(span, "php-tls-verification-disabled");
                break;
            }
        }
        Some(())
    }

    pub(super) fn patterns(
        &mut self,
        target: &str,
        name: &str,
        args: &[Argument<'a>],
        span: Span,
    ) -> Option<()> {
        let n = args.len();
        let arg = |i: usize| args[i].value().unparenthesized();
        match (target, name) {
            ("", "unserialize") => {
                if n != 2 || !disabled(arg(1), &["allowed_classes"], true)? {
                    self.emit(span, "php-unsafe-deserialization");
                }
            }
            ("", "extract")
                if n > 0
                    && matches!(
                        self.text(arg(0)),
                        "$_GET" | "$_POST" | "$_REQUEST" | "$_COOKIE"
                    ) =>
            {
                self.emit(span, "php-extract-request")
            }
            ("", "parse_str") if n == 1 => self.emit(span, "php-extract-request"),
            ("", "libxml_disable_entity_loader") if n == 1 => {
                if !arg(0).is_literal() {
                    return None;
                }
                if arg(0).is_false() {
                    self.emit(span, "php-xml-external-entities")
                }
            }
            ("", "simplexml_load_string" | "simplexml_load_file")
                if n >= 3 && self.flags(arg(2)) & NOENT != 0 =>
            {
                self.emit(span, "php-xml-external-entities")
            }
            ("->", "loadxml" | "load") if n == 2 => {
                if self.flags(arg(1)) & NOENT != 0
                    || name == "loadxml" && self.flags(arg(1)) & DTD != 0
                {
                    self.emit(span, "php-xml-external-entities")
                }
            }
            ("", "md5" | "sha1" | "md5_file" | "sha1_file" | "hash" | "hash_hmac" | "crypt") => {
                if matches!(name, "md5" | "sha1" | "md5_file" | "sha1_file")
                    || matches!(name, "hash" | "hash_hmac")
                        && n > 0
                        && !self.unassigned_parameter(arg(0))
                        && matches!(string(arg(0))?, "md5" | "sha1")
                {
                    self.emit(span, "php-weak-hash");
                }
                let data = match name {
                    "md5" | "sha1" if n == 1 => Some(arg(0)),
                    "crypt" if n > 0 => Some(arg(0)),
                    "hash" if n >= 2 => Some(arg(1)),
                    _ => None,
                };
                if data.is_some_and(|e| self.flags(e) & PASSWORD != 0) {
                    self.emit(span, "php-password-fast-hash")
                }
            }
            ("", "openssl_encrypt" | "openssl_decrypt")
                if n >= 2 && !nonconstant(arg(1)) && weak(string(arg(1))?) =>
            {
                self.emit(span, "php-weak-cipher")
            }
            ("", "mcrypt_encrypt" | "mcrypt_decrypt") => self.emit(span, "php-weak-cipher"),
            ("Http", "withoutverifying") if n == 0 => {
                self.emit(span, "php-tls-verification-disabled")
            }
            ("Http", "withoptions") if n == 1 && disabled(arg(0), &["verify"], true)? => {
                self.emit(span, "php-tls-verification-disabled")
            }
            ("", "ini_set") if n == 2 => {
                // Opengrep folds assignments but doesn't enumerate foreach keys.
                if let Expr::Binary(b) = arg(0)
                    && b.operator.is_concatenation()
                    && string(b.lhs).is_some()
                    && self.scope.foreach_key == Some(self.text(b.rhs))
                    && !self.scope.vars.contains_key(self.text(b.rhs))
                {
                    return Some(());
                }
                match string(arg(0))? {
                    "display_errors" | "session.cookie_secure" | "session.cookie_httponly"
                        if !arg(1).is_literal() =>
                    {
                        return None;
                    }
                    "display_errors"
                        if matches!(string(arg(1)), Some("1" | "On"))
                            || number(arg(1), 1)
                            || arg(1).is_true() =>
                    {
                        self.emit(span, "php-display-errors")
                    }
                    "session.cookie_secure" | "session.cookie_httponly"
                        if string(arg(1)) == Some("0") || number(arg(1), 0) =>
                    {
                        self.emit(span, "php-cookie-insecure")
                    }
                    _ => {}
                }
            }
            ("", "setcookie") => {
                if n >= 6 && !arg(5).is_literal() || n == 7 && !arg(6).is_literal() {
                    return None;
                }
                if n >= 6 && arg(5).is_false()
                    || n == 7 && arg(6).is_false()
                    || n == 3 && disabled(arg(2), &["secure", "httponly"], false)?
                {
                    self.emit(span, "php-cookie-insecure")
                }
            }
            ("", "curl_setopt") if n == 3 => {
                let rule = match self.text(arg(1)).trim_start_matches('\\') {
                    "CURLOPT_SSL_VERIFYPEER" => "php-curl-peer",
                    "CURLOPT_SSL_VERIFYHOST" => "php-curl-host",
                    _ => return Some(()),
                };
                if !arg(2).is_literal() {
                    return None;
                }
                if arg(2).is_false() || number(arg(2), 0) {
                    self.emit(self.statement?, rule)
                }
            }
            _ => {}
        }
        Some(())
    }
}
