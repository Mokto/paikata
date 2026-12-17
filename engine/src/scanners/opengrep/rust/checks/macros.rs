use super::*;

impl Check<'_> {
    fn weak_format(&self, args: Node) -> Option<()> {
        let template = first(args)?;
        if !matches!(template.kind(), "string_literal" | "raw_string_literal") {
            return None;
        }
        let (_, slot) = self.text(template).split_once('{')?;
        let (slot, suffix) = slot.split_once('}')?;
        if slot.contains('{') || suffix.contains(['{', '}']) {
            return None;
        }
        let tail = self.src[template.end_byte()..args.end_byte() - 1]
            .trim()
            .trim_end_matches(',')
            .trim();
        let name = slot.split_once(':').map_or(slot, |(name, _)| name);
        if tail.is_empty() {
            return (self.value(name) == WeakRandom).then_some(());
        }
        if !matches!(name, "" | "0") {
            return None;
        }
        let arg = tail.strip_prefix(',')?.trim();
        (self.value(arg) == WeakRandom
            || arg
                .strip_suffix("()")
                .is_some_and(|p| self.path(p.trim()) == "std::process::id"))
        .then_some(())
    }

    pub(super) fn uninitialized(&mut self, n: Node) {
        self.report(
            n,
            "uninitialized-value",
            457,
            "Replace uninitialized values with MaybeUninit and initialize them before use.",
        );
    }

    fn invoked_template(&mut self, def: Node, args: Node, depth: usize) -> Option<()> {
        let contents = |node: Node| self.src[node.start_byte() + 1..node.end_byte() - 1].trim();
        for rule in def
            .named_children(&mut def.walk())
            .filter(|r| r.kind() == "macro_rule")
        {
            let pattern = contents(child(rule, "left")?);
            self.steps += 1 + pattern.len();
            if self.steps > 500_000 || Instant::now() >= self.deadline {
                return None;
            }
            if pattern.contains('$') {
                if def.named_child_count() != 2 {
                    break;
                }
            } else if pattern != contents(args) {
                continue;
            }
            if self.checked_rules.insert(rule.start_byte()) {
                let body = child(rule, "right")?;
                if self.text(body).contains("uninitialized") {
                    self.template(body, false, depth)?;
                }
            }
            break;
        }
        Some(())
    }

    fn template(&mut self, tree: Node, unsafe_block: bool, depth: usize) -> Option<()> {
        self.steps += tree.child_count() as usize;
        if depth >= 128 || self.steps > 500_000 || Instant::now() >= self.deadline {
            return None;
        }
        for token in tree
            .named_children(&mut tree.walk())
            .filter(|t| t.kind() == "token_tree")
        {
            let Some(prev) = token.prev_sibling() else {
                continue;
            };
            if prev.kind() == "!" || prev.is_extra() {
                continue;
            }
            if unsafe_block
                && self.text(token) == "()"
                && let Some(base) = self.uninit_path(prev)
            {
                self.uninitialized(base);
                if self.sites.len() > 4096 {
                    return None;
                }
            } else {
                self.template(token, unsafe_block || prev.kind() == "unsafe", depth + 1)?;
            }
        }
        Some(())
    }

    fn uninit_path<'t>(&self, mut end: Node<'t>) -> Option<Node<'t>> {
        if end.kind() == ">" {
            let ty = end.prev_sibling()?;
            if !matches!(ty.kind(), "primitive_type" | "token_tree" | "metavariable") {
                return None;
            }
            let open = ty.prev_sibling().filter(|n| n.kind() == "<")?;
            end = open
                .prev_sibling()
                .filter(|n| n.kind() == "::")?
                .prev_sibling()?;
        }
        if self.text(end) != "uninitialized" {
            return None;
        }
        let mut base = end;
        while let Some(colons) = base.prev_sibling().filter(|p| p.kind() == "::") {
            if end.end_byte() - base.start_byte() > 1024 {
                return None;
            }
            let prior = colons.prev_sibling()?;
            if prior.kind() == "identifier" {
                base = prior;
            } else if matches!(prior.kind(), "{" | "(" | "=" | ";" | ",") {
                base = colons;
                break;
            } else {
                return None;
            }
        }
        matches!(
            self.path(&self.src[base.start_byte()..end.end_byte()])
                .as_ref(),
            "std::mem::uninitialized" | "core::mem::uninitialized"
        )
        .then_some(base)
    }

    fn formatted_helper(&mut self, args: Node, depth: usize) -> Option<bool> {
        let Some(f) = args.prev_sibling().filter(|f| f.kind() == "identifier") else {
            return Some(false);
        };
        if !args
            .next_sibling()
            .is_some_and(|t| matches!(t.kind(), "," | ")" | "]" | "}"))
            || !f
                .prev_sibling()
                .is_some_and(|t| matches!(t.kind(), "," | "="))
        {
            return Some(false);
        }
        if args.child_count() > 6 {
            return Some(false);
        }
        let mut tokens = [""; 6];
        for (i, t) in args.children(&mut args.walk()).enumerate() {
            tokens[i] = t.kind();
        }
        let supported = matches!(
            &tokens[..args.child_count() as usize],
            ["(", "identifier", ")"]
                | ["(", "&", "identifier", ")"]
                | ["(", "identifier", ".", "identifier", ")"]
                | ["(", "&", "identifier", ".", "identifier", ")"]
        );
        if !supported || self.value(self.text(first(args)?)) != Input {
            return Some(false);
        }
        Some(self.helper(self.text(f), [true, false], 1, depth)? == Input)
    }

    pub(super) fn mac(&mut self, n: Node, depth: usize) -> Option<Value> {
        let raw = self.text(child(n, "macro")?);
        let name = self.path(raw);
        let format = matches!(name.as_ref(), "format" | "std::format" | "format_args");
        let log = matches!(
            name.as_ref(),
            "println"
                | "eprintln"
                | "dbg"
                | "log::info"
                | "log::debug"
                | "log::warn"
                | "log::error"
                | "tracing::info"
                | "tracing::debug"
                | "tracing::warn"
                | "tracing::error"
        );
        let vector = matches!(name.as_ref(), "vec" | "std::vec" | "alloc::vec");
        let def = self
            .scopes
            .iter()
            .rev()
            .find_map(|s| s.macros.get(raw).copied())
            .flatten();
        if !format && !log && !vector && def.is_none() {
            return Some(Unknown);
        }
        let args = n
            .named_children(&mut n.walk())
            .find(|c| c.kind() == "token_tree")?;
        if let Some(def) = def {
            self.invoked_template(def, args, depth)?;
            return Some(Unknown);
        }
        if vector {
            return Some(
                if args.child_count() == 5
                    && args.child(1)?.kind() == "integer_literal"
                    && args.child(2)?.kind() == ";"
                    && let Ok(count) = self.text(args.child(3)?).parse()
                {
                    Vector(count)
                } else {
                    Unknown
                },
            );
        }
        let mut input = false;
        let mut secret = false;
        let mut helper_input = false;
        let mut inspect = |id: &str, value: Value| {
            input |= value == Input;
            secret |= sensitive(id) && value != Label;
        };
        for arg in args.named_children(&mut args.walk()) {
            match arg.kind() {
                "token_tree" if format && !self.following => {
                    helper_input |= self.formatted_helper(arg, depth)?;
                }
                "identifier"
                    if arg
                        .next_sibling()
                        .is_some_and(|p| matches!(p.kind(), "," | ")" | "]" | "}")) =>
                {
                    let id = self.text(arg);
                    inspect(id, self.value(id))
                }
                "identifier" if format && self.value(self.text(arg)) == Input => {
                    inspect(self.text(arg), Input)
                }
                "string_literal" | "raw_string_literal" if Some(arg) == first(args) => {
                    if self.text(arg).contains("{{") {
                        continue;
                    }
                    for id in captures(self.text(arg)) {
                        inspect(id, self.value(id));
                    }
                }
                _ => (),
            }
        }
        if log && secret {
            self.report(
                n,
                "credential-log",
                532,
                "Keep raw credentials out of logs. Log a non-secret identifier instead.",
            );
        }
        Some(if format && (input || helper_input) {
            Input
        } else if format && self.weak_format(args).is_some() {
            WeakRandom
        } else {
            Unknown
        })
    }
}
