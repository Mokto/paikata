use super::view::{Entry, Index};
use ruff_python_ast::{
    Alias, ArgOrKeyword, Arguments, Expr, InterpolatedStringElement, ModModule, Number, Stmt,
    token::TokenKind,
};
use ruff_python_parser::Parsed;
use ruff_text_size::{Ranged, TextRange, TextSize};

// The policies need parents, fields and source order, not normalized names or
// decoded strings. Index those relationships while the Ruff AST is available.
struct Builder<'a> {
    src: &'a str,
    nodes: Vec<Entry>,
    parent: u32,
    parens: usize,
}

impl Index {
    pub(super) fn build(src: &str, parsed: &Parsed<ModModule>) -> Option<Self> {
        let mut parens = 0;
        for token in parsed.tokens().iter() {
            match token.kind() {
                TokenKind::Lpar => parens += 1,
                TokenKind::Semi => return None,
                _ => {}
            }
        }
        let mut b = Builder {
            src,
            nodes: Vec::with_capacity(parsed.tokens().len()),
            parent: 0,
            parens: 0,
        };
        b.start("module", "", TextRange::up_to(TextSize::of(src)));
        let mut comments = parsed
            .tokens()
            .iter()
            .filter(|t| t.kind() == TokenKind::Comment)
            .peekable();
        for stmt in parsed.suite() {
            while let Some(comment) = comments.next_if(|t| t.start() < stmt.start()) {
                b.leaf("comment", "", comment.range());
            }
            if comments.peek().is_some_and(|t| t.start() < stmt.end()) {
                return None;
            }
            b.statement(stmt)?;
        }
        for comment in comments {
            b.leaf("comment", "", comment.range());
        }
        b.finish();
        // Ruff elides grouping parentheses. They can change the range of a
        // finding and even whether the policy can handle the call natively.
        if b.parens != parens {
            return None;
        }
        let mut lines = vec![0];
        lines.extend(src.match_indices('\n').map(|(i, _)| i as u32 + 1));
        Some(Self {
            nodes: b.nodes,
            lines,
        })
    }
}

impl Builder<'_> {
    fn start(&mut self, kind: &'static str, field: &'static str, range: TextRange) {
        let parent = self.parent;
        self.parent = self.nodes.len() as u32;
        self.nodes.push(Entry {
            kind,
            field,
            range,
            parent,
            after: 0,
        });
    }

    fn finish(&mut self) {
        let after = self.nodes.len() as u32;
        let node = &mut self.nodes[self.parent as usize];
        node.after = after;
        self.parent = node.parent;
    }

    fn leaf(&mut self, kind: &'static str, field: &'static str, range: TextRange) {
        self.start(kind, field, range);
        self.finish();
    }

    fn dotted(&mut self, field: &'static str, range: TextRange) {
        self.start("dotted_name", field, range);
        let mut start = range.start();
        for part in self.src[range].split('.') {
            let item = TextRange::at(start, TextSize::of(part));
            self.leaf("identifier", "", item);
            start = item.end() + TextSize::new(1);
        }
        self.finish();
    }

    fn aliases(&mut self, names: &[Alias]) -> Option<()> {
        for alias in names {
            if self.src[alias.name.range()].contains([' ', '\t', '\n', '\\', '*']) {
                return None;
            }
            if let Some(local) = &alias.asname {
                self.start("aliased_import", "name", alias.range());
                self.dotted("name", alias.name.range());
                self.leaf("identifier", "alias", local.range());
                self.finish();
            } else {
                self.dotted("name", alias.name.range());
            }
        }
        Some(())
    }

    fn block(&mut self, field: &'static str, body: &[Stmt]) -> Option<()> {
        self.start(
            "block",
            field,
            TextRange::new(body.first()?.start(), body.last()?.end()),
        );
        for stmt in body {
            self.statement(stmt)?;
        }
        self.finish();
        Some(())
    }

    fn statement(&mut self, stmt: &Stmt) -> Option<()> {
        let range = stmt.range();
        match stmt {
            Stmt::Import(i) if !i.is_lazy => {
                self.start("import_statement", "", range);
                self.aliases(&i.names)?;
            }
            Stmt::ImportFrom(i) if i.level == 0 && !i.is_lazy => {
                let module = i.module.as_ref()?.range();
                if &self.src[module] == "__future__" || self.src[module].contains([' ', '\t', '\\'])
                {
                    return None;
                }
                if self.src[range].contains('(') {
                    self.parens += 1;
                }
                self.start("import_from_statement", "", range);
                self.dotted("module_name", module);
                self.aliases(&i.names)?;
            }
            Stmt::Expr(e) => {
                self.start("expression_statement", "", range);
                self.expr("", &e.value)?;
            }
            Stmt::Assign(a) if a.targets.len() == 1 => {
                self.start("expression_statement", "", range);
                self.start("assignment", "", range);
                self.expr("left", &a.targets[0])?;
                self.expr("right", &a.value)?;
                self.finish();
            }
            Stmt::FunctionDef(f)
                if f.decorator_list.is_empty()
                    && f.type_params.is_none()
                    && f.returns.is_none() =>
            {
                let p = &f.parameters;
                if !p.posonlyargs.is_empty()
                    || !p.kwonlyargs.is_empty()
                    || p.vararg.is_some()
                    || p.kwarg.is_some()
                {
                    return None;
                }
                self.start("function_definition", "", range);
                self.leaf("identifier", "name", f.name.range());
                self.start("parameters", "parameters", p.range());
                self.parens += 1;
                for arg in &p.args {
                    if arg.parameter.annotation.is_some() {
                        return None;
                    }
                    if let Some(value) = arg.default() {
                        self.start("default_parameter", "", arg.range());
                        self.leaf("identifier", "name", arg.name().range());
                        self.expr("value", value)?;
                        self.finish();
                    } else {
                        self.leaf("identifier", "", arg.name().range());
                    }
                }
                self.finish();
                self.block("body", &f.body)?;
            }
            Stmt::ClassDef(c) if c.decorator_list.is_empty() && c.type_params.is_none() => {
                self.start("class_definition", "", range);
                self.leaf("identifier", "name", c.name.range());
                if let Some(args) = &c.arguments {
                    self.arguments("superclasses", args)?;
                }
                self.block("body", &c.body)?;
            }
            Stmt::If(i) => {
                self.start("if_statement", "", range);
                self.expr("condition", &i.test)?;
                self.block("consequence", &i.body)?;
                for branch in &i.elif_else_clauses {
                    if let Some(condition) = &branch.test {
                        self.start("elif_clause", "alternative", branch.range());
                        self.expr("condition", condition)?;
                        self.block("consequence", &branch.body)?;
                    } else {
                        self.start("else_clause", "alternative", branch.range());
                        self.block("body", &branch.body)?;
                    }
                    self.finish();
                }
            }
            Stmt::For(f) if f.orelse.is_empty() => {
                self.start("for_statement", "", range);
                self.expr("left", &f.target)?;
                self.expr("right", &f.iter)?;
                self.block("body", &f.body)?;
            }
            Stmt::Raise(r) if r.cause.is_none() => {
                self.start("raise_statement", "", range);
                if let Some(value) = &r.exc {
                    self.expr("", value)?;
                }
            }
            Stmt::Return(r) => {
                self.start("return_statement", "", range);
                if let Some(value) = &r.value {
                    self.expr("", value)?;
                }
            }
            Stmt::Pass(_) => self.start("pass_statement", "", range),
            _ => return None,
        }
        self.finish();
        Some(())
    }

    fn arguments(&mut self, field: &'static str, args: &Arguments) -> Option<()> {
        self.start("argument_list", field, args.range());
        self.parens += 1;
        for item in args.iter_source_order() {
            match item {
                ArgOrKeyword::Arg(value) => self.expr("", value)?,
                ArgOrKeyword::Keyword(k) => {
                    if let Some(name) = &k.arg {
                        self.start("keyword_argument", "", k.range());
                        self.leaf("identifier", "name", name.range());
                        self.expr("value", &k.value)?;
                    } else {
                        self.start("dictionary_splat", "", k.range());
                        self.expr("", &k.value)?;
                    }
                    self.finish();
                }
            }
        }
        self.finish();
        Some(())
    }

    fn expr(&mut self, field: &'static str, expr: &Expr) -> Option<()> {
        let range = expr.range();
        match expr {
            Expr::Name(_) => self.start("identifier", field, range),
            Expr::Attribute(a) => {
                self.start("attribute", field, range);
                self.expr("object", &a.value)?;
                self.leaf("identifier", "attribute", a.attr.range());
            }
            Expr::Call(c) => {
                self.start("call", field, range);
                self.expr("function", &c.func)?;
                self.arguments("arguments", &c.arguments)?;
            }
            Expr::Subscript(s) if !matches!(&*s.slice, Expr::Tuple(_)) => {
                self.start("subscript", field, range);
                self.expr("value", &s.value)?;
                self.expr("subscript", &s.slice)?;
            }
            Expr::FString(s) if !s.value.is_implicit_concatenated() => {
                self.start("string", field, range);
                let mut end = range.start();
                for element in s.value.elements() {
                    if end == range.start() {
                        self.leaf("string_start", "", TextRange::new(end, element.start()));
                    }
                    match element {
                        InterpolatedStringElement::Literal(l) => {
                            self.leaf("string_content", "", l.range())
                        }
                        InterpolatedStringElement::Interpolation(i)
                            if i.debug_text.is_none()
                                && i.format_spec.is_none()
                                && i.conversion.to_byte().is_none() =>
                        {
                            self.start("interpolation", "", i.range());
                            self.expr("expression", &i.expression)?;
                            self.finish();
                        }
                        _ => return None,
                    }
                    end = element.end();
                }
                if end == range.start() {
                    return None;
                }
                self.leaf("string_end", "", TextRange::new(end, range.end()));
            }
            Expr::StringLiteral(s) if !s.value.is_implicit_concatenated() => {
                let raw = &self.src[range];
                let prefix = raw.find(['\'', '"'])?;
                let quotes =
                    if raw[prefix..].starts_with("\"\"\"") || raw[prefix..].starts_with("'''") {
                        3
                    } else {
                        1
                    };
                let start = range.start() + TextSize::new((prefix + quotes) as u32);
                let end = range.end() - TextSize::new(quotes as u32);
                self.start("string", field, range);
                self.leaf("string_start", "", TextRange::new(range.start(), start));
                if end > start {
                    self.leaf("string_content", "", TextRange::new(start, end));
                }
                self.leaf("string_end", "", TextRange::new(end, range.end()));
            }
            Expr::BooleanLiteral(b) => {
                self.start(if b.value { "true" } else { "false" }, field, range)
            }
            Expr::NoneLiteral(_) => self.start("none", field, range),
            Expr::NumberLiteral(n) => self.start(
                match n.value {
                    Number::Int(_) => "integer",
                    Number::Float(_) => "float",
                    _ => return None,
                },
                field,
                range,
            ),
            Expr::List(l) => {
                self.start("list", field, range);
                for item in &l.elts {
                    self.expr("", item)?;
                }
            }
            Expr::Tuple(t) if t.parenthesized && field != "left" => {
                self.parens += 1;
                self.start("tuple", field, range);
                for item in &t.elts {
                    self.expr("", item)?;
                }
            }
            Expr::Dict(d) => {
                self.start("dictionary", field, range);
                for item in &d.items {
                    let key = item.key.as_ref()?;
                    self.start("pair", "", TextRange::new(key.start(), item.value.end()));
                    self.expr("key", key)?;
                    self.expr("value", &item.value)?;
                    self.finish();
                }
            }
            Expr::Compare(c) => {
                self.start("comparison_operator", field, range);
                self.expr("", &c.operands[0])?;
                for (pair, op) in c.operands.windows(2).zip(c.ops.iter()) {
                    let between = TextRange::new(pair[0].end(), pair[1].start());
                    let op = op.as_str();
                    let start = between.start() + TextSize::new(self.src[between].find(op)? as u32);
                    self.leaf(op, "operator", TextRange::at(start, TextSize::of(op)));
                    self.expr("", &pair[1])?;
                }
            }
            Expr::UnaryOp(u) => {
                self.start(
                    if u.op.as_str() == "not" {
                        "not_operator"
                    } else {
                        "unary_operator"
                    },
                    field,
                    range,
                );
                self.expr("argument", &u.operand)?;
            }
            Expr::BinOp(b) => {
                self.start("binary_operator", field, range);
                self.expr("left", &b.left)?;
                let op = b.op.as_str();
                let between = &self.src[TextRange::new(b.left.end(), b.right.start())];
                let start = b.left.end() + TextSize::new(between.find(op)? as u32);
                self.leaf(op, "operator", TextRange::at(start, TextSize::of(op)));
                self.expr("right", &b.right)?;
            }
            _ => return None,
        }
        self.finish();
        Some(())
    }
}
