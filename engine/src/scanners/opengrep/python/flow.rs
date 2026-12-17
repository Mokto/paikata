use super::{File, Node, REDIRECT, RESPONSE, SQL, literal, request_field};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct Scope<'a> {
    parameters: HashSet<&'a str>,
    writes: HashMap<&'a str, Vec<Node<'a>>>,
    guards: Vec<Node<'a>>,
    returns: Vec<Node<'a>>,
}

pub(super) struct Flows<'a> {
    scopes: HashMap<usize, Scope<'a>>,
    called: HashSet<&'a str>,
    remaining: usize,
}

impl<'a> Flows<'a> {
    pub(super) fn new() -> Self {
        Self {
            scopes: HashMap::new(),
            called: HashSet::new(),
            remaining: 100_000,
        }
    }

    fn module_string(&mut self, file: &File<'a>, name: Node<'a>) -> Option<bool> {
        if name.kind() != "identifier" {
            return Some(false);
        }
        let mut root = name;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        for statement in root.named_children(&mut root.walk()) {
            self.remaining = self.remaining.checked_sub(1)?;
            if statement.start_byte() >= name.start_byte() {
                break;
            }
            if statement.kind() == "expression_statement"
                && let Some(write) = statement.named_child(0)
                && write.kind() == "assignment"
                && write
                    .child_by_field_name("left")
                    .is_some_and(|target| file.text(target) == file.text(name))
                && write.child_by_field_name("right").is_some_and(literal)
            {
                // Restrict constant propagation to one declaration and one use, without shadowing.
                self.remaining = self.remaining.checked_sub(file.src.len() / 16)?;
                return Some(file.src.matches(file.text(name)).take(3).count() == 2);
            }
        }
        Some(false)
    }

    pub(super) fn dynamic_markup(&mut self, file: &File<'a>, arg: Node<'a>) -> Option<bool> {
        if self.module_string(file, arg)? {
            return Some(false);
        }
        let mut function = arg.parent()?;
        while function.kind() != "function_definition" {
            function = function.parent()?;
        }
        let mut scope = Scope::default();
        scope.index(
            file,
            function.child_by_field_name("body")?,
            &mut self.remaining,
        )?;
        let Some(writes) = scope.writes.get(file.text(arg)) else {
            let params = function.child_by_field_name("parameters")?;
            return params
                .named_children(&mut params.walk())
                .any(|param| param.kind() == "identifier" && file.text(param) == file.text(arg))
                .then_some(true);
        };
        let mut dynamic = false;
        for &write in writes.iter().rev() {
            if write.end_byte() > arg.start_byte() {
                continue;
            }
            if !matches!(write.kind(), "assignment" | "augmented_assignment")
                || file.text(write.child_by_field_name("left")?) != file.text(arg)
            {
                return None;
            }
            let block = write.parent()?.parent()?;
            if block.end_byte() < arg.end_byte() {
                for sibling in block.named_children(&mut block.walk()) {
                    self.remaining = self.remaining.checked_sub(1)?;
                    if matches!(
                        sibling.kind(),
                        "return_statement"
                            | "raise_statement"
                            | "break_statement"
                            | "continue_statement"
                    ) {
                        return None;
                    }
                }
            }
            let mut rhs = write.child_by_field_name("right")?;
            while rhs.kind() == "parenthesized_expression" && rhs.named_child_count() == 1 {
                rhs = rhs.named_child(0)?;
            }
            match rhs.kind() {
                "call" => dynamic = true,
                "string" if !literal(rhs) => dynamic = true,
                "concatenated_string"
                    if rhs
                        .named_children(&mut rhs.walk())
                        .any(|part| part.kind() == "string" && !literal(part)) =>
                {
                    dynamic = true
                }
                "string" if dynamic && write.kind() == "assignment" => {}
                "identifier" if dynamic && write.kind() == "augmented_assignment" => {}
                "identifier"
                    if write.kind() == "augmented_assignment"
                        && write.parent()?.parent()?.parent()?.kind() == "for_statement" =>
                {
                    dynamic = true
                }
                "binary_operator"
                    if rhs
                        .named_children(&mut rhs.walk())
                        .any(|n| n.kind() == "call") =>
                {
                    dynamic = true
                }
                _ => return None,
            }
            if block.end_byte() >= arg.end_byte() {
                return dynamic.then_some(true);
            }
        }
        None
    }

    // A formatted string is itself a SQL source, even without request data.
    pub(super) fn formatted_query(
        &mut self,
        file: &File<'a>,
        call: Node<'a>,
        arg: Node<'a>,
    ) -> Option<bool> {
        let format = if arg.kind() == "call"
            && let Some(method) = arg.child_by_field_name("function")
            && method
                .child_by_field_name("attribute")
                .is_some_and(|n| file.text(n) == "format")
            && let Some(receiver) = method.child_by_field_name("object")
        {
            literal(receiver) || self.module_string(file, receiver)?
        } else {
            false
        };
        if !format && !matches!(arg.kind(), "string" | "identifier" | "binary_operator") {
            return Some(false);
        }
        let mut statement = call;
        while let Some(parent) = statement.parent() {
            if matches!(parent.kind(), "module" | "block") {
                let mut prev = statement.prev_named_sibling();
                while let Some(sibling) = prev {
                    self.remaining = self.remaining.checked_sub(1)?;
                    if matches!(
                        sibling.kind(),
                        "return_statement"
                            | "raise_statement"
                            | "continue_statement"
                            | "break_statement"
                            | "while_statement"
                    ) {
                        return None;
                    }
                    if sibling.kind() == "try_statement"
                        || sibling.child_by_field_name("alternative").is_some()
                    {
                        self.remaining = self
                            .remaining
                            .checked_sub(sibling.byte_range().len() / 16)?;
                        let exits = |stmt| {
                            ["return", "raise", "continue", "break"]
                                .iter()
                                .any(|exit| file.text(stmt).contains(exit))
                        };
                        let may_exit = match sibling.kind() {
                            "if_statement" => {
                                exits(sibling.child_by_field_name("consequence")?)
                                    && exits(sibling.child_by_field_name("alternative")?)
                            }
                            _ => exits(sibling),
                        };
                        if may_exit {
                            return None;
                        }
                    }
                    prev = sibling.prev_named_sibling();
                }
            } else if parent.kind() == "function_definition" {
                break;
            } else if format && parent.kind() == "for_statement" {
                let iterable = parent.child_by_field_name("right")?;
                if iterable.kind() != "identifier"
                    && !(matches!(iterable.kind(), "tuple" | "list")
                        && iterable.named_child_count() > 0)
                {
                    return None;
                }
            } else if !matches!(
                parent.kind(),
                "with_statement"
                    | "assignment"
                    | "expression_statement"
                    | "return_statement"
                    | "call"
                    | "argument_list"
                    | "keyword_argument"
                    | "dictionary"
                    | "dictionary_splat"
                    | "pair"
            ) {
                return Some(false);
            }
            statement = parent;
        }
        let mut scope = Scope::default();
        scope.index(file, statement, &mut self.remaining)?;
        let mut query = arg;
        if arg.kind() == "identifier" {
            let Some(write) = scope.writes.get(file.text(arg)).and_then(|writes| {
                writes
                    .iter()
                    .rev()
                    .find(|w| w.end_byte() < call.start_byte())
            }) else {
                return Some(false);
            };
            if write.kind() != "assignment"
                || file.text(write.child_by_field_name("left")?) != file.text(arg)
                || write.parent()?.parent()?.end_byte() < call.end_byte()
            {
                return Some(false);
            }
            query = write.child_by_field_name("right")?;
        }
        for guard in scope.guards {
            self.remaining = self
                .remaining
                .checked_sub(query.byte_range().len() / 16 + 1)?;
            if guard.start_byte() < call.start_byte()
                && (format
                    || guard.kind() != "identifier"
                    || file.text(guard) == file.text(arg)
                    || file.text(query).contains(file.text(guard)))
            {
                return None;
            }
        }
        if query.kind() == "binary_operator" && literal(query.child_by_field_name("left")?) {
            let rhs = query.child_by_field_name("right")?;
            let simple = |n: Node| matches!(n.kind(), "identifier" | "attribute");
            return Some(match query.child_by_field_name("operator")?.kind() {
                "+" => simple(rhs),
                "%" => {
                    simple(rhs)
                        || rhs.kind() == "dictionary"
                        || rhs.kind() == "tuple" && rhs.named_children(&mut rhs.walk()).all(simple)
                }
                _ => false,
            });
        }
        Some(
            format
                || query.kind() == "string"
                    && !literal(query)
                    && query
                        .named_children(&mut query.walk())
                        .filter(|n| n.kind() == "interpolation")
                        .all(|n| {
                            n.child_by_field_name("expression")
                                .is_some_and(|e| matches!(e.kind(), "identifier" | "attribute"))
                        }),
        )
    }

    pub(super) fn check(
        &mut self,
        file: &File<'a>,
        call: Node<'a>,
        arg: Node<'a>,
        rule: &str,
    ) -> Option<bool> {
        let mut function = call.parent()?;
        while function.kind() != "function_definition" {
            if let Some(condition) = function.child_by_field_name("condition")
                && matches!(
                    condition.kind(),
                    "true" | "false" | "none" | "integer" | "string"
                )
            {
                return None;
            }
            if function.parent()?.kind() == "block" {
                let mut prev = function.prev_named_sibling();
                while let Some(stmt) = prev {
                    self.remaining = self.remaining.checked_sub(1)?;
                    if matches!(
                        stmt.kind(),
                        "return_statement"
                            | "raise_statement"
                            | "break_statement"
                            | "continue_statement"
                    ) {
                        return None;
                    }
                    prev = stmt.prev_named_sibling();
                }
            }
            if !matches!(
                function.kind(),
                "return_statement"
                    | "expression_statement"
                    | "assignment"
                    | "block"
                    | "if_statement"
                    | "elif_clause"
                    | "else_clause"
                    | "try_statement"
                    | "except_clause"
                    | "with_statement"
                    | "for_statement"
            ) {
                return None;
            }
            function = function.parent()?;
        }
        let mut parent = function.parent()?;
        if parent.kind() == "decorated_definition" {
            for decorator in parent
                .named_children(&mut parent.walk())
                .filter(|n| n.kind() == "decorator")
            {
                let func = decorator.named_child(0)?.child_by_field_name("function")?;
                if func.kind() != "identifier" {
                    return None;
                }
            }
            parent = parent.parent()?;
        }
        if parent.kind() != "module"
            && !(parent.kind() == "block" && parent.parent()?.kind() == "class_definition")
        {
            return None;
        }
        if self.scopes.is_empty() {
            for &(_, called) in &file.calls {
                if let Some(receiver) = called.child_by_field_name("object") {
                    if matches!(file.text(receiver), "self" | "cls") {
                        self.called
                            .insert(file.text(called.child_by_field_name("attribute")?));
                    }
                } else {
                    self.called.insert(file.text(called));
                }
            }
        }
        let key = function.start_byte();
        if let std::collections::hash_map::Entry::Vacant(slot) = self.scopes.entry(key) {
            let scope = Scope::function(file, function, &self.called, &mut self.remaining)?;
            slot.insert(scope);
        }
        let scope = &self.scopes[&key];
        if !scope.parameters.contains("request")
            && !scope.parameters.contains("req")
            && !scope.parameters.contains("self")
            && rule != SQL
        {
            return None;
        }
        let mut flow = Flow {
            file,
            scope,
            function,
            rule,
            remaining: &mut self.remaining,
            called: &self.called,
        };
        // Opengrep carries constructor writes into other methods, even without an explicit call.
        if parent.kind() == "block" && file.functions.contains_key("__init__") {
            for stmt in parent.named_children(&mut parent.walk()) {
                *flow.remaining = flow.remaining.checked_sub(1)?;
                let method = stmt.child_by_field_name("definition").unwrap_or(stmt);
                if method.kind() == "function_definition"
                    && file.text(method.child_by_field_name("name")?) == "__init__"
                {
                    let init = file.text(method);
                    *flow.remaining = flow.remaining.checked_sub(init.len() / 16)?;
                    if rule == SQL
                        || stmt != method
                        || init.contains("req")
                        || init.contains("event")
                        || init.contains("evt")
                    {
                        return None;
                    }
                }
            }
        }
        let tainted = flow.value(arg, 0).or_else(|| {
            if !matches!(rule, REDIRECT | RESPONSE)
                || !scope.parameters.contains("self")
                || self
                    .called
                    .contains(file.text(function.child_by_field_name("name")?))
            {
                return None;
            }
            flow.no_sources(function.child_by_field_name("body")?, Some(call.end_byte()))?;
            let mut parent = Some(function);
            while let Some(node) = parent {
                parent = node.parent();
                if !matches!(node.kind(), "block" | "module") {
                    continue;
                }
                for stmt in node.named_children(&mut node.walk()) {
                    *flow.remaining = flow.remaining.checked_sub(1)?;
                    if !matches!(
                        stmt.kind(),
                        "function_definition"
                            | "class_definition"
                            | "decorated_definition"
                            | "import_from_statement"
                            | "import_statement"
                            | "comment"
                    ) {
                        flow.no_sources(stmt, None)?;
                    }
                }
            }
            Some(false)
        })?;
        if tainted
            && scope
                .guards
                .iter()
                .any(|guard| guard.start_byte() < call.start_byte())
        {
            return None;
        }
        Some(tainted)
    }
}

impl<'a> Scope<'a> {
    fn function(
        file: &File<'a>,
        function: Node<'a>,
        called: &HashSet<&str>,
        remaining: &mut usize,
    ) -> Option<Self> {
        let mut scope = Scope::default();
        let params = function.child_by_field_name("parameters")?;
        for param in params.named_children(&mut params.walk()) {
            if param.kind() == "identifier" {
                scope.parameters.insert(file.text(param));
            } else if matches!(
                param.kind(),
                "dictionary_splat_pattern" | "list_splat_pattern"
            ) {
                scope.parameters.insert(file.text(param.named_child(0)?));
            }
        }

        if called.contains(file.text(function.child_by_field_name("name")?)) {
            scope.parameters.retain(|name| *name == "self");
        }
        scope.index(file, function.child_by_field_name("body")?, remaining)?;
        Some(scope)
    }

    fn record(&mut self, file: &File<'a>, target: Node<'a>, write: Node<'a>) -> Option<()> {
        match target.kind() {
            "identifier" => self
                .writes
                .entry(file.text(target))
                .or_default()
                .push(write),
            "pattern_list" | "tuple_pattern" | "list_pattern" => {
                for part in target.named_children(&mut target.walk()) {
                    self.record(file, part, write)?;
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn index(&mut self, file: &File<'a>, node: Node<'a>, remaining: &mut usize) -> Option<()> {
        *remaining = remaining.checked_sub(1)?;
        match node.kind() {
            "function_definition"
            | "class_definition"
            | "lambda"
            | "match_statement"
            | "global_statement"
            | "nonlocal_statement" => return None,
            "return_statement" => self.returns.push(node),
            "as_pattern_target" => {
                self.writes.entry(file.text(node)).or_default().push(node);
            }
            "call" => {
                let function = node.child_by_field_name("function")?;
                if let Some(method) = function.child_by_field_name("attribute")
                    && matches!(file.text(method), "update" | "append" | "extend" | "add")
                {
                    let receiver = base(function.child_by_field_name("object")?)?;
                    if receiver.kind() == "identifier" {
                        self.writes
                            .entry(file.text(receiver))
                            .or_default()
                            .push(node);
                    }
                }
            }
            "assignment"
            | "augmented_assignment"
            | "named_expression"
            | "for_statement"
            | "for_in_clause" => {
                let target = base(
                    node.child_by_field_name("left")
                        .or_else(|| node.child_by_field_name("name"))?,
                )?;
                self.record(file, target, node)?;
            }
            "comparison_operator"
                if !literal(node.named_child(0)?)
                    && node
                        .children(&mut node.walk())
                        .any(|n| matches!(n.kind(), "in" | "not in")) =>
            {
                self.guards.push(node.named_child(0)?);
            }
            "identifier"
                if matches!(
                    file.text(node),
                    "url_has_allowed_host_and_scheme" | "is_safe_url"
                ) =>
            {
                self.guards.push(node);
            }
            _ => {}
        }
        for child in node.named_children(&mut node.walk()) {
            self.index(file, child, remaining)?;
        }
        Some(())
    }
}

fn base(mut node: Node) -> Option<Node> {
    while matches!(node.kind(), "attribute" | "subscript") {
        node = node
            .child_by_field_name("object")
            .or_else(|| node.child_by_field_name("value"))?;
    }
    Some(node)
}

struct Flow<'a, 'b> {
    file: &'b File<'a>,
    scope: &'b Scope<'a>,
    function: Node<'a>,
    rule: &'b str,
    remaining: &'b mut usize,
    called: &'b HashSet<&'a str>,
}

impl<'a> Flow<'a, '_> {
    fn value(&mut self, node: Node<'a>, depth: usize) -> Option<bool> {
        if depth > 64 {
            return None;
        }
        *self.remaining = self.remaining.checked_sub(1)?;
        match node.kind() {
            "integer" | "float" | "true" | "false" | "none" | "string_start" | "string_end"
            | "string_content" | "comment" => Some(false),
            "identifier" => self.binding(node, depth + 1),
            "string" if self.rule == SQL && !literal(node) => None,
            "attribute" => {
                if self.source(node)? {
                    return Some(true);
                }
                self.value(node.child_by_field_name("object")?, depth + 1)
            }
            "call" => {
                let function = node.child_by_field_name("function")?;
                if function.kind() == "attribute" && self.source(function)? {
                    return Some(true);
                }
                let name = self.file.qualified(function)?;
                if name == "int"
                    || self.rule == REDIRECT
                        && matches!(name.as_ref(), "django.urls.reverse" | "flask.url_for")
                    || self.rule == RESPONSE
                        && matches!(
                            name.as_ref(),
                            "markupsafe.escape"
                                | "flask.escape"
                                | "html.escape"
                                | "escape"
                                | "bleach.clean"
                                | "django.utils.html.escape"
                                | "flask.jsonify"
                                | "django.http.JsonResponse"
                                | "flask.render_template"
                                | "django.shortcuts.render"
                        )
                {
                    return Some(false);
                }
                let method = function
                    .child_by_field_name("attribute")
                    .unwrap_or(function);
                if method.kind() != "identifier"
                    || matches!(
                        self.file.text(method),
                        "url_has_allowed_host_and_scheme" | "is_safe_url"
                    )
                {
                    return None;
                }
                if self.rule == SQL && self.file.text(method) == "format" {
                    return None;
                }
                let receiver = function.child_by_field_name("object");
                let method = self.file.text(method);
                if method == "get"
                    && let Some(obj) = receiver
                    && obj.kind() == "identifier"
                    && let Some([write]) = self
                        .scope
                        .writes
                        .get(self.file.text(obj))
                        .map(Vec::as_slice)
                    && write.kind() == "assignment"
                    && self.file.text(write.child_by_field_name("left")?) == self.file.text(obj)
                    && write.child_by_field_name("right")?.kind() == "conditional_expression"
                    && node.child_by_field_name("arguments")?.named_child_count() == 2
                    && self.value(obj, depth + 1) == Some(true)
                {
                    return Some(true);
                }
                let arguments = self.value(node.child_by_field_name("arguments")?, depth + 1)?;
                if method == "get"
                    && let Some(obj) = receiver
                    && (obj.kind() == "attribute" || self.file.text(obj) == "kwargs")
                    && node
                        .child_by_field_name("arguments")?
                        .named_child(0)?
                        .kind()
                        != "keyword_argument"
                    && !arguments
                    && node.child_by_field_name("arguments")?.named_child_count() == 1
                {
                    return self.value(obj, depth + 1);
                }
                if let Some(definition) = self.file.functions.get(method) {
                    let definition = definition.as_ref()?;
                    if arguments
                        || self.file.text(receiver?) != "self"
                        || definition.parent()?.kind() != "block"
                    {
                        return None;
                    }
                    self.no_sources(definition.child_by_field_name("body")?, None)?;
                }
                if arguments {
                    if matches!(method, "get" | "filter") {
                        return None;
                    }
                    return Some(true);
                }
                match receiver {
                    Some(receiver) => self.value(receiver, depth + 1),
                    None => Some(false),
                }
            }
            "parenthesized_expression"
                if node.named_child_count() == 1
                    && node.named_child(0)?.kind() == "boolean_operator" =>
            {
                self.value(node.named_child(0)?, depth + 1)
            }
            "conditional_expression" if node.named_child_count() == 3 => {
                let a = self.value(node.named_child(0)?, depth + 1)?;
                let b = self.value(node.named_child(2)?, depth + 1)?;
                (a == b).then_some(a)
            }
            "keyword_argument" => self.value(node.child_by_field_name("value")?, depth + 1),
            "interpolation" if node.named_child_count() == 1 => {
                self.value(node.child_by_field_name("expression")?, depth + 1)
            }
            "string" if literal(node) => Some(false),
            "subscript" if node.child_by_field_name("value")?.kind() == "dictionary" => None,
            "subscript"
                if self.rule == RESPONSE && self.returned_field(node, depth + 1) == Some(true) =>
            {
                Some(true)
            }
            "string" | "subscript" | "argument_list" | "boolean_operator" | "list" | "tuple"
            | "set" | "dictionary" | "pair" | "dictionary_splat" | "list_splat" => {
                let mut result = Some(false);
                for child in node.named_children(&mut node.walk()) {
                    match self.value(child, depth + 1) {
                        Some(true) => return Some(true),
                        None => result = None,
                        _ => {}
                    }
                }
                result
            }
            _ => None,
        }
    }

    fn class_method(&mut self, name: &str) -> Option<Node<'a>> {
        let class = self.function.parent()?;
        if class.kind() != "block" {
            return None;
        }
        let mut helper = None;
        for child in class.named_children(&mut class.walk()) {
            *self.remaining = self.remaining.checked_sub(1)?;
            if child.kind() == "function_definition"
                && self.file.text(child.child_by_field_name("name")?) == name
                && helper.replace(child).is_some()
            {
                return None;
            }
        }
        helper
    }

    fn returned_field(&mut self, node: Node<'a>, depth: usize) -> Option<bool> {
        let key =
            super::patterns::simple_string(self.file.text(node.child_by_field_name("subscript")?))?;
        let obj = node.child_by_field_name("value")?;
        let [write] = self.scope.writes.get(self.file.text(obj))?.as_slice() else {
            return None;
        };
        if write.kind() != "assignment"
            || write.end_byte() > node.start_byte()
            || write.parent()?.parent()?.end_byte() < node.end_byte()
            || write.child_by_field_name("left")?.kind() != "identifier"
        {
            return None;
        }
        let method = write
            .child_by_field_name("right")?
            .child_by_field_name("function")?;
        if self.file.text(method.child_by_field_name("object")?) != "self" {
            return None;
        }
        let name = self.file.text(method.child_by_field_name("attribute")?);
        let function = self.class_method(name)?;
        let scope = Scope::function(self.file, function, self.called, self.remaining)?;
        let [ret] = scope.returns.as_slice() else {
            return None;
        };
        if ret.parent()? != function.child_by_field_name("body")? || !scope.guards.is_empty() {
            return None;
        }
        let dict = ret.named_child(0)?;
        if dict.kind() != "dictionary" {
            return None;
        }
        let mut field = None;
        for pair in dict.named_children(&mut dict.walk()) {
            let k =
                super::patterns::simple_string(self.file.text(pair.child_by_field_name("key")?))?;
            if k == key && field.replace(pair.child_by_field_name("value")?).is_some() {
                return None;
            }
        }
        Flow {
            scope: &scope,
            function,
            remaining: self.remaining,
            ..*self
        }
        .value(field?, depth + 1)
    }

    fn source(&self, node: Node) -> Option<bool> {
        if !request_field(self.file.text(node.child_by_field_name("attribute")?)) {
            return Some(false);
        }
        let receiver = node.child_by_field_name("object")?;
        Some(match receiver.kind() {
            "identifier" => matches!(self.file.text(receiver), "req" | "request"),
            "attribute" => match self.file.text(receiver) {
                "self.request" | "flask.request" => true,
                _ if self.file.text(receiver.child_by_field_name("attribute")?) == "request" => {
                    return None;
                }
                _ => false,
            },
            _ if self.file.text(receiver).contains("req") => return None,
            _ => false,
        })
    }

    // For an uncalled view, a source used only to choose a branch isn't a value in the response.
    fn no_sources(&mut self, node: Node<'a>, end: Option<usize>) -> Option<()> {
        if end.is_some_and(|stop| node.start_byte() >= stop) {
            return Some(());
        }
        *self.remaining = self.remaining.checked_sub(1)?;
        match node.kind() {
            "raise_statement" if self.rule == SQL => return Some(()),
            "binary_operator" | "interpolation" if self.rule == SQL => return None,
            "function_definition" | "lambda" if self.rule != SQL => return None,
            "named_expression" if end.is_some() => return None,
            "class_definition" | "global_statement" | "nonlocal_statement" => {
                return None;
            }
            "identifier" if matches!(self.file.text(node), "event" | "evt") => return None,
            "attribute" if self.source(node)? => {
                let mut value = node;
                if value.parent()?.kind() == "attribute"
                    && value.parent()?.parent()?.kind() == "call"
                {
                    value = value.parent()?.parent()?;
                }
                let parent = value.parent()?;
                if end.is_none()
                    || parent.kind() != "comparison_operator"
                    || parent.parent()?.kind() != "if_statement"
                {
                    return None;
                }
            }
            "call" => {
                let function = node.child_by_field_name("function")?;
                if self.file.text(function) == "int" && end.is_some() {
                    return Some(());
                }
                let method = function
                    .child_by_field_name("attribute")
                    .unwrap_or(function);
                let name = self.file.text(method);
                if method.kind() != "identifier" || (self.rule == SQL && name == "format") {
                    return None;
                }
                if let Some(definition) = self.file.functions.get(name) {
                    let definition = definition.as_ref()?;
                    let nested = self.rule == SQL
                        && definition.parent()?.parent()?.kind() == "function_definition";
                    let delegated = function
                        .child_by_field_name("object")
                        .is_some_and(|obj| self.file.text(obj) == "super()")
                        && definition.byte_range().contains(&node.start_byte());
                    if !nested && !delegated {
                        if end.is_none()
                            || definition.parent()? != self.function.parent()?
                            || self.file.text(function.child_by_field_name("object")?) != "self"
                        {
                            return None;
                        }
                        self.no_sources(definition.child_by_field_name("body")?, None)?;
                    }
                }
            }
            _ => {}
        }
        for child in node.named_children(&mut node.walk()) {
            self.no_sources(child, end)?;
        }
        Some(())
    }

    // A previous source can reach the read if every subsequent overwrite can be bypassed.
    fn optional_write(
        &mut self,
        mut block: Node<'a>,
        read: Node<'a>,
        writes: &[Node<'a>],
    ) -> Option<()> {
        while block.end_byte() < read.end_byte() {
            let mut branch = block.parent()?;
            if self.rule == RESPONSE
                && branch.kind() == "except_clause"
                && branch.parent()?.kind() == "try_statement"
            {
                let t = branch.parent()?;
                if t.named_children(&mut t.walk())
                    .any(|n| matches!(n.kind(), "finally_clause" | "else_clause"))
                {
                    return None;
                }
                block = t.parent()?;
                continue;
            }
            if branch.kind() == "else_clause" {
                branch = branch.parent()?;
            }
            if branch.kind() != "if_statement" || branch.end_byte() > read.start_byte() {
                return None;
            }
            let condition = branch.child_by_field_name("condition")?;
            match condition.kind() {
                "identifier"
                    if self
                        .scope
                        .writes
                        .get(self.file.text(condition))
                        .is_none_or(|defs| {
                            let mut dynamic = false;
                            for &write in defs {
                                if write.start_byte() >= condition.start_byte() {
                                    continue;
                                }
                                match write.child_by_field_name("right").map(|v| v.kind()) {
                                    Some("call") => dynamic = true,
                                    Some("none" | "identifier") | None => {}
                                    _ => return false,
                                }
                            }
                            dynamic
                        }) => {}
                "not_operator" | "boolean_operator"
                    if condition
                        .named_children(&mut condition.walk())
                        .any(|n| n.kind() == "call") => {}
                "call" | "named_expression" => {}
                _ => return None,
            }
            if let Some(alt) = branch.child_by_field_name("alternative") {
                if alt.kind() != "else_clause" {
                    return None;
                }
                let other = if alt.byte_range().contains(&block.start_byte()) {
                    branch.child_by_field_name("consequence")?
                } else {
                    alt.named_child(0)?
                };
                for &write in writes {
                    *self.remaining = self.remaining.checked_sub(1)?;
                    if other.byte_range().contains(&write.start_byte()) {
                        return None;
                    }
                }
                for statement in other.named_children(&mut other.walk()) {
                    *self.remaining = self.remaining.checked_sub(1)?;
                    if !matches!(
                        statement.kind(),
                        "expression_statement" | "comment" | "pass_statement"
                    ) {
                        return None;
                    }
                }
            }
            block = branch.parent()?;
        }
        Some(())
    }

    fn clean_argument(&mut self, name: &str, depth: usize) -> Option<bool> {
        let method = self.file.text(self.function.child_by_field_name("name")?);
        if !matches!(self.rule, SQL | REDIRECT)
            || !self.called.contains(method)
            || self.file.functions.get(method) != Some(&Some(self.function))
        {
            return None;
        }
        let params = self.function.child_by_field_name("parameters")?;
        if self.file.text(params.named_child(0)?) != "self"
            || !params
                .named_children(&mut params.walk())
                .all(|n| n.kind() == "identifier")
        {
            return None;
        }
        let i = params
            .named_children(&mut params.walk())
            .skip(1)
            .position(|p| self.file.text(p) == name)?;
        let mut found = false;
        for &(call, callee) in &self.file.calls {
            *self.remaining = self.remaining.checked_sub(1)?;
            if self
                .file
                .text(callee.child_by_field_name("attribute").unwrap_or(callee))
                != method
            {
                continue;
            }
            if self.file.text(callee.child_by_field_name("object")?) != "self" {
                return None;
            }
            let mut caller = call.parent()?;
            while caller.kind() != "function_definition" {
                caller = caller.parent()?;
            }
            if caller.parent()? != self.function.parent()?
                || self
                    .called
                    .contains(self.file.text(caller.child_by_field_name("name")?))
            {
                return None;
            }
            let args = call.child_by_field_name("arguments")?;
            if args.named_children(&mut args.walk()).any(|n| {
                matches!(
                    n.kind(),
                    "comment" | "keyword_argument" | "dictionary_splat" | "list_splat"
                )
            }) {
                return None;
            }
            let scope = Scope::function(self.file, caller, self.called, self.remaining)?;
            let mut incoming = Flow {
                function: caller,
                scope: &scope,
                file: self.file,
                rule: self.rule,
                remaining: self.remaining,
                called: self.called,
            };
            if incoming.value(args.named_child(i as u32)?, depth + 1)? {
                return None;
            }
            found = true;
        }
        found.then_some(false)
    }

    fn binding(&mut self, node: Node<'a>, depth: usize) -> Option<bool> {
        let name = self.file.text(node);
        if matches!(name, "event" | "evt") {
            return None;
        }
        if name == "self"
            && let Some(attr) = node.parent()?.child_by_field_name("attribute")
        {
            for &(call, function) in &self.file.calls {
                *self.remaining = self.remaining.checked_sub(1)?;
                if call.start_byte() < self.function.start_byte()
                    || call.end_byte() > node.start_byte()
                {
                    continue;
                }
                let Some(method) = function.child_by_field_name("attribute") else {
                    continue;
                };
                if self.file.text(function.child_by_field_name("object")?) == "self"
                    && let Some(def) = self.file.functions.get(self.file.text(method))
                {
                    let def = match def {
                        Some(def) => *def,
                        None => self.class_method(self.file.text(method))?,
                    };
                    *self.remaining = self.remaining.checked_sub(def.byte_range().len() / 16)?;
                    if self.file.text(def).contains(self.file.text(attr)) {
                        return None;
                    }
                }
            }
        }
        if let Some(writes) = self.scope.writes.get(name) {
            let mut fields = HashSet::new();
            let mut optional = false;

            for &write in writes.iter().rev() {
                *self.remaining = self.remaining.checked_sub(1)?;
                if self.rule == SQL
                    && matches!(write.kind(), "for_statement" | "for_in_clause")
                    && write.child_by_field_name("left")?.kind() == "identifier"
                    && (if write.kind() == "for_statement" {
                        write.child_by_field_name("body")?
                    } else {
                        write.parent()?
                    })
                    .byte_range()
                    .contains(&node.start_byte())
                {
                    return self.value(write.child_by_field_name("right")?, depth + 1);
                }
                if write.end_byte() > node.start_byte() {
                    continue;
                }
                if write.kind() == "named_expression"
                    && write.parent()?.kind() == "if_statement"
                    && write
                        .parent()?
                        .child_by_field_name("consequence")?
                        .byte_range()
                        .contains(&node.start_byte())
                {
                    return self.value(write.child_by_field_name("value")?, depth + 1);
                }
                let target = write.child_by_field_name("left")?;
                if target.kind() == "attribute" {
                    if node.parent()?.kind() == "subscript" {
                        return None;
                    }
                    if let Some(read) = node.parent().filter(|n| n.kind() == "attribute")
                        && (name == "self" || read.parent()?.kind() != "call")
                    {
                        let mut field = target;
                        while let Some(base) = field
                            .child_by_field_name("object")
                            .or_else(|| field.child_by_field_name("value"))
                        {
                            if base.kind() == "identifier" {
                                break;
                            }
                            field = base;
                        }
                        if self.file.text(read.child_by_field_name("attribute")?)
                            != self.file.text(field.child_by_field_name("attribute")?)
                        {
                            continue;
                        }
                        return None;
                    }
                    if name == "self" {
                        continue;
                    }
                }
                if write.parent()?.kind() != "expression_statement" {
                    return None;
                }
                let mut block = write.parent()?.parent()?;
                if block.kind() != "block" {
                    return None;
                }
                if block.parent()?.kind() == "with_statement"
                    && block.parent()?.end_byte() < node.start_byte()
                {
                    block = block.parent()?.parent()?;
                }
                if block.end_byte() < node.end_byte() {
                    if !matches!(self.rule, REDIRECT | RESPONSE) || target.kind() != "identifier" {
                        return None;
                    }
                    if write.kind() != "augmented_assignment"
                        && write.child_by_field_name("right")?.kind() != "call"
                    {
                        return None;
                    }
                    self.optional_write(block, node, writes)?;
                    if self.rule == RESPONSE
                        && write.kind() == "assignment"
                        && block.parent()?.kind() == "except_clause"
                        && self.value(write.child_by_field_name("right")?, depth + 1) == Some(true)
                    {
                        return Some(true);
                    }
                    optional = true;
                    continue;
                }
                if write.kind() != "assignment" {
                    return None;
                }
                let value = write.child_by_field_name("right")?;
                if value.kind() == "dictionary" && node.parent()?.kind() == "subscript" {
                    return None;
                }
                let tainted = self.value(value, depth + 1)?;
                if target.kind() == "identifier" {
                    return (tainted || !optional).then_some(tainted);
                }
                if target.kind() != "attribute"
                    || target.child_by_field_name("object")?.kind() != "identifier"
                    || !fields.insert(self.file.text(target.child_by_field_name("attribute")?))
                {
                    return None;
                }
                if tainted {
                    return Some(true);
                }
            }
            if optional {
                return None;
            }
        }
        if self.rule == SQL
            && !self.scope.parameters.contains(name)
            && !self
                .called
                .contains(self.file.text(self.function.child_by_field_name("name")?))
        {
            let mut root = self.function;
            while let Some(p) = root.parent() {
                root = p;
            }
            for stmt in root.named_children(&mut root.walk()) {
                *self.remaining = self.remaining.checked_sub(1)?;
                if stmt.start_byte() > self.function.start_byte() {
                    break;
                }
                if stmt.kind() == "import_from_statement"
                    && stmt
                        .children_by_field_name("name", &mut stmt.walk())
                        .any(|child| self.file.text(child) == name)
                {
                    return Some(false);
                }
            }
        }
        (self.scope.parameters.contains(name)
            || self
                .file
                .imports
                .get(name)
                .is_some_and(|(_, _, offset)| *offset < node.start_byte()))
        .then_some(false)
        .or_else(|| self.clean_argument(name, depth))
    }
}
