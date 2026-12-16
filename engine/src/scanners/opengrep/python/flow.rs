use super::{File, Node, REDIRECT, RESPONSE, literal, request_field};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct Scope<'a> {
    parameters: HashSet<&'a str>,
    writes: HashMap<&'a str, Vec<Node<'a>>>,
    guard: Option<usize>,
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
            ) {
                return None;
            }
            function = function.parent()?;
        }
        let parent = function.parent()?;
        if parent.kind() != "module"
            && !(parent.kind() == "block" && parent.parent()?.kind() == "class_definition")
        {
            return None;
        }
        if self.scopes.is_empty() {
            for call in &file.calls {
                let called = call.child_by_field_name("function")?;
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
            let mut scope = Scope::default();
            let params = function.child_by_field_name("parameters")?;
            for param in params.named_children(&mut params.walk()) {
                if param.kind() == "identifier" {
                    scope.parameters.insert(file.text(param));
                }
            }
            if !scope.parameters.contains("request") && !scope.parameters.contains("req") {
                return None;
            }
            // Opengrep can propagate taint from callers into otherwise clean parameters.
            if self
                .called
                .contains(file.text(function.child_by_field_name("name")?))
            {
                scope.parameters.retain(|name| *name == "self");
            }
            scope.index(
                file,
                function.child_by_field_name("body")?,
                &mut self.remaining,
            )?;
            slot.insert(scope);
        }
        let scope = &self.scopes[&key];
        let mut flow = Flow {
            file,
            scope,
            function,
            rule,
            remaining: &mut self.remaining,
        };
        let tainted = flow.value(arg, 0)?;
        if tainted && scope.guard.is_some_and(|guard| guard < call.start_byte()) {
            return None;
        }
        Some(tainted)
    }
}

impl<'a> Scope<'a> {
    fn index(&mut self, file: &File<'a>, node: Node<'a>, remaining: &mut usize) -> Option<()> {
        *remaining = remaining.checked_sub(1)?;
        match node.kind() {
            "function_definition"
            | "class_definition"
            | "lambda"
            | "match_statement"
            | "global_statement"
            | "nonlocal_statement" => return None,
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
                if target.kind() == "identifier" {
                    self.writes.entry(file.text(target)).or_default().push(node);
                } else if matches!(
                    target.kind(),
                    "pattern_list" | "tuple_pattern" | "list_pattern"
                ) {
                    for part in target.named_children(&mut target.walk()) {
                        if part.kind() != "identifier" {
                            return None;
                        }
                        self.writes.entry(file.text(part)).or_default().push(node);
                    }
                } else {
                    return None;
                }
            }
            "comparison_operator"
                if !literal(node.named_child(0)?)
                    && node
                        .children(&mut node.walk())
                        .any(|n| matches!(n.kind(), "in" | "not in")) =>
            {
                self.guard.get_or_insert(node.start_byte());
            }
            "identifier"
                if matches!(
                    file.text(node),
                    "url_has_allowed_host_and_scheme" | "is_safe_url"
                ) =>
            {
                self.guard.get_or_insert(node.start_byte());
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
                let arguments = self.value(node.child_by_field_name("arguments")?, depth + 1)?;
                if let Some(definition) = self.file.functions.get(self.file.text(method)) {
                    let definition = definition.as_ref()?;
                    if arguments
                        || self.file.text(function.child_by_field_name("object")?) != "self"
                        || definition.parent()? != self.function.parent()?
                        || definition.parent()?.kind() != "block"
                    {
                        return None;
                    }
                    self.source_free(definition.child_by_field_name("body")?)?;
                }
                if arguments {
                    return Some(true);
                }
                match function.child_by_field_name("object") {
                    Some(receiver) => self.value(receiver, depth + 1),
                    None => Some(false),
                }
            }
            "keyword_argument" => self.value(node.child_by_field_name("value")?, depth + 1),
            "interpolation" if node.named_child_count() == 1 => {
                self.value(node.child_by_field_name("expression")?, depth + 1)
            }
            "string" if literal(node) => Some(false),
            "string" | "subscript" | "argument_list" | "boolean_operator" | "list" | "tuple"
            | "dictionary" | "pair" => {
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

    fn source(&self, node: Node) -> Option<bool> {
        if !request_field(self.file.text(node.child_by_field_name("attribute")?)) {
            return Some(false);
        }
        let receiver = node.child_by_field_name("object")?;
        Some(match receiver.kind() {
            "identifier" => matches!(self.file.text(receiver), "req" | "request"),
            "attribute" => {
                self.file.text(receiver.child_by_field_name("attribute")?) == "request"
                    && matches!(
                        self.file.text(receiver.child_by_field_name("object")?),
                        "self" | "flask"
                    )
            }
            _ => false,
        })
    }

    fn source_free(&mut self, node: Node<'a>) -> Option<()> {
        *self.remaining = self.remaining.checked_sub(1)?;
        match node.kind() {
            "function_definition" | "class_definition" | "lambda" => return None,
            "identifier" if matches!(self.file.text(node), "event" | "evt") => return None,
            "attribute" if self.source(node)? => return None,
            "call" => {
                let function = node.child_by_field_name("function")?;
                let method = function
                    .child_by_field_name("attribute")
                    .unwrap_or(function);
                if method.kind() != "identifier"
                    || self.file.functions.contains_key(self.file.text(method))
                {
                    return None;
                }
            }
            _ => {}
        }
        for child in node.named_children(&mut node.walk()) {
            self.source_free(child)?;
        }
        Some(())
    }

    fn binding(&mut self, node: Node<'a>, depth: usize) -> Option<bool> {
        let name = self.file.text(node);
        if matches!(name, "event" | "evt") {
            return None;
        }
        if let Some(writes) = self.scope.writes.get(name) {
            let mut fields = HashSet::new();

            for &write in writes.iter().rev() {
                *self.remaining = self.remaining.checked_sub(1)?;
                if write.end_byte() > node.start_byte() {
                    continue;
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
                if write.kind() != "assignment" || write.parent()?.kind() != "expression_statement"
                {
                    return None;
                }
                let block = write.parent()?.parent()?;
                // A write in a sibling branch need not reach this read.
                if block.kind() != "block" || block.end_byte() < node.end_byte() {
                    return None;
                }
                let tainted = self.value(write.child_by_field_name("right")?, depth + 1)?;
                if target.kind() == "identifier" {
                    return Some(tainted);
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
        }
        self.scope.parameters.contains(name).then_some(false)
    }
}
