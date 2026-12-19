//! Follows request data and built strings to the sinks of one taint policy, the way Opengrep's
//! intrafile taint analysis does: flow-sensitive inside each function, through calls to the
//! file's own functions, with the policy's sanitizers. Anything outside the modelled subset makes
//! the whole file go to Opengrep.
use super::taint::{Needs, Sink, controller_class, map_lambda_params, request_source};
use super::{File, ancestors, field, kids, strip, within};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    time::Instant,
};
use tree_sitter::Node;

const REQUEST: u64 = 1;
const BUILT: u64 = 2;
const LABELS: u64 = REQUEST | BUILT;
const MAX_PARAMS: usize = 60;

fn param_bit(i: usize) -> u64 {
    1 << (2 + i)
}

type State = BTreeMap<String, u64>;

fn join(a: &State, b: &State) -> State {
    let mut out = a.clone();
    for (k, v) in b {
        *out.entry(k.clone()).or_default() |= v;
    }
    out
}

fn join_all(states: impl IntoIterator<Item = State>) -> Option<State> {
    states.into_iter().reduce(|a, b| join(&a, &b))
}

#[derive(Default, Clone, PartialEq)]
struct Summary {
    /// Labels and parameters that reach the return value.
    ret: u64,
    /// Sinks inside the function reached from parameters: focus id, needs, parameter bits.
    sinks: BTreeSet<(usize, u8, u64)>,
    /// What the function writes into each parameter's object, as labels and parameter bits.
    side: BTreeMap<usize, u64>,
}

fn needs_mask(n: Needs) -> u64 {
    match n {
        Needs::Any => LABELS,
        Needs::Request => REQUEST,
        Needs::Built => BUILT,
    }
}

fn needs_code(n: Needs) -> u8 {
    match n {
        Needs::Any => 0,
        Needs::Request => 1,
        Needs::Built => 2,
    }
}

fn needs_of(c: u8) -> Needs {
    match c {
        1 => Needs::Request,
        2 => Needs::Built,
        _ => Needs::Any,
    }
}

re!(
    SQL_TEXT,
    r"(?is)^\s*(select\b.*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|merge\s+into|exec(ute)?\s|with\s|.*\b(where|order\s+by|group\s+by|values|and|or)\b)"
);
re!(
    SQL_INTERP,
    r#"(?is)^(\$@?|@\$)"*\s*(select\b.*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|merge\s+into|exec(ute)?\s|with\s|.*\b(where|order\s+by|group\s+by|values|and|or)\b)"#
);
re!(
    QUOTED,
    r"^[\w.]*\.?Quote(For\w+Name|Identifier|TableName|ColumnName|Name)\("
);
re!(
    QUOTE,
    r"^Quote(ForTableName|ForColumnName|ForAliasName|Identifier|TableName|ColumnName)$"
);
re!(PASCAL, r"^[A-Z][A-Za-z0-9_]*(\.[A-Z][A-Za-z0-9_]*)*$");
re!(DIGITS, r"^\d+$");
re!(DICT_NAME, r"^[A-Z_][A-Za-z0-9_]*$");

/// `$DICT` of the lookup sanitizer `$DICT[$X]`.
fn dict(name: &str) -> bool {
    DICT_NAME.is_match(name)
        && !matches!(
            name,
            "Request"
                | "Params"
                | "Form"
                | "Query"
                | "QueryString"
                | "Headers"
                | "Cookies"
                | "Session"
                | "ServerVariables"
                | "RouteData"
                | "RouteValues"
                | "Files"
        )
}
re!(RELATIVE_REDIRECT, r#"^(\$@?|@\$?)?"[~]?/[^/\\"{]"#);
re!(RELATIVE_SSRF, r#"^(\$@?|@\$?)?"/[^/\\"{]"#);
re!(
    LDAP_ENCODE,
    r"(?i)^(.*\.)?\w*(ldap|filter|dn)\w*(encode|escape)\w*$"
);

const NUMERIC_TYPES: &[&str] = &[
    "int",
    "long",
    "short",
    "byte",
    "uint",
    "ulong",
    "ushort",
    "decimal",
    "double",
    "float",
    "bool",
    "Guid",
    "DateTime",
    "DateTimeOffset",
    "int?",
    "long?",
    "Guid?",
];

/// The sanitizer families of a policy.
struct Sanitizers {
    numeric: bool,
    guard: bool,
}

fn sanitizers(rule: &str) -> Sanitizers {
    match rule {
        "csharp-unsafe-reflection" | "csharp-template-injection" => Sanitizers {
            numeric: false,
            guard: true,
        },
        _ => Sanitizers {
            numeric: true,
            guard: true,
        },
    }
}

pub(super) struct Engine<'a, 'f> {
    f: &'f File<'a>,
    rule: &'static str,
    /// Sink focus node id to what it needs.
    sinks: HashMap<usize, Vec<Needs>>,
    focus: HashMap<usize, Node<'a>>,
    /// Expression occurrences a guard sanitizes.
    guarded: HashSet<usize>,
    /// The file's methods by name, with their types, in file order.
    methods: HashMap<&'a str, Vec<(Option<Node<'a>>, Node<'a>)>>,
    /// Local functions by name.
    local_functions: HashMap<&'a str, Vec<Node<'a>>>,
    summaries: HashMap<usize, Summary>,
    findings: BTreeSet<usize>,
    /// Parameters of the function being analysed that are request sources.
    source_params: Vec<HashSet<&'a str>>,
    /// The function being analysed, for parameter bits and summary updates.
    current: Option<Node<'a>>,
    params: Vec<HashMap<&'a str, usize>>,
    current_summary: Summary,
    returns: u64,
    breaks: Vec<Vec<State>>,
    continues: Vec<Vec<State>>,
    steps: usize,
    deadline: Instant,
    /// A `throw` expression ended the path: Opengrep treats what follows as unreachable.
    dead: bool,
    /// The taint the next lambda's first parameter receives.
    first_param: u64,
    /// Everything written since the innermost lambda started.
    writes: std::cell::Cell<u64>,
    depth: usize,
    /// States at the function's exits, for parameter side effects.
    exits: Vec<State>,
    /// How many lambdas deep the analysis is.
    closures: usize,
    /// Names of the types the file declares.
    types: HashSet<&'a str>,
}

#[derive(Clone, Copy)]
enum Resolved<'a> {
    /// One of the file's methods.
    To(Node<'a>),
    /// Not one of the file's methods.
    No,
    /// Possibly one of the file's methods, in a way not modelled.
    Unknown,
}

/// The type declaring `n`.
fn type_of(n: Node) -> Option<Node> {
    ancestors(n).find(|a| {
        matches!(
            a.kind(),
            "class_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "interface_declaration"
        )
    })
}

/// Leaves the analysis: the file goes to Opengrep.
macro_rules! bail {
    () => {{
        return None;
    }};
}

impl<'a, 'f> Engine<'a, 'f> {
    pub(super) fn run(
        f: &'f File<'a>,
        rule: &'static str,
        sinks: &[Sink<'a>],
    ) -> Option<Vec<Node<'a>>> {
        let mut e = Engine {
            f,
            rule,
            sinks: HashMap::new(),
            focus: HashMap::new(),
            guarded: HashSet::new(),
            methods: HashMap::new(),
            local_functions: HashMap::new(),
            summaries: HashMap::new(),
            findings: BTreeSet::new(),
            source_params: vec![],
            current: None,
            params: vec![],
            current_summary: Summary::default(),
            returns: 0,
            breaks: vec![],
            continues: vec![],
            steps: 0,
            deadline: f.deadline,
            dead: false,
            first_param: 0,
            writes: std::cell::Cell::new(0),
            depth: 0,
            exits: vec![],
            closures: 0,
            types: f
                .nodes
                .iter()
                .filter(|n| {
                    matches!(
                        n.kind(),
                        "class_declaration"
                            | "struct_declaration"
                            | "record_declaration"
                            | "interface_declaration"
                    )
                })
                .filter_map(|n| field(*n, "name"))
                .map(|n| f.text(n))
                .collect(),
        };
        for s in sinks.iter().filter(|s| s.rule == rule) {
            e.sinks.entry(s.focus.id()).or_default().push(s.needs);
            e.focus.insert(s.focus.id(), s.focus);
        }
        e.guards()?;
        let mut functions = Vec::new();
        for n in f.nodes.iter().copied() {
            match n.kind() {
                "method_declaration"
                | "constructor_declaration"
                | "destructor_declaration"
                | "operator_declaration"
                | "conversion_operator_declaration"
                | "accessor_declaration" => {
                    functions.push(n);
                    if n.kind() == "method_declaration"
                        && let Some(name) = field(n, "name")
                    {
                        e.methods
                            .entry(f.text(name))
                            .or_default()
                            .push((type_of(n), n));
                    }
                }
                "local_function_statement" => {
                    if let Some(name) = field(n, "name") {
                        e.local_functions.entry(f.text(name)).or_default().push(n);
                    }
                    if !captures(f, n) {
                        functions.push(n);
                    } else if e.relevant(n) {
                        // Opengrep's handling of captured variables is not modelled.
                        bail!();
                    }
                }
                "property_declaration" | "indexer_declaration" => {
                    if field(n, "value").is_some() || field(n, "accessors").is_none() {
                        functions.push(n);
                    }
                }
                "global_statement" => {
                    if n.prev_named_sibling()
                        .is_none_or(|p| p.kind() != "global_statement")
                    {
                        functions.push(n);
                    }
                }
                "field_declaration" | "event_field_declaration" | "enum_member_declaration" => {
                    functions.push(n)
                }
                _ => {}
            }
        }
        // Summaries to a fixed point, then a last pass whose findings stand.
        for round in 0..8 {
            let before = e.summaries.clone();
            for &func in &functions {
                e.analyse(func)?;
            }
            if e.summaries == before {
                break;
            }
            if round == 7 {
                bail!();
            }
        }
        Some(e.findings.iter().map(|id| e.focus[id]).collect())
    }

    /// Whether `n` holds a sink of this policy.
    fn relevant(&self, n: Node) -> bool {
        self.focus.values().any(|s| within(*s, n))
    }

    fn tick(&mut self) -> Option<()> {
        self.steps += 1;
        if self.steps > 2_000_000
            || self.steps.is_multiple_of(4096) && Instant::now() >= self.deadline
        {
            bail!();
        }
        Some(())
    }

    fn analyse(&mut self, func: Node<'a>) -> Option<()> {
        let f = self.f;
        self.current = Some(func);
        self.current_summary = Summary::default();
        self.returns = 0;
        self.exits.clear();
        let mut st = State::new();
        let mut names = HashMap::new();
        let mut sources = HashSet::new();
        if let Some(list) = field(func, "parameters") {
            let controller = self.controller_action(func)?;
            for (i, (name, p)) in parameters(list).into_iter().enumerate() {
                if i >= MAX_PARAMS {
                    bail!();
                }
                let Some(name) = name else { continue };
                let name = f.text(name);
                names.insert(name, i);
                st.insert(name.to_owned(), param_bit(i));
                match p {
                    Some(p) if controller && param_source(f, p) => {
                        sources.insert(name);
                    }
                    // A `params` array of an action is not modelled.
                    None if controller && self.relevant(func) => bail!(),
                    _ => {}
                }
            }
        }
        self.params = vec![names];
        self.source_params = vec![sources];
        match func.kind() {
            "global_statement" => {
                let mut s = Some(st);
                let mut n = Some(func);
                while let Some(g) = n.filter(|g| g.kind() == "global_statement") {
                    for stmt in kids(g) {
                        s = match s {
                            Some(s) => self.exec(stmt, s)?,
                            None => None,
                        };
                    }
                    n = g.next_named_sibling();
                }
            }
            "field_declaration" | "event_field_declaration" | "enum_member_declaration" => {
                let mut stack = vec![func];
                while let Some(x) = stack.pop() {
                    if x.kind() == "variable_declarator" || x.kind() == "enum_member_declaration" {
                        if let Some(init) = super::initializer(x) {
                            self.eval(init, &mut st)?;
                        }
                        continue;
                    }
                    stack.extend(kids(x));
                }
            }
            "property_declaration" | "indexer_declaration" => {
                if let Some(v) = field(func, "value") {
                    if v.kind() == "arrow_expression_clause" {
                        if self.relevant(v) {
                            bail!();
                        }
                        let e = kids(v).next()?;
                        let t = self.eval(e, &mut st)?;
                        self.returns |= t;
                    } else {
                        self.eval(v, &mut st)?;
                    }
                }
            }
            _ => {
                let Some(body) = field(func, "body") else {
                    return Some(());
                };
                if body.kind() == "arrow_expression_clause" {
                    let e = kids(body).next()?;
                    self.eval(e, &mut st)?;
                    // An expression-bodied function returns clean data to Opengrep's callers.
                } else {
                    if let Some(init) = kids(func).find(|k| k.kind() == "constructor_initializer") {
                        self.eval(init, &mut st)?;
                    }
                    if let Some(end) = self.exec(body, st)? {
                        self.exits.push(end);
                    }
                }
            }
        }
        if field(func, "body").is_some_and(|b| b.kind() == "arrow_expression_clause") {
            self.returns = 0;
        }
        let mut summary = std::mem::take(&mut self.current_summary);
        summary.ret = self.returns;
        // Taint left in a parameter's object reaches the caller's argument.
        let exits = std::mem::take(&mut self.exits);
        for (name, i) in self.params.first().cloned().unwrap_or_default() {
            let mut bits = 0;
            for e in &exits {
                bits |= self.read_path(e, name) | self.below(e, name);
            }
            bits &= !param_bit(i);
            if bits != 0 {
                summary.side.insert(i, bits);
            }
        }
        let old = self.summaries.entry(func.id()).or_default();
        old.ret |= summary.ret;
        old.sinks.extend(summary.sinks);
        for (i, b) in summary.side {
            *old.side.entry(i).or_default() |= b;
        }
        Some(())
    }

    /// Whether the parameters of `func` are request sources: a public method with a block body
    /// in a controller, page model or hub class.
    fn controller_action(&self, func: Node<'a>) -> Option<bool> {
        let f = self.f;
        if func.kind() != "method_declaration" {
            return Some(false);
        }
        if !kids(func).any(|m| m.kind() == "modifier" && f.text(m) == "public") {
            return Some(false);
        }
        let class = ancestors(func).find(|a| {
            matches!(
                a.kind(),
                "class_declaration"
                    | "struct_declaration"
                    | "record_declaration"
                    | "interface_declaration"
            )
        })?;
        let controller = controller_class(f, class)?;
        Some(
            controller
                && field(func, "body")
                    .is_some_and(|b| matches!(b.kind(), "block" | "arrow_expression_clause")),
        )
    }

    // ---------------------------------------------------------------- statements

    fn exec(&mut self, s: Node<'a>, st: State) -> Option<Option<State>> {
        self.depth += 1;
        if self.depth > 400 {
            self.depth -= 1;
            return None;
        }
        let out = self.exec_inner(s, st);
        self.depth -= 1;
        let out = out?;
        if std::mem::replace(&mut self.dead, false) {
            return Some(None);
        }
        Some(out)
    }

    fn exec_inner(&mut self, s: Node<'a>, mut st: State) -> Option<Option<State>> {
        self.tick()?;
        Some(match s.kind() {
            "block" => {
                let mut cur = Some(st);
                for k in kids(s) {
                    cur = match cur {
                        Some(c) => self.exec(k, c)?,
                        None => {
                            // Unreachable code still holds sinks Opengrep may visit.
                            if self.relevant(k) {
                                bail!();
                            }
                            None
                        }
                    };
                }
                cur
            }
            "expression_statement" => {
                let v = self.eval(kids(s).next()?, &mut st)?;
                self.writes.set(self.writes.get() | v);
                Some(st)
            }
            "local_declaration_statement" => {
                let decl = kids(s).find(|k| k.kind() == "variable_declaration")?;
                self.declare(decl, &mut st)?;
                Some(st)
            }
            "return_statement" => {
                if self.current.is_some() && self.closures == 0 {
                    self.exits.push(st.clone());
                }
                if let Some(e) = kids(s).next() {
                    let t = self.eval(e, &mut st)?;
                    // A returned object carries its tainted fields.
                    let below = self.path(e).map(|p| self.below(&st, &p)).unwrap_or(0);
                    self.returns |= t | below;
                }
                None
            }
            "throw_statement" => {
                if let Some(e) = kids(s).next() {
                    self.eval(e, &mut st)?;
                }
                None
            }
            "yield_statement" => {
                if let Some(e) = kids(s).next() {
                    let t = self.eval(e, &mut st)?;
                    self.returns |= t;
                    Some(st)
                } else {
                    None
                }
            }
            "break_statement" => {
                self.breaks.last_mut()?.push(st);
                None
            }
            "continue_statement" => {
                self.continues.last_mut()?.push(st);
                None
            }
            "empty_statement" => Some(st),
            "if_statement" => {
                self.eval(field(s, "condition")?, &mut st)?;
                let then = self.exec(field(s, "consequence")?, st.clone())?;
                let other = match field(s, "alternative") {
                    Some(a) => {
                        let a = if a.kind() == "else_clause" {
                            kids(a).next()?
                        } else {
                            a
                        };
                        self.exec(a, st)?
                    }
                    None => Some(st),
                };
                join_all(then.into_iter().chain(other))
            }
            "while_statement" => {
                let cond = field(s, "condition")?;
                let body = field(s, "body")?;
                self.looping(
                    st,
                    |e, st| {
                        e.eval(cond, st)?;
                        Some(Some(st.clone()))
                    },
                    body,
                    None,
                    false,
                )?
            }
            "do_statement" => {
                let cond = field(s, "condition")?;
                let body = field(s, "body")?;
                self.looping(st, |_, st| Some(Some(st.clone())), body, Some(cond), true)?
            }
            "for_statement" => {
                if let Some(init) = field(s, "initializer") {
                    if init.kind() == "variable_declaration" {
                        self.declare(init, &mut st)?;
                    } else {
                        let mut c = init;
                        loop {
                            if c.is_named() {
                                self.eval(c, &mut st)?;
                            }
                            match c.next_sibling() {
                                Some(n) if n.kind() == "," => c = n.next_sibling()?,
                                _ => break,
                            }
                        }
                    }
                }
                let cond = field(s, "condition");
                let body = field(s, "body")?;
                // Counters only: other updates are not modelled.
                for u in s
                    .children_by_field_name("update", &mut s.walk())
                    .filter(|u| u.is_named())
                {
                    let counter = match u.kind() {
                        "postfix_unary_expression" | "prefix_unary_expression" => true,
                        "assignment_expression" => {
                            field(u, "operator")
                                .is_some_and(|o| matches!(self.f.text(o), "+=" | "-="))
                                && field(u, "right")
                                    .is_some_and(|r| strip(r).kind() == "integer_literal")
                        }
                        _ => false,
                    };
                    if !counter {
                        bail!();
                    }
                }
                self.looping(
                    st,
                    |e, st| {
                        if let Some(c) = cond {
                            e.eval(c, st)?;
                        }
                        Some(Some(st.clone()))
                    },
                    body,
                    None,
                    false,
                )?
            }
            "foreach_statement" => {
                let right = field(s, "right")?;
                let t = self.eval(right, &mut st)?;
                self.writes.set(self.writes.get() | t);
                let left = field(s, "left")?;
                let names = self.bound_names(left);
                let body = field(s, "body")?;
                self.looping(
                    st,
                    |_, st| {
                        for n in &names {
                            st.insert(n.clone(), t);
                        }
                        Some(Some(st.clone()))
                    },
                    body,
                    None,
                    false,
                )?
            }
            "try_statement" => {
                let body = field(s, "body")?;
                let before = st.clone();
                let after_try = self.exec(body, st)?;
                let entry = join_all(std::iter::once(before.clone()).chain(after_try.clone()))?;
                let mut ends: Vec<State> = after_try.into_iter().collect();
                let mut fin = None;
                for k in kids(s) {
                    match k.kind() {
                        "catch_clause" => {
                            let mut cs = entry.clone();
                            if let Some(decl) = kids(k).find(|c| c.kind() == "catch_declaration")
                                && let Some(name) = field(decl, "name")
                            {
                                cs.insert(self.f.text(name).to_owned(), 0);
                            }
                            if let Some(filter) =
                                kids(k).find(|c| c.kind() == "catch_filter_clause")
                            {
                                self.eval(filter, &mut cs)?;
                            }
                            let block = kids(k).find(|c| c.kind() == "block")?;
                            ends.extend(self.exec(block, cs)?);
                        }
                        "finally_clause" => fin = Some(kids(k).find(|c| c.kind() == "block")?),
                        _ => {}
                    }
                }
                match fin {
                    Some(fb) => {
                        let start = join_all(ends.iter().cloned().chain(std::iter::once(entry)))?;
                        let out = self.exec(fb, start)?;
                        if ends.is_empty() { None } else { out }
                    }
                    None => join_all(ends),
                }
            }
            "switch_statement" => {
                self.eval(field(s, "value")?, &mut st)?;
                let body = field(s, "body")?;
                self.breaks.push(vec![]);
                let mut ends = vec![];
                let mut default = false;
                for section in kids(body).filter(|k| k.kind() == "switch_section") {
                    let mut cs = st.clone();
                    let mut cur = Some(cs.clone());
                    for k in kids(section) {
                        match k.kind() {
                            "constant_pattern"
                            | "declaration_pattern"
                            | "recursive_pattern"
                            | "relational_pattern"
                            | "or_pattern"
                            | "and_pattern"
                            | "negated_pattern"
                            | "type_pattern"
                            | "var_pattern"
                            | "discard"
                            | "parenthesized_pattern"
                            | "when_clause"
                            | "list_pattern" => {
                                if self.relevant(k) {
                                    bail!();
                                }
                                if self.f.text(k) == "default" {
                                    default = true;
                                }
                                self.eval(k, &mut cs)?;
                                cur = Some(cs.clone());
                            }
                            _ if k.kind().ends_with("statement") || k.kind() == "block" => {
                                cur = match cur {
                                    Some(c) => self.exec(k, c)?,
                                    None => None,
                                };
                            }
                            _ => {
                                if self.f.text(k).starts_with("default") {
                                    default = true;
                                }
                            }
                        }
                    }
                    if self.f.text(section).trim_start().starts_with("default") {
                        default = true;
                    }
                    ends.extend(cur);
                }
                ends.extend(self.breaks.pop()?);
                if !default {
                    ends.push(st);
                }
                join_all(ends)
            }
            "using_statement" => {
                for k in kids(s) {
                    if k == field(s, "body")? {
                        break;
                    }
                    if k.kind() == "variable_declaration" {
                        self.declare(k, &mut st)?;
                    } else {
                        self.eval(k, &mut st)?;
                    }
                }
                self.exec(field(s, "body")?, st)?
            }
            "lock_statement" => {
                let mut ks = kids(s);
                let e = ks.next()?;
                self.eval(e, &mut st)?;
                self.exec(ks.next()?, st)?
            }
            "checked_statement" | "unsafe_statement" => {
                self.exec(kids(s).find(|k| k.kind() == "block")?, st)?
            }
            "fixed_statement" => {
                for k in kids(s) {
                    if k.kind() == "variable_declaration" {
                        self.declare(k, &mut st)?;
                    } else {
                        return self.exec(k, st);
                    }
                }
                Some(st)
            }
            // Analysed as a function of its own.
            "local_function_statement" => Some(st),
            k if k.starts_with("preproc") => Some(st),
            _ => bail!(),
        })
    }

    /// Runs a loop to a fixed point: `head` runs before each iteration (the condition), `tail`
    /// after it for `do` loops.
    fn looping(
        &mut self,
        st: State,
        mut head: impl FnMut(&mut Self, &mut State) -> Option<Option<State>>,
        body: Node<'a>,
        tail: Option<Node<'a>>,
        once: bool,
    ) -> Option<Option<State>> {
        let mut entry = st.clone();
        let mut exits;
        for _ in 0..8 {
            let mut s = entry.clone();
            let Some(at_head) = head(self, &mut s)? else {
                bail!()
            };
            self.breaks.push(vec![]);
            self.continues.push(vec![]);
            let out = self.exec(body, at_head.clone())?;
            let mut back: Vec<State> = self.continues.pop()?;
            let breaks = self.breaks.pop()?;
            back.extend(out);
            let mut end = join_all(back);
            if let (Some(cond), Some(e)) = (tail, end.as_mut()) {
                self.eval(cond, e)?;
            }
            exits = breaks;
            if !once {
                exits.push(at_head);
            } else if let Some(e) = &end {
                exits.push(e.clone());
            }
            let next = match &end {
                Some(e) => join(&entry, e),
                None => entry.clone(),
            };
            if next == entry {
                return Some(join_all(exits));
            }
            entry = next;
        }
        bail!()
    }

    /// `x = y` copies the taint of `y`'s fields to `x`'s.
    fn copy_fields(&self, st: &mut State, from: Node<'a>, to: &str) {
        let Some(src) = self.path(from) else { return };
        if src == to {
            return;
        }
        let mut moved = Vec::new();
        for sep in ['.', '['] {
            let prefix = format!("{src}{sep}");
            for (k, v) in st.range(prefix.clone()..) {
                if !k.starts_with(&prefix) {
                    break;
                }
                moved.push((format!("{to}{}", &k[src.len()..]), *v));
            }
        }
        for (k, v) in moved {
            st.insert(k, v);
        }
    }

    fn declare(&mut self, decl: Node<'a>, st: &mut State) -> Option<()> {
        let ty = field(decl, "type").map(|t| self.f.text(t));
        for d in kids(decl).filter(|k| k.kind() == "variable_declarator") {
            let name = self.f.text(field(d, "name")?);
            let init = super::initializer(d);
            let value = match init {
                Some(init) => self.eval(init, st)?,
                None => 0,
            };
            let value = if ty.is_some_and(|t| NUMERIC_TYPES.contains(&t))
                && sanitizers(self.rule).numeric
            {
                0
            } else {
                value
            };
            self.write_path(st, name.to_owned(), value);
            if let Some(init) = init {
                self.copy_fields(st, init, name);
            }
        }
        Some(())
    }

    fn bound_names(&self, n: Node) -> Vec<String> {
        let mut out = vec![];
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if x.kind() == "identifier" {
                out.push(self.f.text(x).to_owned());
            }
            stack.extend(kids(x));
        }
        out
    }

    // ---------------------------------------------------------------- expressions

    /// The access path an expression names: `x`, `x.f.g`, `this.f` or `x["k"]`, normalised.
    fn path(&self, n: Node<'a>) -> Option<String> {
        let n = strip(n);
        match n.kind() {
            "element_access_expression" => {
                let base = self.path(field(n, "expression")?)?;
                let key = literal_index(self.f, n)?;
                Some(format!("{base}[{key}]"))
            }
            "identifier" => Some(self.f.text(n).to_owned()),
            "this" => Some("this".to_owned()),
            "member_access_expression" => {
                let (recv, name) = self.f.member(n)?;
                let base = self.path(recv)?;
                if base == "this" {
                    return Some(name.to_owned());
                }
                Some(format!("{base}.{name}"))
            }
            _ => None,
        }
    }

    /// The taint of a path: its own and its prefixes' (a field of tainted data is tainted).
    fn read_path(&self, st: &State, p: &str) -> u64 {
        let mut t = 0;
        let mut end = p.len();
        loop {
            if let Some(v) = st.get(&p[..end]) {
                t |= v;
            }
            match p[..end].rfind(['.', '[']) {
                Some(i) => end = i,
                None => break,
            }
        }
        t
    }

    /// The taint of the fields and elements below a path.
    fn below(&self, st: &State, p: &str) -> u64 {
        let mut t = 0;
        for sep in ['.', '['] {
            let prefix = format!("{p}{sep}");
            for (k, v) in st.range(prefix.clone()..) {
                if !k.starts_with(&prefix) {
                    break;
                }
                t |= v;
            }
        }
        t
    }

    fn write_path(&self, st: &mut State, p: String, v: u64) {
        self.writes.set(self.writes.get() | v);
        for sep in ['.', '['] {
            let prefix = format!("{p}{sep}");
            let stale: Vec<String> = st
                .range(prefix.clone()..)
                .map(|(k, _)| k.clone())
                .take_while(|k| k.starts_with(&prefix))
                .collect();
            for k in stale {
                st.remove(&k);
            }
        }
        st.insert(p, v);
    }

    fn is_source_param(&self, name: &str) -> bool {
        self.source_params.iter().rev().any(|s| s.contains(name))
    }

    fn eval(&mut self, n: Node<'a>, st: &mut State) -> Option<u64> {
        self.depth += 1;
        if self.depth > 400 {
            self.depth -= 1;
            return None;
        }
        let r = self.eval_inner(n, st);
        self.depth -= 1;
        r
    }

    fn eval_inner(&mut self, n: Node<'a>, st: &mut State) -> Option<u64> {
        self.tick()?;
        let f = self.f;
        let n = strip(n);
        // Opengrep doesn't look inside a sanitized expression: no sinks, sources or writes.
        if self.f.lost.contains(&n.id())
            || self.guarded.contains(&n.id())
            || self.sanitizer(n, st)?
        {
            return Some(0);
        }
        let sanitized = false;
        let mut t = self.source(n)?;
        let v = match n.kind() {
            "identifier" => {
                let name = f.text(n);
                let mut v = self.read_path(st, name);
                if self.is_source_param(name) {
                    v |= REQUEST;
                }
                v
            }
            "member_access_expression" => {
                // The receiver holds sources such as `Request.Url` in `Request.Url.Query`.
                let mut v = self.eval(field(n, "expression")?, st)?;
                if let Some(p) = self.path(n) {
                    v |= self.read_path(st, &p);
                }
                v
            }
            "assignment_expression" => {
                let left = strip(field(n, "left")?);
                let op = f.text(field(n, "operator")?);
                let mut v = self.eval(field(n, "right")?, st)?;
                if op != "=" {
                    v |= self.eval(left, st)?;
                    if op == "??=" {
                        // keep
                    }
                }
                self.assign(left, v, st, (op == "=").then_some(field(n, "right")?))?;
                v
            }
            "invocation_expression" => self.call(n, st)?,
            "object_creation_expression" => {
                let mut v = 0;
                if let Some(args) = field(n, "arguments") {
                    v |= self.args(args, st)?;
                }
                if let Some(init) = field(n, "initializer") {
                    v |= self.eval(init, st)?;
                }
                let ty = f.text(field(n, "type")?);
                let short = ty.rsplit('.').next().unwrap_or(ty);
                if v != 0 && self.same_file_constructor(short) {
                    bail!();
                }
                v
            }
            "initializer_expression" => {
                let mut v = 0;
                for k in kids(n) {
                    v |= if k.kind() == "assignment_expression" {
                        // `Name = value` sets a member of the new object.
                        let right = field(k, "right")?;
                        let left = strip(field(k, "left")?);
                        if left.kind() == "element_access_expression" {
                            self.eval(left, st)?;
                        }
                        self.eval(right, st)?
                    } else {
                        self.eval(k, st)?
                    };
                }
                v
            }
            "lambda_expression" | "anonymous_method_expression" => {
                let first = std::mem::take(&mut self.first_param);
                let (returns, writes) = self.closure(n, st, first)?;
                // A block-bodied lambda passed as an argument carries what it returns; one that is
                // a sink's focus is also tainted by what it writes.
                if let Some(needs) = self.sinks.get(&n.id()) {
                    // Opengrep's labels on such a lambda are not modelled.
                    if returns | writes != 0 && needs.iter().any(|n| !matches!(n, Needs::Any)) {
                        bail!();
                    }
                    returns | writes
                } else if n.parent().is_some_and(|p| p.kind() == "argument") {
                    returns
                } else {
                    0
                }
            }
            "declaration_expression" => {
                if let Some(name) = field(n, "name") {
                    st.insert(f.text(name).to_owned(), 0);
                } else {
                    for name in self.bound_names(n) {
                        st.insert(name, 0);
                    }
                }
                0
            }
            "prefix_unary_expression" | "postfix_unary_expression" => {
                let mut v = 0;
                for k in kids(n) {
                    v |= self.eval(k, st)?;
                }
                v
            }
            "is_pattern_expression" => {
                let v = self.eval(field(n, "expression")?, st)?;
                let pattern = field(n, "pattern")?;
                for name in self.pattern_names(pattern) {
                    st.insert(name, v);
                }
                self.eval_children(pattern, st)?;
                v
            }
            "query_expression" => self.query(n, st)?,
            "conditional_expression" => {
                // The condition decides; it doesn't flow into the value.
                self.eval(field(n, "condition")?, st)?;
                self.eval(field(n, "consequence")?, st)?
                    | self.eval(field(n, "alternative")?, st)?
            }
            "switch_expression"
            | "tuple_expression"
            | "binary_expression"
            | "interpolated_string_expression"
            | "interpolation"
            | "cast_expression"
            | "await_expression"
            | "element_access_expression"
            | "bracketed_argument_list"
            | "argument"
            | "argument_list"
            | "array_creation_expression"
            | "implicit_array_creation_expression"
            | "collection_expression"
            | "spread_element"
            | "collection_element"
            | "expression_element"
            | "as_expression"
            | "is_expression"
            | "checked_expression"
            | "range_expression"
            | "conditional_access_expression"
            | "member_binding_expression"
            | "element_binding_expression"
            | "with_expression"
            | "with_initializer"
            | "anonymous_object_creation_expression"
            | "implicit_object_creation_expression"
            | "switch_expression_arm"
            | "when_clause"
            | "throw_expression"
            | "ref_expression"
            | "stackalloc_expression"
            | "makeref_expression"
            | "reftype_expression"
            | "refvalue_expression"
            | "from_clause"
            | "select_clause"
            | "where_clause"
            | "order_by_clause"
            | "group_clause"
            | "let_clause"
            | "join_clause"
            | "query_continuation"
            | "join_into_clause"
            | "ordering"
            | "constant_pattern"
            | "relational_pattern"
            | "or_pattern"
            | "and_pattern"
            | "negated_pattern"
            | "parenthesized_pattern"
            | "declaration_pattern"
            | "recursive_pattern"
            | "positional_pattern_clause"
            | "property_pattern_clause"
            | "subpattern"
            | "list_pattern"
            | "var_pattern"
            | "interpolation_alignment_clause"
            | "interpolation_format_clause"
            | "parenthesized_expression"
            | "constructor_initializer"
            | "catch_filter_clause"
            | "expression_colon"
            | "tuple_element" => {
                if n.kind() == "element_access_expression" {
                    let recv = strip(field(n, "expression")?);
                    let rv = self.eval(recv, st)?;
                    let iv = self.eval(field(n, "subscript")?, st)?;
                    match self.path(n) {
                        Some(p) => rv | iv | self.read_path(st, &p),
                        None => {
                            if let Some(base) = self.path(recv)
                                && self.below(st, &base) != 0
                            {
                                bail!();
                            }
                            rv | iv
                        }
                    }
                } else if n.kind() == "switch_expression" {
                    self.eval_switch_expression(n, st)?
                } else {
                    self.eval_children(n, st)?
                }
            }
            "string_literal"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "integer_literal"
            | "real_literal"
            | "boolean_literal"
            | "null_literal"
            | "character_literal"
            | "this"
            | "base"
            | "typeof_expression"
            | "default_expression"
            | "sizeof_expression"
            | "predefined_type"
            | "generic_name"
            | "qualified_name"
            | "array_type"
            | "nullable_type"
            | "string_content"
            | "interpolation_brace"
            | "interpolation_start"
            | "interpolation_quote"
            | "escape_sequence"
            | "discard"
            | "type_pattern"
            | "alias_qualified_name"
            | "implicit_type"
            | "pointer_type"
            | "tuple_type"
            | "function_pointer_type"
            | "ref_type"
            | "scoped_type"
            | "string_literal_content"
            | "string_literal_encoding"
            | "type_argument_list"
            | "array_rank_specifier"
            | "identifier_name"
            | "modifier"
            | "global" => 0,
            _ => bail!(),
        };
        if !sanitized {
            t |= v;
        }
        if let Some(needs) = self.sinks.get(&n.id()).cloned() {
            if self.dead {
                bail!();
            }
            // A sink sees tainted fields of the object it receives.
            let below = match self.path(n) {
                Some(p) if !sanitized => self.below(st, &p),
                _ => 0,
            };
            self.hit(n, &needs, t | below);
        }
        if n.kind() == "throw_expression" {
            self.dead = true;
        }
        Some(t)
    }

    /// `from x in E select ...`: `x` takes the taint of `E`. Other clauses are not modelled.
    fn query(&mut self, n: Node<'a>, st: &mut State) -> Option<u64> {
        let f = self.f;
        let mut inner = st.clone();
        let mut out = 0;
        for clause in kids(n) {
            match clause.kind() {
                "from_clause" => {
                    let name = field(clause, "name")?;
                    let source = kids(clause).last()?;
                    let t = self.eval(source, &mut inner)?;
                    out |= t;
                    inner.insert(f.text(name).to_owned(), t);
                }
                "select_clause" => out |= self.eval_children(clause, &mut inner)?,
                _ => {
                    if self.relevant(clause) || self.eval_children(clause, &mut inner.clone())? != 0
                    {
                        bail!();
                    }
                }
            }
        }
        if self.relevant(n) && kids(n).filter(|c| c.kind() == "from_clause").count() > 1 {
            bail!();
        }
        Some(out)
    }

    fn eval_children(&mut self, n: Node<'a>, st: &mut State) -> Option<u64> {
        let mut v = 0;
        for k in kids(n) {
            v |= self.eval(k, st)?;
        }
        Some(v)
    }

    fn eval_switch_expression(&mut self, n: Node<'a>, st: &mut State) -> Option<u64> {
        let mut kids_ = kids(n);
        let value = kids_.next()?;
        let v = self.eval(value, st)?;
        let mut out = 0;
        let mut states = vec![];
        for arm in kids_ {
            let mut s = st.clone();
            let mut parts = kids(arm).collect::<Vec<_>>();
            let result = parts.pop()?;
            for p in parts {
                for name in self.pattern_names(p) {
                    s.insert(name, v);
                }
                self.eval(p, &mut s)?;
            }
            out |= self.eval(result, &mut s)?;
            states.push(s);
        }
        if let Some(j) = join_all(states) {
            *st = join(st, &j);
        }
        Some(out)
    }

    fn pattern_names(&self, p: Node) -> Vec<String> {
        let mut out = vec![];
        let mut stack = vec![p];
        while let Some(x) = stack.pop() {
            if matches!(
                x.kind(),
                "declaration_pattern"
                    | "var_pattern"
                    | "recursive_pattern"
                    | "single_variable_designation"
            ) && let Some(name) = field(x, "name")
                .or_else(|| (x.kind() == "single_variable_designation").then_some(x))
            {
                out.push(self.f.text(name).to_owned());
            }
            stack.extend(kids(x));
        }
        out
    }

    fn assign(
        &mut self,
        left: Node<'a>,
        v: u64,
        st: &mut State,
        right: Option<Node<'a>>,
    ) -> Option<()> {
        let left = strip(left);
        match left.kind() {
            "identifier" | "member_access_expression" => {
                if let Some(p) = self.path(left) {
                    let numeric = left.kind() == "identifier"
                        && sanitizers(self.rule).numeric
                        && self.declared_numeric(left);
                    self.write_path(st, p.clone(), if numeric { 0 } else { v });
                    if let Some(right) = right {
                        self.copy_fields(st, right, &p);
                    }
                } else {
                    self.eval(field(left, "expression")?, st)?;
                }
            }
            "element_access_expression" => {
                let recv = strip(field(left, "expression")?);
                self.eval(field(left, "subscript")?, st)?;
                if let Some(p) = self.path(left) {
                    self.write_path(st, p, v);
                } else if let Some(p) = self.path(recv) {
                    let old = st.get(&p).copied().unwrap_or(0);
                    st.insert(p, old | v);
                } else {
                    self.eval(recv, st)?;
                }
            }
            "tuple_expression" => {
                for name in self.bound_names(left) {
                    let old = st.get(&name).copied().unwrap_or(0);
                    st.insert(name, old | v);
                }
            }
            "declaration_expression" => {
                for name in self.bound_names(field(left, "name").unwrap_or(left)) {
                    st.insert(name, v);
                }
            }
            "conditional_access_expression"
            | "prefix_unary_expression"
            | "parenthesized_expression" => {
                self.eval(left, st)?;
            }
            _ => bail!(),
        }
        Some(())
    }

    fn args(&mut self, list: Node<'a>, st: &mut State) -> Option<u64> {
        let mut v = 0;
        for a in kids(list) {
            v |= self.eval(a, st)?;
        }
        Some(v)
    }

    /// The file's method a call reaches, as Opengrep resolves it: by name, within the caller's
    /// type for unqualified, `this` and `base` calls, within a named type of the file, or the
    /// only type declaring that name for any other receiver.
    fn resolve(&self, c: &super::Call<'a>, at: Node<'a>) -> Resolved<'a> {
        if let Some(locals) = self.local_functions.get(c.name) {
            return match (c.recv, locals.as_slice()) {
                (None, [l]) if !captures(self.f, *l) && !c.generic => Resolved::To(*l),
                _ => Resolved::Unknown,
            };
        }
        let Some(defs) = self.methods.get(c.name) else {
            return Resolved::No;
        };
        let target =
            |ty: Option<Node<'a>>| defs.iter().rev().find(|(t, _)| *t == ty).map(|(_, m)| *m);
        let found = match c.recv.map(strip) {
            // Opengrep looks for the method in the caller's own type only.
            None => match target(type_of(at)) {
                Some(m) => Resolved::To(m),
                None => Resolved::No,
            },
            Some(r) if matches!(r.kind(), "this" | "base") => match target(type_of(at)) {
                Some(m) => Resolved::To(m),
                None => Resolved::No,
            },
            Some(r) if r.kind() == "identifier" && self.types.contains(self.f.text(r)) => {
                let named: Vec<_> = defs
                    .iter()
                    .filter(|(t, _)| {
                        t.and_then(|t| field(t, "name"))
                            .is_some_and(|n| self.f.text(n) == self.f.text(r))
                    })
                    .collect();
                match named.last() {
                    Some((t, m)) if named.iter().all(|(u, _)| u == t) => Resolved::To(*m),
                    _ => Resolved::Unknown,
                }
            }
            Some(_) => {
                let first = defs[0].0;
                if defs.iter().all(|(t, _)| *t == first) {
                    Resolved::To(defs.last().unwrap().1)
                } else {
                    Resolved::No
                }
            }
        };
        match found {
            // Opengrep doesn't resolve generic calls.
            Resolved::To(m) if c.generic => {
                if self.relevant(m) {
                    Resolved::Unknown
                } else {
                    Resolved::No
                }
            }
            // Nor calls to an interface or abstract method.
            Resolved::To(m) if field(m, "body").is_none() => Resolved::No,
            other => other,
        }
    }

    /// Whether a function's summary depends on its `i`th parameter.
    fn uses_param(&self, function: Node<'a>, i: usize) -> bool {
        let bit = param_bit(i);
        self.summaries.get(&function.id()).is_some_and(|s| {
            s.ret & bit != 0
                || s.sinks.iter().any(|(_, _, b)| b & bit != 0)
                || s.side.values().any(|b| b & bit != 0)
        })
    }

    /// Evaluates a call's receiver for what happens inside it.
    fn receiver(&mut self, function: Node<'a>, st: &mut State) -> Option<u64> {
        if function.kind() == "member_access_expression" {
            let recv = strip(field(function, "expression")?);
            if !matches!(recv.kind(), "this" | "base") {
                return self.eval(recv, st);
            }
        }
        Some(0)
    }

    fn call(&mut self, n: Node<'a>, st: &mut State) -> Option<u64> {
        let f = self.f;
        let function = field(n, "function")?;
        let args_node = field(n, "arguments")?;
        let c = f.call(n);
        let resolved = match c.as_ref() {
            Some(c) => self.resolve(c, n),
            None => Resolved::No,
        };
        if let Resolved::Unknown = resolved {
            let v = self.args(args_node, st)? | self.receiver(function, st)?;
            if v != 0 {
                bail!();
            }
            return Some(0);
        }
        if let (Resolved::To(target), Some(_)) = (resolved, c.as_ref()) {
            // The receiver's taint doesn't reach a resolved method; sinks inside it still count.
            self.receiver(function, st)?;
            let params = field(target, "parameters")
                .map(parameters)
                .unwrap_or_default();
            let variadic = params.last().is_some_and(|(_, p)| p.is_none());
            // Each argument's value by parameter, and where `ref` and `out` arguments write back.
            let mut values = vec![0; params.len()];
            let mut targets: Vec<Option<String>> = vec![None; params.len()];
            let mut position = 0;
            for arg in kids(args_node) {
                let e = kids(arg).last()?;
                let index = match field(arg, "name") {
                    Some(name) => {
                        let name = f.text(name);
                        params
                            .iter()
                            .position(|(n, _)| n.is_some_and(|n| f.text(n) == name))
                    }
                    None => {
                        position += 1;
                        Some((position - 1).min(params.len().saturating_sub(1))).filter(|i| {
                            position <= params.len() || variadic && *i + 1 == params.len()
                        })
                    }
                };
                let out = arg.child(0).is_some_and(|k| k.kind() == "out");
                let v = if out { 0 } else { self.eval(e, st)? };
                // Opengrep passes the tainted fields of an object along one by one; not modelled.
                if !out
                    && index.is_some_and(|i| self.uses_param(target, i))
                    && self.path(e).is_some_and(|p| self.below(st, &p) & !v != 0)
                {
                    bail!();
                }
                let Some(i) = index else {
                    if v != 0 {
                        bail!();
                    }
                    continue;
                };
                values[i] |= v;
                targets[i] = if e.kind() == "declaration_expression" {
                    field(e, "name").map(|n| f.text(n).to_owned())
                } else {
                    self.path(e)
                };
            }
            let summary = self
                .summaries
                .get(&target.id())
                .cloned()
                .unwrap_or_default();
            let spread = |bits: u64| -> u64 {
                let mut out = bits & LABELS;
                for (i, v) in values.iter().enumerate() {
                    if bits & param_bit(i) != 0 {
                        out |= v;
                    }
                }
                out
            };
            for (focus, needs, bits) in &summary.sinks {
                let v = spread(*bits);
                self.hit_id(*focus, needs_of(*needs), v);
            }
            for (i, bits) in &summary.side {
                let v = spread(*bits);
                if v != 0
                    && let Some(Some(p)) = targets.get(*i)
                {
                    let old = st.get(p).copied().unwrap_or(0);
                    st.insert(p.clone(), old | v);
                }
            }
            if field(target, "body").is_some_and(|b| b.kind() == "arrow_expression_clause") {
                return Some(0);
            }
            return Some(spread(summary.ret));
        }
        // Any other call: data flows from the receiver and the arguments to the result. The
        // policy's `Append`-style propagators and collection `Add`, `Push` and `Enqueue` also carry
        // the argument into the receiver.
        let mut v = 0;
        let mut recv_node = None;
        let mut recv_taint = 0;
        match function.kind() {
            "member_access_expression" => {
                let recv = strip(field(function, "expression")?);
                recv_taint =
                    self.eval(recv, st)? | self.path(recv).map_or(0, |p| self.below(st, &p));
                v |= recv_taint;
                recv_node = Some(recv);
            }
            "member_binding_expression" => {
                // `x?.M(...)`: `x` was evaluated with the conditional access; read it again for
                // the callbacks.
                if let Some(p) = ancestors(n).find(|p| {
                    p.kind() == "conditional_access_expression"
                        && kids(*p).next().is_some_and(|c| !within(n, c))
                }) && let Some(cond) = kids(p).next()
                {
                    let mut copy = st.clone();
                    recv_taint = self.eval(cond, &mut copy)?;
                }
            }
            "identifier" | "generic_name" => {}
            _ => v |= self.eval(function, st)?,
        }
        let mut values = Vec::new();
        for (i, a) in kids(args_node).enumerate() {
            let e = kids(a).last().map(strip);
            if i == 0
                && recv_taint != 0
                && let Some(e) = e
                && matches!(
                    e.kind(),
                    "lambda_expression" | "anonymous_method_expression"
                )
                && a.child_count() == 1
            {
                self.first_param = recv_taint;
            }
            let value = self.eval(a, st);
            self.first_param = 0;
            let fields = e
                .and_then(|e| self.path(e))
                .map_or(0, |p| self.below(st, &p));
            values.push(value? | fields);
        }
        // Opengrep's collection methods: `xs.Add(x)`, `d.Add(k, v)`, `d.TryAdd(k, v)`, `s.Push(x)`
        // and `q.Enqueue(x)` taint the receiver from the element and return only the receiver's
        // taint.
        let collection = c.as_ref().filter(|c| {
            !c.generic
                && c.recv.is_some_and(|r| !matches!(r.kind(), "this" | "base"))
                && match c.name {
                    "Add" => matches!(c.args.len(), 1 | 2),
                    "TryAdd" => c.args.len() == 2,
                    "Push" | "Enqueue" => c.args.len() == 1,
                    _ => false,
                }
        });
        if let Some(c) = collection {
            // The call returns nothing, unless its receiver is itself a source.
            let recv = strip(c.recv?);
            let mut direct = self.source(recv)?;
            if recv.kind() == "identifier" && self.is_source_param(f.text(recv)) {
                direct |= REQUEST;
            }
            if c.named.iter().any(|n| *n) {
                return Some(direct);
            }
            let element = values[c.args.len() - 1];
            if element != 0
                && let Some(p) = c.recv.and_then(|r| self.path(r))
            {
                let old = self.read_path(st, &p);
                self.write_path(st, p, old | element);
            }
            return Some(direct);
        }
        v |= values.iter().fold(0, |a, b| a | b);
        if let (Some(c), Some(recv)) = (c.as_ref(), recv_node)
            && !c.generic
            && !c.conditional
        {
            let carried = match c.name {
                "Append" | "AppendLine" if c.args.len() == 1 && c.pos(0).is_some() => values[0],
                "AppendFormat" => values.iter().fold(0, |a, b| a | b),
                "Insert" if c.args.len() == 2 && c.pos(0).is_some() && c.pos(1).is_some() => {
                    values[1]
                }
                _ => 0,
            };
            if carried != 0 {
                let mut targets = vec![recv];
                // `$SB.$M1(...).Append($X)` and `$SB.$M1(...).$M2(...).Append($X)`.
                if c.name == "Append" {
                    let mut r = recv;
                    for _ in 0..2 {
                        let Some(inner) = f.call(r) else { break };
                        let Some(next) = inner.recv.filter(|_| !inner.conditional) else {
                            break;
                        };
                        targets.push(next);
                        r = next;
                    }
                }
                for t in targets {
                    if let Some(p) = self.path(t) {
                        let old = self.read_path(st, &p);
                        self.write_path(st, p, old | carried);
                    }
                }
            }
        }
        // `out` arguments receive nothing.
        Some(v)
    }

    fn same_file_constructor(&self, ty: &str) -> bool {
        let ty = ty.split('<').next().unwrap_or(ty);
        self.f.nodes.iter().any(|n| {
            n.kind() == "constructor_declaration"
                && field(*n, "name").is_some_and(|i| self.f.text(i) == ty)
        })
    }

    /// Analyses a lambda where it is written. `first` is the taint its first parameter receives:
    /// Opengrep passes a receiver's taint to the callback of `xs.Select(x => ...)`.
    /// Returns what a block body returns and what it writes, or what an expression body is.
    fn closure(&mut self, n: Node<'a>, st: &State, first: u64) -> Option<(u64, u64)> {
        let f = self.f;
        let mut inner = st.clone();
        let mut sources = HashSet::new();
        let map = map_lambda_params(f, n)?;
        for (i, p) in self.lambda_params(n).into_iter().enumerate() {
            inner.insert(p.to_owned(), if i == 0 { first } else { 0 });
            if map.contains(&p) {
                sources.insert(p);
            }
        }
        // Parameters of the enclosing function keep their bits; lambda parameters shadow them.
        let shadowed: HashSet<&str> = self.lambda_params(n).into_iter().collect();
        let saved_sources = self.source_params.clone();
        for s in self.source_params.iter_mut() {
            s.retain(|p| !shadowed.contains(p));
        }
        self.source_params.push(sources);
        let saved_returns = self.returns;
        self.closures += 1;
        let saved_dead = std::mem::replace(&mut self.dead, false);
        let saved_breaks = std::mem::take(&mut self.breaks);
        let saved_continues = std::mem::take(&mut self.continues);
        let body = field(n, "body").or_else(|| kids(n).find(|k| k.kind() == "block"))?;
        self.returns = 0;
        let saved_writes = self.writes.replace(0);
        let out = if body.kind() == "block" {
            self.exec(body, inner)?;
            (self.returns, self.writes.get())
        } else {
            (0, self.eval(body, &mut inner)?)
        };
        self.writes.set(saved_writes | self.writes.get());
        self.returns = saved_returns;
        self.closures -= 1;
        self.dead = saved_dead;
        self.breaks = saved_breaks;
        self.continues = saved_continues;
        self.source_params = saved_sources;
        Some(out)
    }

    fn lambda_params(&self, n: Node<'a>) -> Vec<&'a str> {
        let mut out = vec![];
        if let Some(p) = field(n, "parameters") {
            match p.kind() {
                "identifier" | "implicit_parameter" => out.push(self.f.text(p)),
                _ => {
                    for k in kids(p) {
                        if k.kind() == "parameter"
                            && let Some(name) = field(k, "name")
                        {
                            out.push(self.f.text(name));
                        } else if k.kind() == "implicit_parameter" {
                            out.push(self.f.text(k));
                        }
                    }
                }
            }
        }
        for k in kids(n) {
            if k.kind() == "implicit_parameter" && !out.contains(&self.f.text(k)) {
                out.push(self.f.text(k));
            }
        }
        out
    }

    // ---------------------------------------------------------------- sinks

    fn hit(&mut self, n: Node<'a>, needs: &[Needs], v: u64) {
        for nd in needs {
            self.hit_id(n.id(), *nd, v);
        }
    }

    fn hit_id(&mut self, focus: usize, needs: Needs, v: u64) {
        if v & needs_mask(needs) != 0 {
            self.findings.insert(focus);
        }
        let params = v & !LABELS;
        if params != 0 {
            self.current_summary
                .sinks
                .insert((focus, needs_code(needs), params));
        }
    }

    // ---------------------------------------------------------------- sources

    fn source(&self, n: Node<'a>) -> Option<u64> {
        let f = self.f;
        let mut t = 0;
        if request_source(f, n) {
            t |= REQUEST;
        }
        match self.rule {
            "csharp-sql-injection" => {
                if self.built_sql(n)? {
                    t |= BUILT;
                }
            }
            "csharp-command-injection" if self.built_command(n)? => {
                t |= BUILT;
            }
            _ => {}
        }
        Some(t)
    }

    /// `$X` of a built-string source: not a literal, length, count, id, parse, name or number.
    fn built_operand(&self, x: Node<'a>) -> Option<bool> {
        let f = self.f;
        let x = strip(x);
        let text = f.text(x);
        if matches!(x.kind(), "string_literal" | "verbatim_string_literal") {
            return Some(false);
        }
        if x.kind() == "interpolated_string_expression" || x.kind() == "raw_string_literal" {
            return Some(false);
        }
        if let Some((_, m)) = f.member(x)
            && matches!(m, "Length" | "Count" | "Id")
        {
            return Some(false);
        }
        if let Some(c) = f.call(x) {
            if c.name == "Count" && c.args.is_empty() && c.recv.is_some() && !c.generic {
                return Some(false);
            }
            if let Some(r) = c.recv.and_then(|r| super::taint::dotted_name(f, r))
                && matches!(
                    (r.as_str(), c.name),
                    ("int" | "long", "Parse") | ("Convert", "ToInt32" | "ToInt64")
                )
                && !c.generic
            {
                return Some(false);
            }
            if c.recv.is_none() && c.name == "nameof" {
                return Some(false);
            }
        }
        if x.kind() == "typeof_expression" {
            return Some(false);
        }
        if QUOTED.is_match(text) || PASCAL.is_match(text) || DIGITS.is_match(text) {
            return Some(false);
        }
        if self.typed_numeric(x)? {
            return Some(false);
        }
        if f.is_literal(x)? {
            return Some(false);
        }
        Some(true)
    }

    /// Whether Opengrep gives `x` one of the sanitizing types: a variable declared with it.
    fn typed_numeric(&self, x: Node<'a>) -> Option<bool> {
        if x.kind() != "identifier" {
            return Some(matches!(
                x.kind(),
                "integer_literal" | "real_literal" | "boolean_literal"
            ));
        }
        Some(self.declared_numeric(x))
    }

    /// The type Opengrep infers for an expression, as far as the sanitizers care.
    fn numeric_type(&self, n: Node<'a>) -> Option<String> {
        let f = self.f;
        let n = strip(n);
        match n.kind() {
            "prefix_unary_expression" if f.text(n).starts_with('!') => Some("bool".into()),
            "binary_expression" => {
                let op = f.text(field(n, "operator")?);
                matches!(op, "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&").then(|| "bool".into())
            }
            "cast_expression" => Some(f.text(field(n, "type")?).to_owned()),
            "conditional_expression" => self.numeric_type(field(n, "consequence")?),
            "integer_literal" => Some("int".into()),
            "real_literal" => Some("double".into()),
            "boolean_literal" => Some("bool".into()),
            "identifier" => self.declared_type(n),
            _ => None,
        }
    }

    fn declared_numeric(&self, x: Node<'a>) -> bool {
        match self.declared_type(x) {
            Some(t) => NUMERIC_TYPES.contains(&t.as_str()),
            None => false,
        }
    }

    /// The type of a variable as Opengrep infers it: the declared type, or for `var` the type
    /// of a literal initializer. Looks through the scopes around `x`, then the file's fields.
    fn declared_type(&self, x: Node<'a>) -> Option<String> {
        let f = self.f;
        let name = f.text(x);
        let typed = |d: Node<'a>| -> Option<String> {
            let decl = d.parent()?;
            let ty = f.text(field(decl, "type")?);
            Some(if ty == "var" {
                match super::initializer(d).map(strip).map(|i| i.kind()) {
                    Some("integer_literal") => "int".to_owned(),
                    Some("boolean_literal") => "bool".to_owned(),
                    Some("real_literal") => "double".to_owned(),
                    _ => "var".to_owned(),
                }
            } else {
                ty.to_owned()
            })
        };
        for scope in ancestors(x) {
            match scope.kind() {
                "method_declaration"
                | "constructor_declaration"
                | "local_function_statement"
                | "lambda_expression"
                | "anonymous_method_expression"
                | "operator_declaration"
                | "conversion_operator_declaration"
                | "indexer_declaration" => {
                    if let Some(list) = field(scope, "parameters") {
                        if (list.kind() == "identifier" || list.kind() == "implicit_parameter")
                            && f.text(list) == name
                        {
                            return Some("var".to_owned());
                        }
                        for p in kids(list) {
                            if p.kind() == "parameter"
                                && field(p, "name").is_some_and(|i| f.text(i) == name)
                            {
                                return field(p, "type")
                                    .map(|t| f.text(t).to_owned())
                                    .or(Some("var".to_owned()));
                            }
                            if p.kind() == "implicit_parameter" && f.text(p) == name {
                                return Some("var".to_owned());
                            }
                        }
                    }
                }
                "block" | "switch_section" | "global_statement" | "compilation_unit" => {
                    for s in kids(scope).filter(|s| s.start_byte() < x.start_byte()) {
                        if s.kind() == "local_declaration_statement"
                            || s.kind() == "global_statement"
                        {
                            let mut stack = vec![s];
                            while let Some(d) = stack.pop() {
                                if d.kind() == "variable_declarator"
                                    && field(d, "name").is_some_and(|i| f.text(i) == name)
                                {
                                    return typed(d);
                                }
                                if matches!(
                                    d.kind(),
                                    "local_declaration_statement"
                                        | "global_statement"
                                        | "variable_declaration"
                                ) {
                                    stack.extend(kids(d));
                                }
                            }
                        }
                    }
                }
                "for_statement" | "using_statement" | "fixed_statement" => {
                    for d in kids(scope).filter(|k| k.kind() == "variable_declaration") {
                        for v in kids(d).filter(|k| k.kind() == "variable_declarator") {
                            if field(v, "name").is_some_and(|i| f.text(i) == name) {
                                return typed(v);
                            }
                        }
                    }
                }
                "foreach_statement" => {
                    if field(scope, "left").is_some_and(|l| f.text(l) == name) {
                        return field(scope, "type").map(|t| f.text(t).to_owned());
                    }
                }
                "class_declaration" | "struct_declaration" | "record_declaration" => {
                    for m in kids(field(scope, "body")?) {
                        if m.kind() == "field_declaration" {
                            let decl = kids(m).find(|k| k.kind() == "variable_declaration")?;
                            for v in kids(decl).filter(|k| k.kind() == "variable_declarator") {
                                if field(v, "name").is_some_and(|i| f.text(i) == name) {
                                    return typed(v);
                                }
                            }
                        }
                    }
                    return None;
                }
                _ => {}
            }
        }
        None
    }

    fn built_sql(&self, n: Node<'a>) -> Option<bool> {
        let f = self.f;
        let sql_literal = |x: Node<'a>| -> Option<bool> {
            let x = strip(x);
            Some(match x.kind() {
                "string_literal" | "verbatim_string_literal" => {
                    let c = f.constant(x)?;
                    matches!(c, Some(super::Const::Str(s)) if SQL_TEXT.is_match(&s))
                }
                _ => false,
            })
        };
        let hit = match n.kind() {
            "binary_expression" if f.text(field(n, "operator")?) == "+" => {
                let left = strip(field(n, "left")?);
                let right = field(n, "right")?;
                let direct = sql_literal(left)?;
                let nested = left.kind() == "binary_expression"
                    && f.text(field(left, "operator")?) == "+"
                    && sql_literal(field(left, "right")?)?;
                if direct || nested {
                    self.built_x(n, right)?
                } else {
                    false
                }
            }
            "invocation_expression" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                if c.name == "Format"
                    && !c.generic
                    && c.recv
                        .is_some_and(|r| matches!(f.text(r), "string" | "String"))
                    && c.pos(0).is_some()
                    && sql_literal(c.args[0])?
                {
                    let mut any = false;
                    for (i, a) in c.args.iter().enumerate().skip(1) {
                        if !c.named[i] && self.built_x(n, *a)? {
                            any = true;
                        }
                    }
                    any
                } else {
                    false
                }
            }
            "interpolated_string_expression" if SQL_INTERP.is_match(f.text(n)) => {
                let mut any = false;
                for k in kids(n).filter(|k| k.kind() == "interpolation") {
                    let Some(e) = kids(k).find(|e| e.kind() != "interpolation_brace") else {
                        continue;
                    };
                    if kids(k)
                        .filter(|e| e.kind() != "interpolation_brace")
                        .count()
                        != 1
                    {
                        return None;
                    }
                    if self.built_x(n, e)? {
                        any = true;
                    }
                }
                any
            }
            _ => false,
        };
        Some(hit)
    }

    /// `$X` of a built source at `n`, unless a `$LIST.Contains($X)` allowlist check or a
    /// `var $X = $D.Quote...(...)` declaration excludes it.
    fn built_x(&self, n: Node<'a>, x: Node<'a>) -> Option<bool> {
        Some(!self.built_excluded(n, x)? && self.built_operand(x)?)
    }

    fn built_excluded(&self, n: Node<'a>, x: Node<'a>) -> Option<bool> {
        let f = self.f;
        let x = f.text(strip(x));
        // `$LIST.Contains($X)`.
        let contains = |c: Node<'a>| -> Option<bool> {
            let c = strip(c);
            if c.kind() != "invocation_expression" {
                return Some(false);
            }
            let function = field(c, "function")?;
            if function.kind() == "member_binding_expression"
                && f.text(function).contains("Contains")
            {
                return None;
            }
            let Some(call) = f.call(c) else {
                return Some(false);
            };
            if call.name != "Contains"
                || call.recv.is_none()
                || function.kind() != "member_access_expression"
            {
                return Some(false);
            }
            if call.generic || call.conditional {
                return None;
            }
            Some(
                call.plain
                    && call.args.len() == 1
                    && !call.named[0]
                    && f.text(strip(call.args[0])) == x,
            )
        };
        let negated = |c: Node<'a>| -> Option<bool> {
            let c = strip(c);
            if c.kind() == "prefix_unary_expression" && f.text(c).starts_with('!') {
                return contains(kids(c).last()?);
            }
            Some(false)
        };
        // `a op b op c` as Opengrep sees it: the first and last operands.
        let chain = |c: Node<'a>, op: &str| -> Option<Vec<Node<'a>>> {
            let mut out = Vec::new();
            let mut stack = vec![strip(c)];
            while let Some(e) = stack.pop() {
                if e.kind() == "binary_expression" && f.text(field(e, "operator")?) == op {
                    stack.push(field(e, "right")?);
                    stack.push(field(e, "left")?);
                } else {
                    if e.kind() == "parenthesized_expression"
                        && strip(e).kind() == "binary_expression"
                    {
                        let inner = strip(e);
                        if f.text(field(inner, "operator")?) == op {
                            return None;
                        }
                    }
                    out.push(e);
                }
            }
            Some(out)
        };
        let allows = |c: Node<'a>| -> Option<bool> {
            let parts = chain(c, "&&")?;
            Some(contains(parts[0])? || parts.len() > 1 && contains(*parts.last()?)?)
        };
        let rejects = |c: Node<'a>| -> Option<bool> {
            let parts = chain(c, "||")?;
            Some(negated(parts[0])? || parts.len() > 1 && negated(*parts.last()?)?)
        };
        // A statement that leaves the rejected branch: `return`, `throw`, `continue`, `break` or
        // `$X = $E;`, anywhere in a block.
        let leaves = |s: Node<'a>| -> Option<bool> {
            let one = |s: Node<'a>| -> Option<bool> {
                Some(match s.kind() {
                    "return_statement" | "throw_statement" | "continue_statement"
                    | "break_statement" => true,
                    "expression_statement" => {
                        let e = kids(s).next()?;
                        e.kind() == "assignment_expression"
                            && f.text(field(e, "operator")?) == "="
                            && f.text(strip(field(e, "left")?)) == x
                    }
                    _ => false,
                })
            };
            if s.kind() != "block" {
                return one(s);
            }
            let mut found = false;
            for d in super::descendants(s) {
                if matches!(
                    d.kind(),
                    "lambda_expression"
                        | "anonymous_method_expression"
                        | "local_function_statement"
                ) {
                    return None;
                }
                found |= one(d)?;
            }
            Some(found)
        };
        let mut child = n;
        for a in ancestors(n) {
            match a.kind() {
                "if_statement" if field(a, "consequence").is_some_and(|t| within(n, t)) => {
                    if allows(field(a, "condition")?)? {
                        return Some(true);
                    }
                }
                "conditional_expression"
                    if field(a, "consequence").is_some_and(|t| within(n, t)) =>
                {
                    if contains(field(a, "condition")?)? {
                        return Some(true);
                    }
                }
                "block" | "switch_section" => {
                    let mut prev = child.prev_named_sibling();
                    while let Some(p) = prev {
                        match p.kind() {
                            "if_statement" => {
                                if rejects(field(p, "condition")?)?
                                    && leaves(field(p, "consequence")?)?
                                {
                                    return Some(true);
                                }
                            }
                            "local_declaration_statement" => {
                                let decl = kids(p).find(|k| k.kind() == "variable_declaration")?;
                                let mut ds =
                                    kids(decl).filter(|k| k.kind() == "variable_declarator");
                                if let (Some(d), None) = (ds.next(), ds.next())
                                    && field(d, "name").is_some_and(|nm| f.text(nm) == x)
                                    && let Some(init) = super::initializer(d)
                                    && let Some(c) = f.call(strip(init))
                                    && c.recv.is_some()
                                    && !c.generic
                                    && QUOTE.is_match(c.name)
                                    && field(strip(init), "function")
                                        .is_some_and(|m| m.kind() == "member_access_expression")
                                {
                                    return Some(true);
                                }
                            }
                            _ => {}
                        }
                        prev = p.prev_named_sibling();
                    }
                }
                _ => {}
            }
            if super::is_function(a)
                && a.kind() != "lambda_expression"
                && a.kind() != "anonymous_method_expression"
            {
                break;
            }
            child = a;
        }
        Some(false)
    }

    fn built_command(&self, n: Node<'a>) -> Option<bool> {
        let f = self.f;
        Some(match n.kind() {
            // `"..." + $X` and `$X + "..."`; `"..."` matches a string constant.
            "binary_expression" if f.text(field(n, "operator")?) == "+" => {
                let (l, r) = (field(n, "left")?, field(n, "right")?);
                (f.is_literal(l)? && self.built_x(n, r)?)
                    || (f.is_literal(r)? && self.built_x(n, l)?)
            }
            "interpolated_string_expression" => {
                let mut any = false;
                for k in kids(n).filter(|k| k.kind() == "interpolation") {
                    if kids(k)
                        .filter(|e| e.kind() != "interpolation_brace")
                        .count()
                        != 1
                    {
                        bail!();
                    }
                    let e = kids(k).find(|e| e.kind() != "interpolation_brace")?;
                    any |= self.built_x(n, e)?;
                }
                any
            }
            "invocation_expression" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                let recv = c.recv.map(|r| f.text(r));
                if c.generic || c.conditional {
                    return Some(false);
                }
                // `string.Format("...", ..., $X, ...)` and `string.Concat(..., $X, ...)`.
                let skip = match (recv, c.name) {
                    (Some("string" | "String"), "Format") if c.pos(0).is_some() => {
                        let format = strip(c.args[0]);
                        let literal =
                            matches!(format.kind(), "string_literal" | "verbatim_string_literal")
                                || f.is_literal(format)?;
                        if !literal {
                            return Some(false);
                        }
                        1
                    }
                    (Some("string"), "Concat") => 0,
                    _ => return Some(false),
                };
                let mut any = false;
                for (i, a) in c.args.iter().enumerate().skip(skip) {
                    if !c.named[i] {
                        any |= self.built_x(n, *a)?;
                    }
                }
                any
            }
            _ => false,
        })
    }

    // ---------------------------------------------------------------- sanitizers

    fn sanitizer(&self, n: Node<'a>, _st: &State) -> Option<bool> {
        let f = self.f;
        let san = sanitizers(self.rule);
        if san.numeric {
            if let Some((recv, m)) = f.member(n)
                && matches!(m, "Length" | "Count")
            {
                let _ = recv;
                return Some(true);
            }
            if let Some(c) = f.call(n)
                && !c.generic
            {
                if c.recv.is_some()
                    && c.args.is_empty()
                    && matches!(c.name, "Count" | "Any" | "GetHashCode")
                {
                    return Some(true);
                }
                if let Some(r) = c.recv.and_then(|r| super::taint::dotted_name(f, r))
                    && matches!(
                        (r.as_str(), c.name),
                        (
                            "int"
                                | "long"
                                | "short"
                                | "decimal"
                                | "double"
                                | "float"
                                | "bool"
                                | "Guid"
                                | "DateTime"
                                | "Int32"
                                | "Int64",
                            "Parse"
                        ) | (
                            "Convert",
                            "ToInt32"
                                | "ToInt64"
                                | "ToInt16"
                                | "ToDecimal"
                                | "ToDouble"
                                | "ToBoolean"
                        )
                    )
                {
                    return Some(true);
                }
            }
            // `(int $X)`, `(bool $X)` and the like: expressions of those types.
            if self
                .numeric_type(n)
                .is_some_and(|t| NUMERIC_TYPES.contains(&t.as_str()))
            {
                return Some(true);
            }
        }
        if san.guard
            && n.kind() == "element_access_expression"
            && let Some(recv) = field(n, "expression").map(strip)
            && recv.kind() == "identifier"
            && dict(f.text(recv))
            && field(n, "subscript").is_some_and(|s| {
                let mut a = kids(s);
                matches!((a.next(), a.next()), (Some(x), None) if x.child_count() == 1)
            })
        {
            return Some(true);
        }
        Some(match self.rule {
            "csharp-sql-injection" => {
                f.call(n)
                    .is_some_and(|c| c.name == "QuoteIdentifier" && c.recv.is_some() && !c.generic)
                    || f.new_object(n)
                        .is_some_and(|o| o.ty == "SqlParameter" && o.parens)
            }
            "csharp-path-traversal" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                let head = c.recv.and_then(|r| super::taint::dotted_name(f, r));
                !c.generic
                    && match (head.as_deref(), c.name) {
                        (
                            Some("Path" | "System.IO.Path"),
                            "GetFileName" | "GetFileNameWithoutExtension",
                        ) => true,
                        (Some("Path"), "GetExtension") => true,
                        (Some("Path"), "GetRandomFileName" | "GetTempFileName") => {
                            c.args.is_empty()
                        }
                        (Some("Guid"), "NewGuid") => c.args.is_empty(),
                        _ => false,
                    }
            }
            "csharp-ssrf" | "csharp-open-redirect" => {
                if let Some(c) = f.call(n)
                    && !c.generic
                {
                    let head = c.recv.and_then(|r| super::taint::dotted_name(f, r));
                    let hit = match (head.as_deref(), c.name) {
                        (Some("Uri"), "EscapeDataString")
                        | (Some("HttpUtility" | "WebUtility"), "UrlEncode") => true,
                        (Some("Url"), "Action" | "RouteUrl" | "Page") => {
                            self.rule == "csharp-open-redirect"
                        }
                        _ => false,
                    };
                    if hit {
                        return Some(true);
                    }
                }
                let relative = if self.rule == "csharp-ssrf" {
                    &*RELATIVE_SSRF
                } else {
                    &*RELATIVE_REDIRECT
                };
                match n.kind() {
                    "binary_expression" => {
                        f.text(field(n, "operator")?) == "+"
                            && matches!(
                                strip(field(n, "left")?).kind(),
                                "string_literal" | "verbatim_string_literal"
                            )
                            && relative.is_match(f.text(n))
                    }
                    "interpolated_string_expression" => {
                        kids(n).any(|k| k.kind() == "interpolation") && relative.is_match(f.text(n))
                    }
                    _ => false,
                }
            }
            "csharp-reflected-xss" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                if c.generic {
                    return Some(false);
                }
                let head = c.recv.and_then(|r| super::taint::dotted_name(f, r));
                match (head.as_deref(), c.name) {
                    (Some("HtmlEncoder.Default"), "Encode") => true,
                    (Some(_), "HtmlEncode" | "Encode" | "Sanitize") => true,
                    (Some("HttpUtility"), "HtmlAttributeEncode") => true,
                    (Some("Sanitizer"), "GetSafeHtmlFragment" | "GetSafeHtml") => true,
                    (Some("SecurityElement" | "System.Security.SecurityElement"), "Escape") => true,
                    (Some("JsonSerializer"), "Serialize")
                    | (Some("JsonConvert"), "SerializeObject") => true,
                    (None, _) => false,
                    _ => {
                        // `$E.HtmlEncode(...)`, `$E.Encode(...)` and `$S.Sanitize(...)` take any receiver.
                        c.recv.is_some() && matches!(c.name, "HtmlEncode" | "Encode" | "Sanitize")
                    }
                }
            }
            "csharp-ldap-injection" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                c.args.len() == 1 && c.pos(0).is_some() && !c.generic && {
                    let function = field(n, "function")?;
                    LDAP_ENCODE.is_match(f.text(function))
                }
            }
            "csharp-xpath-injection" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                let head = c.recv.and_then(|r| super::taint::dotted_name(f, r));
                !c.generic
                    && c.name == "Escape"
                    && matches!(
                        head.as_deref(),
                        Some("SecurityElement" | "System.Security.SecurityElement")
                    )
            }
            "csharp-regex-injection" => {
                let Some(c) = f.call(n) else {
                    return Some(false);
                };
                !c.generic && c.name == "Escape" && c.recv.is_some_and(|r| f.is_ident(r, "Regex"))
            }
            _ => false,
        })
    }

    /// Marks expression occurrences that `if`-guards sanitize: allowlist `Contains` checks for
    /// every policy, `IsLocalUrl` for redirects and `StartsWith` for paths, plus `TryGetValue`.
    fn guards(&mut self) -> Option<()> {
        let f = self.f;
        let rule = self.rule;
        if !sanitizers(rule).guard {
            return Some(());
        }
        let mut marks: Vec<(Node<'a>, String)> = Vec::new();
        let mut everything: Vec<Node<'a>> = Vec::new();
        for n in f.nodes.iter().copied() {
            if !matches!(n.kind(), "if_statement" | "conditional_expression") {
                continue;
            }
            let cond = strip(field(n, "condition")?);
            // The tested expression and whether the test is negated, for each guard in `cond`.
            for (test, negated, conj) in self.tests(cond)? {
                let Some(c) = f.call(test) else { continue };
                if c.generic {
                    continue;
                }
                let kind = match c.name {
                    "Contains" if c.recv.is_some() && c.args.len() == 1 && c.pos(0).is_some() => 0,
                    "IsLocalUrl"
                        if rule == "csharp-open-redirect"
                            && c.recv.is_some()
                            && c.args.len() == 1
                            && c.pos(0).is_some() =>
                    {
                        1
                    }
                    "StartsWith" if rule == "csharp-path-traversal" && c.recv.is_some() => 2,
                    "TryGetValue" if c.recv.is_some() && c.args.len() == 2 => 3,
                    _ => continue,
                };
                if c.conditional {
                    bail!();
                }
                let subject = if kind == 2 { c.recv? } else { c.args[0] };
                let subject_text = squash(f.text(strip(subject)));
                if kind == 3 {
                    // `if ($DICT.TryGetValue($X, out $T $V)) $THEN`: `$V` in `$THEN`.
                    if negated || n.kind() != "if_statement" || conj != Conj::Only {
                        continue;
                    }
                    let out = c.args[1];
                    let arg = out.parent()?;
                    if arg.child(0).is_none_or(|k| k.kind() != "out") {
                        continue;
                    }
                    if out.kind() != "declaration_expression" {
                        continue;
                    }
                    let name = field(out, "name")?;
                    marks.push((field(n, "consequence")?, f.text(name).to_owned()));
                    continue;
                }
                if !negated {
                    if conj == Conj::Or {
                        continue;
                    }
                    let then = field(n, "consequence")?;
                    if kind == 2 {
                        everything.push(then);
                    } else {
                        marks.push((then, subject_text));
                    }
                } else {
                    if n.kind() != "if_statement"
                        || conj == Conj::And
                        || field(n, "alternative").is_some() && false
                    {
                        continue;
                    }
                    let then = field(n, "consequence")?;
                    // `{ ... $LAST; }` and `{ ... $X = $E; }` find the statement at any depth.
                    let mut exits = false;
                    let mut reassigns = false;
                    let mut stack = vec![then];
                    while let Some(x) = stack.pop() {
                        match x.kind() {
                            "lambda_expression"
                            | "anonymous_method_expression"
                            | "local_function_statement" => continue,
                            "return_statement" | "throw_statement" | "continue_statement"
                            | "break_statement" => exits = true,
                            "expression_statement" => {
                                reassigns |= kids(x).next().is_some_and(|e| {
                                    e.kind() == "assignment_expression"
                                        && field(e, "operator").is_some_and(|o| f.text(o) == "=")
                                        && field(e, "left").is_some_and(|l| {
                                            squash(f.text(strip(l))) == subject_text
                                        })
                                });
                            }
                            _ => {}
                        }
                        stack.extend(kids(x));
                    }
                    if !(exits || reassigns) {
                        continue;
                    }
                    if kind == 2 && reassigns {
                        continue;
                    }
                    // `...` after the `if`: later statements of its block.
                    let Some(block) = n.parent() else { continue };
                    for s in kids(block).filter(|s| s.start_byte() >= n.end_byte()) {
                        marks.push((s, subject_text.clone()));
                    }
                }
            }
        }
        for (region, text) in marks {
            let mut stack = vec![region];
            while let Some(x) = stack.pop() {
                if x.is_named() && squash(f.text(x)) == text && x.kind() != "argument" {
                    self.guarded.insert(x.id());
                    if x.kind() == "parenthesized_expression" {
                        // stripped forms are looked up
                    }
                }
                stack.extend(kids(x));
            }
        }
        for region in everything {
            let mut stack = vec![region];
            while let Some(x) = stack.pop() {
                if x.is_named() {
                    self.guarded.insert(x.id());
                }
                stack.extend(kids(x));
            }
        }
        Some(())
    }

    /// The guard calls of a condition: `G`, `!G`, `A && G`, `G && A`, `A || !G`, `!G || A`.
    fn tests(&self, cond: Node<'a>) -> Option<Vec<(Node<'a>, bool, Conj)>> {
        let f = self.f;
        let neg = |x: Node<'a>| -> Option<(Node<'a>, bool)> {
            let x = strip(x);
            if x.kind() == "prefix_unary_expression" && f.text(x).starts_with('!') {
                Some((strip(kids(x).next()?), true))
            } else {
                Some((x, false))
            }
        };
        let mut out = vec![];
        let (c, negated) = neg(cond)?;
        if c.kind() == "invocation_expression" {
            out.push((c, negated, Conj::Only));
        }
        if cond.kind() == "binary_expression" {
            let op = f.text(field(cond, "operator")?);
            let conj = match op {
                "&&" => Conj::And,
                "||" => Conj::Or,
                _ => return Some(out),
            };
            for side in [field(cond, "left")?, field(cond, "right")?] {
                let (c, negated) = neg(side)?;
                if c.kind() == "invocation_expression" && (conj == Conj::And) != negated {
                    out.push((c, negated, conj));
                }
            }
        }
        Some(out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Conj {
    Only,
    And,
    Or,
}

/// The literal key of `x["k"]` or `x[0]`.
fn literal_index(f: &File, n: Node) -> Option<String> {
    let subscript = field(n, "subscript")?;
    let mut args = kids(subscript);
    let (Some(a), None) = (args.next(), args.next()) else {
        return None;
    };
    if a.child_count() != 1 {
        return None;
    }
    let e = strip(kids(a).next()?);
    matches!(
        e.kind(),
        "string_literal" | "integer_literal" | "verbatim_string_literal"
    )
    .then(|| f.text(e).to_owned())
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Whether a local function reads a variable of the function around it.
fn captures(f: &File, local: Node) -> bool {
    let Some(outer) = ancestors(local).find(|a| super::is_function(*a)) else {
        return false;
    };
    let mut outside = HashSet::new();
    let mut stack = vec![outer];
    while let Some(x) = stack.pop() {
        if x == local {
            continue;
        }
        if matches!(
            x.kind(),
            "parameter"
                | "variable_declarator"
                | "declaration_expression"
                | "foreach_statement"
                | "catch_declaration"
        ) && let Some(name) = field(x, "name").or_else(|| field(x, "left"))
        {
            outside.insert(f.text(name));
        }
        if x.kind() == "identifier" && x.parent().is_some_and(|p| p.kind() == "parameter_list") {
            outside.insert(f.text(x));
        }
        stack.extend(kids(x));
    }
    super::descendants(local).any(|d| d.kind() == "identifier" && outside.contains(f.text(d)))
}

/// A parameter list's names, with each `parameter` node; a `params` array has none.
fn parameters(list: Node) -> Vec<(Option<Node>, Option<Node>)> {
    let mut out = Vec::new();
    let mut variadic = false;
    let mut cursor = list.walk();
    for k in list.children(&mut cursor) {
        match k.kind() {
            "parameter" => out.push((field(k, "name"), Some(k))),
            "params" => variadic = true,
            "identifier" if variadic => out.push((Some(k), None)),
            _ => {}
        }
    }
    out
}

/// A parameter Opengrep treats as request data in a controller action.
fn param_source(f: &File, p: Node) -> bool {
    let Some(ty) = field(p, "type") else {
        return false;
    };
    if kids(p).any(|k| k.kind() == "attribute_list" && f.text(k).contains("FromServices")) {
        return false;
    }
    // Opengrep's regex sees the type as written.
    let ty = f.text(ty);
    let ty = ty.strip_suffix('?').unwrap_or(ty);
    let excluded = matches!(
        ty,
        "int"
            | "long"
            | "short"
            | "byte"
            | "uint"
            | "ulong"
            | "ushort"
            | "sbyte"
            | "decimal"
            | "double"
            | "float"
            | "bool"
            | "Guid"
            | "DateTime"
            | "DateTimeOffset"
            | "DateOnly"
            | "TimeOnly"
            | "TimeSpan"
            | "CancellationToken"
            | "Int16"
            | "Int32"
            | "Int64"
            | "UInt32"
            | "UInt64"
            | "Boolean"
            | "Decimal"
            | "Double"
            | "Single"
            | "HttpContext"
            | "HttpRequest"
            | "HttpResponse"
            | "ILogger"
    ) || ty.starts_with("ILogger<") && ty.ends_with('>') && !ty.contains('\n');
    !excluded
}
