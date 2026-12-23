//! Follows untrusted values through one file, from the sources to the sinks that
//! the policies' patterns matched. The oddities are Opengrep's, whose results this repeats.
use super::matcher::Language;
use super::program::{Case, Clause, E, Expr, Function, Loop, Name, On, Program, Role, S, Var};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
    time::Instant,
};

/// One bit per policy or label, in layers of twelve: a source's taint in the lowest, then the ones
/// below.
pub(super) type Mask = u64;

const LAYER: Mask = 0xfff;
/// Repeats a mask in each layer.
const EACH: Mask = 0x1_0010_0100_1001;
/// Taint that an argument or the object's field brought into the function.
const GIVEN: u32 = 12;
/// Taint in the parts of an argument. It reaches a sink with the whole, but isn't returned.
const NESTED: u32 = 24;
/// Taint that a later value replaced. It reaches no sink here, but leaves the function: Opengrep
/// adds to a variable when the new value depends on an argument.
const REPLACED: u32 = 36;
/// Whether the value depends on an argument, tainted or not.
const OPEN: u32 = 48;

fn layer(mask: Mask, layer: u32) -> Mask {
    mask >> layer & LAYER
}

/// What counts in a sink.
fn live(mask: Mask) -> Mask {
    layer(mask, 0) | layer(mask, GIVEN) | layer(mask, NESTED)
}

/// The ranges that the policies' patterns matched.
#[derive(Default)]
pub(super) struct Marks {
    pub(super) sources: Vec<(usize, usize, Mask)>,
    pub(super) sanitizers: Vec<(usize, usize, Mask)>,
    pub(super) exact: HashMap<(usize, usize), Mask>,
    pub(super) sinks: HashMap<(usize, usize), Mask>,
    /// Sinks inside another one, with the outermost one's range. A Ruby
    /// block has its own sinks even when its return value doesn't propagate.
    pub(super) inner: HashMap<(usize, usize), (Mask, (usize, usize))>,
    /// Places that a call fills with untrusted data.
    pub(super) filled: HashMap<(usize, usize), Mask>,
    /// What a call passes from a value to a place, by where each of the two is, and the policies
    /// that say so.
    pub(super) from: HashMap<(usize, usize), Vec<usize>>,
    pub(super) to: HashMap<(usize, usize), Vec<usize>>,
    pub(super) passes: Vec<Mask>,
    /// The bits of each policy that has labels.
    pub(super) labels: Vec<Mask>,
}

/// How often a loop, or a file with calls that lead to themselves, is read again before its state
/// is taken as final.
const MAX_ROUNDS: usize = 8;
const MAX_DEPTH: usize = 24;
/// How deep a part can be that a call changes. `self.a.b.f()` in `f` would add a level each time.
const MAX_PATH: usize = 6;
const MAX_WORK: usize = 3_000_000;
/// What copying a part of a value costs. This also bounds the memory that values take.
const PART: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Key {
    Any,
    Name(Name),
    At(i64),
}

/// What is known about a value: its own taint, the policies it is clean for although the value
/// around it is tainted, and its parts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Cell {
    taint: Mask,
    clean: Mask,
    parts: BTreeMap<Key, Cell>,
    /// The function this value is.
    code: Option<usize>,
}

impl Cell {
    fn of(taint: Mask) -> Self {
        Cell {
            taint,
            ..Default::default()
        }
    }

    /// How many parts it has.
    fn size(&self) -> usize {
        self.parts.values().map(|p| 1 + p.size()).sum()
    }

    /// The value without the parts that are nested deeper than this.
    fn shallow(&self, depth: usize) -> Cell {
        let parts = self.parts.iter().filter(|_| depth > 0);
        let parts = parts.map(|(k, p)| (k.clone(), p.shallow(depth - 1)));
        Cell {
            taint: self.taint,
            clean: self.clean,
            parts: parts.collect(),
            code: self.code,
        }
    }

    fn all(&self) -> Mask {
        self.parts.values().fold(self.taint, |m, c| m | c.all())
    }

    // Recursive returns can copy the entire previous tree into several fields.
    // Keep the labels even when the path no longer fits.
    fn bound(&mut self, depth: usize) {
        if depth == 0 {
            self.taint = self.all();
            self.parts.clear();
        } else {
            for part in self.parts.values_mut() {
                part.bound(depth - 1)
            }
        }
    }

    fn part(&self, key: &Key) -> Cell {
        let own = self.taint & !(LAYER << NESTED);
        let Some(part) = self.parts.get(key).or_else(|| self.parts.get(&Key::Any)) else {
            return Cell::of(own);
        };
        let mut part = part.clone();
        part.taint |= own & !part.clean;
        part
    }

    /// The value as the function that is called with it has it.
    fn bind(&self) -> Cell {
        let given = |m: Mask| layer(m, 0) | layer(m, GIVEN);
        let parts: BTreeMap<_, _> = {
            let parts = self.parts.iter();
            parts.map(|(k, p)| (k.clone(), p.bind())).collect()
        };
        let nested = parts.values().fold(layer(self.taint, NESTED), |m, p| {
            m | layer(p.all(), GIVEN) | layer(p.all(), NESTED)
        });
        Cell {
            taint: given(self.taint) << GIVEN | nested << NESTED | LAYER << OPEN,
            clean: (given(self.clean) & layer(self.clean, 0) & layer(self.clean, GIVEN)) << GIVEN,
            parts,
            code: self.code,
        }
    }

    /// The value as the caller gets it back, after giving `from`.
    fn release(&self, from: Mask) -> Cell {
        // A value set along with others is only clean for sure when no argument is in it.
        let given = layer(self.taint, GIVEN);
        let source = layer(self.taint, 0) | layer(self.taint, REPLACED) | given & layer(from, 0);
        let taint = source
            | (given & layer(from, GIVEN)) << GIVEN
            | (layer(self.taint, OPEN) & layer(from, OPEN)) << OPEN;
        let parts = self.parts.iter().map(|(k, p)| {
            let mut part = p.release(from);
            let sure = !matches!(k, Key::At(_)) || layer(p.taint, OPEN) == 0;
            part.clean = match k {
                // Another `return` may have given a value that taints it.
                Key::At(_) if sure => {
                    let clean = layer(p.clean, 0) & layer(p.clean, GIVEN);
                    (clean * EACH) & !part.taint
                }
                _ if sure => !part.taint,
                _ => 0,
            };
            (k.clone(), part)
        });
        Cell {
            taint,
            clean: 0,
            parts: parts.collect(),
            code: self.code,
        }
    }

    fn slot(&mut self, path: &[Key]) -> &mut Cell {
        path.iter()
            .fold(self, |c, k| c.parts.entry(k.clone()).or_default())
    }

    fn set(&mut self, path: &[Key], mut value: Cell) {
        value.clean = !value.taint;
        *self.slot(path) = value;
    }

    fn mark(&mut self, taint: Mask) {
        self.taint |= taint;
        self.clean &= !taint;
        self.parts.values_mut().for_each(|p| p.clean &= !taint);
    }

    /// What holds after either of two paths.
    fn join(&self, other: &Cell) -> Cell {
        if self == other {
            return self.clone();
        }
        let mut parts = BTreeMap::new();
        for key in self.parts.keys().chain(other.parts.keys()) {
            if parts.contains_key(key) {
                continue;
            }
            let side = |c: &Cell| {
                c.parts.get(key).cloned().unwrap_or(Cell {
                    clean: !c.taint,
                    ..Default::default()
                })
            };
            parts.insert(key.clone(), side(self).join(&side(other)));
        }
        Cell {
            taint: self.taint | other.taint,
            clean: self.clean & other.clean,
            parts,
            code: self.code.or(other.code),
        }
    }

    /// The taint `self` has and `before` hadn't.
    fn since(&self, before: &Cell) -> Cell {
        let mut out = Cell::of(self.taint & !before.taint);
        for (key, part) in &self.parts {
            let new = part.since(&before.part(key));
            if new.all() != 0 {
                out.parts.insert(key.clone(), new);
            }
        }
        out
    }

    fn add(&mut self, more: &Cell) {
        if more.taint != 0 {
            self.mark(more.taint)
        }
        for (key, part) in &more.parts {
            self.parts.entry(key.clone()).or_default().add(part)
        }
    }
}

type Env = Rc<HashMap<Var, Cell>>;
/// `None` where the code can't be reached.
type State = Option<Env>;

fn join(a: State, b: State) -> State {
    let (Some(a), Some(b)) = (&a, &b) else {
        return a.or(b);
    };
    if Rc::ptr_eq(a, b) {
        return Some(a.clone());
    }
    let none = Cell::default();
    let mut out = (**a).clone();
    for (var, cell) in &mut out {
        *cell = cell.join(b.get(var).unwrap_or(&none))
    }
    for (var, cell) in b.iter().filter(|(var, _)| !a.contains_key(var)) {
        out.insert(*var, cell.join(&none));
    }
    Some(Rc::new(out))
}

/// Where a `break` or `continue` leads.
struct Target {
    label: Option<Name>,
    loops: bool,
    left: State,
    again: State,
}

/// What a call does to the values it is given.
#[derive(Default, PartialEq)]
struct Effect {
    value: Cell,
    params: Vec<Cell>,
    own: BTreeMap<Var, Cell>,
    /// Variables of no function that a call changed.
    others: BTreeMap<Var, Cell>,
}

struct Frame {
    assigned: Mask,
    value: Cell,
    targets: Vec<Target>,
    /// The states in which a call in each `try` may throw.
    thrown: Vec<State>,
    /// The state at every `return`.
    left: State,
    /// Fields of the object that the function names or changed.
    own: HashSet<Var>,
    /// The object's fields when it was called.
    given: BTreeMap<Var, Cell>,
    /// What calls did to variables.
    changes: BTreeMap<Var, Cell>,
    /// The states in which each `goto` jumps.
    jumps: HashMap<Name, State>,
}

/// A function, its arguments and its object's fields.
type Call = (usize, Vec<Cell>, Vec<(Var, Cell)>);

struct Run<'a> {
    program: &'a Program,
    marks: &'a Marks,
    deadline: Instant,
    work: usize,
    state: State,
    frame: Frame,
    active: Vec<usize>,
    /// The calls being followed.
    open: Vec<Call>,
    known: HashMap<Call, Rc<Effect>>,
    /// Whether a loop makes unreachable code reachable again, as Opengrep has it, with nothing
    /// known. That isn't so after a `return`.
    dead: bool,
    /// Each class's fields after its constructors, and before.
    made: Vec<Env>,
    fixed: Vec<Env>,
    fields: HashSet<Var>,
    /// Fields and names that nothing declares.
    shared: HashSet<Var>,
    found: BTreeSet<(usize, usize, Mask)>,
    /// What calls did in the last round, and those that led to themselves in this one.
    before: HashMap<Call, Rc<Effect>>,
    guessed: HashSet<Call>,
    /// What lambdas given to `map` and the like return inside another lambda. Opengrep mistakes it
    /// for the value of the outer one.
    leak: Mask,
    /// What the calls being read pass on, or the places that wait for it.
    passing: HashMap<usize, Mask>,
    waiting: HashMap<usize, (Var, Vec<Key>)>,
    /// What the module sets its variables to that are set once. Every function sees these.
    module: HashMap<Var, Cell>,
    /// The policies with a sink in each Python function, apart from the functions in it.
    sinks: HashMap<usize, Mask>,
    /// Where the last comprehension is, and the taint it loops over.
    looped: (usize, Mask),
}

impl Frame {
    fn new() -> Self {
        Frame {
            assigned: 0,
            value: Cell::default(),
            targets: Vec::new(),
            thrown: Vec::new(),
            left: None,
            own: HashSet::new(),
            given: BTreeMap::new(),
            changes: BTreeMap::new(),
            jumps: HashMap::new(),
        }
    }
}

/// The sinks that tainted values reach, or `None` when this takes too long.
pub(super) fn run(
    program: &Program,
    marks: &Marks,
    deadline: Instant,
) -> Option<BTreeSet<(usize, usize, Mask)>> {
    let mut run = Run {
        program,
        marks,
        deadline,
        work: MAX_WORK,
        state: None,
        frame: Frame::new(),
        active: Vec::new(),
        open: Vec::new(),
        known: HashMap::new(),
        dead: false,
        made: vec![Env::default(); program.classes.len()],
        fixed: vec![Env::default(); program.classes.len()],
        fields: HashSet::new(),
        // Go's package variables aren't followed from one function to another.
        shared: match program.language {
            Language::Go | Language::JavaScript => HashSet::new(),
            _ => program.others.values().copied().collect(),
        },
        found: BTreeSet::new(),
        leak: 0,
        passing: HashMap::new(),
        waiting: HashMap::new(),
        looped: (0, 0),
        module: HashMap::new(),
        sinks: HashMap::new(),
        before: HashMap::new(),
        guessed: HashSet::new(),
    };

    let mut spans: Vec<_> = program.spans.iter().collect();
    spans.sort_by_key(|(_, span)| (span.0, std::cmp::Reverse(span.1)));
    let mut sinks: Vec<_> = marks.sinks.iter().collect();
    sinks.sort_unstable_by_key(|(at, _)| **at);
    // The innermost function around each sink.
    let (mut around, mut next): (Vec<(usize, usize)>, _) = (Vec::new(), spans.iter().peekable());
    for ((start, _), mask) in sinks {
        while let Some((id, span)) = next.next_if(|(_, span)| span.0 <= *start) {
            around.retain(|f| f.1 > span.0);
            around.push((**id, span.1))
        }
        around.retain(|f| f.1 > *start);
        if let Some((id, _)) = around.last() {
            *run.sinks.entry(*id).or_default() |= mask
        }
    }
    for (id, class) in program.classes.iter().enumerate() {
        run.fields.extend(class.fields.values());
        if program.language != Language::JavaScript || id == 0 {
            run.shared.extend(class.fields.values())
        }
    }
    for f in &program.functions {
        run.fields.extend(&f.own)
    }
    // Until calls that lead to themselves do the same twice.
    for round in 1..=MAX_ROUNDS {
        if round == 1 || program.language != Language::JavaScript {
            for class in 0..program.classes.len() {
                run.class(class)
            }
        }
        for (id, f) in program.functions.iter().enumerate() {
            if f.role == Role::Method || f.alone {
                run.function(id, &[], BTreeMap::new());
            }
        }
        let known = std::mem::take(&mut run.known);
        let mut guessed = std::mem::take(&mut run.guessed).into_iter();
        let globals = round == 1
            && match program.language {
                Language::Php => !run.module.is_empty(),
                Language::JavaScript => run.module.keys().any(|v| run.shared.contains(v)),
                _ => false,
            };
        if run.work == 0
            || round == MAX_ROUNDS
            || !globals && guessed.all(|k| run.before.get(&k) == known.get(&k))
        {
            break;
        }
        run.before = known;
        if program.language != Language::JavaScript {
            run.found.clear();
        }
    }
    (run.work > 0).then_some(run.found)
}

pub(super) fn is_map(ty: &str, java: bool) -> bool {
    ty == "MutableMap" && !java
        || matches!(
            ty,
            "Map"
                | "HashMap"
                | "TreeMap"
                | "LinkedHashMap"
                | "ConcurrentHashMap"
                | "Properties"
                | "Hashtable"
                | "SortedMap"
                | "NavigableMap"
                | "EnumMap"
                | "WeakHashMap"
                | "IdentityHashMap"
        )
}

/// `getFoo` as `foo`.
fn property(name: &str, prefix: &str) -> Option<Key> {
    let rest = name.strip_prefix(prefix)?;
    let mut chars = rest.chars();
    let first = chars.next()?.to_lowercase().collect::<String>();
    Some(Key::Name(format!("{first}{}", chars.as_str()).into()))
}

impl<'a> Run<'a> {
    fn late(&mut self) -> bool {
        // Each step may copy the state.
        self.spend(self.copy());
        self.work == 0
    }

    /// What copying the state costs.
    fn copy(&self) -> usize {
        1 + self.state.as_ref().map_or(0, |s| s.len()) / 64
    }

    fn spend(&mut self, steps: usize) {
        let before = self.work / 4096;
        self.work = self.work.saturating_sub(steps);
        if self.work / 4096 != before && Instant::now() >= self.deadline {
            self.work = 0;
        }
    }

    fn class(&mut self, id: usize) {
        let program = self.program;
        let class = &program.classes[id];
        self.state = Some(Env::default());
        self.frame = Frame::new();
        for (var, value) in &class.fixed {
            let value = self.eval(value);
            self.put(*var, &[], value)
        }
        let start = self.state.take().unwrap_or_default();
        let module = id == 0 && program.language == Language::Python;
        let mut after: State = None;
        self.fixed[id] = start.clone();
        for f in &class.made {
            self.function(*f, &[], BTreeMap::new());
            if program.functions[*f].role == Role::Constructor {
                after = join(after, self.state.take());
            }
        }
        if module {
            return;
        }
        let mut env = after.unwrap_or(start);
        Rc::make_mut(&mut env).retain(|var, _| self.fields.contains(var));
        self.made[id] = env;
    }

    /// Runs a function from its start and leaves its last state in `self.state`.
    fn function(&mut self, id: usize, args: &[Cell], given: BTreeMap<Var, Cell>) -> Effect {
        let program = self.program;
        let f: &Function = &program.functions[id];
        let Some(body) = &f.body else {
            return Effect::default();
        };
        if program.language == Language::JavaScript {
            self.spend(1 + self.module.len());
            if self.work == 0 {
                return Effect::default();
            }
        }
        self.active.push(id);
        // A call from elsewhere doesn't see what the constructors set.
        let called = !self.open.is_empty() || f.role != Role::Method;
        let fields = if called { &self.fixed } else { &self.made };
        let mut env = (*fields[f.class]).clone();
        // A class's own code doesn't see them.
        let sees = f.class == 0 || f.role != Role::Start;
        for (var, value) in self
            .module
            .iter()
            .filter(|(v, _)| sees && (program.language != Language::Php || f.own.contains(v)))
        {
            env.entry(*var).or_insert_with(|| value.clone());
        }
        for (i, (var, rest)) in f.params.iter().enumerate() {
            let value = match rest {
                true => {
                    let rest = args.get(i..).unwrap_or_default();
                    let mut value = Cell::of(rest.iter().fold(LAYER << OPEN, |m, c| m | c.all()));
                    // Go's keep their places, unless there is only one.
                    if self.program.language == Language::Go && rest.len() > 1 {
                        for (i, arg) in rest.iter().enumerate() {
                            value.set(&[Key::At(i as i64)], arg.clone())
                        }
                    }
                    value
                }
                false => args.get(i).cloned().unwrap_or(Cell::of(LAYER << OPEN)),
            };
            env.insert(*var, value);
        }
        for var in &f.own {
            if let Some(value) = given.get(var) {
                env.insert(*var, value.clone());
            }
            env.entry(*var).or_default().taint |= LAYER << OPEN;
        }
        let before = Rc::new(env);
        let frame = Frame {
            own: f.own.clone(),
            given,
            ..Frame::new()
        };
        let outer = std::mem::replace(&mut self.frame, frame);
        self.state = Some(before.clone());
        let mut last = self.body(body, f.value);
        // A `goto` can lead back.
        for _ in 0..MAX_ROUNDS {
            let known = self.frame.jumps.clone();
            if known.is_empty() {
                break;
            }
            let after = self.leave();
            self.state = Some(before.clone());
            last = self.body(body, f.value);
            self.frame.left = join(self.frame.left.take(), after);
            if self.frame.jumps == known {
                break;
            }
        }
        let end = self.leave();
        let frame = std::mem::replace(&mut self.frame, outer);
        self.active.pop();
        let none = Cell::default();
        let changed = |var: &Var| {
            let after = end.as_ref().and_then(|e| e.get(var)).unwrap_or(&none);
            after.since(before.get(var).unwrap_or(&none))
        };
        let params = f.params.iter().map(|(var, _)| changed(var));
        let mut effect = Effect {
            others: BTreeMap::new(),
            value: match f.value {
                true => frame.value.join(&last),
                false => frame.value.clone(),
            },
            params: params.collect(),
            own: frame.own.iter().map(|v| (*v, changed(v))).collect(),
        };
        if program.language == Language::JavaScript
            && f.role == Role::Method
            && self.active.is_empty()
            && let Some(env) = &end
        {
            for (var, value) in env.iter() {
                if self.shared.contains(var) {
                    let taint = layer(value.all(), 0);
                    if taint != 0 {
                        self.module.entry(*var).or_default().mark(taint);
                    }
                }
            }
        }
        self.state = end;
        effect.others = frame.changes;
        let shared = |var: &Var| self.shared.contains(var);
        effect.others.retain(|var, _| shared(var));
        effect
    }

    /// The state in which the function ends, from every `return`.
    fn leave(&mut self) -> State {
        let left = self.frame.left.take();
        join(self.state.take(), left)
    }

    // Places

    fn get(&self, var: Var) -> Cell {
        let state = self.state.as_ref();
        state.and_then(|s| s.get(&var)).cloned().unwrap_or_default()
    }

    fn put(&mut self, var: Var, path: &[Key], value: Cell) {
        // `x.a = x; x.b = x` doubles `x` every time.
        self.spend(PART * value.size());
        if self.work == 0 {
            return;
        }
        if let Some(state) = &mut self.state {
            let env = Rc::make_mut(state);
            env.entry(var).or_default().set(path, value)
        }
    }

    /// Adds what a call does to a place.
    fn change(&mut self, var: Var, path: &[Key], more: &Cell) {
        let Some(depth) = MAX_PATH.checked_sub(path.len()) else {
            return;
        };
        let more = &more.shallow(depth);
        let live = more.all() & !(LAYER << OPEN) != 0;
        if live && self.state.is_some() {
            let whole = self.frame.changes.entry(var).or_default();
            whole.slot(path).add(more);
        }
        self.add(var, path, more)
    }

    fn add(&mut self, var: Var, path: &[Key], more: &Cell) {
        if more.all() & !(LAYER << OPEN) != 0
            && let Some(state) = &mut self.state
        {
            let env = Rc::make_mut(state);
            env.entry(var).or_default().slot(path).add(more)
        }
    }

    /// The variable and the part of it that an expression names.
    fn place(&self, e: &Expr) -> Option<(Var, Vec<Key>)> {
        match &e.kind {
            E::Var(var) | E::Own(var) => Some((*var, Vec::new())),
            E::Paren(e) => self.place(e),
            E::Same(e) if self.program.language == Language::Go => self.place(e),
            E::Field(object, name) => {
                let (var, mut path) = self.place(object)?;
                path.push(Key::Name(name.clone()));
                Some((var, path))
            }
            E::Index(object, at) => {
                let (var, mut path) = self.place(object)?;
                match &at.kind {
                    E::Number(at) => path.push(Key::At(*at)),
                    E::Text(at) => path.push(Key::Name(at.clone())),
                    _ if self.program.language == Language::Php && own(object) => {
                        path.push(Key::Any)
                    }
                    // Any part stands for the whole.
                    _ => {}
                }
                Some((var, path))
            }
            _ => None,
        }
    }

    fn marked(marks: &[(usize, usize, Mask)], e: &Expr) -> Mask {
        let end = marks.partition_point(|m| m.0 <= e.start);
        let inside = marks[..end].iter().filter(|m| e.end <= m.1);
        inside.fold(0, |all, m| all | m.2)
    }

    // Expressions

    fn eval(&mut self, e: &'a Expr) -> Cell {
        if self.late() || self.state.is_none() {
            return Cell::default();
        }
        let mut value = self.follow(e);
        if e.start == e.end {
            return value;
        }
        let marks = self.marks;
        let source = Self::marked(&marks.sources, e);
        if source != 0 {
            value.mark(source)
        }
        let safe = Self::marked(&marks.sanitizers, e)
            | marks
                .exact
                .get(&(e.start, e.end))
                .copied()
                .unwrap_or_default();
        if safe != 0 {
            value.drop(safe)
        }
        if !marks.filled.is_empty() || !marks.passes.is_empty() {
            self.pass(e, &mut value)
        }
        if let Some(sink) = marks.sinks.get(&(e.start, e.end)) {
            // A comprehension reaches a sink with what it loops over.
            let looped = match &e.kind {
                E::Gather(..) if self.looped.0 == e.start => self.looped.1,
                _ => 0,
            };
            let mut hit = sink & live(value.all() | looped);
            if hit != 0
                && self.frame.assigned != 0
                && self.program.ruby_standalone.contains(&(e.start, e.end))
            {
                hit &= !self.frame.assigned;
            }
            if hit != 0 {
                self.found.insert((e.start, e.end, hit));
            }
        }
        if let Some((sink, outer)) = marks.inner.get(&(e.start, e.end)) {
            let hit = sink & live(value.all());
            if hit != 0
                && self.program.lambdas.contains(outer)
                && (self.program.language == Language::Ruby || self.place(e).is_some())
            {
                self.found.insert((e.start, e.end, hit));
            }
        }
        value
    }

    /// Fills a place that a call takes, and passes on what it reads.
    fn pass(&mut self, e: &Expr, value: &mut Cell) {
        let marks = self.marks;
        let here = (e.start, e.end);
        let place = self.place(e);
        let mut more = marks.filled.get(&here).copied().unwrap_or(0);
        for i in marks.to.get(&here).into_iter().flatten() {
            match (self.passing.remove(i), &place) {
                (Some(passed), _) => more |= passed,
                (None, Some(place)) => {
                    self.waiting.insert(*i, place.clone());
                }
                _ => {}
            }
        }
        more &= !Self::marked(&marks.sanitizers, e);
        if more != 0 {
            value.mark(more);
            if let Some((var, path)) = &place {
                self.change(*var, path, &Cell::of(more))
            }
        }
        for i in marks.from.get(&here).into_iter().flatten() {
            let more = value.all() & (marks.passes[*i] * EACH);
            match self.waiting.remove(i) {
                Some((var, path)) => self.change(var, &path, &Cell::of(more)),
                None => {
                    self.passing.insert(*i, more);
                }
            }
        }
    }

    /// The values of an expression's parts. Those without a call are read last.
    fn values(&mut self, parts: &'a [Expr]) -> Vec<Cell> {
        let mut out = vec![Cell::default(); parts.len()];
        for late in [false, true] {
            for (value, part) in out.iter_mut().zip(parts) {
                if plain(part) == late {
                    *value = self.eval(part)
                }
            }
        }
        out
    }

    fn follow(&mut self, e: &'a Expr) -> Cell {
        match &e.kind {
            E::This if self.program.language == Language::Go => {
                let mut out = Cell::default();
                for (name, var) in &self.program.classes[self.here()].fields {
                    let part = self.get(*var);
                    if part.all() & !(LAYER << OPEN) != 0 {
                        out.set(&[Key::Name(name.clone())], part)
                    }
                }
                out
            }
            E::Value | E::This | E::Text(_) | E::Number(_) => Cell::default(),
            E::Var(var) | E::Own(var) => self.get(*var),
            // An array's length has its own taint.
            E::Field(object, name)
                if **name == *"length"
                    && !matches!(
                        self.program.language,
                        Language::Go | Language::Php | Language::Python
                    ) =>
            {
                Cell::of(self.eval(object).all())
            }
            E::Field(object, name) => {
                let object = self.eval(object);
                object.part(&Key::Name(name.clone()))
            }
            E::Safe(object, name) => self.eval(object).part(&Key::Name(name.clone())),
            E::Named(_, value) => self.eval(value),
            E::Index(object, at) => {
                let object = self.eval(object);
                let index = self.eval(at);
                let mut value = match &at.kind {
                    E::Number(at) => object.part(&Key::At(*at)),
                    E::Text(at) => object.part(&Key::Name(at.clone())),
                    _ => object,
                };
                value.mark(index.all());
                value
            }
            E::Call(on, name, args) => {
                // A call that is safe changes nothing either.
                let safe = Self::marked(&self.marks.sanitizers, e);
                self.call(on, name, args, safe)
            }
            E::New(_, args) => self.make(args),
            E::Lambda(id) => {
                let before = self.state.clone();
                let leak = std::mem::take(&mut self.leak);
                self.lambda(*id, &[]);
                let leaked = std::mem::replace(&mut self.leak, leak);
                self.state = before;
                if let Some(sink) = self.marks.sinks.get(&(e.start, e.end))
                    && sink & live(leaked) != 0
                {
                    self.found.insert((e.start, e.end, sink & live(leaked)));
                }
                Cell {
                    code: Some(*id),
                    ..Default::default()
                }
            }
            E::Defined(id) => {
                // Opengrep reads it here only if there is a sink around it.
                if self.outer() != 0 {
                    let before = self.state.clone();
                    self.quiet(*id);
                    self.state = before
                }
                Cell {
                    code: Some(*id),
                    ..Default::default()
                }
            }
            E::Yield(value) => {
                if let Some(value) = value {
                    let value = self.eval(value);
                    self.frame.value = self.frame.value.join(&value)
                }
                Cell::default()
            }
            E::Gather(clauses, values) => {
                let mut looped = 0;
                for clause in clauses {
                    match clause {
                        Clause::Each(vars, of) => {
                            let of = Cell::of(self.eval(of).all());
                            looped |= of.taint;
                            for var in vars {
                                self.put(*var, &[], of.clone())
                            }
                        }
                        Clause::Test(test) => {
                            self.eval(test);
                        }
                    }
                }
                self.looped = (e.start, looped);
                let values = self.values(values);
                Cell::of(values.iter().fold(0, |m, v| m | v.all()))
            }
            E::Record(items) => {
                // A key that isn't there can be any of them.
                let mut out = Cell::default();
                for (key, value) in items {
                    let value = self.eval(value);
                    let all = value.all();
                    if let Some(key) = key {
                        out.set(&[Key::Name(key.clone())], value)
                    }
                    out.taint |= all
                }
                out
            }
            E::Sum(parts) | E::All(parts) => {
                let values = self.values(parts);
                Cell::of(values.iter().fold(0, |m, v| m | v.all()))
            }
            E::Lost(parts) => {
                self.values(parts);
                Cell::default()
            }
            E::Tuple(parts) => {
                let values = self.values(parts);
                let mut out = Cell::of(values.iter().fold(0, |m, v| m | v.all()));
                let python = self.program.language == Language::Python;
                for (i, (value, item)) in values.into_iter().zip(parts).enumerate() {
                    let key = Key::At(i as i64);
                    out.set(std::slice::from_ref(&key), value);
                    if python && matches!(item.kind, E::Tuple(_) | E::Record(_)) {
                        // One in another isn't clean by itself, only its values are.
                        out.slot(&[key]).clean = 0
                    }
                }
                out
            }
            E::Spread(left, right) => {
                let value = self.eval(right);
                for (i, left) in left.iter().enumerate() {
                    let safe = Self::marked(&self.marks.sanitizers, left);
                    self.assign(left, value.part(&Key::At(i as i64)).without(safe))
                }
                value
            }
            E::Array(items) if items.iter().any(|i| matches!(i.kind, E::Array(_))) => {
                let values = self.values(items);
                Cell::of(values.iter().fold(0, |m, v| m | v.all()))
            }
            E::Array(items) => {
                let mut out = Cell::default();
                for (i, value) in self.values(items).into_iter().enumerate() {
                    out.set(&[Key::At(i as i64)], value)
                }
                out
            }
            E::Paren(e) | E::Same(e) => self.eval(e),
            E::Is(e, var) => {
                let value = self.eval(e);
                self.put(*var, &[], value.clone());
                Cell::of(value.all())
            }
            E::Either(test, values) => {
                self.eval(test);
                let before = self.state.clone();
                let (mut out, mut after): (Option<Cell>, State) = (None, None);
                for value in values {
                    self.state = before.clone();
                    let value = self.eval(value);
                    if self.state.is_some() {
                        out = Some(out.map_or(value.clone(), |o| o.join(&value)));
                    }
                    after = join(after, self.state.take());
                }
                self.state = after;
                out.unwrap_or_default()
            }
            E::Assign(left, right) => {
                let value = self.eval(right);
                self.assign(left, value.clone());
                if let E::Var(var) = left.kind
                    && !matches!(self.program.language, Language::Php | Language::JavaScript)
                    && self.module.contains_key(&var)
                    && self.active.len() == 1
                {
                    // Functions see what it is set to whatever else happens in the module.
                    let mut known = Env::default();
                    let others = self.module.iter().filter(|(v, _)| **v != var);
                    Rc::make_mut(&mut known).extend(others.map(|(v, c)| (*v, c.clone())));
                    let state = self.state.replace(known);
                    let found = self.found.clone();
                    let value = self.eval(right);
                    self.found = found;
                    self.state = state;
                    self.module.insert(var, value);
                }
                value
            }
            E::Update(left, right) => {
                let new = self.eval(right);
                let old = self.eval(left);
                let value = Cell::of(old.all() | new.all());
                self.assign(left, value.clone());
                value
            }
            E::Do(s) => self.last(s),
        }
    }

    fn assign(&mut self, left: &'a Expr, value: Cell) {
        if let E::Tuple(all) = &left.kind {
            for (i, left) in all.iter().enumerate() {
                self.assign(left, value.part(&Key::At(i as i64)))
            }
            return;
        }
        if self.place(left).is_none() || matches!(left.kind, E::Index(..)) {
            match &left.kind {
                E::Field(object, _) => {
                    self.eval(object);
                }
                E::Index(object, at) => {
                    self.eval(object);
                    self.eval(at);
                }
                _ => {}
            }
        }
        if let Some((var, path)) = self.place(left) {
            if own(left) {
                self.frame.own.insert(var);
            }
            let mut value = value;
            // Opengrep adds a tainted value's labels to the ones that were there.
            for mask in &self.marks.labels {
                let mask = mask * EACH;
                if value.taint & mask & !(LAYER << OPEN) != 0 {
                    let old = self.state.as_ref().and_then(|s| s.get(&var));
                    let old = path.iter().fold(old, |c, k| c?.parts.get(k));
                    value.taint |= old.map_or(0, |c| c.taint) & mask
                }
            }
            let open = layer(value.taint, OPEN);
            if path.is_empty() && open != 0 {
                let old = self.get(var).all();
                value.taint |= ((layer(old, 0) | layer(old, REPLACED)) & open) << REPLACED;
                value.taint |= (layer(old, GIVEN) & open) << GIVEN;
            }
            if self.program.once.contains(&var) && path.is_empty() {
                let top = |f: &usize| {
                    let f = &self.program.functions[*f];
                    f.role == Role::Start && f.class == 0
                };
                if self.active.iter().all(top)
                    || self.program.language == Language::Php && self.active.len() == 1
                {
                    self.module.insert(var, value.clone());
                }
            }
            if self.program.language == Language::Ruby {
                self.frame.assigned |= live(value.all());
            }
            self.put(var, &path, value)
        }
    }

    /// Runs a lambda where it stands, for its result and the value of its last statement.
    fn lambda(&mut self, id: usize, args: &[Cell]) -> (Cell, Cell) {
        let program = self.program;
        let f = &program.functions[id];
        let Some(body) = &f.body else {
            return Default::default();
        };
        // It runs several times at each level, so it may lead to itself only once.
        let again = self.active.iter().filter(|a| **a == id).count() > 1;
        if again || self.active.len() >= MAX_DEPTH {
            return Default::default();
        }
        let before = self.state.clone();
        for (i, (var, _)) in f.params.iter().enumerate() {
            self.put(*var, &[], args.get(i).cloned().unwrap_or_default())
        }
        let outer = std::mem::take(&mut self.frame.value);
        let targets = std::mem::take(&mut self.frame.targets);
        let left = std::mem::take(&mut self.frame.left);
        let thrown = std::mem::take(&mut self.frame.thrown);
        self.active.push(id);
        let last = self.body(body, true);
        self.active.pop();
        let after = self.leave();
        self.frame.thrown = thrown;
        self.frame.left = left;
        self.frame.targets = targets;
        let given = std::mem::replace(&mut self.frame.value, outer);
        self.state = join(before, after);
        if f.value {
            (given.join(&last), last)
        } else {
            (given, last)
        }
    }

    // Calls

    fn find(&self, class: usize, name: &str) -> Option<usize> {
        self.program.classes[class].functions.get(name).copied()
    }

    fn named(&self, name: &str) -> Option<usize> {
        let mut all = self.program.classes.iter();
        all.rposition(|c| *c.name == *name && !name.is_empty())
    }

    /// The only class with a function of this name.
    fn only(&self, name: &str) -> Option<usize> {
        let mut found = None;
        // A Go function isn't a method.
        let flat = matches!(
            self.program.language,
            Language::Go | Language::Php | Language::Python | Language::JavaScript
        );
        let first = usize::from(flat);
        for class in &self.program.classes[first..] {
            if let Some(id) = class.functions.get(name)
                && found.replace(*id).is_some_and(|other| other != *id)
            {
                return None;
            }
        }
        found
    }

    fn here(&self) -> usize {
        let last = self.active.last();
        last.map_or(0, |f| self.program.functions[*f].class)
    }

    /// The function in this file that a call runs.
    fn resolve(&self, on: &On, name: &str) -> Option<usize> {
        let program = self.program;
        // A plain name is never a method there.
        let flat = matches!(
            program.language,
            Language::Go | Language::Php | Language::Python | Language::JavaScript
        );
        match on {
            On::Code(var) if program.language == Language::JavaScript => {
                self.get(*var).code.or_else(|| self.find(0, name))
            }
            On::Code(_) if flat => self.find(0, name),
            On::Safe(_) | On::Code(_) => None,
            On::Bare if flat => self.find(0, name),
            On::Bare => {
                // Opengrep doesn't look outside the class for a constructor's calls.
                let made = self.active.last();
                if made.is_some_and(|f| program.functions[*f].role == Role::Constructor) {
                    return self.find(self.here(), name);
                }
                let mut class = Some(self.here());
                while let Some(c) = class {
                    if let Some(id) = self.find(c, name) {
                        return Some(id);
                    }
                    class = program.classes[c].outer;
                }
                None
            }
            On::This | On::Super => {
                let own = self.find(self.here(), name);
                let python = program.language == Language::Python;
                own.or_else(|| self.only(name).filter(|_| !python))
            }
            On::Value(object) => {
                let mut object = &**object;
                while let E::Paren(inner) = &object.kind {
                    object = inner
                }
                match &object.kind {
                    E::Var(var) => {
                        if let Some(class) = program.starts.get(var).and_then(|t| self.named(t)) {
                            return self.find(class, name);
                        }
                        let ty = program.types.get(var);
                        // A class from elsewhere says nothing in Python.
                        let python = program.language == Language::Python;
                        if let Some(ty) = ty.filter(|t| !python || self.named(t).is_some()) {
                            return self.find(self.named(ty)?, name);
                        }
                        let class = program
                            .others
                            .iter()
                            .find(|(_, v)| *v == var)
                            .and_then(|(n, _)| self.named(n));
                        match class {
                            Some(class) => self.find(class, name),
                            None => self.only(name),
                        }
                    }
                    E::Text(_) if program.language == Language::Python => None,
                    E::New(ty, _) => self.find(self.named(ty)?, name),
                    E::Call(On::Bare | On::Code(_), ty, _) if flat && self.named(ty).is_some() => {
                        let own = self.find(self.named(ty)?, name);
                        let python = program.language == Language::Python;
                        own.or_else(|| self.only(name).filter(|_| python))
                    }
                    _ => self.only(name),
                }
            }
        }
    }

    /// The policies with a sink in the function being read.
    fn outer(&self) -> Mask {
        // What a call is given counts everywhere.
        if !self.open.is_empty() {
            return LAYER;
        }
        let sinks = self.active.last().and_then(|f| self.sinks.get(f));
        sinks.copied().unwrap_or(0)
    }

    /// Runs a function without values, for what it does and for the sinks of the policies that
    /// have one around it.
    fn quiet(&mut self, id: usize) {
        let outer = self.outer();
        let found = std::mem::take(&mut self.found);
        self.lambda(id, &[]);
        let inside = std::mem::replace(&mut self.found, found);
        let inside = inside.into_iter().map(|(a, b, mask)| (a, b, mask & outer));
        self.found.extend(inside.filter(|f| f.2 != 0))
    }

    /// Whether nothing says what class a call's object is of.
    fn kept(&self, on: &On) -> bool {
        match on {
            On::Value(object) => match &object.kind {
                E::Var(var) => {
                    let ty = self.program.starts.get(var).or(self.program.types.get(var));
                    ty.is_none_or(|t| self.named(t).is_none())
                }
                _ => true,
            },
            _ => false,
        }
    }

    fn call(&mut self, on: &'a On, name: &'a str, args: &'a [Expr], safe: Mask) -> Cell {
        let known = self.resolve(on, name);
        // It can look up a key as well.
        let looks = matches!((self.program.language, name), (Language::Python, "get"))
            && !args.is_empty()
            && self.kept(on);
        let higher = known.is_none() && self.higher(on, name, args);
        let target = match on {
            On::Value(object) | On::Safe(object) => Some(&**object),
            _ => None,
        };
        let late = !higher && target.is_some_and(plain);
        let mut object = match (on, target) {
            (On::Code(var), _) => self.get(*var),
            (_, Some(target)) if !late => self.eval(target),
            _ => Cell::default(),
        };
        let made = match on {
            On::Bare | On::Code(_)
                if known.is_none()
                    && matches!(self.program.language, Language::Kotlin | Language::Python) =>
            {
                self.named(name)
            }
            _ => None,
        };
        let made = made.and_then(|c| Some((c, self.maker(c)?)));
        let safe_object = object.clone();
        if higher && self.program.language != Language::JavaScript {
            object = self.raw(target, object)
        }
        let mut values = match higher {
            true => Vec::new(),
            false => self.values(args),
        };
        for arg in args {
            if higher && let Some(id) = code(arg) {
                let whole = whole(name);
                let js = self.program.language == Language::JavaScript;
                let element = js
                    && matches!(
                        name,
                        "map"
                            | "filter"
                            | "find"
                            | "forEach"
                            | "flatMap"
                            | "every"
                            | "some"
                            | "findIndex"
                    );
                let first = if element {
                    if let Some((var, path)) = target.and_then(|e| self.place(e)) {
                        path.iter().fold(self.get(var), |c, k| c.part(k))
                    } else {
                        object.clone()
                    }
                } else if js {
                    Cell::default()
                } else if whole {
                    object.clone()
                } else {
                    Cell::of(object.taint)
                };
                if self.state.is_none() {
                    break;
                }
                let outer = std::mem::take(&mut self.frame.changes);
                let (returned, _) = self.lambda(id, std::slice::from_ref(&first));
                // It sees what its own calls changed.
                let changes = std::mem::replace(&mut self.frame.changes, outer);
                if !changes.is_empty() {
                    for (var, more) in changes {
                        self.change(var, &[], &more)
                    }
                    if !js {
                        self.lambda(id, std::slice::from_ref(&first));
                    }
                }
                // Its result doesn't depend on the variables around it.
                let (value, last) = if js && returned.all() == 0 {
                    Default::default()
                } else {
                    let state = self.state.replace(Env::default());
                    let result = self.lambda(id, &[first]);
                    self.state = state;
                    result
                };
                if !whole {
                    self.leak |= value.all() | last.all();
                }
                if element && let Some(sink) = self.marks.sinks.get(&(arg.start, arg.end)) {
                    let hit = sink & live(object.all() | value.all());
                    if hit != 0 {
                        self.found.insert((arg.start, arg.end, hit));
                    }
                }
                values.push(if whole {
                    Cell::default()
                } else {
                    Cell::of(value.all())
                });
            } else if higher {
                values.push(self.eval(arg))
            } else if let Some(id) = code(arg) {
                self.lambda(id, &[]);
            }
        }
        if self.program.language == Language::Python && known.is_none() {
            for id in values.iter().filter_map(|v| v.code) {
                if self.program.functions[id].alone && name != "map" {
                    self.quiet(id)
                }
            }
        }
        if higher && whole(name) {
            object = safe_object
        }
        if let Some(target) = target.filter(|_| late) {
            object = self.eval(target)
        }
        // Opengrep turns these into plain reads and writes.
        let plain = self.keyed(on, args)
            && matches!((name, args.len()), ("get", 1) | ("put" | "getOrDefault", 2))
            // Not a call to Opengrep.
            || self.program.language == Language::Python
                && matches!((on, name), (On::Bare, "eval" | "getattr"));
        if !plain {
            self.may_throw();
        }
        if let Some((class, id)) = made {
            return self.construct(class, id, args, values);
        }
        if let (Some(id), On::Code(_) | On::Value(_)) = (object.code, on) {
            let params = self.active.last();
            let params = params.map_or(&[][..], |f| &self.program.functions[*f].params);
            let given = |e: &Expr| matches!(&e.kind, E::Var(v) if params.iter().any(|p| p.0 == *v));
            let value = matches!(on, On::Value(object) if given(object));
            let runs = matches!(
                name,
                "accept" | "apply" | "call" | "get" | "invoke" | "run" | "test"
            );
            if self.program.language == Language::JavaScript
                && (matches!(on, On::Code(_)) || name == "invoke")
            {
                return self.enter(id, on, &object, args, values, safe);
            }
            if self.program.language != Language::JavaScript
                && (value || runs || matches!(on, On::Code(_)))
            {
                // An implicit `it` gets nothing.
                let names = &self.program.functions[id].names;
                let implicit = value && names.len() == 1 && *names[0] == *"it";
                let python = self.program.language == Language::Python;
                let named = args.iter().any(|a| matches!(a.kind, E::Named(..)));
                if python && named {
                    values = arrange(&self.program.functions[id], args, values).1
                }
                let values = if implicit { &[][..] } else { &values };
                let before = self.state.clone();
                let (mut given, last) = self.lambda(id, values);
                if self.program.language == Language::Python {
                    let after = self.state.replace(Env::default());
                    given = self.lambda(id, values).0;
                    self.state = after
                } else if self.program.language == Language::Go {
                    // Its result doesn't depend on the variables around it. But Opengrep takes the
                    // outer function's parameters for its own ones at the same place.
                    let functions = &self.program.functions;
                    let mut active = self.active.iter().rev();
                    let outer = active.find(|f| functions[**f].role != Role::Lambda);
                    let params = outer.map_or(&[][..], |f| &functions[*f].params);
                    // A method's object is the first one.
                    let first = outer.map_or(0, |f| usize::from(functions[*f].class != 0));
                    let env = params.iter().zip(values.iter().skip(first));
                    let env = env.map(|(p, v)| (p.0, v.clone())).collect();
                    let after = self.state.replace(Rc::new(env));
                    given = self.lambda(id, values).0;
                    self.state = match on {
                        On::Code(_) => before,
                        _ => after,
                    }
                }
                return if value { given.join(&last) } else { given };
            }
        }
        if self.program.language == Language::Python
            && matches!((on, name, args), (On::Bare, "map", [_, _, ..]))
        {
            let all = values[1..].iter().fold(0, |m, v| m | v.all());
            let own = match &args[0].kind {
                E::Var(var) => {
                    let found = self.program.names.get(var);
                    found.and_then(|name| self.find(0, name))
                }
                _ => None,
            };
            if let Some(id) = own {
                self.enter(id, on, &object, &args[1..], values.split_off(1), safe);
            } else if let Some(id) = values[0].code {
                self.lambda(id, &[Cell::of(all)]);
            }
            return Cell::of(all);
        }
        match known {
            Some(id) => {
                // Opengrep doesn't know the result yet when a Go method calls itself.
                let functions = &self.program.functions;
                let mut active = self.active.iter().rev();
                let current = active.find(|f| functions[**f].role != Role::Lambda);
                let again = functions[id].returns
                    && current == Some(&id)
                    && matches!(on, On::Value(_) | On::This);
                let given = values.iter().fold(0, |m, v| m | v.all());
                // As a lookup, it says nothing about the object's fields.
                let fields = Cell {
                    taint: 0,
                    ..object.clone()
                };
                let on_object = if looks || self.program.language == Language::Php {
                    &fields
                } else {
                    &object
                };
                let mut value = self.enter(id, on, on_object, args, values, safe);
                if again {
                    value.mark(given)
                }
                if looks {
                    value.mark(object.taint)
                }
                value
            }
            None => {
                let value = self.builtin(on, name, args, object, values);
                if !plain {
                    self.may_throw();
                }
                value
            }
        }
    }

    /// What a variable holds, although a guard makes it safe where it stands. Opengrep reads the
    /// receiver of the methods it knows like that.
    fn raw(&self, target: Option<&Expr>, value: Cell) -> Cell {
        let Some(target) = target.filter(|_| self.state.is_some()) else {
            return value;
        };
        let Some((var, path)) = self.place(target) else {
            return value;
        };
        let mut value = path.iter().fold(self.get(var), |c, k| c.part(k));
        value.mark(Self::marked(&self.marks.sources, target));
        value
    }

    /// Whether a call uses a map with a string literal as its key.
    fn keyed(&self, on: &On, args: &[Expr]) -> bool {
        let On::Value(target) = on else {
            return false;
        };
        let E::Var(var) = &target.kind else {
            return false;
        };
        let ty = self.program.types.get(var);
        ty.is_some_and(|t| is_map(t, self.program.language == Language::Java))
            && matches!(args.first().map(|a| &a.kind), Some(E::Text(_)))
    }

    /// Whether a method passes its receiver to the lambda it is given.
    fn higher(&self, on: &On, name: &str, args: &[Expr]) -> bool {
        if self.program.language == Language::JavaScript {
            return matches!(on, On::Value(_)) && args.iter().any(|e| code(e).is_some());
        }
        let java = self.program.language == Language::Java;
        args.len() == 1
            && !matches!(
                self.program.language,
                Language::Go | Language::Php | Language::Python
            )
            && matches!(on, On::Value(object) if !own(object))
            && (matches!(name, "filter" | "flatMap" | "forEach" | "map")
                || !java
                    && matches!(
                        name,
                        "all" | "any" | "find" | "let" | "also" | "takeIf" | "takeUnless" | "use"
                    ))
    }

    fn enter(
        &mut self,
        id: usize,
        on: &'a On,
        object: &Cell,
        args: &'a [Expr],
        values: Vec<Cell>,
        safe: Mask,
    ) -> Cell {
        let program = self.program;
        let f = &program.functions[id];
        if self.state.is_none() || self.active.len() >= MAX_DEPTH {
            return Cell::default();
        }
        if program.language == Language::JavaScript {
            let passed: Vec<_> = values.iter().map(|v| Cell::of(v.all())).collect();
            let default = Cell::of(passed.iter().fold(0, |mask, v| mask | v.all()));
            let effect = self.effect(id, &passed, &BTreeMap::new(), default);
            let mut result = Cell::of(effect.value.all());
            if self
                .active
                .last()
                .is_some_and(|f| program.functions[*f].alone)
            {
                result.mark(passed.iter().fold(0, |m, v| m | v.all()));
            }
            return result;
        }
        let (order, values) = arrange(f, args, values);
        // The object's fields, as the function will see them.
        let mut given = BTreeMap::new();
        let same = matches!(on, On::Bare | On::This | On::Super)
            || program.language == Language::Php
                && matches!(on,On::Value(e) if self.place(e).is_some_and(|(v,_)| self.fields.contains(&v)));
        if same && program.language == Language::Python {
            // Opengrep doesn't pass on what this method did to the object.
        } else if same {
            given.clone_from(&self.frame.given);
            if let Some(state) = &self.state {
                for (var, value) in state.iter().filter(|(v, _)| self.fields.contains(v)) {
                    given.insert(*var, value.clone());
                }
            }
        } else {
            for var in &f.own {
                if let Some(name) = self.field_name(f.class, *var) {
                    given.insert(*var, object.part(&Key::Name(name)));
                }
            }
        }
        given.retain(|_, v| v.all() != 0);
        // Opengrep doesn't know the result of a call to a function that isn't done, and then takes
        // it from the arguments. It gives up on `f()` in `f`.
        let first = match on {
            On::Bare if self.active.last() == Some(&id) => Cell::default(),
            _ => Cell::of(values.iter().fold(object.all(), |m, v| m | v.all())),
        };
        let effect = self.effect(id, &values, &given, first);
        for (i, (_, rest)) in f.params.iter().enumerate() {
            let arg = order.iter().position(|o| *o == Some(i));
            if let Some(arg) = arg.map(|a| &args[a]).filter(|_| !rest)
                && let Some(more) = effect.params.get(i)
                && let Some((var, path)) = self.place(arg).filter(|_| !own(arg))
            {
                self.change(var, &path, &more.without(safe))
            }
        }
        if same {
            for (var, more) in &effect.others {
                self.change(*var, &[], &more.without(safe))
            }
        }
        for (field, more) in &effect.own {
            if program.language == Language::Php
                && !program.classes[f.class].fields.values().any(|v| v == field)
            {
                continue;
            }
            let more = &more.without(safe);
            if same {
                self.change(*field, &[], more);
                if live(more.all()) != 0 {
                    self.frame.own.insert(*field);
                }
            } else if let On::Value(object) = on
                && let Some((var, mut path)) = self.place(object)
                && let Some(name) = self.field_name(f.class, *field)
            {
                path.push(Key::Name(name));
                self.change(var, &path, more)
            }
        }
        // An exception may leave it after all this.
        self.may_throw();
        effect.value.clone()
    }

    /// What a call does. One that leads to itself takes what it gave in the last round, or `first`.
    fn effect(
        &mut self,
        id: usize,
        values: &[Cell],
        given: &BTreeMap<Var, Cell>,
        first: Cell,
    ) -> Rc<Effect> {
        let all = values.iter().chain(given.values());
        let from = all.fold(0, |m, c| m | c.all());
        let mut values: Vec<_> = values.iter().map(Cell::bind).collect();
        let none = Cell::default().bind();
        // How many a variadic Go function gets matters.
        let params = &self.program.functions[id].params;
        let counts = self.program.language == Language::Go && params.last().is_some_and(|p| p.1);
        while !counts && values.last() == Some(&none) {
            values.pop();
        }
        let own = &self.program.functions[id].own;
        let list = given.iter().map(|(k, v)| (*k, v.bind()));
        let list: Vec<_> = list
            .filter(|(k, v)| *v != none || own.contains(k))
            .collect();
        let key = (id, values, list);
        let release = |e: &Effect| Effect {
            value: e.value.release(from),
            params: e.params.iter().map(|c| c.release(from)).collect(),
            own: e.own.iter().map(|(k, c)| (*k, c.release(from))).collect(),
            others: e
                .others
                .iter()
                .map(|(k, c)| (*k, c.release(from)))
                .collect(),
        };
        if let Some(effect) = self.known.get(&key) {
            return Rc::new(release(effect));
        }
        if self.open.contains(&key) {
            if self.program.language == Language::JavaScript {
                return Rc::new(Effect {
                    value: first,
                    ..Default::default()
                });
            }
            let guess = self.before.get(&key).cloned();
            self.guessed.insert(key);
            return match guess {
                Some(guess) => {
                    let mut effect = release(&guess);
                    if self.program.language == Language::Php {
                        effect.value.bound(3);
                    }
                    Rc::new(effect)
                }
                None => Rc::new(Effect {
                    value: first,
                    ..Default::default()
                }),
            };
        }
        let state = self.state.clone();
        self.open.push(key.clone());
        let effect = Rc::new(self.function(id, &key.1, key.2.iter().cloned().collect()));
        self.open.pop();
        self.state = state;
        let out = Rc::new(release(&effect));
        self.known.insert(key, effect);
        out
    }

    fn field_name(&self, class: usize, var: Var) -> Option<Name> {
        let fields = self.program.classes[class].fields.iter();
        let mut all = fields.chain(&self.program.others);
        all.find(|(_, v)| **v == var).map(|(n, _)| n.clone())
    }

    /// A class's last constructor.
    fn maker(&self, class: usize) -> Option<usize> {
        let mut made = self.program.classes[class].made.iter().rev().copied();
        made.find(|f| self.program.functions[*f].role == Role::Constructor)
    }

    fn make(&mut self, args: &'a [Expr]) -> Cell {
        let values = self.values(args);
        self.may_throw();
        Cell::of(values.iter().fold(0, |m, v| m | v.all()))
    }

    /// `T x = new T(...)`, the only place where Opengrep looks into a constructor.
    fn start(&mut self, e: &'a Expr) -> Option<Cell> {
        let E::New(ty, args) = &e.kind else {
            return None;
        };
        let class = self.named(ty)?;
        let id = self.maker(class)?;
        let values = self.values(args);
        self.may_throw();
        Some(self.construct(class, id, args, values))
    }

    fn construct(&mut self, class: usize, id: usize, args: &'a [Expr], values: Vec<Cell>) -> Cell {
        if self.state.is_none() || self.active.len() >= MAX_DEPTH {
            return Cell::default();
        }
        let values = match self.program.language {
            Language::Python => arrange(&self.program.functions[id], args, values).1,
            _ => values,
        };
        let effect = self.effect(id, &values, &BTreeMap::new(), Cell::default());
        for (arg, more) in args.iter().zip(&effect.params) {
            if let Some((var, path)) = self.place(arg) {
                self.change(var, &path, more)
            }
        }
        let mut out = Cell::default();
        for (field, more) in effect.own.iter().filter(|(_, m)| m.all() != 0) {
            if let Some(name) = self.field_name(class, *field) {
                out.set(&[Key::Name(name)], more.clone())
            }
        }
        out
    }

    /// A call may end in any `try` around it.
    fn may_throw(&mut self) {
        self.spend(self.frame.thrown.len() * self.copy());
        if self.work == 0 {
            return;
        }
        for thrown in &mut self.frame.thrown {
            *thrown = join(thrown.take(), self.state.clone());
        }
    }

    /// A call to code outside the file.
    fn builtin(
        &mut self,
        on: &'a On,
        name: &str,
        args: &'a [Expr],
        object: Cell,
        values: Vec<Cell>,
    ) -> Cell {
        let java = self.program.language == Language::Java;
        if self.program.language == Language::Php {
            return Cell::of(
                values
                    .iter()
                    .chain([&object])
                    .fold(0, |m, v| m | v.taint | v.all() & !(LAYER << GIVEN)),
            );
        }
        let given = values.iter().fold(0, |m, v| m | v.all());
        let default = Cell::of(object.all() | given);
        let target = match on {
            _ if self.program.language == Language::Go => return default,
            On::Value(target) if !own(target) || self.program.language == Language::Python => {
                target
            }
            _ => return default,
        };
        let raw = self.raw(Some(target), object.clone());
        let last = values.last().map_or(0, Cell::all);
        let place = self.place(target);
        let key = match args.first().map(|a| &a.kind) {
            Some(E::Text(key)) if self.keyed(on, args) => Some(Key::Name(key.clone())),
            _ => None,
        };
        let store = |run: &mut Self| {
            if let Some((var, path)) = &place {
                run.change(*var, path, &Cell::of(last))
            }
        };
        if self.program.language == Language::JavaScript {
            if matches!(
                (name, args.len()),
                ("push" | "unshift" | "add", 1) | ("set", 2)
            ) {
                store(self)
            }
            return if args.len() == 1 && matches!(name, "get" | "at" | "join" | "push" | "unshift")
            {
                object
            } else {
                default
            };
        }
        if self.program.language == Language::Python {
            let named = matches!(args.last().map(|a| &a.kind), Some(E::Named(..)));
            return match name {
                "get" | "pop" => Cell::of(object.taint),
                "items" | "keys" | "values" | "copy" if args.is_empty() => Cell::of(object.taint),
                "add" | "append" | "extend" | "insert" | "update" if !named => {
                    store(self);
                    Cell::default()
                }
                _ => default,
            };
        }
        match (name, args.len()) {
            ("put", 2) if key.is_some() => {
                let value = values.into_iter().next_back().unwrap_or_default();
                if let Some((var, mut path)) = place {
                    path.extend(key);
                    self.put(var, &path, value.clone())
                }
                value
            }
            ("get", 1) | ("getOrDefault", 2) if key.is_some() => {
                let mut value = object.part(&key.unwrap());
                value.taint |= values[1..].iter().fold(0, |m, v| m | v.all());
                value
            }
            ("add" | "addFirst" | "addLast", 1) | ("put" | "putIfAbsent", 2) => {
                store(self);
                Cell::default()
            }
            ("offer" | "push", 1) | ("add" | "set", 2) if java => {
                store(self);
                Cell::default()
            }
            ("append", 1) => {
                store(self);
                Cell::of(raw.taint | given)
            }
            ("insert", 2) if java => {
                store(self);
                Cell::of(raw.taint | last)
            }
            ("filter" | "flatMap" | "forEach" | "map", 1) => {
                Cell::of(raw.taint | last_of(args, last))
            }
            ("all" | "any" | "find", 1) if !java => Cell::of(raw.taint | last_of(args, last)),
            ("get", 1) | ("toString", 0) => Cell::of(raw.taint),
            ("remove", 1) | ("next", 0) if java => Cell::of(raw.taint),
            ("getOrDefault", 2) if !java => Cell::of(raw.taint),
            ("getOrNull", 1) | ("first" | "last" | "removeFirst" | "removeLast", 0) if !java => {
                Cell::of(raw.taint)
            }
            ("getFirst" | "getLast" | "peek" | "poll" | "pop", 0 | 1) if java => {
                Cell::of(raw.taint)
            }
            (_, 0)
                if java
                    && matches!(target.kind, E::Var(_))
                    && let Some(key) = property(name, "get") =>
            {
                object.part(&key)
            }
            (_, 1) if java && let Some(key) = property(name, "set") => {
                if let (Some((var, mut path)), true) = (place, matches!(target.kind, E::Var(_))) {
                    path.push(key);
                    // Opengrep's callers don't see this one.
                    self.add(var, &path, &Cell::of(last))
                }
                Cell::of(given)
            }
            _ => default,
        }
    }

    // Statements

    /// Runs statements in order and gives the value of the last one if `value` is set.
    fn body(&mut self, body: &'a [S], value: bool) -> Cell {
        let mut out = Cell::default();
        for (i, s) in body.iter().enumerate() {
            let lost = self.state.is_none() && !self.dead && self.frame.jumps.is_empty();
            if self.late() || lost {
                break;
            }
            if value && i + 1 == body.len() {
                out = self.last(s)
            } else {
                self.run(s)
            }
        }
        out
    }

    /// The value of a statement used as an expression.
    fn last(&mut self, s: &'a S) -> Cell {
        match s {
            S::Expr(e) => self.eval(e),
            S::Block(body) => self.body(body, true),
            S::If(..) | S::Switch { .. } => self.choose(s, true),
            _ => {
                self.run(s);
                Cell::default()
            }
        }
    }

    fn run(&mut self, s: &'a S) {
        if let S::Label(label) = s {
            let from = self.frame.jumps.get(label).cloned().flatten();
            self.state = join(self.state.take(), from);
            return;
        }
        if self.state.is_none() {
            match s {
                S::Loop(l) if l.always != Some(false) => {}
                S::Each(..) => {}
                S::Try { .. } if self.dead && self.program.language == Language::Python => {
                    self.choose(s, false);
                    return;
                }
                // A comprehension is a loop too.
                S::Expr(e) if self.program.language == Language::Python && loops(e) => {
                    let dead = self.dead;
                    self.state = Some(Env::default());
                    self.eval(e);
                    if !dead {
                        self.state = None
                    }
                    return;
                }
                S::If(..) | S::Block(_) if self.dead => {
                    let (yes, no) = match s {
                        S::If(_, _, yes, no) => (&yes[..], &no[..]),
                        S::Block(body) => (&body[..], &[][..]),
                        _ => return,
                    };
                    self.body(yes, false);
                    let after = self.state.take();
                    self.dead = true;
                    self.body(no, false);
                    self.state = join(after, self.state.take());
                    return;
                }
                _ => return,
            }
            if !self.dead {
                return;
            }
            self.state = Some(Env::default())
        }
        match s {
            S::Expr(e) => {
                self.eval(e);
                if matches!(e.kind, E::Sum(_)) {
                    self.may_throw()
                }
            }
            S::Let(vars, value) => {
                let value = value
                    .as_ref()
                    .map(|v| self.start(v).unwrap_or_else(|| self.eval(v)));
                for (i, var) in vars.iter().enumerate() {
                    let value = value.clone().unwrap_or_default();
                    let value = if vars.len() > 1 {
                        value.part(&Key::At(i as i64))
                    } else {
                        value
                    };
                    self.put(*var, &[], value)
                }
            }
            S::If(..) | S::Switch { .. } | S::Try { .. } => {
                self.choose(s, false);
            }
            S::Loop(l) => self.repeat(l),
            S::Each(vars, of, body) => {
                // Python evaluates it once, but Opengrep reads a variable again.
                let once = self.program.language == Language::Python && !plain(of);
                let mut value = None;
                let mut first = |run: &mut Self| {
                    let all = match value {
                        Some(all) if once => all,
                        _ => run.eval(of).all(),
                    };
                    value = Some(all);
                    let mut of = Cell::of(all);
                    if run.program.language == Language::Go {
                        of.taint &= !(LAYER << NESTED)
                    }
                    for var in vars {
                        run.put(*var, &[], of.clone())
                    }
                };
                first(self);
                let mut after = self.state.clone();
                for _ in 0..MAX_ROUNDS {
                    let before = self.state.clone();
                    let target = self.inside(None, |run| {
                        run.body(body, false);
                    });
                    let again = join(self.state.take(), target.again);
                    after = join(join(after, again.clone()), target.left);
                    self.state = join(before.clone(), again);
                    if self.state.is_none() || self.state == before {
                        break;
                    }
                    first(self)
                }
                self.state = after;
            }
            S::Return(value) => {
                if let Some(expr) = value {
                    let mut value = self.eval(expr);
                    if self.program.language == Language::Php
                        && let E::Own(var) = expr.kind
                        && self.frame.given.contains_key(&var)
                    {
                        value.parts.clear()
                    }
                    if self.state.is_some() {
                        self.frame.value = self.frame.value.join(&value)
                    }
                }
                self.exit()
            }
            S::Throw(value) => {
                self.eval(value);
                self.may_throw();
                self.state = None;
                self.dead = false
            }
            S::Goto(label) => {
                let state = self.state.take();
                self.dead = false;
                let to = self.frame.jumps.entry(label.clone()).or_default();
                *to = join(to.take(), state)
            }
            // `run` has joined it.
            S::Label(_) => {}
            S::Break(label) => self.jump(label, false),
            S::Continue(label) => self.jump(label, true),
            S::Block(body) => {
                self.body(body, false);
            }
            // `break x` and `continue x` go back to the label.
            S::Labeled(label, body) => {
                let mut after = None;
                for _ in 0..MAX_ROUNDS {
                    let before = self.state.clone();
                    let target = self.inside(Some(label), |run| {
                        run.body(body, false);
                    });
                    after = join(after, self.state.take());
                    self.state = join(before.clone(), target.again);
                    if self.state == before {
                        break;
                    }
                }
                self.state = after
            }
        }
    }

    fn exit(&mut self) {
        self.dead = false;
        self.frame.left = join(self.frame.left.take(), self.state.take())
    }

    fn jump(&mut self, label: &Option<Name>, again: bool) {
        self.dead = false;
        let state = self.state.take();
        let mut targets = self.frame.targets.iter_mut().rev();
        let target = targets.find(|t| match label {
            Some(_) => t.label == *label,
            None => t.label.is_none() && (t.loops || !again),
        });
        if let Some(target) = target {
            let to = if again || label.is_some() {
                &mut target.again
            } else {
                &mut target.left
            };
            *to = join(to.take(), state)
        }
    }

    fn inside(&mut self, label: Option<&Name>, f: impl FnOnce(&mut Self)) -> Target {
        self.frame.targets.push(Target {
            label: label.cloned(),
            loops: true,
            left: None,
            again: None,
        });
        f(self);
        self.frame.targets.pop().unwrap()
    }

    fn repeat(&mut self, l: &'a Loop) {
        self.body(&l.start, false);
        let mut after: State = None;
        let mut skip = l.first;
        for _ in 0..MAX_ROUNDS {
            let before = self.state.clone();
            if !skip {
                if let Some(test) = &l.test {
                    self.eval(test);
                }
                if l.always != Some(true) {
                    after = join(after, self.state.clone())
                }
                if l.always == Some(false) {
                    self.state = None
                }
            }
            let target = self.inside(None, |run| {
                run.body(&l.body, false);
            });
            after = join(after, target.left);
            self.state = join(self.state.take(), target.again);
            for step in &l.step {
                self.eval(step);
            }
            if l.first {
                if let Some(test) = &l.test {
                    self.eval(test);
                }
                if l.always != Some(true) {
                    after = join(after, self.state.clone())
                }
                if l.always == Some(false) {
                    self.state = None
                }
            }
            skip = l.first;
            let next = join(before.clone(), self.state.take());
            if next.is_none() || next == before {
                break;
            }
            self.state = next;
        }
        self.dead |= after.is_none();
        self.state = after
    }

    fn choose(&mut self, s: &'a S, value: bool) -> Cell {
        let mut out: Option<Cell> = None;
        let mut add = |run: &Self, value: Cell| {
            if run.state.is_some() {
                out = Some(out.take().map_or(value.clone(), |o| o.join(&value)))
            }
        };
        match s {
            S::If(test, always, yes, no) => {
                self.eval(test);
                let before = self.state.clone();
                if *always == Some(false) {
                    self.state = None;
                    self.dead = true
                }
                let v = self.body(yes, value);
                add(self, v);
                let after = std::mem::replace(&mut self.state, before);
                if *always == Some(true) {
                    self.state = None;
                    self.dead = true
                }
                let v = self.body(no, value);
                add(self, v);
                self.state = join(after, self.state.take())
            }
            S::Switch {
                on,
                cases,
                falls,
                default,
            } => {
                if let Some(on) = on {
                    self.run(on)
                }
                let before = self.state.clone();
                let mut after = before.clone().filter(|_| !default);
                self.state = None;
                self.frame.targets.push(Target {
                    label: None,
                    loops: false,
                    left: None,
                    again: None,
                });
                let mut before = before;
                for case in cases {
                    let Case {
                        tests,
                        always,
                        body,
                    } = case;
                    let from = self.state.take().filter(|_| *falls);
                    self.state = before.clone().filter(|_| *always != Some(false));
                    if *always == Some(true) {
                        before = None;
                        after = None
                    }
                    for test in tests {
                        self.eval(test);
                    }
                    self.state = join(self.state.take(), from);
                    let v = self.body(body, value);
                    add(self, v);
                    if !falls {
                        after = join(after, self.state.take())
                    }
                }
                let target = self.frame.targets.pop().unwrap();
                self.state = join(join(after, self.state.take()), target.left)
            }
            S::Try {
                with,
                body,
                other,
                catches,
                last,
            } => {
                self.frame
                    .thrown
                    .push(if self.program.language == Language::Ruby {
                        self.state.clone()
                    } else {
                        None
                    });
                self.body(with, false);
                let v = self.body(body, value);
                add(self, v);
                let thrown = self.frame.thrown.pop().flatten();
                self.frame.thrown.push(None);
                self.body(other, false);
                let mut after = self.state.take();
                for (var, body) in catches {
                    self.state = thrown.clone();
                    if let Some(var) = var {
                        self.put(*var, &[], Cell::default())
                    }
                    let v = self.body(body, value);
                    add(self, v);
                    after = join(after, self.state.take())
                }
                let again = self.frame.thrown.pop().flatten();
                self.state = after;
                if let Some(last) = last.as_ref().filter(|l| !l.is_empty()) {
                    // What was thrown goes on after it as well.
                    self.state = join(self.state.take(), join(thrown, again));
                    self.body(last, false);
                }
                // Opengrep has a `try` around this one catch what holds at its end.
                self.may_throw();
            }
            _ => self.run(s),
        }
        out.unwrap_or_default()
    }
}

impl Cell {
    fn without(&self, safe: Mask) -> Cell {
        let mut out = self.clone();
        if safe != 0 {
            out.drop(safe)
        }
        out
    }

    fn drop(&mut self, safe: Mask) {
        self.taint &= !(safe * EACH);
        for part in self.parts.values_mut() {
            part.drop(safe)
        }
    }
}

/// The parameter that each argument is for, and the values by parameter.
fn arrange(f: &Function, args: &[Expr], values: Vec<Cell>) -> (Vec<Option<usize>>, Vec<Cell>) {
    let place = |(i, arg): (usize, &Expr)| match &arg.kind {
        E::Named(name, _) => f.names.iter().position(|n| n == name),
        _ => Some(i),
    };
    let order: Vec<_> = args.iter().enumerate().map(place).collect();
    let count = order.iter().flatten().max().map_or(0, |m| m + 1);
    let mut out = vec![Cell::default(); count];
    for (at, value) in order.iter().zip(values) {
        if let Some(at) = at {
            out[*at] = value
        }
    }
    (order, out)
}

/// Whether an expression only reads variables.
fn plain(e: &Expr) -> bool {
    match &e.kind {
        E::Value | E::Text(_) | E::Number(_) | E::Var(_) | E::Own(_) | E::This => true,
        E::Field(e, _) | E::Safe(e, _) | E::Paren(e) | E::Same(e) | E::Named(_, e) => plain(e),
        E::Index(a, b) => plain(a) && plain(b),
        E::All(parts) | E::Array(parts) | E::Tuple(parts) | E::Lost(parts) => {
            parts.iter().all(plain)
        }
        _ => false,
    }
}

/// Whether an assignment or a value on its own is a comprehension.
fn loops(e: &Expr) -> bool {
    match &e.kind {
        E::Gather(..) => true,
        E::Assign(_, e) | E::Paren(e) | E::Spread(_, e) | E::Same(e) | E::Named(_, e) => loops(e),
        E::Call(on, _, args) => matches!(on, On::Value(e) if loops(e)) || args.iter().any(loops),
        E::Tuple(all) | E::All(all) | E::Sum(all) => all.iter().any(loops),
        _ => false,
    }
}

fn own(e: &Expr) -> bool {
    match &e.kind {
        E::Own(_) => true,
        E::Paren(e) => own(e),
        _ => false,
    }
}

/// Kotlin's functions that pass their receiver itself.
fn whole(name: &str) -> bool {
    matches!(name, "let" | "also" | "takeIf" | "takeUnless" | "use")
}

fn code(e: &Expr) -> Option<usize> {
    match &e.kind {
        E::Lambda(id) => Some(*id),
        E::Same(e) | E::Paren(e) => code(e),
        _ => None,
    }
}

/// What a lambda gives; another argument's taint goes nowhere.
fn last_of(args: &[Expr], last: Mask) -> Mask {
    args.last().and_then(code).map_or(0, |_| last)
}
