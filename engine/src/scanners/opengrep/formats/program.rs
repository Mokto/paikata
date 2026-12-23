//! A file reduced to what taint analysis follows: values, places and control flow.
use super::matcher::Language;
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

pub(super) type Name = Rc<str>;
/// A variable, by where it is declared. Others are numbered by name, from the top.
pub(super) type Var = usize;

#[derive(Debug)]
pub(super) struct Expr {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) kind: E,
}

#[derive(Debug)]
pub(super) enum E {
    /// Nothing to follow.
    Value,
    Text(Name),
    Number(i64),
    Var(Var),
    /// `this.x`
    Own(Var),
    This,
    Field(Box<Expr>, Name),
    /// `x?.y`, which Opengrep doesn't see as a place.
    Safe(Box<Expr>, Name),
    Index(Box<Expr>, Box<Expr>),
    Call(On, Name, Vec<Expr>),
    New(Name, Vec<Expr>),
    Named(Name, Box<Expr>),
    Lambda(usize),
    /// A function declared inside another one.
    Defined(usize),
    Yield(Option<Box<Expr>>),
    /// `[value for x in y if test]`
    Gather(Vec<Clause>, Vec<Expr>),
    /// `{"a": x}`, with the keys that are known.
    Record(Vec<(Option<Name>, Expr)>),
    /// Tainted when any part is.
    All(Vec<Expr>),
    Array(Vec<Expr>),
    /// Values returned or set together. Each keeps its own taint, but a single variable gets all.
    Tuple(Vec<Expr>),
    /// The same, for an operator that may throw if it stands alone.
    Sum(Vec<Expr>),
    /// Read, but with a result that nothing is known about.
    Lost(Vec<Expr>),
    Paren(Box<Expr>),
    /// The same value in another place, such as a cast.
    Same(Box<Expr>),
    /// `a instanceof B b`
    Is(Box<Expr>, Var),
    /// Values of which one is taken, after a condition.
    Either(Box<Expr>, Vec<Expr>),
    Assign(Box<Expr>, Box<Expr>),
    /// `a, b = f()`
    Spread(Vec<Expr>, Box<Expr>),
    Update(Box<Expr>, Box<Expr>),
    /// A statement that has a value.
    Do(Box<S>),
}

#[derive(Debug)]
pub(super) enum Clause {
    Each(Vec<Var>, Expr),
    Test(Expr),
}

#[derive(Debug)]
pub(super) enum On {
    /// A call without a receiver.
    Bare,
    This,
    Super,
    Value(Box<Expr>),
    /// `x?.f()`
    Safe(Box<Expr>),
    /// A variable that holds a function.
    Code(Var),
}

#[derive(Debug)]
pub(super) struct Case {
    pub(super) tests: Vec<Expr>,
    /// Whether a constant takes it.
    pub(super) always: Option<bool>,
    pub(super) body: Vec<S>,
}

#[derive(Debug)]
pub(super) struct Loop {
    pub(super) start: Vec<S>,
    pub(super) test: Option<Expr>,
    /// A constant test.
    pub(super) always: Option<bool>,
    pub(super) step: Vec<Expr>,
    pub(super) body: Vec<S>,
    /// The body runs before the test.
    pub(super) first: bool,
}

#[derive(Debug)]
pub(super) enum S {
    Expr(Expr),
    Let(Vec<Var>, Option<Expr>),
    If(Expr, Option<bool>, Vec<S>, Vec<S>),
    Loop(Loop),
    Each(Vec<Var>, Expr, Vec<S>),
    Switch {
        on: Option<Box<S>>,
        cases: Vec<Case>,
        falls: bool,
        default: bool,
    },
    Try {
        with: Vec<S>,
        body: Vec<S>,
        /// What runs after the body, but isn't guarded.
        other: Vec<S>,
        catches: Vec<(Option<Var>, Vec<S>)>,
        last: Option<Vec<S>>,
    },
    Return(Option<Expr>),
    Throw(Expr),
    Break(Option<Name>),
    Continue(Option<Name>),
    Block(Vec<S>),
    Labeled(Name, Vec<S>),
    Goto(Name),
    /// Where a `goto` leads.
    Label(Name),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Role {
    Method,
    Constructor,
    /// Code that runs when an object is made.
    Start,
    Lambda,
}

#[derive(Debug)]
pub(super) struct Function {
    pub(super) class: usize,
    pub(super) role: Role,
    /// Each parameter, and whether it takes the remaining arguments.
    pub(super) params: Vec<(Var, bool)>,
    pub(super) names: Vec<Name>,
    pub(super) body: Option<Vec<S>>,
    /// Whether the last statement is the result.
    pub(super) value: bool,
    /// The fields it names as `this.x`.
    pub(super) own: HashSet<Var>,
    /// A function literal that Opengrep also reads on its own.
    pub(super) alone: bool,
    /// Whether a Go function has a result.
    pub(super) returns: bool,
}

#[derive(Debug, Default)]
pub(super) struct Class {
    pub(super) name: Name,
    pub(super) outer: Option<usize>,
    /// The last function of each name.
    pub(super) functions: HashMap<Name, usize>,
    pub(super) made: Vec<usize>,
    pub(super) fields: HashMap<Name, Var>,
    /// Fields that keep the value they are declared with.
    pub(super) fixed: Vec<(Var, Expr)>,
}

#[derive(Debug)]
pub(super) struct Program {
    pub(super) language: Language,
    pub(super) functions: Vec<Function>,
    pub(super) classes: Vec<Class>,
    /// Where the lambdas are.
    pub(super) lambdas: HashSet<(usize, usize)>,
    /// Ruby calls the former provider handled only before a tainted assignment.
    pub(super) ruby_standalone: HashSet<(usize, usize)>,
    /// Declared types, without packages and arguments.
    pub(super) types: HashMap<Var, Name>,
    /// The classes of the objects that variables start with.
    pub(super) starts: HashMap<Var, Name>,
    /// Numbers for names that nothing declares.
    pub(super) others: HashMap<Name, Var>,
    /// The module's variables that are set once, which every function sees in Python.
    pub(super) once: HashSet<Var>,
    /// Where Python's functions are, by number.
    pub(super) spans: HashMap<usize, (usize, usize)>,
    /// The names of the module's functions in Python.
    pub(super) names: HashMap<Var, Name>,
}

impl Program {
    pub(super) fn new(language: Language) -> Self {
        Program {
            language,
            functions: Vec::new(),
            classes: Vec::new(),
            lambdas: HashSet::new(),
            ruby_standalone: HashSet::new(),
            types: HashMap::new(),
            starts: HashMap::new(),
            others: HashMap::new(),
            once: HashSet::new(),
            spans: HashMap::new(),
            names: HashMap::new(),
        }
    }
}
