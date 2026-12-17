use super::{Match, SQL};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Default)]
pub(crate) struct Project {
    modules: BTreeMap<PathBuf, Module>,
    size: usize,
    steps: usize,
    failure: Option<crate::Reason>,
}

#[derive(Default)]
pub(super) struct Module {
    functions: Vec<(String, Function)>,
    routes: Vec<(String, String)>,
    classes: Vec<(String, Class)>,
}

#[derive(Default)]
struct Class {
    view: bool,
    model: bool,
    inputs: BTreeSet<String>,
    validated: BTreeSet<String>,
}

#[derive(Default)]
struct Function {
    params: Vec<(String, Parameter)>,
    cost: usize,
    positional: usize,
    endpoint: bool,
    view: bool,
    steps: Vec<Step>,
    result: Origin,
}

enum Parameter {
    Input,
    Typed,
    Depends(String),
    Model(String),
    Capture,
    Unknown,
}

#[derive(Clone, Copy, Default)]
enum Origin {
    #[default]
    Unknown,
    Literal,
    Request,
    Input,
    Number,
    Param(usize),
    Step(usize),
}

type Arguments = Vec<(Option<String>, Origin)>;

enum Step {
    Call(String, Arguments),
    Method(Origin, String, Arguments),
    Field(Origin, String),
    Capture(String),
    Store(Origin, String, Origin),
    Build(Vec<Origin>),
    Check(Origin, Option<&'static str>),
    Sink(Origin, Match),
}

mod summary;

#[derive(Clone, Copy, Default, PartialEq)]
enum Data {
    #[default]
    Unknown,
    Fixed,
    Number,
    NumericFormat,
    Instance(usize),
    Request,
    Input,
    Checked(Option<&'static str>),
}

impl Data {
    fn combine(self, other: Self) -> Self {
        use Data::*;
        match (self, other) {
            (Input, _) | (_, Input) => Input,
            (Request, _) | (_, Request) => Request,
            (Unknown | Instance(_), _) | (_, Unknown | Instance(_)) => Unknown,
            (Checked(Some(super::RESPONSE)), Checked(Some(super::RESPONSE))) => {
                Checked(Some(super::RESPONSE))
            }
            (Checked(Some(_)), Checked(Some(_))) => Input,
            (Checked(Some(super::RESPONSE)), _) | (_, Checked(Some(super::RESPONSE))) => {
                Checked(Some(super::RESPONSE))
            }
            (Checked(Some(_)), _) | (_, Checked(Some(_))) => Input,
            (Checked(None), _) | (_, Checked(None)) => Checked(None),
            (Number | NumericFormat, _) | (_, Number | NumericFormat) => NumericFormat,
            _ => Fixed,
        }
    }

    // Local request flows belong to the file evaluator. Re-evaluating them
    // here could undo a sanitizer it already proved.
    fn linked(self) -> Self {
        if self == Self::Request {
            Self::Input
        } else {
            self
        }
    }
}

impl Function {
    fn validated(&self, origin: Origin, value: Data, rule: &str) -> bool {
        if rule == SQL && value == Data::NumericFormat {
            return true;
        }
        if !self.endpoint {
            return false;
        }
        match origin {
            Origin::Param(i) if matches!(self.params[i].1, Parameter::Depends(_)) => {
                matches!(value, Data::Fixed | Data::Number | Data::Checked(_))
            }
            Origin::Step(i) if matches!(self.steps[i], Step::Field(Origin::Param(_), _)) => {
                value == Data::Number
            }
            _ => false,
        }
    }
}

struct Instance<'a> {
    class: &'a str,
    fields: BTreeMap<&'a str, Data>,
    model: Option<&'a Class>,
    validated: bool,
}

struct Linker<'a> {
    classes: BTreeMap<&'a str, &'a Class>,
    objects: Vec<Instance<'a>>,
    functions: BTreeMap<&'a str, (&'a Path, &'a Function)>,
    routes: BTreeSet<(&'a str, &'a str)>,
    hits: BTreeSet<(&'a Path, Match)>,
    checked: BTreeSet<(&'a Path, Match)>,
    uncertain: BTreeSet<(&'a Path, Match)>,
    remaining: usize,
    active: BTreeSet<&'a str>,
    deadline: Instant,
}

impl<'a> Linker<'a> {
    fn instance(&mut self, class: &'a str, model: Option<&'a Class>) -> Data {
        let id = self.objects.len();
        self.objects.push(Instance {
            class,
            fields: BTreeMap::new(),
            model,
            validated: true,
        });
        Data::Instance(id)
    }

    fn run(
        &mut self,
        name: &str,
        args: Option<&[(Option<&str>, Data)]>,
        dependency: bool,
        depth: usize,
    ) -> Data {
        if depth > 6 {
            return Data::Unknown;
        }
        if let Some(args) = args
            && let Some((&class, _)) = self.classes.get_key_value(name)
        {
            let instance = self.instance(class, None);
            let mut init = vec![(None, instance)];
            init.extend_from_slice(args);
            self.run(&format!("{class}.__init__"), Some(&init), false, depth + 1);
            return instance;
        }
        let Some((&name, &(path, function))) = self.functions.get_key_value(name) else {
            return Data::Unknown;
        };
        if !self.active.insert(name) {
            return Data::Unknown;
        }
        let cost = function.cost;
        if self.remaining <= cost || Instant::now() >= self.deadline {
            self.remaining = 0;
            return Data::Unknown;
        }
        self.remaining -= cost;
        let view = name
            .rsplit_once('.')
            .map(|(class, _)| class)
            .filter(|_| function.view);
        let mut params = Vec::new();
        for (i, (param, kind)) in function.params.iter().enumerate() {
            let value = if let Some(args) = args {
                args.iter()
                    .enumerate()
                    .find(|(j, (key, _))| {
                        key.map_or(i == *j && i < function.positional, |key| key == param)
                    })
                    .map_or(Data::Unknown, |(_, (_, d))| d.linked())
            } else if dependency || function.endpoint {
                match kind {
                    Parameter::Input => {
                        if dependency {
                            Data::Input
                        } else {
                            Data::Request
                        }
                    }
                    Parameter::Typed => Data::Number,
                    Parameter::Capture => Data::Input,
                    Parameter::Model(class) => match self.classes.get_key_value(class.as_str()) {
                        Some((&name, &c)) if c.model => self.instance(name, Some(c)),
                        _ => Data::Unknown,
                    },
                    Parameter::Depends(target) => self.run(target, None, true, depth + 1).linked(),
                    Parameter::Unknown => Data::Unknown,
                }
            } else if let Some(class) = view
                && i == 0
            {
                self.instance(class, None)
            } else if self
                .routes
                .contains(&(view.unwrap_or(name), param.as_str()))
            {
                Data::Input
            } else {
                Data::Unknown
            };
            params.push(value);
        }
        let read = |origin, values: &[Data]| match origin {
            Origin::Unknown => Data::Unknown,
            Origin::Literal => Data::Fixed,
            Origin::Request => Data::Request,
            Origin::Input => Data::Input,
            Origin::Number => Data::Number,
            Origin::Param(i) => params[i],
            Origin::Step(i) => values[i],
        };
        let mut values = Vec::new();
        for step in &function.steps {
            if self.remaining == 0 {
                return Data::Unknown;
            }
            let value = match step {
                Step::Call(target, args) | Step::Method(_, target, args) => {
                    let mut actual = Vec::with_capacity(args.len() + 1);
                    let method;
                    let name = if let Step::Method(base, _, _) = step {
                        let receiver = read(*base, &values);
                        actual.push((None, receiver));
                        if let Data::Instance(id) = receiver {
                            method = format!("{}.{target}", self.objects[id].class);
                            &method
                        } else {
                            ""
                        }
                    } else {
                        target.as_str()
                    };
                    actual.extend(
                        args.iter()
                            .map(|(key, value)| (key.as_deref(), read(*value, &values))),
                    );
                    for (_, value) in &actual {
                        if let Data::Instance(id) = value {
                            self.objects[*id].validated = false;
                        }
                    }
                    self.run(name, Some(&actual), false, depth + 1).linked()
                }
                Step::Capture(key) => {
                    if view.is_some_and(|class| self.routes.contains(&(class, key.as_str()))) {
                        Data::Input
                    } else {
                        Data::Unknown
                    }
                }
                Step::Build(parts) => parts
                    .iter()
                    .fold(Data::Fixed, |acc, &part| acc.combine(read(part, &values))),
                Step::Store(base, field, origin) => {
                    if let Data::Instance(id) = read(*base, &values) {
                        self.objects[id]
                            .fields
                            .insert(field, read(*origin, &values));
                    }
                    Data::Unknown
                }
                Step::Field(base, field) => {
                    if let Data::Instance(id) = read(*base, &values) {
                        let obj = &self.objects[id];
                        if let Some(&value) = obj.fields.get(field.as_str()) {
                            value.linked()
                        } else if obj.model.is_some_and(|c| c.inputs.contains(field)) {
                            Data::Input
                        } else if obj.validated
                            && obj.model.is_some_and(|c| c.validated.contains(field))
                        {
                            Data::Number
                        } else {
                            Data::Unknown
                        }
                    } else {
                        Data::Unknown
                    }
                }
                Step::Check(value, rule) => match read(*value, &values) {
                    Data::Unknown => Data::Unknown,
                    Data::Fixed => Data::Fixed,
                    _ => Data::Checked(*rule),
                },
                Step::Sink(origin, location) => {
                    let value = read(*origin, &values);
                    if value == Data::Input
                        || matches!(value, Data::Checked(Some(rule)) if rule != location.rule)
                    {
                        self.hits.insert((path, location.clone()));
                    } else if args.is_some()
                        && matches!(value, Data::Unknown | Data::Request | Data::Instance(_))
                    {
                        self.uncertain.insert((path, location.clone()));
                    } else if args.is_none()
                        && !dependency
                        && function.validated(*origin, value, location.rule)
                    {
                        self.checked.insert((path, location.clone()));
                    }
                    Data::Unknown
                }
            };
            values.push(value);
        }
        self.active.remove(name);
        read(function.result, &values)
    }
}

impl Project {
    pub(super) fn insert(&mut self, path: &Path, bytes: usize, module: Module) {
        if self.failure.is_some() {
            return;
        }
        self.size += bytes;
        self.steps += module
            .classes
            .iter()
            .map(|(_, c)| 1 + c.inputs.len() + c.validated.len())
            .sum::<usize>()
            + module.routes.len()
            + module.functions.iter().map(|(_, f)| f.cost).sum::<usize>();
        if self.size <= 16 * 1024 * 1024 && self.modules.len() < 8192 && self.steps <= 150_000 {
            self.modules.insert(path.to_owned(), module);
        } else {
            self.failure = Some(crate::Reason::ResourceLimit);
        }
    }

    pub(in crate::scanners::opengrep) fn finish(
        &self,
        root: &Path,
        data: &mut Value,
        deadline: Instant,
        complete: bool,
    ) -> anyhow::Result<()> {
        if let Some(reason) = self.failure {
            return Err(reason.into());
        }
        if self.modules.is_empty() {
            return Ok(());
        }
        let scanned: BTreeSet<_> = data["paths"]["scanned"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| Path::new(p.as_str()?).strip_prefix(root).ok())
            .collect();
        let mut link = Linker {
            functions: BTreeMap::new(),
            classes: BTreeMap::new(),
            objects: Vec::new(),
            routes: BTreeSet::new(),
            hits: BTreeSet::new(),
            checked: BTreeSet::new(),
            uncertain: BTreeSet::new(),
            remaining: 500_000,
            active: BTreeSet::new(),
            deadline,
        };
        let mut duplicates = BTreeSet::new();
        for (path, module) in &self.modules {
            if !scanned.contains(path.as_path()) {
                continue;
            }
            for (name, class) in &module.classes {
                if link.classes.insert(name, class).is_some() {
                    duplicates.insert(name);
                }
            }
            for (name, function) in &module.functions {
                if link.functions.insert(name, (path, function)).is_some() {
                    duplicates.insert(name);
                }
            }
            for (view, param) in &module.routes {
                link.routes.insert((view, param));
            }
        }
        for name in duplicates {
            link.functions.remove(name.as_str());
            link.classes.remove(name.as_str());
        }
        let entries: Vec<_> = link
            .functions
            .iter()
            .filter(|(_, (_, f))| !f.steps.is_empty() || f.endpoint)
            .map(|(&name, _)| name)
            .collect();
        for key in entries {
            link.objects.clear();
            link.run(key, None, false, 0);
            if link.remaining == 0 {
                break;
            }
        }
        let results = data["results"]
            .as_array_mut()
            .ok_or(crate::Reason::ExtractionFailed)?;
        if !link.checked.is_empty() || !link.hits.is_empty() {
            let key =
                |(path, m): &(&Path, Match)| (root.join(path), m.rule.to_owned(), m.start, m.end);
            let mut add: BTreeMap<_, _> = link.hits.iter().map(|hit| (key(hit), &hit.1)).collect();
            let remove: BTreeSet<_> = link
                .checked
                .difference(&link.hits)
                .filter(|m| !link.uncertain.contains(m))
                .map(key)
                .collect();
            results.retain(|row| {
                let (Some(path), Some(id), Some(start), Some(end)) = (
                    row["path"].as_str(),
                    row["check_id"].as_str(),
                    row["start"]["offset"].as_u64(),
                    row["end"]["offset"].as_u64(),
                ) else {
                    return true;
                };
                let key = (
                    PathBuf::from(path),
                    id.to_owned(),
                    start as usize,
                    end as usize,
                );
                add.remove(&key);
                !complete || link.remaining == 0 || !remove.contains(&key)
            });
            for ((file, _, _, _), m) in add {
                anyhow::ensure!(Instant::now() < deadline, crate::Reason::Timeout);
                results.push(super::super::native_match(&file, m)?);
            }
        }
        anyhow::ensure!(Instant::now() < deadline, crate::Reason::Timeout);
        anyhow::ensure!(link.remaining > 0, crate::Reason::ResourceLimit);
        Ok(())
    }

    pub(in crate::scanners::opengrep) fn read_scanned(
        &mut self,
        root: &Path,
        data: &Value,
        deadline: Instant,
    ) {
        let mut bytes_read = 0;
        for path in data["paths"]["scanned"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(Path::new)
        {
            if path.extension().is_none_or(|ext| ext != "py") {
                continue;
            }
            if Instant::now() >= deadline {
                self.failure = Some(crate::Reason::Timeout);
                return;
            }
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            if !path.canonicalize().is_ok_and(|p| p == path) {
                continue;
            }
            let Ok(bytes) = crate::evidence(path, 512 * 1024) else {
                continue;
            };
            bytes_read += bytes.len();
            if bytes_read > 64 * 1024 * 1024 {
                self.failure = Some(crate::Reason::ResourceLimit);
                return;
            }
            let Ok(src) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let doc = super::Trees::default().parse(src, deadline);
            if let Some(parsed) = doc.parsed()
                && let Some(module) = Module::collect(rel, src, parsed)
            {
                self.insert(rel, src.len(), module);
                if self.failure.is_some() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
