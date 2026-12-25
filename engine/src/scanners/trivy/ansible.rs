//! Whether Trivy's Ansible scanner can only report nothing for a tree.
//!
//! Its adapter reads `s3_bucket` tasks alone, so a project that loads none has no findings. This
//! follows Trivy's loader to every playbook, role and task file it could reach. It also proves that
//! the loader ends normally: Trivy dereferences empty list items, overflows its stack when files or
//! roles include each other, and fails the scan on a configuration file it can't parse. Everything
//! unclear stays with Trivy.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
    rc::Rc,
    sync::LazyLock,
};

use granit_parser::{Event, Parser};

const ANCHORS: [&str; 6] = [
    "ansible.cfg",
    "inventory",
    "group_vars",
    "host_vars",
    "roles",
    "playbooks",
];

enum Node {
    Null,
    Alias,
    Scalar(String),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

impl Node {
    fn text(&self) -> Option<&str> {
        match self {
            Node::Scalar(text) => Some(text),
            _ => None,
        }
    }

    fn get(&self, name: &str) -> Option<&Node> {
        match self {
            Node::Map(fields) => fields
                .iter()
                .rfind(|(key, _)| key.text() == Some(name))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn any(&self, test: &impl Fn(&str) -> bool) -> bool {
        match self {
            Node::Null | Node::Alias => false,
            Node::Scalar(text) => test(text),
            Node::Seq(items) => items.iter().any(|n| n.any(test)),
            Node::Map(fields) => fields.iter().any(|(k, v)| k.any(test) || v.any(test)),
        }
    }
}

/// The first document, as `yaml.Unmarshal` reads it. `None` when its parser may see something else.
fn document(text: &str) -> Option<Node> {
    enum Open {
        Seq(Vec<Node>),
        Map(Vec<(Node, Node)>, Option<Node>),
    }
    let options = granit_parser::options! { flow_nesting_limit: 64, block_nesting_limit: 64 };
    let mut stack: Vec<Open> = Vec::new();
    let mut nulls = BTreeSet::new();
    for event in Parser::new_from_str_with_options(text, options).take(1_000_000) {
        let (event, _) = event.ok()?;
        // yaml.v3 decodes a binary key or name from base64.
        if event.tag().is_some_and(|tag| !tag.is_custom()) {
            return None;
        }
        let mut node = match event {
            Event::Scalar {
                value,
                style,
                anchor_id,
                ..
            } => {
                if style.is_plain() && matches!(&*value, "" | "~" | "null" | "Null" | "NULL") {
                    nulls.insert(anchor_id);
                    Node::Null
                } else {
                    Node::Scalar(value.into_owned())
                }
            }
            Event::Alias { anchor_id, .. } if nulls.contains(&anchor_id) => Node::Null,
            Event::Alias { .. } => Node::Alias,
            Event::SequenceStart { .. } => {
                stack.push(Open::Seq(Vec::new()));
                continue;
            }
            Event::MappingStart { .. } => {
                stack.push(Open::Map(Vec::new(), None));
                continue;
            }
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => match stack.pop()? {
                Open::Seq(items) => Node::Seq(items),
                Open::Map(fields, _) => Node::Map(fields),
            },
            Event::DocumentEnd { .. } | Event::StreamEnd { .. } => return Some(Node::Null),
            _ => continue,
        };
        match stack.last_mut() {
            None => return Some(node),
            Some(Open::Seq(items)) => items.push(node),
            Some(Open::Map(fields, key)) => match key.take() {
                None if matches!(node, Node::Alias | Node::Null) => return None,
                None => *key = Some(node),
                Some(name) => {
                    // Trivy reads `{{ name }}` without quotes as a template.
                    if let Some(name) = template(&node) {
                        node = Node::Scalar(name);
                    }
                    fields.push((name, node));
                }
            },
        }
    }
    None
}

/// `{{ name }}` parsed as YAML: a mapping whose only key is a mapping.
fn template(node: &Node) -> Option<String> {
    let Node::Map(fields) = node else { return None };
    match &fields[..] {
        [(Node::Map(inner), Node::Null)] => match &inner[..] {
            [(Node::Scalar(name), Node::Null)] => Some(format!("{{{{ {name} }}}}")),
            _ => None,
        },
        _ => None,
    }
}

/// What a playbook or task file can load, wherever its YAML holds the keys.
#[derive(Default)]
struct Loads {
    tasks: Vec<String>,
    /// Included roles and their task file.
    roles: Vec<(String, String)>,
    playbooks: Vec<String>,
    /// Names under `roles` in a play or `dependencies` in a role's metadata. Trivy doesn't render them.
    listed: Vec<String>,
}

/// `None` when loading the file could crash Trivy or yield a bucket.
fn loads(node: &Node, top: bool, out: &mut Loads) -> Option<()> {
    match node {
        Node::Seq(items) => {
            for item in items {
                if top && matches!(item, Node::Null) {
                    return None;
                }
                loads(item, false, out)?;
            }
        }
        Node::Map(fields) => {
            for (key, value) in fields {
                let name = key.text().unwrap_or_default();
                let list = match name {
                    "tasks" | "pre_tasks" | "post_tasks" | "block" => true,
                    "roles" | "dependencies" => {
                        if let Node::Seq(items) = value {
                            for item in items {
                                let role = match item {
                                    Node::Map(_) if item.get("<<").is_none() => {
                                        match item.get("role") {
                                            Some(name) => name.text()?,
                                            None => "",
                                        }
                                    }
                                    _ => item.text()?,
                                };
                                out.listed.push(role.to_owned());
                            }
                        }
                        true
                    }
                    _ => false,
                };
                if list && matches!(value, Node::Alias) {
                    return None;
                }
                loads(value, list, out)?;
                match name.strip_prefix("ansible.builtin.").unwrap_or(name) {
                    "s3_bucket" | "amazon.aws.s3_bucket" => return None,
                    "include_tasks" | "import_tasks" => {
                        module(value)?;
                        let file = value.get("file").unwrap_or(value);
                        if matches!(file, Node::Alias) {
                            return None;
                        }
                        out.tasks.extend(file.text().map(str::to_owned));
                    }
                    "include_role" | "import_role" => {
                        module(value)?;
                        let field = |name| match value.get(name) {
                            Some(Node::Alias) => None,
                            field => Some(field.and_then(Node::text).unwrap_or_default()),
                        };
                        let (role, from) = (field("name")?, field("tasks_from")?);
                        if !role.is_empty() {
                            // Trivy defaults non-strings and empty rendered names to main.
                            let from = if from.is_empty() { "main" } else { from };
                            if from.len() > 4096
                                || !from.starts_with(|c: char| c.is_ascii_alphabetic())
                                || from.contains(['{', '}', '\n', '\r'])
                                || from.split('/').any(|p| p == "..")
                                || ["true", "false"]
                                    .iter()
                                    .any(|b| from.eq_ignore_ascii_case(b))
                            {
                                return None;
                            }
                            out.roles.push((role.to_owned(), from.to_owned()));
                        }
                    }
                    "import_playbook" | "include_playbook" => {
                        module(value)?;
                        out.playbooks.extend(value.text().map(str::to_owned));
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Some(())
}

/// Trivy renders every string of a module that loads files. A template statement can recurse.
fn module(value: &Node) -> Option<()> {
    (!matches!(value, Node::Alias) && !value.any(&|text| text.contains("{%"))).then_some(())
}

/// Go's `path.Join` for a relative path. `None` when it leaves the tree.
fn join(dir: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn yaml(path: &str) -> bool {
    path.ends_with(".yml") || path.ends_with(".yaml")
}

/// One thing Trivy resolves, by path. A cycle between them never ends.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Step {
    Playbook(String),
    Tasks(String),
    /// A role's task file, which brings its dependencies' tasks.
    RoleTasks(String, String),
}

struct Tree<'a> {
    root: &'a Path,
    /// Every file Trivy hands its Ansible scanner.
    files: BTreeSet<String>,
    /// Folders with `tasks` or `meta`.
    roles: BTreeSet<String>,
    budget: u64,
    // Limit candidate paths before allocating the edges, including fan-out across playbooks.
    candidates: usize,
    parsed: HashMap<String, Rc<Loads>>,
    /// Names assigned somewhere, once a template needs them.
    names: Option<BTreeSet<String>>,
}

impl Tree<'_> {
    fn bytes(&mut self, path: &str) -> Option<Vec<u8>> {
        let path = self.root.join(path);
        use std::io::Read;
        let limit = self.budget.min(16 << 20);
        let mut data = Vec::new();
        crate::regular_file(&path)
            .ok()?
            .take(limit + 1)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() as u64 > limit {
            return None;
        }
        self.budget -= data.len() as u64;
        Some(data)
    }

    fn read(&mut self, path: &str) -> Option<String> {
        // yaml.v3 also reads UTF-16.
        String::from_utf8(self.bytes(path)?)
            .ok()
            .filter(|text| !text.contains('\0'))
    }

    fn loads(&mut self, path: &str) -> Option<Rc<Loads>> {
        if let Some(known) = self.parsed.get(path) {
            return Some(known.clone());
        }
        let mut out = Loads::default();
        loads(&document(&self.read(path)?)?, true, &mut out)?;
        let result = Rc::new(out);
        self.parsed.insert(path.to_owned(), result.clone());
        Some(result)
    }

    /// The files a path with one of these extensions could name.
    fn named(&self, path: &str, extensions: &[&str]) -> Vec<String> {
        extensions
            .iter()
            .map(|ext| format!("{path}{ext}"))
            .filter(|p| self.files.contains(p))
            .collect()
    }

    /// The files a value could name, relative to a folder.
    fn matching(&mut self, dir: &str, value: &str, extensions: &[&str]) -> Option<Vec<String>> {
        match self.render(value)? {
            Rendered::Nothing => Some(Vec::new()),
            Rendered::Text(path) => {
                Some(join(dir, &path).map_or_else(Vec::new, |path| self.named(&path, extensions)))
            }
            // Without fixed text, any file is possible.
            Rendered::Ending(tail) if tail.is_empty() => None,
            Rendered::Ending(tail) => {
                self.candidates = self.candidates.checked_sub(self.files.len())?;
                Some(
                    self.files
                        .iter()
                        .filter(|p| {
                            extensions.iter().any(|ext| {
                                p.strip_suffix(ext)
                                    .is_some_and(|p| format!("/{p}").ends_with(&tail))
                            })
                        })
                        .cloned()
                        .collect(),
                )
            }
        }
    }

    /// Role folders for a name, from any playbook folder: Trivy keeps the first it finds.
    fn role(
        &mut self,
        name: &str,
        plays: &BTreeSet<String>,
        rendered: bool,
    ) -> Option<Vec<String>> {
        let name = match rendered {
            true => match self.render(name)? {
                Rendered::Nothing => return Some(Vec::new()),
                Rendered::Text(name) => name,
                Rendered::Ending(tail) => {
                    self.candidates = self.candidates.checked_sub(self.roles.len())?;
                    // A Galaxy collection can strip the namespace and collection from the name.
                    let leaf = tail.rsplit('.').next()?;
                    let ending = |r: &&String| format!("/{r}").ends_with(leaf);
                    return Some(self.roles.iter().filter(ending).cloned().collect());
                }
            },
            false => name.to_owned(),
        };
        // Trivy would read an absolute path outside the tree.
        if name.starts_with('/') || name.len() > 4096 {
            return None;
        }
        self.candidates = self.candidates.checked_sub(plays.len())?;
        let mut out = Vec::new();
        for play in plays {
            if name.starts_with('.') {
                out.extend(join(play, &name));
            } else {
                out.extend(join(play, &format!("roles/{name}")));
                // A role of the collection this project defines.
                if let Some(role) = name.splitn(3, '.').nth(2) {
                    out.extend(join(play, &format!("roles/{role}")));
                }
            }
        }
        Some(out)
    }

    /// What a template can become. `None` keeps Trivy.
    fn render(&mut self, value: &str) -> Option<Rendered> {
        if value.len() > 4096
            || value.contains(['\r', '\n'])
            || value.contains("{#")
            || value.contains("{%")
        {
            return None;
        }
        if !value.contains("{{") {
            return Some(Rendered::Text(value.to_owned()));
        }
        static PLAIN: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r#"^\s*([A-Za-z_]\w*)(?:\.\w+|\[(?:'\w*'|"\w*"|\d+)\])*(?:\s*\|\s*(?:lower|upper))*\s*$"#).unwrap()
        });
        static LOOKUP: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(
                r#"^\s*lookup\((?:'\w+'|"\w+"|\w+|[,\s])*\)(?:\s*\|\s*basename)?\s*$"#,
            )
            .unwrap()
        });
        let (_, after) = value.split_once("{{")?;
        let (expression, rest) = after.split_once("}}")?;
        if expression.contains(['{', '}']) || rest.contains(['{', '}']) {
            return None;
        }
        // Gonja uses StrictUndefined and Trivy registers no Ansible lookup plugins.
        if LOOKUP.is_match(expression) {
            return Some(Rendered::Nothing);
        }
        if let Some(plain) = PLAIN.captures(expression)
            && !self.defined(&plain[1])?
        {
            return Some(Rendered::Nothing);
        }
        let tail = rest.rsplit("./").next().unwrap_or(rest);
        (!tail.ends_with(['.', '/']) && !tail.contains("//"))
            .then(|| Rendered::Ending(tail.to_owned()))
    }

    /// Whether anything Trivy reads could assign this name.
    fn defined(&mut self, name: &str) -> Option<bool> {
        if self.names.is_none() {
            static ASSIGNED: LazyLock<regex::Regex> =
                LazyLock::new(|| regex::Regex::new(r#"([A-Za-z_]\w*)["']?\s*[:=]"#).unwrap());
            static UNCERTAIN: LazyLock<regex::Regex> = LazyLock::new(|| {
                regex::Regex::new(concat!(
                    r"(?m)\{%[-+]?\s*(?:macro|call|include|import|from|extends)\b",
                    r"|(?:^|[\s,{])(?:\?\s|\*[\w-]+\s*:)",
                    r#"|\\(?:[xuU][^"\n]*|\r?\n[^"\n]*)"\s*:|!!b|!!%|%TAG|!<[^>\n]*(?:binary|%)"#,
                ))
                .unwrap()
            });
            let mut names: BTreeSet<String> = [
                "ansible_play_name",
                "playbook_dir",
                "role_name",
                "role_path",
                "cycler",
                "dict",
                "gonja",
                "joiner",
                "lipsum",
                "namespace",
                "range",
                "self",
                "super",
                "true",
                "True",
                "false",
                "False",
                "none",
                "None",
            ]
            .map(str::to_owned)
            .into();
            for path in self.files.clone() {
                let data = self.bytes(&path)?;
                if data.starts_with(b"\xff\xfe") || data.starts_with(b"\xfe\xff") {
                    return None;
                }
                let text = String::from_utf8_lossy(&data);
                // A value Trivy renders again could call itself; an escape could hide a name.
                if UNCERTAIN.is_match(&text) {
                    return None;
                }
                for capture in ASSIGNED.captures_iter(&text) {
                    if names.len() >= 100_000 {
                        return None;
                    }
                    names.insert(capture[1].to_owned());
                }
            }
            self.names = Some(names);
        }
        Some(self.names.as_ref()?.contains(name))
    }

    /// Everything one step resolves.
    fn next(&mut self, step: &Step, plays: &BTreeSet<String>) -> Option<Vec<Step>> {
        self.candidates = self.candidates.checked_sub(1)?;
        const TASKS: [&str; 3] = [".yml", ".yaml", ""];
        let mut out = Vec::new();
        match step {
            Step::Playbook(path) | Step::Tasks(path) => {
                let loads = self.loads(path)?;
                let dir = parent(path);
                self.candidates = self.candidates.checked_sub(loads.tasks.len())?;
                for file in &loads.tasks {
                    out.extend(
                        self.matching(dir, file, &TASKS)?
                            .into_iter()
                            .map(Step::Tasks),
                    );
                }
                for (role, from) in &loads.roles {
                    for role in self.role(role, plays, true)? {
                        out.push(Step::RoleTasks(role, from.clone()));
                    }
                }
                if matches!(step, Step::Playbook(_)) {
                    for role in &loads.listed {
                        for role in self.role(role, plays, false)? {
                            out.push(Step::RoleTasks(role, "main".to_owned()));
                        }
                    }
                    for file in &loads.playbooks {
                        out.extend(
                            self.matching(dir, file, &[""])?
                                .into_iter()
                                .map(Step::Playbook),
                        );
                    }
                }
            }
            Step::RoleTasks(role, from) => {
                for meta in self.named(&join(role, "meta/main")?, &TASKS[..2]) {
                    let loads = self.loads(&meta)?;
                    for role in &loads.listed {
                        for role in self.role(role, plays, false)? {
                            out.push(Step::RoleTasks(role, "main".to_owned()));
                        }
                    }
                }
                let dir = join(role, "tasks")?;
                out.extend(
                    self.matching(&dir, from, &TASKS)?
                        .into_iter()
                        .map(Step::Tasks),
                );
            }
        }
        Some(out)
    }

    /// How many steps a step leads to. `None` for a cycle and beyond the limits.
    /// ponytail: refuses chains over 200 deep and 200,000 expansions, far past real projects.
    fn walk(
        &mut self,
        step: Step,
        plays: &BTreeSet<String>,
        done: &mut HashMap<Step, Option<u64>>,
        depth: usize,
    ) -> Option<u64> {
        if let Some(known) = done.get(&step) {
            // An open step means a cycle.
            return *known;
        }
        if depth > 200 {
            return None;
        }
        done.insert(step.clone(), None);
        let mut count = 1;
        for next in self.next(&step, plays)? {
            count += self.walk(next, plays, done, depth + 1)?;
            if count > 200_000 {
                return None;
            }
        }
        done.insert(step, Some(count));
        Some(count)
    }

    /// The folders of every playbook reachable from these.
    fn plays(&mut self, entries: &[String]) -> Option<BTreeSet<String>> {
        let mut seen: BTreeSet<String> = entries.iter().cloned().collect();
        let mut pending = entries.to_vec();
        while let Some(path) = pending.pop() {
            let loads = self.loads(&path)?;
            for file in &loads.playbooks {
                for next in self.matching(parent(&path), file, &[""])? {
                    if seen.insert(next.clone()) {
                        pending.push(next);
                    }
                }
            }
        }
        Some(seen.iter().map(|p| parent(p).to_owned()).collect())
    }
}

enum Rendered {
    /// An undefined name, so nothing loads.
    Nothing,
    Text(String),
    /// Unknown text that ends like this.
    Ending(String),
}

/// Whether `gopkg.in/ini.v1` provably reads the file: comments, sections and single-line keys.
fn configuration(text: &str) -> bool {
    !text.starts_with('\u{feff}')
        && text.lines().all(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                return true;
            }
            if let Some(section) = line.strip_prefix('[') {
                return section
                    .split_once(']')
                    .is_some_and(|(name, rest)| !name.trim().is_empty() && !rest.contains(']'));
            }
            let Some((key, value)) = line.split_once(['=', ':']) else {
                return false;
            };
            let value = value.trim();
            !key.trim().is_empty()
                && !key.contains(['"', '`', '\''])
                && !value.contains(['`', '\\'])
                && !value.starts_with(['"', '\''])
                && !(key.trim() == "inventory" && (value.contains('%') || value.starts_with('/')))
        })
}

pub(super) fn harmless(root: &Path) -> bool {
    std::env::var_os("ANSIBLE_CONFIG").is_none()
        && std::env::var_os("DEFAULT_ROLES_PATH").is_none()
        && !Path::new("/etc/ansible").try_exists().unwrap_or(true)
        && std::env::var_os("HOME").is_none_or(|home| {
            !Path::new(&home)
                .join(".ansible.cfg")
                .try_exists()
                .unwrap_or(true)
        })
        && check(root).is_some()
}

fn check(root: &Path) -> Option<()> {
    let mut files = BTreeSet::new();
    let mut anchors: BTreeSet<String> = BTreeSet::new();
    let mut roles = BTreeSet::new();
    // YAML files by folder.
    let mut folders: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pending = vec![(root.to_owned(), String::new())];
    let mut remaining = 500_000usize;
    while let Some((dir, prefix)) = pending.pop() {
        for entry in std::fs::read_dir(&dir).ok()? {
            remaining = remaining.checked_sub(1)?;
            let entry = entry.ok()?;
            let ty = entry.file_type().ok()?;
            let name = entry.file_name();
            // Trivy reads regular files only and never enters these.
            if ty.is_symlink()
                || name == ".git"
                || prefix.is_empty() && (name == "proc" || name == "sys" || name == "dev")
            {
                continue;
            }
            let name = name.to_str()?;
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if ANCHORS.contains(&name) {
                anchors.insert(prefix.clone());
            }
            if ty.is_dir() {
                if name == "tasks" || name == "meta" {
                    roles.insert(prefix.clone());
                }
                if name == "ansible.cfg" {
                    return None;
                }
                pending.push((entry.path(), path));
            } else if ty.is_file() {
                let ext = name.rsplit_once('.').map(|(_, ext)| ext);
                if name != "ansible.cfg"
                    && !matches!(ext, None | Some("yml" | "yaml" | "json" | "ini"))
                {
                    continue;
                }
                if yaml(name) {
                    folders
                        .entry(prefix.clone())
                        .or_default()
                        .push(path.clone());
                }
                files.insert(path);
            }
        }
    }
    let mut tree = Tree {
        root,
        files,
        roles,
        budget: 128 << 20,
        candidates: 200_000,
        parsed: HashMap::new(),
        names: None,
    };
    // Trivy sees only folders that hold such files, and leaves everything below a project to it.
    let mut projects = BTreeSet::new();
    for dir in &anchors {
        let holds = |name: &str| {
            let path = join(dir, name)?;
            let below = format!("{path}/");
            let mut inside = tree.files.range(below.clone()..);
            (tree.files.contains(&path) || inside.next()?.starts_with(&below)).then_some(())
        };
        if ANCHORS.iter().any(|name| holds(name).is_some()) {
            projects.insert(dir.clone());
        }
    }
    let within = |dir: &str| {
        let mut dir = dir;
        while !dir.is_empty() {
            dir = parent(dir);
            if projects.contains(dir) {
                return true;
            }
        }
        false
    };
    for dir in &anchors {
        if within(dir) {
            continue;
        }
        let path = join(dir, "ansible.cfg")?;
        if tree.files.contains(&path) && !configuration(&tree.read(&path)?) {
            return None;
        }
    }
    for (dir, entries) in &folders {
        if within(dir) {
            continue;
        }
        // One play with hosts makes every sibling YAML file a potential entry point.
        if !projects.contains(dir)
            && entries.iter().all(|path| {
                tree.read(path)
                    .is_some_and(|text| super::yaml::not_playbook(&text))
            })
        {
            continue;
        }
        let plays = tree.plays(entries)?;
        let mut done = HashMap::new();
        for entry in entries {
            tree.walk(Step::Playbook(entry.clone()), &plays, &mut done, 0)?;
        }
    }
    Some(())
}

#[test]
fn only_projects_that_load_no_bucket_and_end_are_harmless() {
    let play = "- hosts: all\n  roles: [a]\n";
    let task = |body: &str| format!("- hosts: all\n  tasks:\n  - {body}\n");
    let run = |files: &[(&str, &str)]| {
        let root = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        check(root.path()).is_some()
    };
    let bucket = "- s3_bucket: {name: a}\n";
    let again = "- include_tasks: t.yml\n";
    for (safe, files) in [
        (true, vec![("play.yml", task("apt: {name: a}").as_str())]),
        (
            false,
            vec![("play.yml", task("s3_bucket: {name: a}").as_str())],
        ),
        (
            false,
            vec![("play.yml", task("\"s3\\x5fbucket\": {}").as_str())],
        ),
        (
            false,
            vec![("play.yml", task("\"s3_\\\n     bucket\": {}").as_str())],
        ),
        (
            false,
            vec![(
                "play.yml",
                task("block: [{amazon.aws.s3_bucket: {}}]").as_str(),
            )],
        ),
        (
            false,
            vec![(
                "play.yml",
                "- hosts: all\n  tasks:\n  - name: &key s3_bucket\n    *key : {name: demo}\n",
            )],
        ),
        (
            false,
            vec![
                ("play.yml", "- hosts: all\n"),
                ("other.yml", "- import_playbook: nested/t.yml\n"),
                ("nested/t.yml", "- tasks: [{s3_bucket: {name: demo}}]\n"),
            ],
        ),
        (
            false,
            vec![
                (
                    "play.yml",
                    task("include_tasks: '{# {{ missing }} #}x/t.yml'").as_str(),
                ),
                ("x/t.yml", bucket),
            ],
        ),
        (
            false,
            vec![
                (
                    "play.yml",
                    task("include_role: {name: a, tasks_from: false}").as_str(),
                ),
                ("roles/a/tasks/main.yml", bucket),
            ],
        ),
        (
            false,
            vec![
                (
                    "play.yml",
                    "- hosts: all\n  vars: {ns: acme}\n  tasks:\n  - include_role: {name: '{{ ns }}.cloud.storage'}\n",
                ),
                ("galaxy.yml", "namespace: acme\nname: cloud\n"),
                ("roles/storage/tasks/main.yml", bucket),
            ],
        ),
        (
            false,
            vec![("ansible.cfg", "[defaults]\ninventory = /etc/hosts\n")],
        ),
        // Only what a play reaches counts.
        (
            true,
            vec![("play.yml", play), ("roles/b/tasks/main.yml", bucket)],
        ),
        (
            false,
            vec![("play.yml", play), ("roles/a/tasks/main.yml", bucket)],
        ),
        (
            false,
            vec![("play.yml", play), ("roles/a/tasks/main", bucket)],
        ),
        (
            true,
            vec![("play.yml", play), ("roles/a/tasks/other.yml", bucket)],
        ),
        (
            false,
            vec![
                ("play.yml", play),
                (
                    "roles/a/tasks/main.yml",
                    "- import_role: {name: b, tasks_from: x}\n",
                ),
                ("roles/b/tasks/x.yaml", bucket),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", play),
                ("roles/a/meta/main.yml", "dependencies: [{role: b}]\n"),
                ("roles/b/tasks/main.yml", bucket),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", task("include_tasks: {file: x/t}").as_str()),
                ("x/t", bucket),
            ],
        ),
        (
            false,
            vec![
                ("site.yml", "- import_playbook: sub/p.yml\n"),
                ("roles/x", ""),
                ("sub/p.yml", play),
                ("sub/roles/a/tasks/main.yml", bucket),
            ],
        ),
        // A folder without files Trivy loads doesn't make its parent a project.
        (
            false,
            vec![
                ("inventory/A.java", ""),
                ("x/play.yml", task("s3_bucket: {}").as_str()),
            ],
        ),
        (
            true,
            vec![
                ("inventory/hosts", "a"),
                ("x/play.yml", task("s3_bucket: {}").as_str()),
            ],
        ),
        // Trivy crashes on empty items and on anything that loads itself.
        (false, vec![("play.yml", "- tasks:\n  -\n")]),
        (false, vec![("play.yml", task("block: [~]").as_str())]),
        (false, vec![("play.yml", "- hosts: all\n  roles: [null]\n")]),
        (
            false,
            vec![
                ("play.yml", play),
                ("roles/a/tasks/main.yml", "- debug:\n-\n"),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", play),
                ("roles/a/meta/main.yml", "dependencies: [~]\n"),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", task("include_tasks: x/t.yml").as_str()),
                ("x/t.yml", again),
            ],
        ),
        (true, vec![("play.yml", play), ("x/t.yml", again)]),
        (
            false,
            vec![
                ("play.yml", play),
                ("roles/a/tasks/main.yml", "- include_role: {name: a}\n"),
            ],
        ),
        (
            true,
            vec![
                ("play.yml", play),
                (
                    "roles/a/tasks/main.yml",
                    "- include_role: {name: a, tasks_from: b}\n",
                ),
                ("roles/a/tasks/b.yml", "- debug:\n"),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", play),
                ("roles/a/meta/main.yml", "dependencies: [b]\n"),
                ("roles/b/meta/main.yml", "dependencies: [a]\n"),
            ],
        ),
        // An alias can hide an empty item or a role's name.
        (false, vec![("play.yml", "- hosts: &a\n- tasks: [*a]\n")]),
        (
            true,
            vec![("play.yml", "- vars: {x: &a {debug: }}\n  tasks: [*a]\n")],
        ),
        (
            false,
            vec![("play.yml", "- name: &a b\n  hosts: all\n  roles: [*a]\n")],
        ),
        // An undefined name is an error, so nothing loads. A known one could be any matching file.
        (
            true,
            vec![
                ("play.yml", task("include_tasks: '{{ f }}'").as_str()),
                ("roles/x", ""),
                ("cache.yaml", "listeners: [!<org.demo.Listener> {}]\n"),
            ],
        ),
        (
            true,
            vec![
                ("play.yml", task("include_tasks: {{ f }}").as_str()),
                ("roles/x", ""),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", task("include_tasks: '{{ f }}'").as_str()),
                ("group_vars/all", "f: a"),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", task("include_tasks: '{{ f }}/t.yml'").as_str()),
                ("group_vars/all", "f: a"),
                ("a/t.yml", bucket),
            ],
        ),
        (
            true,
            vec![
                ("play.yml", task("include_tasks: '{{ f }}/t.yml'").as_str()),
                ("group_vars/all", "f: a"),
                ("a/t.yml", "- debug:\n"),
                ("b/u.yml", bucket),
            ],
        ),
        (
            false,
            vec![
                ("play.yml", task("include_tasks: '{{ f }}/t.yml'").as_str()),
                ("group_vars/all", "f: '{% macro f() %}'"),
                ("a/t.yml", "- debug:\n"),
            ],
        ),
        (
            true,
            vec![
                ("ansible.cfg", "[defaults]\ninventory = hosts\n# a\n"),
                ("play.yml", play),
            ],
        ),
        (
            false,
            vec![
                ("ansible.cfg", "[defaults]\nnonsense\n"),
                ("play.yml", play),
            ],
        ),
    ] {
        assert_eq!(run(&files), safe, "{files:?}");
    }
}
